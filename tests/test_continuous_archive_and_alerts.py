"""Plan P3 end-to-end and unit tests:
1. Real-entrypoint Tier-2 `pack.v2` E2E test: index real markdown files
   (old >1 year + recent <30 days + private/confidential walls) -> `EnclaveUI.draft()`
   and `EnclaveUI.refresh_ambient()` WITHOUT calling `set_archive_cards()` directly ->
   `EnclaveMatching.run()` against a `pack.v2`-enabled enclave -> asserts uploaded
   pack schema is `anagram.pack.v2`, has non-empty `archive_delta.upserts` from the
   old files, never leaks private/confidential content, and triggers a real enclave
   Track D archive match with local provenance chips.
2. True E2E `upload_known()` fixed-weekday cover cadence from real local sources
   (collaborator emails, sharing rings, revealed peers), including cover upload when
   matching is OFF and `KNOWN_GAP` enforcement.
3. Concurrency safety: `EnclaveUI.draft()` and `EnclaveUI.tick()` run off `ui.lock`
   while `_enclave_op_lock` prevents lost updates between concurrent `tick()` and
   `answer()`.
4. `wants` active slot reservation & git-commit triage rebalance.
5. `Indexer` `on_indexed` on removal and `understand.work()` progress (not idle!),
   immediate `request_watch_sync()` wired to `SourcesUI.add()`/`remove()`, and
   `run_ui(..., helper=True)` + `--no-helper` CLI compatibility.
6. Release rotation sets `reapproval_needed = True` in vault-only
   `GET /api/enclave/summary` (zero `LocalIndex` open/scan!) and clears on
   re-approval or explicit `set_on(False)`.
"""

from __future__ import annotations

import functools
import inspect
import os
import threading
import time
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from enclavestack import HOUR, LOG_URL, Stack
from fastapi.testclient import TestClient
from test_ui_models_api import RecordingBus

from anagram.core.nodeapi import NodeHTTPError
from anagram.local.api import FolderConnector, Indexer, LocalIndex, TrustPolicy, TrustStore
from anagram.local.trust.policy import PRIVATE, make_policy
from anagram.local.understanding import understand
from anagram.local.understanding.profile import combine as comb
from anagram.local.understanding.profile.items import _triage_score, select_llm_items
from anagram.local.understanding.profile.schema import MAX_LINES, Basis, LensItem, Reading
from anagram.local.understanding.understand_run import RunReport
from anagram.models.embed import FakeEmbedder
from anagram.models.providers.fake import FakeTextModel
from anagram.network.api import EnclaveMatching, materialize_archive_cards
from anagram.network.formats import pack as packs
from anagram.network.formats import pack_v2
from anagram.network.formats.strict import DAY
from anagram.network.matching.trust.release import NOTICE
from anagram.shell.cli.main import main as cli_main
from anagram.shell.client import Client
from anagram.shell.ui.enclave import _collect_known_tags, _map_ui_errors
from anagram.shell.ui.errors import UIError
from anagram.shell.ui.server import create_ui_app, run_ui
from anagram.shell.ui.service import UIService

PORT = 41998
TOKEN = "launch-token-p3-tests"  # noqa: S105 - test value
BASE = f"http://127.0.0.1:{PORT}"
ORIGIN = {"Origin": BASE}
V2_SCHEMAS = ("anagram.known.v1", "anagram.pack.v1", "anagram.pack.v2")


class _V2Stack(Stack):
    """In-process enclave stack configured with `anagram.pack.v2` enabled."""

    def _start_line(self) -> None:
        self.roster.start()
        self.roster.admit(self.node_record)
        self.release = self.operator().release(
            answer_day=2,
            min_people=2,
            min_nodes=1,
            accepted_schemas=V2_SCHEMAS,
        )
        self.clock.t = self.now() + NOTICE + 2 * HOUR
        self.tick()
        self.operator().authorise_line(self.release)
        self.open_enclave(0, first_line=True)
        self.open_enclave(1)
        self.tick()


class _UI:
    def __init__(self, stack: Stack, name: str, *, embedder=None) -> None:
        home = stack.root / "people" / name
        stack.net.join(home, f"fake-{name}", name.title())
        self.home = home
        self.svc = UIService(
            home,
            transport=stack.net.transport,
            clock=stack.clock,
            embedder=embedder,
        )
        self.bus = RecordingBus()
        self.app = create_ui_app(self.svc, port=PORT, token=TOKEN, bus=self.bus)
        self.tc = TestClient(self.app, base_url=BASE)
        assert self.tc.get(f"/open/{TOKEN}", follow_redirects=False).status_code == 303

    def json(self, method: str, path: str, body: dict | None = None, status: int = 200):
        r = self.tc.request(method, path, json=body, headers=ORIGIN)
        assert r.status_code == status, (method, path, r.status_code, r.text)
        return r.json()

    def join_matching(self, stack: Stack, draft: dict) -> dict:
        self.json("PUT", "/api/enclave/setup", {"log_url": LOG_URL, "pins": stack.pins.to_json()})
        self.json("PUT", "/api/enclave/draft", draft)
        consent = self.json("GET", "/api/enclave/consent")
        self.json("POST", "/api/enclave/approve", {"statement_hash": consent["statement_hash"]})
        return self.json("POST", "/api/enclave/on", {"on": True})


def _lines(offer: str, want: str) -> dict:
    return {
        "offers": [{"class": "method", "match_types": ["T2"], "scope": "both", "text": offer}],
        "wants": [{"class": "skill", "match_types": ["T2"], "scope": "both", "text": want}],
    }


def _set_mtime(path: Path, dt: datetime) -> None:
    ts = dt.timestamp()
    os.utime(path, (ts, ts))


# ---------------------------------------------------------------------------
# 1. MANDATORY Real-Entrypoint pack.v2 E2E test (ZERO direct set_archive_cards)
# ---------------------------------------------------------------------------


def test_real_entrypoint_pack_v2_e2e_archive_match(tmp_path, monkeypatch) -> None:
    """Index real markdown files (old >1 year + recent <30 days + private/confidential)
    -> run `EnclaveUI.draft()` and `EnclaveUI.refresh_ambient()` WITHOUT calling
    `set_archive_cards()` directly -> run `EnclaveMatching.run()` against a
    `pack.v2`-enabled enclave -> verify:
    - Uploaded pack schema is `anagram.pack.v2` with non-empty `archive_delta.upserts`
      containing the old >1 year work;
    - Private & confidential files never enter `archive_cards`;
    - A real enclave Track D archive match fires against a peer seeking the old skill!
    """
    stack = _V2Stack(tmp_path / "v2stack")
    monkeypatch.setattr(
        "anagram.shell.client.EnclaveMatching",
        functools.partial(EnclaveMatching, connect=stack.connect),
    )

    from anagram.network.matching.app.enclave_client import EnclaveClient

    uploaded_v2_docs: list[dict] = []
    orig_upload_v2 = EnclaveClient.upload_pack_v2

    def spy_upload_v2(self, doc):
        uploaded_v2_docs.append(doc)
        return orig_upload_v2(self, doc)

    monkeypatch.setattr(EnclaveClient, "upload_pack_v2", spy_upload_v2)

    alice = _UI(stack, "alice", embedder=FakeEmbedder())
    notes = tmp_path / "alice-notes"
    notes.mkdir()
    now_dt = datetime.fromtimestamp(stack.now(), UTC)

    # Old (>2 years) solved-problem markdown file — should enter Tier-2 archive.
    old_file = notes / "graphene_cryoem_2022.md"
    old_text = (
        "We solved graphene oxide cryo-EM grid preferred orientation artifacts using "
        "low-dose pre-irradiation calibration."
    )
    old_file.write_text(f"# Cryo-EM Archive\n\n{old_text}\n")
    _set_mtime(old_file, now_dt - timedelta(days=900))

    # 8 recent (<20 days) offers on a completely unrelated active topic (alpine glaciology)
    # plus 6 older (500d) evergreen offers on botanical cataloging so the old cryo-EM
    # file is NOT relied on solely via Tier-1 offers, and MUST live in Tier-2 archive.
    for i in range(8):
        p = notes / f"recent_glacier_{i:02d}.md"
        p.write_text(
            f"# Glacier {i}\n\n"
            f"We can offer alpine borehole tephra stratigraphy calibration batch {i}.\n"
        )
        _set_mtime(p, now_dt - timedelta(days=i + 1))

    # Private-tier and confidential files that MUST NEVER appear in archive cards.
    private_canary = "PRIVATE-SECRET-MOLECULE-7741"
    secret_file = notes / "private_compound.md"
    secret_file.write_text(f"# Secret\n\nWe solved {private_canary} crystallization hurdles.\n")
    _set_mtime(secret_file, now_dt - timedelta(days=500))

    conf_dir = notes / "confidential"
    conf_dir.mkdir()
    conf_canary = "CONFIDENTIAL-IRB-PATIENT-8821"
    conf_file = conf_dir / "patient_notes.md"
    conf_file.write_text(f"# IRB\n\nWe solved {conf_canary} cohort anonymization.\n")
    _set_mtime(conf_file, now_dt - timedelta(days=500))

    with alice.svc.session(index=True) as (c, idx):
        sid = idx.add_source(FolderConnector(notes))
        idx.scan([sid], process=True)
        policy_doc = make_policy(
            owner=c.device.subject,
            rev=1,
            key=c.device.device_key(),
            updated_at=now_dt,
            items={sid: {"private_compound.md": PRIVATE}},
        )
        TrustStore(idx.store, c.device.subject, [c.device.device_key().public_bytes()]).save(
            policy_doc
        )

    def local_model(req):
        if "research topics" in req.system:
            return {"topics": []}
        lines_in = req.user.split("\n")[1:]
        items_out = []
        for idx_num, line in enumerate(lines_in, start=1):
            low = line.lower()
            if "we solved" in low:
                items_out.append({"index": idx_num, "kind": "solved", "class": "method"})
            elif "we can offer" in low:
                items_out.append({"index": idx_num, "kind": "offer", "class": "method"})
            elif "protocol step" in low:
                items_out.append({"index": idx_num, "kind": "method", "class": "method"})
        if len(lines_in) == 1:
            if items_out:
                return {"kind": items_out[0]["kind"], "class": items_out[0]["class"]}
            return {"kind": "other", "class": "problem"}
        return {"items": items_out}

    fake_model = FakeTextModel(local_model)
    alice.svc.settings.draft_model = lambda _c, _idx: (fake_model, None)  # type: ignore[method-assign]

    # Setup enclave & run REAL production `EnclaveUI.draft()` (no direct set_archive_cards!).
    alice.json("PUT", "/api/enclave/setup", {"log_url": LOG_URL, "pins": stack.pins.to_json()})
    drafted = alice.json("POST", "/api/enclave/draft")
    assert drafted["draft"]["offers"]

    # Verify archive cards are STAGED (NOT yet live!) until `approve()`,
    # with strict privacy walls against private and confidential files.
    with alice.svc.session() as c:
        alice_subject = c.enclave.person_key().public_bytes().hex()
        assert c.enclave.archive_cards() == {}, (
            "EnclaveUI.draft() must NOT mutate live archive_cards before approve()"
        )
        staged = c.enclave._load()["draft_archive_cards"]
    assert staged, "EnclaveUI.draft() must stage Tier-2 archive cards for approval"
    staged_texts = [entry["card"]["text"] for entry in staged.values()]
    assert any("graphene oxide cryo-EM grid preferred orientation" in t for t in staged_texts)
    assert all(private_canary not in t for t in staged_texts)
    assert all(conf_canary not in t for t in staged_texts)

    # Narrow Alice's Tier-1 draft lines ONLY to unrelated glaciology so the ONLY way
    # Bob can match Alice on cryo-EM is via Alice's Tier-2 archive card (Track D)!
    alice.json(
        "PUT",
        "/api/enclave/draft",
        _lines(
            "Alpine borehole tephra stratigraphy calibration protocol",
            "Deep-sea hydrothermal vent polychaete phylogeny sequencing",
        ),
    )
    consent = alice.json("GET", "/api/enclave/consent")
    alice.json(
        "POST",
        "/api/enclave/approve",
        {"statement_hash": consent["statement_hash"], "ambient": True},
    )
    # Only AFTER approve() should staged archive cards become live!
    with alice.svc.session() as c:
        stored_cards = c.enclave.archive_cards()
    assert stored_cards, "approve() must promote staged archive cards to live archive_cards"
    card_texts = [card["text"] for card in stored_cards.values()]
    assert any("graphene oxide cryo-EM grid preferred orientation" in t for t in card_texts)
    assert all(private_canary not in t for t in card_texts)
    assert all(conf_canary not in t for t in card_texts)

    on_state = alice.json("POST", "/api/enclave/on", {"on": True})
    assert on_state["on"] is True

    # Settle Alice's upload on the enclave and inspect the uploaded pack.v2 & Tier-2 archive!
    assert uploaded_v2_docs, "EnclaveMatching must upload anagram.pack.v2 automatically"
    first_v2 = uploaded_v2_docs[0]
    assert first_v2["schema"] == pack_v2.SCHEMA_V2
    assert first_v2["archive_delta"] is not None
    upserts = first_v2["archive_delta"]["upserts"]
    assert len(upserts) >= 1
    assert any("graphene oxide cryo-EM grid preferred orientation" in u["text"] for u in upserts)

    stack.at(stack.now() + HOUR)
    host = stack.hosts[0]
    assert host is not None
    alice_ledger = host.instance.ledger.subjects.get(alice_subject)
    assert alice_ledger is not None and alice_ledger.pack is not None
    assert alice_ledger.pack["schema"] == pack_v2.SCHEMA_V2
    assert alice_ledger.archive_seq == 1
    assert alice_ledger.archive_root is not None
    sealed_cards = host.instance.archive.load(alice_ledger)
    assert any(
        "graphene oxide cryo-EM grid preferred orientation" in card["text"]
        for card in sealed_cards.values()
    )
    # Confirm receipt on Alice's client so delta-sync advances acked_seq.
    alice.json("POST", "/api/enclave/run")

    # Add a NEW historical markdown file and verify `EnclaveUI.refresh_ambient()` updates
    # Tier-2 archive cards automatically (still WITHOUT calling set_archive_cards directly!).
    new_old = notes / "nanopore_drift_2021.md"
    new_old.write_text(
        "# Nanopore\n\n"
        "We solved solid-state nanopore baseline ionic current drift with lipid passivation.\n"
    )
    _set_mtime(new_old, now_dt - timedelta(days=1200))
    with alice.svc.session(index=True) as (_c, idx):
        idx.scan([sid], process=True)

    ambient_out = alice.svc.enclave.refresh_ambient()
    assert ambient_out is not None
    with alice.svc.session() as c:
        updated_cards = c.enclave.archive_cards()
    assert any(
        "nanopore baseline ionic current drift" in card["text"] for card in updated_cards.values()
    )

    # Restore Alice's Tier-1 draft to unrelated glaciology (ambient kept archive cards) and
    # join Bob seeking graphene oxide cryo-EM preferred orientation help (Track D!).
    alice.json(
        "PUT",
        "/api/enclave/draft",
        _lines(
            "Alpine borehole tephra stratigraphy calibration protocol",
            "Deep-sea hydrothermal vent polychaete phylogeny sequencing",
        ),
    )
    consent = alice.json("GET", "/api/enclave/consent")
    alice.json("POST", "/api/enclave/approve", {"statement_hash": consent["statement_hash"]})

    bob = _UI(stack, "bob")
    bob.join_matching(
        stack,
        _lines(
            "Deep-sea hydrothermal vent polychaete phylogeny sequencing",
            "Graphene oxide cryo-EM grid preferred orientation artifacts calibration",
        ),
    )
    _UI(stack, "cara").join_matching(
        stack,
        _lines("Volcanic ash paleomagnetic dating", "Subglacial lake sediment coring"),
    )
    _UI(stack, "dan").join_matching(
        stack,
        _lines("Subglacial lake sediment coring", "Volcanic ash paleomagnetic dating"),
    )

    # Next UTC day: Alice uploads delta seq 2, Bob & pool match, enclave runs Track D!
    day = stack.now() // DAY + 1
    stack.at(day * DAY - HOUR)
    alice.json("POST", "/api/enclave/run")
    bob.json("POST", "/api/enclave/run")
    stack.at(day * DAY + 8 * HOUR)

    alice_state = alice.json("GET", "/api/enclave")
    # Fetch slot via run() first.
    alice.json("POST", "/api/enclave/run")
    alice_state = alice.json("GET", "/api/enclave")
    proposals = [c for c in alice_state["cards"] if c["kind"] == "proposal"]
    assert proposals, f"Expected Track D archive match proposal, got cards={alice_state['cards']}"
    assert any(
        "graphene oxide cryo-EM grid preferred orientation" in r
        for p in proposals
        for r in p["reasons"]
    )
    # Check local provenance chip points back to the real old markdown file!
    matched_reason = next(
        ri
        for p in proposals
        for ri in p["reason_items"]
        if "graphene oxide cryo-EM grid preferred orientation" in ri["text"]
    )
    assert matched_reason["sources"], "Archive match proposal should resolve local file provenance"


# ---------------------------------------------------------------------------
# 2. True E2E upload_known() fixed-weekday cover cadence from real local sources
# ---------------------------------------------------------------------------


def test_upload_known_fixed_weekday_cover_cadence_and_sources(tmp_path, monkeypatch) -> None:
    """Verify `EnclaveUI.tick()` collects known tags from real local sources
    (collaborator email in LocalIndex, sharing ring peer, revealed peer),
    uploads strictly on the deterministic weekday (`known_weekday(subject)`),
    respects `KNOWN_GAP` (6 days), and continues cover uploads when `on=False`."""
    stack = _V2Stack(tmp_path / "knownstack")
    known_uploads: list[bytes] = []

    orig_connect = stack.connect

    def recording_connect(url: str, token: str | None = None):
        client = orig_connect(url, token)
        if url.rstrip("/") != LOG_URL and hasattr(client, "post"):
            orig_post = client.post

            def wrapped_post(path, *args, **kwargs):
                if path == "/enclave/known":
                    known_uploads.append(kwargs.get("content", b""))
                return orig_post(path, *args, **kwargs)

            client.post = wrapped_post  # type: ignore[method-assign]
        return client

    monkeypatch.setattr(
        "anagram.shell.client.EnclaveMatching",
        functools.partial(EnclaveMatching, connect=recording_connect),
    )

    erin = _UI(stack, "erin")
    # Ensure we start on a non-weekday for Erin so day-0 enrollment doesn't upload known early.
    with erin.svc.session() as c:
        erin_subject_bytes = c.enclave.person_key().public_bytes()
    weekday = packs.known_weekday(erin_subject_bytes)
    if (stack.now() // DAY) % 7 == weekday:
        stack.at(((stack.now() // DAY) + 1) * DAY + HOUR)

    erin.join_matching(
        stack,
        _lines("Cryo-EM single-particle reconstruction", "Proteomics mass spectrometry"),
    )
    # Settle day-0 pack upload receipt cleanly before advancing days.
    stack.at(stack.now() + HOUR)
    erin.json("POST", "/api/enclave/run")
    assert len(known_uploads) == 0, "Should not upload known on a non-weekday"

    # Seed real local known sources:
    # (a) collaborator email + IDNA email on eligible own_work items in LocalIndex,
    # (b) sharing ring peer `pid:...`,
    # (c) revealed peer in enclave state.
    # Also seed confidential/private/clutter/third-party/noreply items that MUST NOT leak!
    collab_email = "collaborator@partner.edu"
    idna_raw = "colleague@münchen.de"
    idna_expected = "colleague@xn--mnchen-3ya.de"
    conf_email = "secret-patient@hospital.org"
    private_email = "private-draft@secret.edu"
    ring_peer = "pid:" + "ab" * 16
    revealed_peer = "cd" * 32
    notes = tmp_path / "erin-notes"
    notes.mkdir()
    own_note = notes / "assay_notes.md"
    own_note.write_text("# Assay\n\nCollaborator notes for assay.\n")
    idna_note = notes / "munich_notes.md"
    idna_note.write_text("# Munich\n\nJoint protocol notes.\n")
    priv_note = notes / "private_notes.md"
    priv_note.write_text("# Private\n\nPrivate notes.\n")
    conf_dir = notes / "confidential"
    conf_dir.mkdir()
    (conf_dir / "patient.eml").write_text(
        f"From: {conf_email}\r\n"
        "To: erin@node.test\r\n"
        "Subject: IRB\r\n"
        "Date: Mon, 01 Nov 2026 10:00:00 +0000\r\n"
        "\r\n"
        "Confidential.\r\n"
    )
    now_dt = datetime.fromtimestamp(stack.now(), UTC)
    with erin.svc.session(index=True) as (c, idx):
        sid = idx.add_source(FolderConnector(notes))
        idx.scan([sid], process=True)
        idx.store.x(
            "UPDATE version SET extra = ?"
            " WHERE item_id = (SELECT id FROM item WHERE source_id = ? AND key = ?)",
            (f'{{"author_email": "{collab_email}"}}', sid, "assay_notes.md"),
        )
        idx.store.x(
            "UPDATE version SET extra = ?"
            " WHERE item_id = (SELECT id FROM item WHERE source_id = ? AND key = ?)",
            (f'{{"author_email": "{idna_raw}"}}', sid, "munich_notes.md"),
        )
        idx.store.x(
            "UPDATE version SET extra = ?"
            " WHERE item_id = (SELECT id FROM item WHERE source_id = ? AND key = ?)",
            (f'{{"author_email": "{private_email}"}}', sid, "private_notes.md"),
        )
        policy_doc = make_policy(
            owner=c.device.subject,
            rev=1,
            key=c.device.device_key(),
            updated_at=now_dt,
            items={sid: {"private_notes.md": PRIVATE}},
        )
        TrustStore(idx.store, c.device.subject, [c.device.device_key().public_bytes()]).save(
            policy_doc
        )
        c.grants.ring_create("lab-friends")
        c.vault.set_ring_members("lab-friends", [ring_peer])
        subject_bytes = c.enclave.person_key().public_bytes()
        subject_hex = subject_bytes.hex()
        st = c.enclave._load()
        st["revealed_peers"] = [revealed_peer]
        c.enclave._save(st)

    # Spy on LocalIndex.collaborator_emails to verify `known_upload_due()` gates
    # full-index email scans on non-weekdays!
    email_scan_calls = 0
    orig_collab = LocalIndex.collaborator_emails

    def spy_collab(self, *args, **kwargs):
        nonlocal email_scan_calls
        email_scan_calls += 1
        return orig_collab(self, *args, **kwargs)

    monkeypatch.setattr(LocalIndex, "collaborator_emails", spy_collab)

    cur_day = stack.now() // DAY

    # Move to another NON-weekday -> tick() must NOT scan emails or upload known;
    # a second idle tick() on the same day must NOT spam enclave.changed!
    non_weekday = cur_day + 1 if (cur_day + 1) % 7 != weekday else cur_day + 2
    stack.at(non_weekday * DAY + HOUR)
    before = len(known_uploads)
    erin.svc.enclave.tick()
    assert len(known_uploads) == before
    assert email_scan_calls == 0, "Non-weekday tick() must NOT scan LocalIndex collaborator emails"
    bus_before = len(erin.bus.seen)
    erin.svc.enclave.tick()
    assert len(erin.bus.seen) == bus_before, (
        "Idle tick() with no state change must NOT publish enclave.changed"
    )

    # Advance to the exact deterministic weekday -> tick() MUST scan & upload known object!
    days_until = (weekday - (stack.now() // DAY)) % 7
    if days_until == 0:
        days_until = 7
    target_day = (stack.now() // DAY) + days_until
    stack.at(target_day * DAY + HOUR)
    with erin.svc.session() as c:
        c.sign_in()  # keep member session fresh across multi-day clock jumps
    erin.svc.enclave.tick()
    assert len(known_uploads) == before + 1
    assert email_scan_calls == 1

    # Settle on enclave and verify eligible source tags are stored and private/confidential are NOT!
    stack.at(stack.now() + HOUR)
    erin.json("POST", "/api/enclave/run")  # confirm receipt of known upload
    host = stack.hosts[0]
    assert host is not None
    subj = host.instance.ledger.subjects.get(subject_hex)
    assert subj is not None and subj.known is not None
    enclave_tags = set(subj.known["tags"])
    assert packs.known_tag(packs.email_id(collab_email)).hex() in enclave_tags
    assert packs.known_tag(packs.email_id(idna_expected)).hex() in enclave_tags
    assert packs.known_tag(ring_peer).hex() in enclave_tags
    assert packs.known_tag(packs.person_id(revealed_peer)).hex() in enclave_tags
    assert packs.known_tag(packs.email_id(conf_email)).hex() not in enclave_tags
    assert packs.known_tag(packs.email_id(private_email)).hex() not in enclave_tags
    first_version = subj.known["version"]

    # Calling tick() again on the same weekday must NOT double-upload or rescan emails.
    erin.svc.enclave.tick()
    assert len(known_uploads) == before + 1
    assert email_scan_calls == 1

    # Turn matching OFF (`set_on(False)`) and advance to the NEXT deterministic weekday (7 days later).
    erin.json("POST", "/api/enclave/on", {"on": False})
    next_weekday = target_day + 7
    stack.at(next_weekday * DAY + HOUR)
    with erin.svc.session() as c:
        c.sign_in()  # refresh member session after 7-day clock jump
    erin.svc.enclave.tick()
    assert len(known_uploads) == before + 2, (
        "Weekly known cover upload must still fire when on=False"
    )
    assert email_scan_calls == 1, "Cover upload when on=False must NOT scan collaborator emails"

    with erin.svc.session() as c:
        st_after = c.enclave._load()
    assert st_after["known_version"] > first_version
    assert st_after["last_known_day"] == next_weekday


# ---------------------------------------------------------------------------
# 3. Concurrency safety: off-lock draft() & _enclave_op_lock race protection
# ---------------------------------------------------------------------------


def test_draft_runs_off_ui_lock_and_op_lock_prevents_lost_updates(tmp_path, monkeypatch) -> None:
    """1. `EnclaveUI.draft()` runs `ProfileLens.view()` completely off `ui.lock`
       so `/api/enclave/summary` & `ui.session()` never stall.
    2. `EnclaveUI.tick()` runs `c.enclave.run()` off `ui.lock` under
       `_enclave_op_lock`, so concurrent `EnclaveUI.answer()` never loses updates."""
    stack = _V2Stack(tmp_path / "lockstack")
    monkeypatch.setattr(
        "anagram.shell.client.EnclaveMatching",
        functools.partial(EnclaveMatching, connect=stack.connect),
    )

    fay = _UI(stack, "fay", embedder=FakeEmbedder())
    notes = tmp_path / "fay-notes"
    notes.mkdir()
    (notes / "note.md").write_text("# Note\n\nWe can offer single-cell ATAC-seq protocols.\n")
    with fay.svc.session(index=True) as (_c, idx):
        sid = idx.add_source(FolderConnector(notes))
        idx.scan([sid], process=True)

    entered_llm = threading.Event()
    release_llm = threading.Event()

    def slow_model(req):
        entered_llm.set()
        assert release_llm.wait(timeout=5.0)
        if "research topics" in req.system:
            return {"topics": []}
        return {"items": [{"index": 1, "kind": "offer", "class": "method"}]}

    fay.svc.settings.draft_model = lambda _c, _idx: (FakeTextModel(slow_model), None)  # type: ignore[method-assign]

    draft_result: dict = {}
    draft_err: list[BaseException] = []

    def run_draft():
        try:
            draft_result["out"] = fay.svc.enclave.draft()
        except BaseException as exc:
            draft_err.append(exc)

    t_draft = threading.Thread(target=run_draft)
    t_draft.start()
    assert entered_llm.wait(timeout=5.0)

    # While `draft()` is blocked inside local LLM inference, `ui.lock` MUST be free!
    acquired = fay.svc.lock.acquire(blocking=False)
    assert acquired, "EnclaveUI.draft() must NOT hold ui.lock during ProfileLens LLM inference"
    fay.svc.lock.release()
    # Vault-only summary route must respond immediately while draft() is blocked.
    summary = fay.json("GET", "/api/enclave/summary")
    assert summary["on"] is False

    release_llm.set()
    t_draft.join(timeout=5.0)
    assert not draft_err, draft_err
    assert draft_result["out"]["draft"]["offers"]

    # Now test concurrent `tick()` and `answer()` serialization under `_enclave_op_lock`.
    # Join Fay + Gus + 2 others so Fay gets a real proposal.
    pair = ("Single-cell ATAC-seq protocols", "Spatial transcriptomics pipelines")
    fay.join_matching(stack, _lines(*pair))
    _UI(stack, "gus").join_matching(stack, _lines(*reversed(pair)))
    _UI(stack, "hal").join_matching(stack, _lines("Ice core dating", "Isotope mass spec"))
    _UI(stack, "ivy").join_matching(stack, _lines("Isotope mass spec", "Ice core dating"))

    day = stack.now() // DAY + 1
    stack.at(day * DAY - HOUR)
    stack.at(day * DAY + 8 * HOUR)
    st = fay.json("POST", "/api/enclave/run")
    prop = next(c for c in st["cards"] if c["kind"] == "proposal")

    entered_tick = threading.Event()
    release_tick = threading.Event()
    orig_run = EnclaveMatching.run

    def slow_run(self, *args, **kwargs):
        entered_tick.set()
        assert release_tick.wait(timeout=5.0)
        return orig_run(self, *args, **kwargs)

    monkeypatch.setattr(EnclaveMatching, "run", slow_run)

    t_tick = threading.Thread(target=fay.svc.enclave.tick)
    t_tick.start()
    assert entered_tick.wait(timeout=5.0)

    # While `tick()` is mid-flight in enclave HTTP I/O, `ui.lock` MUST be free!
    acquired_during_tick = fay.svc.lock.acquire(blocking=False)
    assert acquired_during_tick, "EnclaveUI.tick() must NOT hold ui.lock during enclave HTTP I/O"
    fay.svc.lock.release()

    # Concurrently submit an answer — must wait on `_enclave_op_lock`, NOT be clobbered by tick()!
    answer_done = threading.Event()
    answer_err: list[BaseException] = []

    def do_answer():
        try:
            fay.svc.enclave.answer(prop["id"], "not_now", None)
        except BaseException as exc:
            answer_err.append(exc)
        finally:
            answer_done.set()

    t_ans = threading.Thread(target=do_answer)
    t_ans.start()
    time.sleep(0.05)
    assert not answer_done.is_set(), "answer() must serialize behind tick() via _enclave_op_lock"

    release_tick.set()
    t_tick.join(timeout=5.0)
    t_ans.join(timeout=5.0)
    assert not answer_err, answer_err

    final_state = fay.json("GET", "/api/enclave")
    final_prop = next(c for c in final_state["cards"] if c["id"] == prop["id"])
    assert final_prop["choice"] == "not_now", "answer() update must never be lost after tick()"


# ---------------------------------------------------------------------------
# 4. wants active slot reservation & git-commit triage rebalance
# ---------------------------------------------------------------------------


def test_wants_active_slot_reservation_and_git_commit_triage() -> None:
    """Brand-new `stuck_on` blockers are guaranteed active slots in `wants` even
    against high-weight old multi-file `negative_result`s; and routine individual
    Git commits do not outscore published manuscripts or core research docs in
    `_triage_score()` / `select_llm_items()`."""
    today = date(2026, 11, 20)

    # 8 old (3-year-old) multi-file negative results (each weight 5 * 0.35 = 1.75 -> 1.05 in draft)
    # vs 5 brand-new single-file stuck_on blockers (weight 1.0 in draft).
    old_negs = [
        Reading(
            "negative_result",
            "problem",
            f"Historical detergent formulation {i} failed to stabilize membrane complex",
            [Basis(f"old_{i}_{j}", "failed", "2023-03-10", "doc") for j in range(5)],
            weight=5 * comb.EVERGREEN_FLOOR,
            value={"polarity": "negative"},
        )
        for i in range(8)
    ]
    new_stucks = [
        Reading(
            "stuck_on",
            "problem",
            f"Active blocker {i}: cryogenic stage piezo drift breaks tilt series alignment",
            [Basis(f"new_{i}", "blocked", (today - timedelta(days=i + 1)).isoformat(), "doc")],
            weight=0.95 - i * 0.02,
        )
        for i in range(5)
    ]

    _, wants = comb.draft(old_negs + new_stucks, today=today)
    assert len(wants) == MAX_LINES
    active_kept = [ln for ln in wants if ln.text.startswith("Active blocker")]
    assert len(active_kept) == 5, f"Expected all 5 active blockers in wants, got {len(active_kept)}"

    # Git-commit triage rebalance: 600 routine git commits vs 10 published papers + 10 synthesis docs.
    commits = [
        LensItem(
            f"src1:commit:{i:040x}",
            "code",
            (today - timedelta(days=i % 30)).isoformat(),
            f"Routine commit {i}: bump dependencies and format imports.",
            artifact_class="working_asset",
            item_kind="git_commit",
        )
        for i in range(600)
    ]
    pubs = [
        LensItem(
            f"src2:pub_{i:02d}",
            "publication",
            "2025-05-01",
            f"Published manuscript {i} on cryogenic electron tomography reconstruction.",
            published=True,
            artifact_class="published_record",
            item_kind="orcid_work",
        )
        for i in range(10)
    ]
    docs = [
        LensItem(
            f"src3:draft_{i:02d}.md",
            "doc",
            (today - timedelta(days=5)).isoformat(),
            f"Research manuscript draft {i} characterizing membrane transport kinetics.",
            artifact_class="synthesis_draft",
            item_kind="file",
        )
        for i in range(10)
    ]

    assert _triage_score(pubs[0]) > _triage_score(commits[0])
    assert _triage_score(docs[0]) > _triage_score(commits[0])

    picked = select_llm_items(commits + pubs + docs, today=today, limit=50)
    picked_ids = {i.id for i in picked}
    assert all(p.id in picked_ids for p in pubs)
    assert all(d.id in picked_ids for d in docs)


# ---------------------------------------------------------------------------
# 5. Indexer hooks (removal, understand.work(), no idle fire), watch sync & CLI
# ---------------------------------------------------------------------------


def test_indexer_on_indexed_removal_understand_work_watch_sync_and_cli(
    tmp_path, monkeypatch
) -> None:
    clock_t = [1_790_000_000.0]

    def clock() -> float:
        return clock_t[0]

    client = Client.init(tmp_path / "home", clock=clock)
    root = tmp_path / "lab"
    root.mkdir()
    doc = root / "note.md"
    doc.write_text("# Note\n\nWe need cryo-EM access.\n")
    idx = LocalIndex.for_client(client, clock=clock)
    idx.add_source(FolderConnector(root))
    idx.close()

    @contextmanager
    def open_session():
        index = LocalIndex.for_client(client, clock=clock)
        try:
            yield client, index
        finally:
            index.close()

    calls = 0

    def hook() -> None:
        nonlocal calls
        calls += 1

    indexer = Indexer(
        open_session,
        embedder=FakeEmbedder(),
        nightly_hour=24,
        watch=False,
        clock=clock,
        on_indexed=hook,
        on_indexed_debounce_s=10.0,
    )

    # Initial cycle -> new file fires on_indexed (calls == 1).
    out1 = indexer.cycle()
    assert out1["new"] == 1 and calls == 1

    # Remove file -> cycle() MUST fire on_indexed on out["removed"] (calls == 2).
    doc.unlink()
    out2 = indexer.cycle()
    assert out2["removed"] == 1 and calls == 2

    # Idle work() ticks (understand.work returns None or done=0) MUST NOT fire on_indexed.
    monkeypatch.setattr(understand, "work", lambda *_a, **_kw: None)
    clock_t[0] += 30.0
    assert indexer.work() == 0
    assert calls == 2
    monkeypatch.setattr(understand, "work", lambda *_a, **_kw: RunReport(done=0))
    clock_t[0] += 30.0
    assert indexer.work() == 0
    assert calls == 2

    # When understand.work() actually processes >= 1 item, work() fires on_indexed (debounced).
    monkeypatch.setattr(understand, "work", lambda *_a, **_kw: RunReport(done=2))
    assert indexer.work() == 2
    assert calls == 3
    # Immediate burst within debounce window is suppressed until cooldown elapses.
    clock_t[0] += 2.0
    assert indexer.work() == 2
    assert calls == 3
    clock_t[0] += 12.0
    monkeypatch.setattr(understand, "work", lambda *_a, **_kw: None)
    indexer.work()
    assert calls == 4

    # When idx.process_pending() completes >= 1 batched conversion (`done.done > 0`)
    # even with understand.work() returning None, work() also fires debounced on_indexed.
    batched = root / "batched.md"
    batched.write_text("# Batched\n\nQueued for pending conversion.\n")
    with open_session() as (_c, idx):
        sids = list(idx.sources())
        idx.scan(sids, process=False)
    clock_t[0] += 30.0
    assert indexer.work() >= 1
    assert calls == 5

    # Watch-sync trigger fires `_sync_watches` on the very next `step()`.
    synced = 0

    def fake_sync(_idx) -> None:
        nonlocal synced
        synced += 1

    indexer.state.last_poll_at = clock_t[0]
    indexer._sync_watches = fake_sync  # type: ignore[method-assign]
    indexer.request_watch_sync()
    assert indexer.step() == "watch_sync"
    assert synced == 1

    # CLI & run_ui default helper=True + --no-helper support.
    sig = inspect.signature(run_ui)
    assert sig.parameters["helper"].default is True

    captured: dict = {}
    import anagram.shell.ui.server as server_mod

    monkeypatch.setattr(
        server_mod,
        "run_ui",
        lambda home, port=0, open_browser=True, helper=True: (
            captured.update(home=home, helper=helper) or 0
        ),
    )
    assert cli_main(["--home", str(tmp_path / "cli"), "ui", "--no-helper"]) == 0
    assert captured["helper"] is False

    # Verify SourcesUI.add() and SourcesUI.remove() trigger watch-sync hook end-to-end.
    ui_home = tmp_path / "ui-home"
    Client.init(ui_home, clock=clock).close()
    svc = UIService(ui_home, clock=clock)
    watch_hits = 0

    def inc_watch() -> None:
        nonlocal watch_hits
        watch_hits += 1

    svc.set_sources_changed_hook(inc_watch)
    added_dir = tmp_path / "watched-folder"
    added_dir.mkdir()
    (added_dir / "a.md").write_text("# Hello\n\nNotes.\n")
    with monkeypatch.context() as mp:
        mp.setattr(svc, "joined", lambda: True)
        mp.setattr(svc, "_client", lambda: Client(ui_home, clock=clock))
        res_add = svc.sources.add({"kind": "folder", "path": str(added_dir)}, refresh=False)
        assert res_add["added"] == 1
        assert watch_hits == 1
        svc.sources.remove(res_add["sources"][0], delete_data=True)
        assert watch_hits == 2
    svc.close()


# ---------------------------------------------------------------------------
# 6. Release rotation reapproval_needed & vault-only /api/enclave/summary
# ---------------------------------------------------------------------------


def test_release_rotation_sets_reapproval_needed_and_vault_only_summary(
    tmp_path, monkeypatch
) -> None:
    """1. `GET /api/enclave/summary` is strictly vault-only (zero `LocalIndex` opens/scans).
    2. Enclave release rotation sets `reapproval_needed = True` when `_upload()` pauses
       matching, surfaced in `/api/enclave/summary` and `/api/enclave`.
    3. Re-approving (`POST /api/enclave/approve`) or explicit opt-out
       (`POST /api/enclave/on {"on": false}`) clears `reapproval_needed = False`."""
    stack = _V2Stack(tmp_path / "rotstack")
    monkeypatch.setattr(
        "anagram.shell.client.EnclaveMatching",
        functools.partial(EnclaveMatching, connect=stack.connect),
    )

    zoe = _UI(stack, "zoe")
    zoe.join_matching(
        stack,
        _lines("Cryo-EM specimen vitrification", "Mass photometry calibration"),
    )

    # Vault-only check: forbid opening LocalIndex during GET /api/enclave/summary!
    def forbid_index(*_args, **_kwargs):
        raise AssertionError("GET /api/enclave/summary must NEVER open or scan LocalIndex")

    with monkeypatch.context() as mp:
        mp.setattr(LocalIndex, "for_client", staticmethod(forbid_index))
        zoe.svc.close()  # ensure no warm index cached
        summary = zoe.json("GET", "/api/enclave/summary")
    assert summary == {
        "enrolled": True,
        "on": True,
        "open_proposals": 0,
        "reapproval_needed": False,
        "unread_reveals": 0,
    }

    # Simulate an enclave release rotation with a new consent statement on a fresh line dir.
    import shutil

    new_rel = stack.operator().release(
        answer_day=2,
        min_people=2,
        min_nodes=1,
        statement="Updated release statement v2: names still go out only after two yes answers.",
        accepted_schemas=V2_SCHEMAS,
    )
    stack.clock.t = stack.now() + NOTICE + 2 * HOUR
    stack.tick()
    stack.operator().authorise_line(new_rel)
    stack.stop(0)
    stack.stop(1)
    for n in (0, 1):
        shutil.rmtree(stack.root / "services" / f"enclave-{n}", ignore_errors=True)
    shutil.rmtree(stack.root / "services" / "snapshots", ignore_errors=True)
    stack.release = new_rel
    stack.open_enclave(0, first_line=True)
    stack.open_enclave(1)
    stack.tick()

    # Next UTC day: Zoe's run() detects descriptor_set / statement_hash change -> pauses + flags!
    next_day = stack.now() // DAY + 1
    stack.at(next_day * DAY + HOUR)
    with zoe.svc.session() as c:
        c.sign_in()  # refresh member session after NOTICE (14-day) clock jump
    after_rot = zoe.json("POST", "/api/enclave/run")
    assert after_rot["on"] is False
    assert after_rot["reapproval_needed"] is True

    summary_rot = zoe.json("GET", "/api/enclave/summary")
    assert summary_rot["on"] is False
    assert summary_rot["enrolled"] is True
    assert summary_rot["reapproval_needed"] is True

    # Explicit opt-out via set_on(False) clears reapproval_needed.
    zoe.json("POST", "/api/enclave/on", {"on": False})
    assert zoe.json("GET", "/api/enclave/summary")["reapproval_needed"] is False

    # Re-trigger reapproval_needed, then verify re-approving clears it too.
    with zoe.svc.session() as c:
        st = c.enclave._load()
        st["reapproval_needed"] = True
        c.enclave._save(st)
    assert zoe.json("GET", "/api/enclave/summary")["reapproval_needed"] is True

    consent = zoe.json("GET", "/api/enclave/consent")
    zoe.json("POST", "/api/enclave/approve", {"statement_hash": consent["statement_hash"]})
    assert zoe.json("GET", "/api/enclave/summary")["reapproval_needed"] is False

    # Verify open_proposals and unread_reveals counts in /api/enclave/summary.
    with zoe.svc.session() as c:
        st = c.enclave._load()
        st["items"] = [
            {
                "day": 100,
                "item": {
                    "kind": "proposal",
                    "id": "p1",
                    "pack_version": 1,
                    "reasons": [],
                    "type": "method_help",
                    "expires": 9999999999,
                    "checkpoints": [102, 104, 106],
                },
            },
            {
                "day": 100,
                "item": {
                    "kind": "reveal",
                    "proposal": "p0",
                    "peer": "ee" * 32,
                    "type": "method_help",
                    "card": {
                        "name": "Peer",
                        "institution": "Lab",
                        "email": "p@lab.edu",
                        "lab": None,
                        "orcid": None,
                    },
                    "node": {"affiliation": "Lab", "id": "node-" + "0" * 32, "ror": None},
                },
            },
        ]
        st["pending"] = {
            "p1": {
                "proposal": "p1",
                "checkpoints": [102, 104, 106],
                "expires": 9999999999,
                "choice": None,
                "card": None,
                "answered": False,
                "done": 0,
            }
        }
        c.enclave._save(st)
    counts = zoe.json("GET", "/api/enclave/summary")
    assert counts["open_proposals"] == 1
    assert counts["unread_reveals"] == 1

    # Viewing reveals via POST /api/enclave/reveals/seen clears unread_reveals
    # WITHOUT masking open_proposals, and publishes enclave.changed once.
    bus_before = len(zoe.bus.seen)
    seen_summary = zoe.json("POST", "/api/enclave/reveals/seen")
    assert seen_summary["unread_reveals"] == 0
    assert seen_summary["open_proposals"] == 1
    assert len(zoe.bus.seen) == bus_before + 1
    assert zoe.json("GET", "/api/enclave/summary")["unread_reveals"] == 0

    # Idempotent repeat call does not spam enclave.changed.
    zoe.json("POST", "/api/enclave/reveals/seen")
    assert len(zoe.bus.seen) == bus_before + 1

    # `_prune()` drops seen_reveals IDs once their reveal item has expired.
    from anagram.network.matching.app.enclave_matching import _prune

    with zoe.svc.session() as c:
        st = c.enclave._load()
        assert "p0" in st["seen_reveals"]
        st["items"] = [it for it in st["items"] if it["item"].get("proposal") != "p0"]
        _prune(st, c.enclave.now() // DAY)
        assert "p0" not in st["seen_reveals"]

    zoe.json("POST", "/api/enclave/answer", {"proposal": "p1", "choice": "not_now", "card": None})
    after_ans = zoe.json("GET", "/api/enclave/summary")
    assert after_ans["open_proposals"] == 0
    assert after_ans["unread_reveals"] == 0


# ---------------------------------------------------------------------------
# 7. Security & concurrency regressions (staged archive, email hygiene, locks)
# ---------------------------------------------------------------------------


def test_manual_mode_draft_does_not_leak_unapproved_archive_cards(tmp_path, monkeypatch) -> None:
    """In manual mode (`ambient=False`), calling `POST /api/enclave/draft` while
    `on=True` must ONLY stage `draft_archive_cards` and NEVER mutate live
    `archive_cards` until `POST /api/enclave/approve`. Hand-saving a manual draft
    without ever running `draft()` must also leave `archive_cards` empty, and
    `materialize_archive_cards()` must fail-closed to `scope='inside'` when omitted."""
    stack = _V2Stack(tmp_path / "manualstack")
    monkeypatch.setattr(
        "anagram.shell.client.EnclaveMatching",
        functools.partial(EnclaveMatching, connect=stack.connect),
    )

    # Fail-closed default scope check on materialize_archive_cards.
    cards_fc, _ = materialize_archive_cards(
        [
            {
                "kind": "solved_problem",
                "class": "method",
                "match_types": ["T2"],
                "text": "Resolved laser drift in multiphoton microscope calibration.",
                "year": 2024,
                "concepts": [101],
            }
        ]
    )
    assert len(cards_fc) == 1
    assert cards_fc[0]["scope"] == "inside"

    # Fresh manual user who only hand-edits PUT /api/enclave/draft never leaks archive cards.
    hand = _UI(stack, "hand")
    hand.join_matching(stack, _lines("Hand-typed offer line", "Hand-typed want line"))
    with hand.svc.session() as c:
        assert c.enclave.archive_cards() == {}

    # Manual user with approved archive card from file A; later drafts file B WITHOUT approving.
    man = _UI(stack, "man", embedder=FakeEmbedder())
    notes = tmp_path / "man-notes"
    notes.mkdir()
    now_dt = datetime.fromtimestamp(stack.now(), UTC)
    file_a = notes / "old_a.md"
    file_a.write_text("# A\n\nWe solved X-ray beamline cryo-shutter jitter calibration.\n")
    _set_mtime(file_a, now_dt - timedelta(days=600))
    with man.svc.session(index=True) as (_c, idx):
        sid = idx.add_source(FolderConnector(notes))
        idx.scan([sid], process=True)

    def model_fn(req):
        if "research topics" in req.system:
            return {"topics": []}
        lines_in = req.user.split("\n")[1:]
        items_out = [
            {"index": i, "kind": "solved", "class": "method"}
            for i, line in enumerate(lines_in, start=1)
            if "we solved" in line.lower()
        ]
        if len(lines_in) == 1:
            return (
                {"kind": items_out[0]["kind"], "class": items_out[0]["class"]}
                if items_out
                else {"kind": "other", "class": "problem"}
            )
        return {"items": items_out}

    man.svc.settings.draft_model = lambda _c, _idx: (FakeTextModel(model_fn), None)  # type: ignore[method-assign]
    man.json("PUT", "/api/enclave/setup", {"log_url": LOG_URL, "pins": stack.pins.to_json()})
    man.json("POST", "/api/enclave/draft")
    with man.svc.session() as c:
        assert c.enclave.archive_cards() == {}
    consent = man.json("GET", "/api/enclave/consent")
    man.json("POST", "/api/enclave/approve", {"statement_hash": consent["statement_hash"]})
    man.json("POST", "/api/enclave/on", {"on": True})
    with man.svc.session() as c:
        live_after_first = c.enclave.archive_cards()
    assert any("cryo-shutter jitter" in card["text"] for card in live_after_first.values())

    # Add file B and run POST /api/enclave/draft WITHOUT approve()!
    file_b = notes / "old_b.md"
    file_b.write_text("# B\n\nWe solved unapproved synchrotron monochromator thermal drift.\n")
    _set_mtime(file_b, now_dt - timedelta(days=600))
    with man.svc.session(index=True) as (_c, idx):
        idx.scan([sid], process=True)
    man.json("POST", "/api/enclave/draft")
    man.json("POST", "/api/enclave/run")

    with man.svc.session() as c:
        live_still = c.enclave.archive_cards()
    assert all("monochromator thermal drift" not in card["text"] for card in live_still.values()), (
        "Unapproved draft() in manual mode must NOT overwrite live archive_cards"
    )
    assert any("cryo-shutter jitter" in card["text"] for card in live_still.values())

    # Approving promotes staged file B into live archive_cards!
    consent2 = man.json("GET", "/api/enclave/consent")
    man.json("POST", "/api/enclave/approve", {"statement_hash": consent2["statement_hash"]})
    with man.svc.session() as c:
        live_promoted = c.enclave.archive_cards()
    assert any("monochromator thermal drift" in card["text"] for card in live_promoted.values())


def test_collaborator_emails_filtering_idna_and_collect_known_resilience(
    tmp_path, monkeypatch
) -> None:
    """`collaborator_emails()` excludes confidential/clutter/private/noreply/bot/malformed
    addresses, IDNA-normalizes international domains, and `_collect_known_tags()` skips
    individual failing addresses without aborting the loop."""
    client = Client.init(tmp_path / "home")
    root = tmp_path / "docs"
    root.mkdir()
    now_dt = datetime(2026, 11, 20, tzinfo=UTC)

    # Create eligible own_work files carrying various email formats + noisy noreply/bot ones.
    samples = {
        "good.md": "Alice.Smith@Partner.EDU",
        "idna.md": "Prof@MÜNCHEN.DE",
        "noreply1.md": "noreply@example.com",
        "noreply2.md": "no-reply+digest@example.com",
        "donotreply.md": "do-not-reply@example.com",
        "mailer.md": "mailer-daemon@example.com",
        "postmaster.md": "postmaster@example.com",
        "notify.md": "notifications@github.com",
        "bounce.md": "bounce+123@lists.org",
        "gh_noreply.md": "12345+dev@users.noreply.github.com",
        "bot.md": "dependabot[bot]@example.com",
        "malformed.md": "not an@email@bad",
        "priv.md": "hidden@private.edu",
    }
    for name in samples:
        (root / name).write_text(f"# {name}\n\nNotes.\n")
    clutter_dir = root / "node_modules"
    clutter_dir.mkdir()
    (clutter_dir / "pkg.md").write_text("# Clutter\n\nPkg.\n")

    idx = LocalIndex.for_client(client)
    sid = idx.add_source(FolderConnector(root))
    idx.scan([sid], process=True)
    for name, addr in samples.items():
        idx.store.x(
            "UPDATE version SET extra = ?"
            " WHERE item_id = (SELECT id FROM item WHERE source_id = ? AND key = ?)",
            (f'{{"author_email": "{addr}"}}', sid, name),
        )
    idx.store.x(
        "UPDATE version SET extra = ?"
        " WHERE item_id = (SELECT id FROM item WHERE source_id = ? AND key = ?)",
        ('{"author_email": "clutter@npm.org"}', sid, "node_modules/pkg.md"),
    )

    owner = "pid:" + "a" * 32
    policy_doc = make_policy(
        owner=owner,
        rev=1,
        key=client.device.device_key(),
        updated_at=now_dt,
        items={sid: {"priv.md": PRIVATE}},
    )
    policy = TrustPolicy.from_doc(policy_doc)
    emails = idx.collaborator_emails(policy=policy)
    assert emails == ["alice.smith@partner.edu", "prof@xn--mnchen-3ya.de"]

    # Verify `_collect_known_tags()` loads TrustStore policy AND handles per-item exceptions.
    client.device.config.setdefault("identity", {})["subject"] = owner
    TrustStore(idx.store, owner, [client.device.device_key().public_bytes()]).save(policy_doc)
    orig_email_id = packs.email_id

    def flaky_email_id(addr: str) -> str:
        if "partner.edu" in addr:
            raise ValueError("simulated bad address")
        return orig_email_id(addr)

    monkeypatch.setattr("anagram.shell.ui.enclave.email_id", flaky_email_id)
    tags = _collect_known_tags(client, idx)
    assert packs.known_tag(orig_email_id("prof@xn--mnchen-3ya.de")) in tags
    assert packs.known_tag(orig_email_id("hidden@private.edu")) not in tags
    idx.close()
    client.close()


def test_consent_off_lock_agents_decide_serialization_and_401_session_clear(
    tmp_path, monkeypatch
) -> None:
    """1. `EnclaveUI.consent()` runs off `ui.lock` under `_enclave_op_lock`.
    2. `AgentsUI.decide(..., 'approve')` acquires `enclave.op_lock()` before mutating
       enclave state.
    3. `_map_ui_errors` clears the saved session and raises UIError(401, signin=True)
       on EnclaveError(401)."""
    stack = _V2Stack(tmp_path / "consentstack")
    monkeypatch.setattr(
        "anagram.shell.client.EnclaveMatching",
        functools.partial(EnclaveMatching, connect=stack.connect),
    )

    kia = _UI(stack, "kia")
    kia.json("PUT", "/api/enclave/setup", {"log_url": LOG_URL, "pins": stack.pins.to_json()})
    kia.json("PUT", "/api/enclave/draft", _lines("Mass spec offer", "Cryo-EM want"))

    entered = threading.Event()
    release = threading.Event()
    orig_consent = EnclaveMatching.consent

    def slow_consent(self):
        entered.set()
        assert release.wait(timeout=5.0)
        return orig_consent(self)

    monkeypatch.setattr(EnclaveMatching, "consent", slow_consent)
    out: dict = {}
    err: list[BaseException] = []

    def do_consent():
        try:
            out["doc"] = kia.svc.enclave.consent()
        except BaseException as exc:
            err.append(exc)

    t = threading.Thread(target=do_consent)
    t.start()
    assert entered.wait(timeout=5.0)

    # `ui.lock` MUST be free during consent() HTTP fetch, while `_enclave_op_lock` is held!
    assert kia.svc.lock.acquire(blocking=False), "consent() must not hold ui.lock"
    kia.svc.lock.release()
    assert not kia.svc.enclave._enclave_op_lock.acquire(blocking=False)

    # Verify AgentsUI.decide(..., 'approve') blocks on enclave.op_lock() while consent holds it!
    decide_done = threading.Event()
    decide_err: list[BaseException] = []

    def do_decide():
        try:
            kia.svc.agents.decide("nonexistent-edit-id", {"action": "approve"})
        except BaseException as exc:
            decide_err.append(exc)
        finally:
            decide_done.set()

    t_dec = threading.Thread(target=do_decide)
    t_dec.start()
    time.sleep(0.05)
    assert not decide_done.is_set(), (
        "AgentsUI.decide('approve') must serialize on enclave.op_lock()"
    )

    release.set()
    t.join(timeout=5.0)
    t_dec.join(timeout=5.0)
    assert not err, err
    assert out["doc"]["statement_hash"]
    assert decide_err and isinstance(decide_err[0], UIError)

    # Verify `_map_ui_errors` clears the saved session and raises UIError(401, signin=True).
    cleared = False

    def spy_clear(_ks):
        nonlocal cleared
        cleared = True

    monkeypatch.setattr("anagram.shell.ui.enclave.clear_session", spy_clear)
    raised: UIError | None = None
    try:
        with _map_ui_errors(kia.svc):
            raise NodeHTTPError(401, "expired")
    except UIError as exc:
        raised = exc
    assert cleared is True
    assert raised is not None and raised.status == 401 and raised.extra == {"signin": True}
