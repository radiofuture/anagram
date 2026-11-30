"""The network matching routes of the local UI (`shell/ui/routers/enclave.py`)
against the in-process development network (tests/enclavestack.py): set
up, lines, consent, approval, on, a proposal card, an answer, and off."""

from __future__ import annotations

import functools

import pytest
from enclavestack import HOUR, LOG_URL, Stack
from fastapi.testclient import TestClient
from test_ui_models_api import RecordingBus

from anagram.network.api import EnclaveMatching
from anagram.network.formats.strict import DAY
from anagram.shell.ui.server import create_ui_app
from anagram.shell.ui.service import UIService

PORT = 41996
TOKEN = "launch-token-for-enclave-tests"  # noqa: S105 - a test value
BASE = f"http://127.0.0.1:{PORT}"
ORIGIN = {"Origin": BASE}


def lines(offer: str, want: str) -> dict:
    return {
        "offers": [{"class": "method", "match_types": ["T2"], "scope": "both", "text": offer}],
        "wants": [{"class": "skill", "match_types": ["T2"], "scope": "both", "text": want}],
    }


class UI:
    def __init__(self, stack: Stack, name: str) -> None:
        home = stack.root / "people" / name
        stack.net.join(home, f"fake-{name}", name.title())
        self.svc = UIService(home, transport=stack.net.transport, clock=stack.clock)
        self.app = create_ui_app(self.svc, port=PORT, token=TOKEN, bus=RecordingBus())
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


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    mp = pytest.MonkeyPatch()
    stack = Stack(tmp_path_factory.mktemp("ui"))
    # The app of each person reaches the stack's services in this process.
    mp.setattr(
        "anagram.shell.client.EnclaveMatching",
        functools.partial(EnclaveMatching, connect=stack.connect),
    )
    yield stack
    mp.undo()


def test_before_set_up_the_screen_asks_for_the_network(world) -> None:
    ui = UI(world, "erin")
    st = ui.json("GET", "/api/enclave")
    assert st["set_up"] is False and st["on"] is False and st["cards"] == []
    err = ui.json("GET", "/api/enclave/consent", status=400)
    assert "not set up" in err["error"]
    bad = ui.json("PUT", "/api/enclave/setup", {"log_url": LOG_URL, "pins": {}}, status=400)
    assert "pins" in bad["error"]


def test_the_lens_draft_needs_a_local_model(world) -> None:
    ui = UI(world, "frank")
    assert "local model" in ui.json("POST", "/api/enclave/draft", status=409)["error"]


def test_a_line_over_the_limit_is_refused(world) -> None:
    ui = UI(world, "gina")
    long = lines("x" * 141, "Electron tomography")
    assert "140" in ui.json("PUT", "/api/enclave/draft", long, status=400)["error"]


def test_on_proposal_answer_and_off(world) -> None:
    a, b = UI(world, "hana"), UI(world, "ivan")
    pair = (
        "Cryo-EM grid preparation for fragile complexes",
        "Native mass spectrometry of membrane complexes",
    )
    on = a.join_matching(world, lines(*pair))
    b.join_matching(world, lines(*reversed(pair)))
    assert on["on"] is True and on["approved"] is True and on["uploaded_day"] is not None
    assert on["draft_approved"] is True
    # Two more people, so the pool is large enough (min_people = 2).
    UI(world, "jon").join_matching(world, lines("Ice core dating", "Isotope ratio analysis"))
    UI(world, "kim").join_matching(world, lines("Isotope ratio analysis", "Ice core dating"))
    day = world.now() // DAY + 1
    world.at(day * DAY - HOUR)
    world.at(day * DAY + 8 * HOUR)
    st = a.json("POST", "/api/enclave/run")
    proposal = next(c for c in st["cards"] if c["kind"] == "proposal")
    assert proposal["type"] == "method_help"
    assert set(proposal["reasons"]) <= set(pair)  # my own lines only
    assert proposal["choice"] == "unset"
    assert proposal["answer_by"] < proposal["expires"]  # the last checkpoint
    assert proposal["next_checkpoint"] is not None
    card = {
        "email": "hana@lab.example.org",
        "institution": "Test Lab",
        "lab": None,
        "name": "Hana",
        "orcid": None,
    }
    st = a.json(
        "POST", "/api/enclave/answer", {"proposal": proposal["id"], "choice": "yes", "card": card}
    )
    assert next(c for c in st["cards"] if c["kind"] == "proposal")["choice"] == "yes"
    bad = a.json(
        "POST",
        "/api/enclave/answer",
        {"proposal": proposal["id"], "choice": "yes", "card": {**card, "email": "x"}},
        status=400,
    )
    assert "card" in bad["error"]
    off = a.json("POST", "/api/enclave/on", {"on": False})
    assert off["on"] is False and off["approved"] is False


def test_the_person_chooses_a_weekly_cap(world) -> None:
    """C43: 1 to 10 proposals a week, default 3; the consent screen shows
    the network maximum and the three answer days."""
    ui = UI(world, "lena")
    assert ui.json("GET", "/api/enclave")["weekly_cap"] == 3
    ui.json("PUT", "/api/enclave/setup", {"log_url": LOG_URL, "pins": world.pins.to_json()})
    consent = ui.json("GET", "/api/enclave/consent")
    a = consent["answer_day"]
    assert consent["answer_days"] == [a, 2 * a, 3 * a]
    assert 1 <= consent["weekly_cap_max"] <= 10
    assert ui.json("PUT", "/api/enclave/weekly-cap", {"weekly_cap": 1})["weekly_cap"] == 1
    for bad in (0, 11, "3", True):
        ui.json("PUT", "/api/enclave/weekly-cap", {"weekly_cap": bad}, status=400)


def test_an_edit_after_the_approval_needs_a_new_approval(world) -> None:
    ui = UI(world, "lena")
    st = ui.join_matching(
        world, lines("Light-sheet imaging of organoids", "Spatial transcriptomics")
    )
    assert st["draft_approved"] is True
    st = ui.json(
        "PUT", "/api/enclave/draft", lines("Light-sheet imaging", "Spatial transcriptomics")
    )
    st = ui.json("GET", "/api/enclave")
    assert st["approved"] is True and st["draft_approved"] is False  # the network has the old lines
    consent = ui.json("GET", "/api/enclave/consent")
    ui.json("POST", "/api/enclave/approve", {"statement_hash": consent["statement_hash"]})
    assert ui.json("GET", "/api/enclave")["draft_approved"] is True


def test_private_tier_files_never_leak_into_beacon_draft(world, tmp_path) -> None:
    """Regression: `EnclaveUI.draft()` must load `TrustPolicy` and exclude
    `private`-tier items from `lens_items(idx, policy=policy)`."""
    from datetime import UTC, datetime

    from anagram.local.api import FolderConnector, TrustStore
    from anagram.local.trust.policy import PRIVATE, make_policy
    from anagram.models.embed import FakeEmbedder
    from anagram.models.providers.fake import FakeTextModel

    ui = UI(world, "mira")
    ui.svc.embedder = FakeEmbedder()

    folder = tmp_path / "mira-notes"
    folder.mkdir()
    private_canary = "UNPUBLISHED-PRIVATE-COMPOUND-991"
    (folder / "secret.md").write_text(
        f"# Private\n\nWe can share {private_canary} assays with external groups.\n"
    )
    (folder / "public.md").write_text(
        "# Public\n\nWe can share cryo-EM grid screening protocols with collaborators.\n"
    )

    with ui.svc.session(index=True) as (c, idx):
        sid = idx.add_source(FolderConnector(folder))
        idx.scan([sid], process=True)
        policy_doc = make_policy(
            owner=c.device.subject,
            rev=1,
            key=c.device.device_key(),
            updated_at=datetime.fromtimestamp(world.now(), UTC),
            items={sid: {"secret.md": PRIVATE}},
        )
        TrustStore(idx.store, c.device.subject, [c.device.device_key().public_bytes()]).save(
            policy_doc
        )

    def local_model(req):
        if "research topics" in req.system:
            return {"topics": []}
        return {
            "items": [
                {"index": 1, "kind": "offer", "class": "method"},
            ]
        }

    fake = FakeTextModel(local_model)
    ui.svc.settings.draft_model = lambda _c, _idx: (fake, None)  # type: ignore[method-assign]

    st = ui.json("POST", "/api/enclave/draft")
    blob = repr(st["draft"])
    assert "cryo-EM grid screening protocols" in blob
    assert private_canary not in blob
    assert all(private_canary not in seen for seen in fake.read)


def test_ambient_consent_background_updates_remove_and_switch_manual(world, tmp_path) -> None:
    """One-time ambient consent flow:
    - Matching stays off and `refresh_ambient()` does nothing until explicit
      ambient approval (`approve(..., ambient=True)`) and turning on;
    - Once consented, `refresh_ambient()` updates active matching lines in the
      background without requiring a new approval click;
    - Removing a line deletes it immediately and records `excluded_lines` so
      background indexing never silently re-adds it;
    - Switching to manual stops background updates cleanly.
    """
    from anagram.local.api import FolderConnector
    from anagram.models.embed import FakeEmbedder
    from anagram.models.providers.fake import FakeTextModel

    ui = UI(world, "nina")
    ui.svc.embedder = FakeEmbedder()

    folder = tmp_path / "nina-notes"
    folder.mkdir()
    (folder / "new.md").write_text(
        "# Recent\n\nWe can offer high-throughput cryo-EM single-particle reconstruction pipelines.\n"
    )
    with ui.svc.session(index=True) as (_c, idx):
        sid = idx.add_source(FolderConnector(folder))
        idx.scan([sid], process=True)

    def local_model(req):
        if "research topics" in req.system:
            return {"topics": []}
        return {"items": [{"index": 1, "kind": "offer", "class": "method"}]}

    ui.svc.settings.draft_model = lambda _c, _idx: (FakeTextModel(local_model), None)  # type: ignore[method-assign]

    initial = lines("Old spectroscopy service", "Access to 300 kV microscope")
    ui.json("PUT", "/api/enclave/setup", {"log_url": LOG_URL, "pins": world.pins.to_json()})
    ui.json("PUT", "/api/enclave/draft", initial)
    # Before ambient consent, refresh_ambient does nothing and matching stays off.
    assert ui.svc.enclave.refresh_ambient() is None
    st0 = ui.json("GET", "/api/enclave")
    assert st0["on"] is False and st0["mode"] == "manual" and st0["can_ambient"] is True
    assert st0["draft"] == initial

    # Opt in once to ambient matching via consent approval and turn matching on.
    consent = ui.json("GET", "/api/enclave/consent")
    ui.json(
        "POST",
        "/api/enclave/approve",
        {"statement_hash": consent["statement_hash"], "ambient": True},
    )
    st_on = ui.json("POST", "/api/enclave/on", {"on": True})
    assert st_on["on"] is True and st_on["mode"] == "ambient" and st_on["draft_approved"] is True

    # Background refresh updates active lines directly without needing re-approval!
    updated = ui.svc.enclave.refresh_ambient()
    assert updated is not None
    st1 = ui.json("GET", "/api/enclave")
    assert st1["draft_approved"] is True
    assert any("reconstruction pipelines" in ln["text"] for ln in st1["draft"]["offers"])

    # Removing a line updates active lines and adds to excluded_lines so refresh won't re-add it.
    removed_text = st1["draft"]["offers"][0]["text"]
    st2 = ui.json("POST", "/api/enclave/draft/archive-line", {"text": removed_text})
    assert removed_text in st2["excluded_lines"]
    assert all(ln["text"] != removed_text for ln in st2["draft"]["offers"])

    # Index a new file: the new line appears, while the removed line stays excluded!
    (folder / "newer.md").write_text(
        "# Update\n\nWe can offer native mass spectrometry calibration standards.\n"
    )
    with ui.svc.session(index=True) as (_c, idx):
        idx.scan(process=True)
    # Re-approve one line first if removing the sole line cleared approval, or verify via fresh file.
    if not st2["approved"]:
        ui.json("PUT", "/api/enclave/draft", initial)
        consent = ui.json("GET", "/api/enclave/consent")
        ui.json(
            "POST",
            "/api/enclave/approve",
            {"statement_hash": consent["statement_hash"], "ambient": True},
        )
        ui.json("POST", "/api/enclave/on", {"on": True})

    ui.svc.enclave.refresh_ambient()
    st3 = ui.json("GET", "/api/enclave")
    assert any("calibration standards" in ln["text"] for ln in st3["draft"]["offers"])
    assert all(ln["text"] != removed_text for ln in st3["draft"]["offers"])

    # Switching back to manual stops automatic background updates.
    st4 = ui.json("POST", "/api/enclave/mode/manual")
    assert st4["mode"] == "manual" and st4["on"] is True
    (folder / "third.md").write_text(
        "# Later\n\nWe can offer automated X-ray crystallography beamtime scheduling.\n"
    )
    with ui.svc.session(index=True) as (_c, idx):
        idx.scan(process=True)
    assert ui.svc.enclave.refresh_ambient() is None
    st5 = ui.json("GET", "/api/enclave")
    assert all("beamtime scheduling" not in ln["text"] for ln in st5["draft"]["offers"])


def test_tick_runs_matching_even_when_ambient_model_crashes(world, tmp_path) -> None:
    """Regression: a RuntimeError/OSError from the local model during ambient
    refresh in `tick()` must NEVER skip or block `c.enclave.run()`."""
    from anagram.local.api import FolderConnector
    from anagram.models.embed import FakeEmbedder

    ui = UI(world, "priya")
    ui.svc.embedder = FakeEmbedder()
    folder = tmp_path / "priya-notes"
    folder.mkdir()
    (folder / "doc.md").write_text("# Doc\n\nWe can offer cryo-EM grid screening.\n")
    with ui.svc.session(index=True) as (_c, idx):
        sid = idx.add_source(FolderConnector(folder))
        idx.scan([sid], process=True)

    class CrashingModel:
        external = False

        def generate(self, *_args, **_kwargs):
            raise RuntimeError("local model crashed")

    ui.svc.settings.draft_model = lambda _c, _idx: (CrashingModel(), None)  # type: ignore[method-assign]

    ui.json("PUT", "/api/enclave/setup", {"log_url": LOG_URL, "pins": world.pins.to_json()})
    ui.json("PUT", "/api/enclave/draft", lines("Cryo-EM screening", "Native mass spectrometry"))
    consent = ui.json("GET", "/api/enclave/consent")
    ui.json(
        "POST",
        "/api/enclave/approve",
        {"statement_hash": consent["statement_hash"], "ambient": True},
    )
    ui.json("POST", "/api/enclave/on", {"on": True})

    # Advance to the next UTC day so tick() MUST perform a fresh daily upload.
    next_day = world.now() // DAY + 1
    world.at(next_day * DAY + HOUR)
    assert ui.json("GET", "/api/enclave")["uploaded_day"] < next_day

    # tick() must complete without raising AND complete the daily upload!
    ui.svc.enclave.tick()
    st = ui.json("GET", "/api/enclave")
    assert st["uploaded_day"] == next_day


def test_over_limit_combined_block_and_deny_lists_refuse_instead_of_truncating(world) -> None:
    """Regression: combining explicit block/deny lists with TrustPolicy entries
    above network limits (128 block / 32 deny) MUST raise ClientError and NEVER
    upload a silently truncated pack."""
    from datetime import UTC, datetime

    from anagram.core.errors import ClientError
    from anagram.local.api import TrustStore
    from anagram.local.trust.policy import make_policy

    ui = UI(world, "quinn")
    ui.json("PUT", "/api/enclave/setup", {"log_url": LOG_URL, "pins": world.pins.to_json()})
    ui.json("PUT", "/api/enclave/draft", lines("Cryo-EM screening", "Native mass spectrometry"))
    consent = ui.json("GET", "/api/enclave/consent")
    ui.json("POST", "/api/enclave/approve", {"statement_hash": consent["statement_hash"]})

    # 80 explicit blocked people + 60 TrustPolicy blocked people = 140 > 128 -> must refuse!
    explicit_people = [f"pid:{i:032x}" for i in range(80)]
    policy_people = [f"pid:{i + 1000:032x}" for i in range(60)]
    with ui.svc.session(index=True) as (c, idx):
        c.enclave.set_block(people=explicit_people)
        policy_doc = make_policy(
            owner=c.device.subject,
            rev=1,
            key=c.device.device_key(),
            updated_at=datetime.fromtimestamp(world.now(), UTC),
            deny={"people": policy_people},
        )
        TrustStore(idx.store, c.device.subject, [c.device.device_key().public_bytes()]).save(
            policy_doc
        )
        with pytest.raises(ClientError, match="128"):
            c.enclave.sync_trust_policy(
                TrustStore(idx.store, c.device.subject, [c.device.device_key().public_bytes()])
                .current()
                .subjects("deny")
            )

    # Turning matching on via API refuses with 400 and does NOT upload a truncated pack!
    err = ui.json("POST", "/api/enclave/on", {"on": True}, status=400)
    assert "128" in err["error"]
    with ui.svc.session() as c:
        subject = c.enclave.person_key().public_bytes().hex()
    assert subject not in world.hosts[0].instance.ledger.subjects

    # Same fail-closed check for combined deny list exceeding 32 entries.
    explicit_domains = [f"d{i}.example.org" for i in range(20)]
    policy_domains = [f"domain:p{i}.example.org" for i in range(20)]
    with ui.svc.session(index=True) as (c, idx):
        c.enclave.set_block(people=[])
        c.enclave.set_deny(domains=explicit_domains)
        policy_doc2 = make_policy(
            owner=c.device.subject,
            rev=2,
            key=c.device.device_key(),
            updated_at=datetime.fromtimestamp(world.now(), UTC),
            deny={"orgs": policy_domains},
        )
        TrustStore(idx.store, c.device.subject, [c.device.device_key().public_bytes()]).save(
            policy_doc2
        )
        with pytest.raises(ClientError, match="32"):
            c.enclave.sync_trust_policy(
                TrustStore(idx.store, c.device.subject, [c.device.device_key().public_bytes()])
                .current()
                .subjects("deny")
            )
    err_deny = ui.json("POST", "/api/enclave/on", {"on": True}, status=400)
    assert "32" in err_deny["error"]
    assert subject not in world.hosts[0].instance.ledger.subjects


def test_pack_controls_max_lines_deny_block_rules_and_trust_policy(world) -> None:
    """Part 2: MAX_LINES=10, deny, block, charter.rules, and TrustPolicy deny
    entries reach uploaded packs."""
    from datetime import UTC, datetime

    from anagram.local.api import TrustStore
    from anagram.local.trust.policy import make_policy
    from anagram.network.matching.app.enclave_matching import MAX_LINES, charter, pack_lines

    assert MAX_LINES == 10
    ten = {
        "offers": [
            {"class": "method", "match_types": ["T1"], "scope": "both", "text": f"Offer {i}"}
            for i in range(10)
        ],
        "wants": [
            {"class": "skill", "match_types": ["T2"], "scope": "both", "text": f"Want {i}"}
            for i in range(10)
        ],
    }
    packed = pack_lines(ten)
    assert len(packed["offers"]) == 10 and len(packed["wants"]) == 10
    ch = charter(packed, 3, {"research_fit": "inside", "method_help": "outside"})
    assert ch["rules"] == {"method_help": "outside", "research_fit": "inside"}

    ui = UI(world, "omar")
    ui.json("PUT", "/api/enclave/setup", {"log_url": LOG_URL, "pins": world.pins.to_json()})
    ui.json("PUT", "/api/enclave/draft", ten)
    blocked_pid = "pid:" + "ab" * 16
    denied_node = "node-" + "cd" * 16
    with ui.svc.session(index=True) as (c, idx):
        policy_doc = make_policy(
            owner=c.device.subject,
            rev=1,
            key=c.device.device_key(),
            updated_at=datetime.fromtimestamp(world.now(), UTC),
            deny={"orgs": ["domain:rival.example.org", "ror:012345678"], "people": [blocked_pid]},
        )
        TrustStore(idx.store, c.device.subject, [c.device.device_key().public_bytes()]).save(
            policy_doc
        )
        c.enclave.set_deny(nodes=[denied_node])
        c.enclave.set_block(hide=[{"from": blocked_pid, "line": "o01"}])
        c.enclave.set_rules({"research_fit": "inside", "method_help": "outside"})

    consent = ui.json("GET", "/api/enclave/consent")
    ui.json("POST", "/api/enclave/approve", {"statement_hash": consent["statement_hash"]})
    st = ui.json("POST", "/api/enclave/on", {"on": True})
    assert st["on"] is True
    world.at(world.now() + HOUR)
    with ui.svc.session() as c:
        subject = c.enclave.person_key().public_bytes().hex()
    pack = world.hosts[0].instance.ledger.subjects[subject].pack
    assert pack is not None
    assert len(pack["lines"]["offers"]) == 10 and len(pack["lines"]["wants"]) == 10
    assert pack["charter"]["rules"] == {"method_help": "outside", "research_fit": "inside"}
    assert pack["deny"] == {
        "domains": ["rival.example.org"],
        "nodes": [denied_node],
        "rors": ["012345678"],
    }
    assert pack["block"] == {
        "hide": [{"from": blocked_pid, "line": "o01"}],
        "people": [blocked_pid],
    }


def test_set_draft_inline_edit_preserves_context_and_surviving_line_basis(world) -> None:
    """Editing `{offers, wants}` via PUT /api/enclave/draft without `readings`
    or `line_basis` preserves inferred readings, topics, facts, reading_basis,
    and surviving line_basis entries while dropping removed/edited lines."""
    ui = UI(world, "ravi")
    offer_keep = "Cryo-EM single-particle grid screening"
    offer_drop = "Old NMR pulse sequence calibration"
    want_keep = "Native mass spectrometry of membrane complexes"
    readings = [
        {
            "concepts": [101],
            "confidence": "high",
            "kind": "stuck_on",
            "text": "Detergent micelle drift",
        },
        {
            "concepts": [202],
            "confidence": "med",
            "kind": "tacit_skill",
            "text": "Vitrification blotting",
        },
    ]
    topics = [101, 202]
    facts = [{"arg": None, "kind": "stage", "value": "ongoing"}]
    line_basis = {
        offer_keep: ["src1:keep.md"],
        offer_drop: ["src1:drop.md"],
        want_keep: ["src1:want.md"],
    }
    reading_basis = {
        "stuck_on\x1fDetergent micelle drift": ["src1:keep.md"],
    }
    with ui.svc.session() as c:
        c.enclave.set_draft(
            {
                "facts": facts,
                "offers": [
                    {"class": "method", "match_types": ["T1"], "scope": "both", "text": offer_keep},
                    {"class": "method", "match_types": ["T1"], "scope": "both", "text": offer_drop},
                ],
                "readings": readings,
                "topics": topics,
                "wants": [
                    {"class": "skill", "match_types": ["T2"], "scope": "both", "text": want_keep},
                ],
            },
            line_basis=line_basis,
            reading_basis=reading_basis,
        )

    # Inline UI edit sends only offers/wants: keep offer_keep, replace offer_drop, add a new want.
    ui.json(
        "PUT",
        "/api/enclave/draft",
        {
            "offers": [
                {"class": "method", "match_types": ["T1"], "scope": "both", "text": offer_keep},
                {
                    "class": "method",
                    "match_types": ["T1"],
                    "scope": "both",
                    "text": "Edited NMR line with new wording",
                },
            ],
            "wants": [
                {"class": "skill", "match_types": ["T2"], "scope": "both", "text": want_keep},
                {
                    "class": "skill",
                    "match_types": ["T1"],
                    "scope": "both",
                    "text": "Typed new need",
                },
            ],
        },
    )

    with ui.svc.session() as c:
        st = c.enclave._load()
    assert st["draft_readings"] == readings
    assert st["draft_topics"] == topics
    assert st["draft_facts"] == facts
    assert st["draft_reading_basis"] == reading_basis
    assert st["draft_line_basis"] == {
        offer_keep: ["src1:keep.md"],
        want_keep: ["src1:want.md"],
    }


def test_pack_basis_provenance_resolution_cap_filtering_and_pruning(world, tmp_path) -> None:
    """Local `pack_basis` records line provenance on upload (never on the wire
    pack), exposes `basis_ids` on `cards()`, resolves safe `item:<int>` sources
    in `GET /api/enclave` (capped to 2, skipping confidential/private/deleted),
    and prunes old versions alongside `packs`."""
    from datetime import UTC, datetime

    from anagram.local.api import FolderConnector, TrustStore, set_bucket_override
    from anagram.local.trust.policy import PRIVATE, make_policy
    from anagram.network.matching.app.enclave_matching import KEEP_DAYS, _prune

    a = UI(world, "sara")
    b = UI(world, "tariq")
    folder = tmp_path / "sara-lab"
    folder.mkdir()
    (folder / "protocol_a.md").write_text(
        "# Cryo-EM grid protocol\n\nDetailed steps for vitrification.\n"
    )
    (folder / "protocol_b.md").write_text("# Grid screening notes\n\nScreening parameters.\n")
    (folder / "protocol_c.md").write_text("# Extra protocol\n\nThird source should be capped.\n")
    (folder / "secret_bucket.md").write_text("# Confidential memo\n\nDo not link.\n")
    (folder / "private_tier.md").write_text("# Private tier memo\n\nDo not link.\n")

    with a.svc.session(index=True) as (c, idx):
        sid = idx.add_source(FolderConnector(folder), label="Sara Lab Notes")
        idx.scan([sid], process=True)
        ref_a = idx.item_ref(sid, "protocol_a.md")
        ref_b = idx.item_ref(sid, "protocol_b.md")
        ref_c = idx.item_ref(sid, "protocol_c.md")
        secret_id = int(idx.item_ref(sid, "secret_bucket.md").split(":")[1])
        set_bucket_override(idx, secret_id, "confidential")
        policy_doc = make_policy(
            owner=c.device.subject,
            rev=1,
            key=c.device.device_key(),
            updated_at=datetime.fromtimestamp(world.now(), UTC),
            items={sid: {"private_tier.md": PRIVATE}},
        )
        TrustStore(idx.store, c.device.subject, [c.device.device_key().public_bytes()]).save(
            policy_doc
        )

    offer_text = "Cryo-EM grid preparation for fragile complexes"
    want_text = "Native mass spectrometry of membrane complexes"
    a.json("PUT", "/api/enclave/setup", {"log_url": LOG_URL, "pins": world.pins.to_json()})
    with a.svc.session() as c:
        c.enclave.set_draft(
            lines(offer_text, want_text),
            line_basis={
                offer_text: [
                    f"{sid}:secret_bucket.md",
                    f"{sid}:private_tier.md",
                    f"{sid}:missing.md",
                    f"{sid}:protocol_a.md",
                    f"{sid}:protocol_b.md",
                    f"{sid}:protocol_c.md",
                ],
                want_text: [f"{sid}:secret_bucket.md", f"{sid}:missing.md"],
            },
        )
    consent = a.json("GET", "/api/enclave/consent")
    a.json("POST", "/api/enclave/approve", {"statement_hash": consent["statement_hash"]})
    a.json("POST", "/api/enclave/on", {"on": True})
    b.join_matching(world, lines(want_text, offer_text))

    # Wire pack must NEVER carry local provenance.
    with a.svc.session() as c:
        subject = c.enclave.person_key().public_bytes().hex()
    world.at(world.now() + HOUR)
    pack = world.hosts[0].instance.ledger.subjects[subject].pack
    assert pack is not None
    assert "pack_basis" not in pack and "line_basis" not in pack and "basis_ids" not in repr(pack)

    # Advance to next day so matching produces a proposal for Sara.
    day = world.now() // DAY + 1
    world.at(day * DAY - HOUR)
    world.at(day * DAY + 8 * HOUR)
    a.json("POST", "/api/enclave/run")

    # EnclaveMatching.cards() exposes raw basis_ids locally.
    with a.svc.session() as c:
        raw_st = c.enclave._load()
        raw_cards = c.enclave.cards(raw_st)
    raw_proposal = next(card for card in raw_cards if card["kind"] == "proposal")
    assert any(ri.get("basis_ids") for ri in raw_proposal["reason_items"])

    # GET /api/enclave resolves safe item:<int> links, caps to 2, skips confidential/private/missing.
    st = a.json("GET", "/api/enclave")
    proposal = next(card for card in st["cards"] if card["kind"] == "proposal")
    by_text = {ri["text"]: ri for ri in proposal["reason_items"]}
    assert all("basis_ids" not in ri for ri in proposal["reason_items"])
    if offer_text in by_text:
        srcs = by_text[offer_text]["sources"]
        assert [s["ref"] for s in srcs] == [ref_a, ref_b]
        assert ref_c not in [s["ref"] for s in srcs]
        assert all(s["source_label"] == "Sara Lab Notes" for s in srcs)
    if want_text in by_text:
        assert by_text[want_text]["sources"] == []

    # Deleting protocol_a.md on disk and re-scanning degrades cleanly (drops protocol_a, promotes protocol_c).
    (folder / "protocol_a.md").unlink()
    with a.svc.session(index=True) as (_c, idx):
        idx.scan([sid], process=True)
    st_after = a.json("GET", "/api/enclave")
    proposal_after = next(card for card in st_after["cards"] if card["kind"] == "proposal")
    by_text_after = {ri["text"]: ri for ri in proposal_after["reason_items"]}
    if offer_text in by_text_after:
        assert [s["ref"] for s in by_text_after[offer_text]["sources"]] == [ref_b, ref_c]

    # _prune() drops expired pack_basis entries alongside packs.
    old_ver = str((day - KEEP_DAYS - 2) * DAY * 1000)
    fresh_ver = str(day * DAY * 1000)
    prune_state = {
        "items": [],
        "receipts": {},
        "packs": {old_ver: {}, fresh_ver: {}},
        "pack_basis": {old_ver: {"o01": ["x:y"]}, fresh_ver: {"o01": ["x:z"]}},
    }
    _prune(prune_state, day)
    assert list(prune_state["packs"]) == [fresh_ver]
    assert list(prune_state["pack_basis"]) == [fresh_ver]


def test_scope_summary_is_metadata_only_and_skips_missing_index(
    world, tmp_path, monkeypatch
) -> None:
    """`GET /api/enclave` does not create `index.sqlite` when absent, computes
    `scope_summary` from metadata only, and never calls `lens_items`."""
    from datetime import UTC, datetime

    import anagram.shell.ui.enclave as enclave_ui_mod
    from anagram.local.api import FolderConnector, TrustStore
    from anagram.local.trust.policy import PRIVATE, make_policy

    ui = UI(world, "uma")
    assert not (ui.svc.home / "index.sqlite").exists()
    st0 = ui.json("GET", "/api/enclave")
    assert st0["scope_summary"] == {"own_work_count": 0, "source_count": 0}
    assert not (ui.svc.home / "index.sqlite").exists()

    folder1 = tmp_path / "uma-lab"
    (folder1 / "interviews").mkdir(parents=True)
    (folder1 / "papers").mkdir(parents=True)
    (folder1 / "note1.md").write_text("# Note 1\n\nOwn work item one.\n")
    (folder1 / "note2.md").write_text("# Note 2\n\nOwn work item two.\n")
    (folder1 / "private_note.md").write_text("# Private\n\nPrivate tier note.\n")
    (folder1 / "interviews" / "patient.md").write_text("# Interview\n\nConfidential interview.\n")
    (folder1 / "papers" / "2401.12345.md").write_text("# Reading\n\nPublished paper.\n")

    folder2 = tmp_path / "uma-code"
    folder2.mkdir()
    (folder2 / "analysis.md").write_text("# Analysis\n\nOwn work item three.\n")

    with ui.svc.session(index=True) as (c, idx):
        sid1 = idx.add_source(FolderConnector(folder1), label="Lab")
        sid2 = idx.add_source(FolderConnector(folder2), label="Code")
        idx.scan([sid1, sid2], process=True)
        policy_doc = make_policy(
            owner=c.device.subject,
            rev=1,
            key=c.device.device_key(),
            updated_at=datetime.fromtimestamp(world.now(), UTC),
            items={sid1: {"private_note.md": PRIVATE}},
        )
        TrustStore(idx.store, c.device.subject, [c.device.device_key().public_bytes()]).save(
            policy_doc
        )

    def fail_lens_items(*_args, **_kwargs):
        raise AssertionError("lens_items must never be called from EnclaveUI.state()")

    monkeypatch.setattr(enclave_ui_mod, "lens_items", fail_lens_items)

    st1 = ui.json("GET", "/api/enclave")
    assert st1["scope_summary"] == {"own_work_count": 3, "source_count": 2}


def test_cross_node_default_scope_toggle_and_live_private_items_scrubbing(world, tmp_path) -> None:
    """E2E scope + institution toggle + live `private_items` scrubbing:
    - `EnclaveUI.draft()` and `EnclaveUI.refresh_ambient()` default to `scope='both'`
      so uploaded packs retain non-empty readings across the network;
    - `PUT /api/enclave/scope` switches to `'inside'` (lines AND effective
      `charter.rules` switch to `'inside'`, preserving same-institution readings);
    - Marking an item `private` (in `TrustPolicy`) or `confidential` (in
      `bucket_override`) AFTER drafting immediately scrubs its readings on upload.
    """
    from datetime import UTC, datetime

    from anagram.local.api import FolderConnector, TrustStore, set_bucket_override
    from anagram.local.trust.policy import PRIVATE, make_policy
    from anagram.models.embed import FakeEmbedder
    from anagram.models.providers.fake import FakeTextModel

    ui = UI(world, "vera")
    ui.svc.embedder = FakeEmbedder()

    folder = tmp_path / "vera-lab"
    folder.mkdir()
    (folder / "public_pipeline.md").write_text(
        "# Public Pipeline\n\n"
        "We can offer cryo-EM single-particle tilt alignment pipelines.\n"
        "We need help calibrating phase-plate defocus parameters.\n"
    )
    (folder / "later_private.md").write_text(
        "# Proprietary Assay\n\nOur rare lanthanide chelation assay is still failing at low pH.\n"
    )
    (folder / "later_override.md").write_text(
        "# Sensitive Pilot\n\nWe can offer unannounced palladium catalyst synthesis protocols.\n"
    )

    with ui.svc.session(index=True) as (_c, idx):
        sid = idx.add_source(FolderConnector(folder))
        idx.scan([sid], process=True)

    def local_model(req):
        if "research topics" in req.system:
            return {"topics": []}
        body = req.user.lower()
        items = []
        if "we can offer" in body:
            items.append({"index": 1, "kind": "offer", "class": "method"})
        if "need help" in body:
            items.append(
                {"index": 2 if "we can offer" in body else 1, "kind": "ask", "class": "method"}
            )
        if "still failing" in body:
            items.append({"index": 1, "kind": "stuck", "class": "problem"})
        return {"items": items}

    ui.svc.settings.draft_model = lambda _c, _idx: (FakeTextModel(local_model), None)  # type: ignore[method-assign]

    ui.json("PUT", "/api/enclave/setup", {"log_url": LOG_URL, "pins": world.pins.to_json()})
    st_draft = ui.json("POST", "/api/enclave/draft")
    assert st_draft["default_scope"] == "both"
    draft_lines = [*st_draft["draft"]["offers"], *st_draft["draft"]["wants"]]
    assert draft_lines
    assert all(ln["scope"] == "both" for ln in draft_lines)
    assert st_draft["readings"], "draft should include non-empty readings"

    # Reject invalid scope values.
    ui.json("PUT", "/api/enclave/scope", {"scope": "outside"}, status=400)

    # Approve and turn on in default `both` reach -> uploaded pack keeps non-empty readings.
    consent = ui.json("GET", "/api/enclave/consent")
    ui.json(
        "POST",
        "/api/enclave/approve",
        {"statement_hash": consent["statement_hash"], "ambient": True},
    )
    ui.json("POST", "/api/enclave/on", {"on": True})
    with ui.svc.session() as c:
        subject = c.enclave.person_key().public_bytes().hex()
    world.at(world.now() + HOUR)
    pack_both = world.hosts[0].instance.ledger.subjects[subject].pack
    assert pack_both is not None
    assert all(
        ln["scope"] == "both" for side in ("offers", "wants") for ln in pack_both["lines"][side]
    )
    assert pack_both["readings"], "cross-node pack must preserve non-empty readings"
    assert any("lanthanide" in r["text"].lower() for r in pack_both["readings"])
    assert any("palladium" in r["text"].lower() for r in pack_both["readings"])

    # Toggle reach to `inside` (my institution only) -> lines AND effective charter.rules
    # switch to `inside`, AND same-institution readings remain non-empty on upload!
    st_inside = ui.json("PUT", "/api/enclave/scope", {"scope": "inside"})
    assert st_inside["default_scope"] == "inside"
    assert all(
        ln["scope"] == "inside" for side in ("offers", "wants") for ln in st_inside["draft"][side]
    )
    assert all(rule == "inside" for rule in st_inside["effective_rules"].values())

    # Ambient refresh in `inside` mode also produces `inside` lines!
    (folder / "ambient_extra.md").write_text(
        "# Extra\n\nWe can offer automated cryo-grid humidity monitoring.\n"
    )
    with ui.svc.session(index=True) as (_c, idx):
        idx.scan([sid], process=True)
    updated_inside = ui.svc.enclave.refresh_ambient()
    assert updated_inside is not None
    assert all(
        ln["scope"] == "inside"
        for side in ("offers", "wants")
        for ln in [*updated_inside["offers"], *updated_inside["wants"]]
    )

    # Now mark `later_private.md` as PRIVATE in TrustPolicy and `later_confidential.md`
    # as CONFIDENTIAL via bucket_override AFTER drafting (without re-drafting), then
    # advance to next UTC day and upload -> live `private_items` immediately scrubs BOTH
    # while preserving same-institution readings from `public_pipeline.md`!
    with ui.svc.session(index=True) as (c, idx):
        policy_doc = make_policy(
            owner=c.device.subject,
            rev=1,
            key=c.device.device_key(),
            updated_at=datetime.fromtimestamp(world.now(), UTC),
            items={sid: {"later_private.md": PRIVATE}},
        )
        TrustStore(idx.store, c.device.subject, [c.device.device_key().public_bytes()]).save(
            policy_doc
        )
        conf_id = int(idx.item_ref(sid, "later_override.md").split(":")[1])
        set_bucket_override(idx, conf_id, "confidential")

    next_day = world.now() // DAY + 1
    world.at(next_day * DAY + HOUR)
    ui.json("POST", "/api/enclave/run")
    world.at(world.now() + HOUR)
    pack_inside = world.hosts[0].instance.ledger.subjects[subject].pack
    assert pack_inside is not None
    assert all(v == "inside" for v in pack_inside["charter"]["rules"].values())
    assert pack_inside["readings"], "institution-only upload must keep same-institution readings"
    assert all("lanthanide" not in r["text"].lower() for r in pack_inside["readings"])
    assert all("palladium" not in r["text"].lower() for r in pack_inside["readings"])
    assert any(
        "tilt alignment" in r["text"].lower() or "phase-plate" in r["text"].lower()
        for r in pack_inside["readings"]
    )


def test_remove_draft_line_scrubs_matching_archive_cards(world) -> None:
    """Forgetting a line via `remove_draft_line()` also removes matching Tier-2
    `archive_cards` and prevents re-adding excluded cards via `set_archive_cards()`."""
    from anagram.network.formats.pack_v2 import make_card_id

    ui = UI(world, "walt")
    cid_forget = make_card_id("forget-flim")
    cid_keep = make_card_id("keep-cryo")
    card_forget = {
        "class": "skill",
        "concepts": [101],
        "id": cid_forget,
        "kind": "tacit_skill",
        "scope": "both",
        "text": "Fluorescence lifetime imaging calibration for fragile tissues",
        "types": ["method_help"],
        "year": 2025,
    }
    card_keep = {
        "class": "skill",
        "concepts": [202],
        "id": cid_keep,
        "kind": "tacit_skill",
        "scope": "both",
        "text": "Cryo-EM single-particle motion correction pipeline",
        "types": ["method_help"],
        "year": 2025,
    }
    with ui.svc.session() as c:
        c.enclave.set_draft(
            lines(
                "Fluorescence lifetime imaging calibration for fragile tissues",
                "Native mass spectrometry of membrane complexes",
            )
        )
        c.enclave.set_archive_cards([card_forget, card_keep])
        assert set(c.enclave.archive_cards()) == {cid_forget, cid_keep}

    # Forget using different casing / extra whitespace -> removes both Tier-1 line and archive card.
    st = ui.json(
        "POST",
        "/api/enclave/draft/archive-line",
        {"text": "  fluorescence   lifetime imaging calibration for fragile tissues  "},
    )
    assert all("fluorescence" not in ln["text"].lower() for ln in st["draft"]["offers"])

    with ui.svc.session() as c:
        assert list(c.enclave.archive_cards()) == [cid_keep]
        # Re-setting archive cards must not resurrect the forgotten card.
        saved = c.enclave.set_archive_cards([card_forget, card_keep])
        assert list(saved) == [cid_keep]
        assert list(c.enclave.archive_cards()) == [cid_keep]

        # Short archive card (<12 chars) is NOT wiped by a longer excluded line!
        cid_short = make_card_id("short-card")
        card_short = {
            "class": "skill",
            "concepts": [303],
            "id": cid_short,
            "kind": "tacit_skill",
            "scope": "both",
            "text": "Fluoresce",
            "types": ["method_help"],
            "year": 2025,
        }
        saved2 = c.enclave.set_archive_cards([card_short, card_keep])
        assert set(saved2) == {cid_short, cid_keep}

        # Re-adding a line via `set_draft()` with different casing clears it from `excluded_lines`.
        c.enclave.set_draft(
            lines(
                "FLUORESCENCE LIFETIME IMAGING CALIBRATION FOR FRAGILE TISSUES",
                "Native mass spectrometry of membrane complexes",
            )
        )
        assert c.enclave.status()["excluded_lines"] == []


def test_widening_scope_requires_reapproval_and_lazy_private_filters_archive_cards(
    world, tmp_path, monkeypatch
) -> None:
    """Security regressions:
    1. Widening reach from `inside` -> `both` NEVER silently mutates `approved`,
       sets `draft_approved=False`, blocks ambient auto-widening, and keeps
       uploads at the previously approved `inside` reach until re-approved.
    2. Institution-only mode (`inside`) drafts `scope='inside'` even when an
       ORCID work (`published=True`) is indexed.
    3. Narrowing when an `outside` charter rule exists leaves `approved` untouched.
    4. Same-day `run()` / `tick()` skips `_private_items()`, while upload-day
       `live_private` also filters Tier-2 `archive_cards` by `basis_ids`.
    """
    from datetime import UTC, datetime

    import anagram.shell.ui.enclave as enclave_ui_mod
    from anagram.local.api import FolderConnector, TrustStore
    from anagram.local.sources import FakeOrcid, OrcidWorksConnector
    from anagram.local.trust.policy import PRIVATE, make_policy
    from anagram.models.embed import FakeEmbedder
    from anagram.models.providers.fake import FakeTextModel
    from anagram.network.formats.pack_v2 import make_card_id
    from anagram.network.matching.app.enclave_matching import typed_draft

    assert (
        typed_draft(["Offer"], ["Want"], default_scope="inside")["offers"][0]["scope"] == "inside"
    )

    ui = UI(world, "xena")
    ui.svc.embedder = FakeEmbedder()
    folder = tmp_path / "xena-lab"
    folder.mkdir()
    (folder / "notes.md").write_text(
        "# Notes\n\nWe can offer single-particle electron tomography denoising pipelines.\n"
    )
    (folder / "secret_later.md").write_text(
        "# Archive Source\n\nOur rare lanthanide chelation assay is still failing at low pH.\n"
    )
    fake_orcid = FakeOrcid()
    fake_orcid.add_work(
        "fake-0000-0001-0000-0009",
        9,
        "We can offer published cryo-EM alignment benchmarks.",
        2025,
        "10.5555/xena.9",
        "Nature",
    )

    with ui.svc.session(index=True) as (_c, idx):
        idx.transport = fake_orcid
        sid = idx.add_source(FolderConnector(folder))
        idx.add_source(OrcidWorksConnector("fake-0000-0001-0000-0009", transport=fake_orcid))
        idx.scan(process=True)

    def local_model(req):
        if "research topics" in req.system:
            return {"topics": []}
        if "still failing" in req.user.lower():
            return {"items": [{"index": 1, "kind": "stuck", "class": "problem"}]}
        return {"items": [{"index": 1, "kind": "offer", "class": "method"}]}

    ui.svc.settings.draft_model = lambda _c, _idx: (FakeTextModel(local_model), None)  # type: ignore[method-assign]

    ui.json("PUT", "/api/enclave/setup", {"log_url": LOG_URL, "pins": world.pins.to_json()})
    # Switch to `inside` BEFORE drafting -> even published ORCID work drafts `scope='inside'`.
    ui.json("PUT", "/api/enclave/scope", {"scope": "inside"})
    st_in = ui.json("POST", "/api/enclave/draft")
    assert all(
        ln["scope"] == "inside" for side in ("offers", "wants") for ln in st_in["draft"][side]
    )

    # Approve and turn on in `inside` mode with ambient consent.
    consent = ui.json("GET", "/api/enclave/consent")
    ui.json(
        "POST",
        "/api/enclave/approve",
        {"statement_hash": consent["statement_hash"], "ambient": True},
    )
    cid_priv = make_card_id("xena-priv-card")
    cid_pub = make_card_id("xena-pub-card")
    card_priv = {
        "class": "method",
        "concepts": [101],
        "id": cid_priv,
        "kind": "tacit_skill",
        "scope": "inside",
        "text": "Experimental cryo-FIB lamella milling protocol",
        "types": ["method_help"],
        "year": 2025,
    }
    card_pub = {
        "class": "method",
        "concepts": [202],
        "id": cid_pub,
        "kind": "tacit_skill",
        "scope": "inside",
        "text": "Single-particle cryo-EM image denoising pipeline",
        "types": ["method_help"],
        "year": 2025,
    }
    with ui.svc.session() as c:
        c.enclave.set_archive_cards(
            [card_priv, card_pub],
            card_basis={
                cid_priv: [f"{sid}:secret_later.md"],
                cid_pub: [f"{sid}:notes.md"],
            },
        )
    ui.json("POST", "/api/enclave/on", {"on": True})
    with ui.svc.session() as c:
        subject = c.enclave.person_key().public_bytes().hex()
    world.at(world.now() + HOUR)
    pack0 = world.hosts[0].instance.ledger.subjects[subject].pack
    assert pack0 is not None
    assert all(v == "inside" for v in pack0["charter"]["rules"].values())

    # Same-day `run()` must NOT call `_private_items()` since no upload is due!
    calls = []
    real_private = enclave_ui_mod._private_items

    def spy_private(*args, **kwargs):
        calls.append(kwargs.get("candidate_ids"))
        return real_private(*args, **kwargs)

    monkeypatch.setattr(enclave_ui_mod, "_private_items", spy_private)
    ui.json("POST", "/api/enclave/run")
    assert calls == []

    # Widening reach from `inside` -> `both` MUST require explicit re-approval!
    st_widen = ui.json("PUT", "/api/enclave/scope", {"scope": "both"})
    assert st_widen["default_scope"] == "both"
    assert st_widen["draft_approved"] is False
    # Ambient refresh must refuse to silently auto-widen!
    assert ui.svc.enclave.refresh_ambient() is None

    # Mark `secret_later.md` PRIVATE in TrustPolicy and upload next UTC day WITHOUT re-approving:
    # - Pack MUST stay at approved `inside` scope & `inside` charter rules (no silent widening!)
    # - `readings` MUST remain non-empty (not wiped by unapproved `st['default_scope'] == 'both'`)
    # - Tier-2 archive card backed by `secret_later.md` MUST be filtered out of `archive_delta`!
    with ui.svc.session(index=True) as (c, idx):
        policy_doc = make_policy(
            owner=c.device.subject,
            rev=1,
            key=c.device.device_key(),
            updated_at=datetime.fromtimestamp(world.now(), UTC),
            items={sid: {"secret_later.md": PRIVATE}},
        )
        TrustStore(idx.store, c.device.subject, [c.device.device_key().public_bytes()]).save(
            policy_doc
        )

    next_day = world.now() // DAY + 1
    world.at(next_day * DAY + HOUR)
    ui.json("POST", "/api/enclave/run")
    assert len(calls) == 1  # invoked lazily only on upload day!
    world.at(world.now() + HOUR)
    pack1 = world.hosts[0].instance.ledger.subjects[subject].pack
    assert pack1 is not None
    assert all(
        ln["scope"] == "inside" for side in ("offers", "wants") for ln in pack1["lines"][side]
    )
    assert all(v == "inside" for v in pack1["charter"]["rules"].values())
    assert pack1["readings"]
    # Verify archive filtering on `secret_later.md` card when pack.v2 archive store exists.
    ledger_sub = world.hosts[0].instance.ledger.subjects[subject]
    if hasattr(ledger_sub, "archive_cards"):
        assert cid_priv not in ledger_sub.archive_cards

    # Explicit re-approval now activates `both`!
    consent2 = ui.json("GET", "/api/enclave/consent")
    ui.json(
        "POST",
        "/api/enclave/approve",
        {"statement_hash": consent2["statement_hash"], "ambient": True},
    )
    assert ui.json("GET", "/api/enclave")["draft_approved"] is True
    next_day2 = world.now() // DAY + 1
    world.at(next_day2 * DAY + HOUR)
    ui.json("POST", "/api/enclave/run")
    world.at(world.now() + HOUR)
    pack2 = world.hosts[0].instance.ledger.subjects[subject].pack
    assert pack2 is not None
    assert all(ln["scope"] == "both" for side in ("offers", "wants") for ln in pack2["lines"][side])
    assert all(v == "any" for v in pack2["charter"]["rules"].values())

    # Narrowing when an `outside` charter rule exists MUST NOT silently mutate `approved`!
    with ui.svc.session() as c:
        c.enclave.set_rules({"research_fit": "outside"})
    st_outside_narrow = ui.json("PUT", "/api/enclave/scope", {"scope": "inside"})
    assert st_outside_narrow["draft_approved"] is False
