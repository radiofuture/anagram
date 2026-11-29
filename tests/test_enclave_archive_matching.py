"""Plan C2 end-to-end tests: in-TEE quantized `VectorIndex`, asymmetric Active <-> All
archive matching, constant-size Stage-2 judge prompts, `pack.v1` <-> `pack.v2`
coexistence, `block.hide` fail-closed suppression, erasure RAM purge, cached vector
restarts & model upgrades, client delta-sync multi-day backfill / `old_version`
resync / 30+ day card resolution, and 200k-card CPU benchmark."""

from __future__ import annotations

import os
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace

import httpx
import numpy as np
from enclavekit import HOUR, NETWORK, TYPE, Person, World, line
from fastapi.testclient import TestClient

from anagram.core.canonical import JsonObject, canonical_json
from anagram.network.formats import enclave as m
from anagram.network.formats import pack_v2
from anagram.network.formats.strict import DAY, fmt_time
from anagram.network.matching.app.archive_sync import MAX_DELTA_BYTES, ArchiveSyncManager
from anagram.network.matching.app.enclave_client import pack_v2_doc
from anagram.network.matching.app.enclave_matching import KEEP_DAYS, EnclaveMatching, _prune
from anagram.network.matching.enclave.archive import ArchiveStore, blob_key
from anagram.network.matching.enclave.funnel import (
    MAX_JUDGE_ARCHIVE_CARDS,
    Embedder,
    Engines,
    PackMatch,
    Party,
    Rules,
    Vectors,
    archive_card_visible,
)
from anagram.network.matching.enclave.ledger import Ledger
from anagram.network.matching.enclave.real_engines import LlmJointJudge
from anagram.network.matching.enclave.simulated_engines import FakeEmbedder, FakeJointJudge
from anagram.network.matching.enclave.vector_index import VectorIndex, int8_matrix
from anagram.network.matching.hosting.enclave import DiskBlobs
from anagram.network.matching.trust.pins import Pins, WitnessPin

V2_SCHEMAS = ("anagram.known.v1", "anagram.pack.v1", "anagram.pack.v2")

# Distinct research domains for deterministic FakeEmbedder word-bag matching.
GRAPHENE_WANT = "Graphene oxide cryo-EM grid protocol fixing preferred orientation artifacts"
GRAPHENE_CARD = (
    "Mitigated cryo-EM preferred orientation artifacts with graphene oxide grid protocol"
)
TRANSPORTER_MD = "Molecular dynamics simulations of bacterial membrane efflux transporters"
UNRELATED_OFFER = "Paleoclimate alpine glacier borehole tephra stratigraphy calibration"
UNRELATED_WANT = "Deep-sea hydrothermal vent polychaete phylogeny sequencing"


def _lines(offer: str, want: str) -> dict[str, list[JsonObject]]:
    return {"offers": [line("o01", offer)], "wants": [line("w01", want)]}


def _archive_card(
    idx: int,
    *,
    text: str | None = None,
    kind: str = "solved_problem",
    scope: str = "both",
    types: list[str] | None = None,
    cls: str = "method",
    year: int = 2024,
) -> JsonObject:
    return {
        "class": cls,
        "concepts": [100 + (idx % 30)],
        "id": pack_v2.make_card_id(f"plan-c2-card-{idx:04d}"),
        "kind": kind,
        "scope": scope,
        "text": text
        or f"Evergreen archive record {idx:04d} covering botanical specimen cataloging",
        "types": types or [TYPE],
        "year": year,
    }


def _make_500_cards_with_450_match() -> list[JsonObject]:
    cards = [_archive_card(i) for i in range(500)]
    cards[450] = _archive_card(450, text=GRAPHENE_CARD, kind="solved_problem", year=2025)
    return cards


def _upload_v2(
    w: World,
    p: Person,
    *,
    archive_delta: JsonObject | None = None,
    block: JsonObject | None = None,
) -> tuple[str, int]:
    target = p.client.refresh()
    p.version += 1
    charter = {"disclosure": "d0", "protocols": [TYPE], "rules": {TYPE: "any"}, "weekly_cap": 3}
    doc = pack_v2_doc(
        p.key,
        p.client.reply_key,
        w.credential(p),
        target,
        p.lines,
        charter,
        p.version,
        w.t,
        p.approved_at,
        deny=p.deny,
        block=block,
        archive_delta=archive_delta,
    )
    before = len(p.node.http.seen)
    digest = p.client.upload_pack_v2(doc)
    reqs = [
        req
        for method, path, req, _ in p.node.http.seen[before:]
        if method == "POST" and path == "/enclave/uploads"
    ]
    assert len(reqs) == 1
    return digest, len(reqs[0])


def _settle(w: World, p: Person, digest: str) -> JsonObject:
    w.advance(HOUR)
    r = w.receipt(p, digest)
    assert r is not None
    return r


def _backfill_person_cards(w: World, p: Person, cards: list[JsonObject]) -> list[int]:
    """Backfill `cards` onto `p` across multiple daily 65,536-byte uploads via ArchiveSyncManager."""
    sync = ArchiveSyncManager()
    local = {c["id"]: c for c in cards}
    wire_sizes: list[int] = []
    while True:
        delta, _ = sync.plan_delta(local, kind="person")
        if delta is None:
            break
        assert len(canonical_json(delta)) <= MAX_DELTA_BYTES
        digest, wire_len = _upload_v2(w, p, archive_delta=delta)
        wire_sizes.append(wire_len)
        sync.record_upload(digest, p.version, delta)
        receipt = _settle(w, p, digest)
        assert receipt["status"] == "accepted", receipt
        sync.on_receipt(digest, receipt["status"], receipt.get("reason"))
        if sync.remaining_changes(local) != (0, 0):
            w.advance(DAY)
    return wire_sizes


def _complete_reveal(w: World, a: Person, b: Person, pa: JsonObject, pb: JsonObject) -> None:
    a.client.choose(pa["id"], "yes", a.card)
    b.client.choose(pb["id"], "yes", b.card)
    first_cp = pa["checkpoints"][0]
    w.advance(3 * DAY)
    # Refresh daily credentials so both parties are live at the answer checkpoint.
    assert _settle(w, a, w.upload(a))["status"] == "accepted"
    assert _settle(w, b, _upload_v2(w, b, archive_delta=None)[0])["status"] == "accepted"
    for person in (a, b):
        sent = w.send_answers(person)
        assert sent, f"{person.name} did not send answer at checkpoint {first_cp}"
    w.advance(HOUR)
    reveal_day = w.t // DAY + 1
    w.to_day(reveal_day)
    ra = w.read_slots(a)
    rb = w.read_slots(b)
    assert ra is not None and ra["kind"] == "reveal" and ra["peer"] == b.subject
    assert rb is not None and rb["kind"] == "reveal" and rb["peer"] == a.subject


class _DictKV:
    def __init__(self) -> None:
        self.data: dict[str, str] = {}

    def kv_get(self, key: str) -> str | None:
        return self.data.get(key)

    def kv_set(self, key: str, value: str) -> None:
        self.data[key] = value

    def kv_delete(self, key: str) -> None:
        self.data.pop(key, None)

    def kv_items(self, prefix: str) -> list[tuple[str, str]]:
        return sorted((k, v) for k, v in self.data.items() if k.startswith(prefix))


class _MemKeyStore:
    def __init__(self) -> None:
        self.keys: dict[str, bytes] = {}

    def get_or_create(self, name: str, factory) -> bytes:
        if name not in self.keys:
            self.keys[name] = factory()
        return self.keys[name]


class _RecordingNodeClient(TestClient):
    def __init__(self, app, base_url: str, headers: dict[str, str], uploads: list[bytes]) -> None:
        super().__init__(app, base_url=base_url, headers=headers)
        self._uploads = uploads

    def request(self, method: str, url: httpx.URL | str, **kwargs) -> httpx.Response:  # type: ignore[override]
        r = super().request(method, url, **kwargs)
        if method.upper() == "POST" and r.request.url.path == "/enclave/uploads":
            self._uploads.append(r.request.content)
        return r


def _app_matching(w: World, label: str, name: str) -> tuple[EnclaveMatching, list[bytes]]:
    node = w.nodes[label]
    if not any(getattr(r, "path", None) == "/net/node" for r in node.http.app.routes):
        node.http.app.add_api_route("/net/node", lambda: node.record, methods=["GET"])
    pid = "pid:" + name.encode().hex().ljust(32, "0")[:32]
    email = f"{name.lower()}@{node.record['domain']}"
    token, device_key = w.member_session(label, name, pid, email)
    node_url = str(node.http.base_url).rstrip("/")
    log_url = str(w.log_http.base_url).rstrip("/")
    uploads: list[bytes] = []

    def connect(url: str, auth_token: str | None) -> httpx.Client:
        clean = url.rstrip("/")
        if clean == log_url:
            return TestClient(w.log_http.app, base_url=log_url)
        headers = {"Authorization": f"Bearer {auth_token}"} if auth_token else {}
        return _RecordingNodeClient(
            node.http.app, base_url=node_url, headers=headers, uploads=uploads
        )

    ks = _MemKeyStore()
    device = SimpleNamespace(
        keystore=ks,
        http=SimpleNamespace(base_url=node_url, token=token),
        device_key=lambda: device_key,
    )
    kv = _DictKV()
    em = EnclaveMatching(device, kv, w.now, connect=connect)  # type: ignore[arg-type]
    pins = Pins(
        profile="simulated",
        network=NETWORK,
        roster_key=w.roster_key.public_bytes().hex(),
        origin=w.log.origin,
        log_key=w.trust.roots.log_key.vkey(),
        witnesses=tuple(
            WitnessPin(
                name=wit.cosign.name,
                cosign=wit.cosign.vkey(),
                entry_key=wit.entry_key,
                independent=wit.independent,
                reads_entries=True,
            )
            for wit in w.trust.roots.witnesses
        ),
        release_key=w.trust.roots.release_key,
        rebuilders=w.trust.roots.rebuilders,
        dev_root=w.trust.roots.dev_root,
    )
    em.set_settings(log_url, pins.to_json())
    return em, uploads


# ---- 1. End-to-End Card #450 Archive Match & Constant-Size Judge ------------


def test_card_450_evergreen_archive_match_and_reveal(tmp_path: Path) -> None:
    """User A uploads an active want (`pack.v2`); User B has a matching solved
    problem at card #450 in their evergreen archive (NOT in B's 10 Tier-1 lines).
    Stage 1 retrieves card #450, Stage 2 prompt receives <=5 archive cards,
    and A & B match and reveal cleanly."""
    w = World(min_people=2, min_nodes=1, accepted_schemas=V2_SCHEMAS, blobs=DiskBlobs(tmp_path))
    alice = w.person("Alice Chen", "A", _lines(TRANSPORTER_MD, GRAPHENE_WANT))
    bob = w.person("Bob Rivera", "B", _lines(UNRELATED_OFFER, TRANSPORTER_MD))
    # Pool peers so anonymity_min_people=2 holds.
    carol = w.person("Carol Patel", "A", _lines(UNRELATED_OFFER, UNRELATED_WANT))

    cards = _make_500_cards_with_450_match()
    card_450_id = cards[450]["id"]
    assert all(GRAPHENE_CARD not in ln["text"] for side in bob.lines.values() for ln in side)

    # Backfill Bob's 500 cards across multiple daily 65,536-byte uploads.
    sizes = _backfill_person_cards(w, bob, cards)
    assert len(sizes) >= 2
    assert all(sz == m.SIZES[m.CLASS_UPLOAD] == 65_536 for sz in sizes)

    # Upload Alice and Carol on the same day.
    d_alice, sz_a = _upload_v2(w, alice, archive_delta=None)
    assert sz_a == 65_536
    assert _settle(w, alice, d_alice)["status"] == "accepted"
    assert _settle(w, carol, w.upload(carol))["status"] == "accepted"

    # Verify Stage-2 selection is strictly bounded (<= 5) and order-swap invariant.
    inst = w.writer()
    pa_party = inst.matching.party(inst.ledger, alice.subject, w.t)
    pb_party = inst.matching.party(inst.ledger, bob.subject, w.t)
    assert pa_party is not None and pb_party is not None
    selected_b = inst.matching.match._select_archive_cards(pb_party, pa_party, [TYPE])
    assert 1 <= len(selected_b) <= MAX_JUDGE_ARCHIVE_CARDS
    assert selected_b[0]["id"] == card_450_id

    # Verify LlmJointJudge renders <=5 archive cards cleanly and symmetrically.
    seen_prompts: list[str] = []

    def fake_complete(_sys: str, user: str) -> str:
        seen_prompts.append(user)
        return '{"fit_a": "fit", "fit_b": "fit", "type": "research_fit"}'

    llm = LlmJointJudge(model="test-llm", complete_fn=fake_complete)
    llm_pm = PackMatch(
        Engines(inst.matching.match.engines.vectors, llm),
        inst.matching.match.rules,
        vector_index=inst.vector_index,
    )
    verdict_ab = llm_pm.judge(pa_party, pb_party, [TYPE])
    verdict_ba = llm_pm.judge(pb_party, pa_party, [TYPE])
    assert verdict_ab == {"fit_a": "fit", "fit_b": "fit", "type": TYPE}
    assert verdict_ba == {"fit_a": "fit", "fit_b": "fit", "type": TYPE}
    assert len(seen_prompts) == 4
    # (a, b) second call prompt equals (b, a) first call prompt (exact swap symmetry).
    assert seen_prompts[1] == seen_prompts[2]
    assert seen_prompts[0] == seen_prompts[3]
    assert "Archive:" in seen_prompts[0]
    assert GRAPHENE_CARD in seen_prompts[0]
    archive_lines = [
        ln for ln in seen_prompts[0].splitlines() if ln.strip().startswith("- [solved_problem/")
    ]
    assert 1 <= len(archive_lines) <= MAX_JUDGE_ARCHIVE_CARDS

    # Advance to next day: sweep proposes A <-> B, Bob's reasons contain card #450 (`a*` ID).
    day = w.t // DAY + 1
    w.to_day(day)
    prop_a = w.read_slots(alice)
    prop_b = w.read_slots(bob)
    assert prop_a is not None and prop_a["kind"] == "proposal"
    assert prop_b is not None and prop_b["kind"] == "proposal"
    assert card_450_id in prop_b["reasons"]
    assert "w01" in prop_a["reasons"]

    # Mutual yes -> reveal succeeds!
    _complete_reveal(w, alice, bob, prop_a, prop_b)


def test_reverse_order_new_archive_upsert_matches_existing_active_want(tmp_path: Path) -> None:
    """Direction 2 (archive -> active): Alice uploads on Day 1 (already swept);
    Bob uploads card #450 on Day 2 (only Bob changed) -> A and B match on Day 3."""
    w = World(min_people=2, min_nodes=1, accepted_schemas=V2_SCHEMAS, blobs=DiskBlobs(tmp_path))
    alice = w.person("Alice Chen", "A", _lines(TRANSPORTER_MD, GRAPHENE_WANT))
    bob = w.person("Bob Rivera", "B", _lines(UNRELATED_OFFER, TRANSPORTER_MD))
    carol = w.person("Carol Patel", "A", _lines(UNRELATED_OFFER, UNRELATED_WANT))

    # Day 1: Alice, Carol, and Bob (without archive card #450 yet) upload and sweep.
    assert _settle(w, alice, _upload_v2(w, alice)[0])["status"] == "accepted"
    assert _settle(w, bob, _upload_v2(w, bob)[0])["status"] == "accepted"
    assert _settle(w, carol, w.upload(carol))["status"] == "accepted"
    day1 = w.t // DAY + 1
    w.to_day(day1)
    assert w.read_slots(alice) == {"kind": "empty"}
    assert w.read_slots(bob) == {"kind": "empty"}

    # Day 2: Alice & Carol refresh their unchanged daily credentials (changed stays False!),
    # while Bob uploads a delta containing card #450 (ONLY Bob's material digest changes!).
    assert _settle(w, alice, _upload_v2(w, alice)[0])["status"] == "accepted"
    assert _settle(w, carol, w.upload(carol))["status"] == "accepted"
    card_450 = _archive_card(450, text=GRAPHENE_CARD, year=2025)
    delta: JsonObject = {
        "archive_root": pack_v2.compute_archive_root([card_450]),
        "base_seq": 0,
        "deletes": [],
        "seq": 1,
        "upserts": [card_450],
    }
    digest, wire_len = _upload_v2(w, bob, archive_delta=delta)
    assert wire_len == 65_536
    assert _settle(w, bob, digest)["status"] == "accepted"
    assert w.writer().ledger.subjects[alice.subject].changed is False
    assert w.writer().ledger.subjects[bob.subject].changed is True

    # Day 3: Direction 2 triggers the match!
    day2 = w.t // DAY + 1
    w.to_day(day2)
    prop_a = w.read_slots(alice)
    prop_b = w.read_slots(bob)
    assert prop_a is not None and prop_a["kind"] == "proposal"
    assert prop_b is not None and prop_b["kind"] == "proposal"
    assert card_450["id"] in prop_b["reasons"]


# ---- 2. pack.v1 <-> pack.v2 Coexistence Match -------------------------------


def test_pack_v1_and_pack_v2_coexistence_archive_match(tmp_path: Path) -> None:
    """User A uploads legacy `anagram.pack.v1` and matches User B's `anagram.pack.v2`
    evergreen archive card #450 inside the same enclave."""
    w = World(min_people=2, min_nodes=1, accepted_schemas=V2_SCHEMAS, blobs=DiskBlobs(tmp_path))
    alice = w.person("Alice Chen", "A", _lines(TRANSPORTER_MD, GRAPHENE_WANT))
    bob = w.person("Bob Rivera", "B", _lines(UNRELATED_OFFER, TRANSPORTER_MD))
    carol = w.person("Carol Patel", "A", _lines(UNRELATED_OFFER, UNRELATED_WANT))

    # Alice uploads anagram.pack.v1 (standard w.upload).
    assert _settle(w, alice, w.upload(alice))["status"] == "accepted"
    assert _settle(w, carol, w.upload(carol))["status"] == "accepted"
    assert w.writer().ledger.subjects[alice.subject].pack["schema"] == "anagram.pack.v1"

    # Bob uploads anagram.pack.v2 with card #450.
    card_450 = _archive_card(450, text=GRAPHENE_CARD, year=2025)
    delta: JsonObject = {
        "archive_root": pack_v2.compute_archive_root([card_450]),
        "base_seq": 0,
        "deletes": [],
        "seq": 1,
        "upserts": [card_450],
    }
    d_bob, wire_len = _upload_v2(w, bob, archive_delta=delta)
    assert wire_len == 65_536
    assert _settle(w, bob, d_bob)["status"] == "accepted"
    assert w.writer().ledger.subjects[bob.subject].pack["schema"] == pack_v2.SCHEMA_V2

    day = w.t // DAY + 1
    w.to_day(day)
    prop_a = w.read_slots(alice)
    prop_b = w.read_slots(bob)
    assert prop_a is not None and prop_a["kind"] == "proposal"
    assert prop_b is not None and prop_b["kind"] == "proposal"
    assert card_450["id"] in prop_b["reasons"]
    _complete_reveal(w, alice, bob, prop_a, prop_b)


# ---- 3. block.hide Fail-Closed, Scope/Charter, & No Evergreen x Evergreen ---


def test_block_hide_fail_closed_suppresses_archive_cards(tmp_path: Path) -> None:
    """When Bob hides ANY Tier-1 line from Alice via `block.hide`, ALL of Bob's
    archive cards are suppressed for Alice (both Stage 1 and Stage 2)."""
    w = World(min_people=2, min_nodes=1, accepted_schemas=V2_SCHEMAS, blobs=DiskBlobs(tmp_path))
    alice = w.person("Alice Chen", "A", _lines(TRANSPORTER_MD, GRAPHENE_WANT))
    bob = w.person("Bob Rivera", "B", _lines(UNRELATED_OFFER, TRANSPORTER_MD))
    carol = w.person("Carol Patel", "A", _lines(UNRELATED_OFFER, UNRELATED_WANT))

    card_450 = _archive_card(450, text=GRAPHENE_CARD, year=2025)
    delta: JsonObject = {
        "archive_root": pack_v2.compute_archive_root([card_450]),
        "base_seq": 0,
        "deletes": [],
        "seq": 1,
        "upserts": [card_450],
    }
    hide_block: JsonObject = {
        "hide": [{"from": f"person:{alice.subject}", "line": "o01"}],
        "people": [],
    }
    assert _settle(w, alice, _upload_v2(w, alice)[0])["status"] == "accepted"
    assert (
        _settle(w, bob, _upload_v2(w, bob, archive_delta=delta, block=hide_block)[0])["status"]
        == "accepted"
    )
    assert _settle(w, carol, w.upload(carol))["status"] == "accepted"

    inst = w.writer()
    pa = inst.matching.party(inst.ledger, alice.subject, w.t)
    pb = inst.matching.party(inst.ledger, bob.subject, w.t)
    assert pa is not None and pb is not None
    assert not archive_card_visible(pb, pa, card_450, TYPE)
    assert inst.matching.match._select_archive_cards(pb, pa, [TYPE]) == ()

    # Sweep produces NO proposal because Alice cannot see Bob's archive card #450.
    day = w.t // DAY + 1
    w.to_day(day)
    assert w.read_slots(alice) == {"kind": "empty"}
    assert w.read_slots(bob) == {"kind": "empty"}


def test_archive_scope_and_no_evergreen_x_evergreen_cross_match() -> None:
    """Enforce `card.scope` (`inside` / `outside`), `card.types`, and guarantee
    dormant `(evergreen x evergreen)` pairs never cross-match."""
    emb = FakeEmbedder()
    vecs = Vectors(emb)
    idx = VectorIndex()
    pm = PackMatch(
        Engines(vecs, FakeJointJudge(vecs)), Rules(1, 1, 3, 2), min_score=0.1, vector_index=idx
    )

    node_a = {"affiliation": "Lab A", "domain": "a.example", "id": "node-" + "a" * 32, "ror": None}
    node_b = {"affiliation": "Lab B", "domain": "b.example", "id": "node-" + "b" * 32, "ror": None}

    def _p(ch: str, node: JsonObject, offer: str, want: str) -> Party:
        pack: JsonObject = {
            "block": {"hide": [], "people": []},
            "charter": {"protocols": [TYPE], "rules": {TYPE: "any"}, "weekly_cap": 3},
            "deny": {"domains": [], "nodes": [], "rors": []},
            "lines": _lines(offer, want),
            "version": 1,
        }
        return Party(ch * 64, f"pid:{ch * 32}", node, pack)

    # 1. Dormant evergreen x evergreen: identical archive cards, unrelated active wants/offers.
    pa = _p("a", node_a, UNRELATED_OFFER, UNRELATED_WANT)
    pb = _p("b", node_b, "Geothermal mineral solubility modeling", "Lunar regolith sintering")
    shared_card_a = _archive_card(1, text=GRAPHENE_CARD)
    shared_card_b = _archive_card(2, text=GRAPHENE_CARD)
    idx.upsert_subject(
        pa.subject,
        {shared_card_a["id"]: shared_card_a},
        int8_matrix([emb.embed_line(shared_card_a)], emb.dim),
    )
    idx.upsert_subject(
        pb.subject,
        {shared_card_b["id"]: shared_card_b},
        int8_matrix([emb.embed_line(shared_card_b)], emb.dim),
    )
    parties = {pa.subject: pa, pb.subject: pb}
    assert pm.stage1(parties, {pa.subject, pb.subject}) == {}
    assert pm._select_archive_cards(pa, pb, [TYPE]) == ()
    assert pm._select_archive_cards(pb, pa, [TYPE]) == ()
    verdict = pm.judge(pa, pb, [TYPE])
    assert verdict == {"fit_a": "pass", "fit_b": "pass", "type": TYPE}

    # 2. Scope enforcement: `inside` card is visible to same-node peer, invisible to cross-node peer.
    inside_card = _archive_card(3, text=GRAPHENE_CARD, scope="inside")
    outside_card = _archive_card(4, text=GRAPHENE_CARD, scope="outside")
    wrong_type_card = _archive_card(5, text=GRAPHENE_CARD, scope="both", types=["replication"])
    p_seeker_a = _p("c", node_a, TRANSPORTER_MD, GRAPHENE_WANT)
    p_seeker_b = _p("d", node_b, TRANSPORTER_MD, GRAPHENE_WANT)
    p_holder_a = _p("e", node_a, UNRELATED_OFFER, TRANSPORTER_MD)
    holder_cards = {c["id"]: c for c in (inside_card, outside_card, wrong_type_card)}
    ordered_h = [holder_cards[k] for k in sorted(holder_cards)]
    idx.upsert_subject(
        p_holder_a.subject,
        holder_cards,
        int8_matrix([emb.embed_line(c) for c in ordered_h], emb.dim),
    )
    # Same-node seeker sees ONLY `inside_card`.
    same_sel = pm._select_archive_cards(p_holder_a, p_seeker_a, [TYPE])
    assert [c["id"] for c in same_sel] == [inside_card["id"]]
    # Cross-node seeker sees ONLY `outside_card`.
    cross_sel = pm._select_archive_cards(p_holder_a, p_seeker_b, [TYPE])
    assert [c["id"] for c in cross_sel] == [outside_card["id"]]


# ---- 4. Withdrawal / Erasure RAM Purge & Zero Global Cache Leak -------------


def test_withdrawal_and_expiry_purge_vectors_from_ram_with_zero_cache_leak(tmp_path: Path) -> None:
    """Withdrawing or expiring User B immediately purges all of B's vectors from
    `VectorIndex` RAM and leaves zero archive card texts in `Vectors._cache`."""
    w = World(min_people=2, min_nodes=1, accepted_schemas=V2_SCHEMAS, blobs=DiskBlobs(tmp_path))
    alice = w.person("Alice Chen", "A", _lines(TRANSPORTER_MD, GRAPHENE_WANT))
    bob = w.person("Bob Rivera", "B", _lines(UNRELATED_OFFER, TRANSPORTER_MD))
    carol = w.person("Carol Patel", "A", _lines(UNRELATED_OFFER, UNRELATED_WANT))

    cards = [_archive_card(i) for i in range(40)]
    cards[10] = _archive_card(10, text=GRAPHENE_CARD)
    delta: JsonObject = {
        "archive_root": pack_v2.compute_archive_root(cards),
        "base_seq": 0,
        "deletes": [],
        "seq": 1,
        "upserts": sorted(cards, key=lambda c: c["id"]),
    }
    assert _settle(w, alice, _upload_v2(w, alice)[0])["status"] == "accepted"
    assert _settle(w, bob, _upload_v2(w, bob, archive_delta=delta)[0])["status"] == "accepted"
    assert _settle(w, carol, w.upload(carol))["status"] == "accepted"

    inst = w.writer()
    assert inst.vector_index.has_subject(bob.subject)
    assert inst.vector_index.card_count() == 40

    # Run a sweep (which invokes Stage 1 and FakeJointJudge on Bob's archive cards).
    day = w.t // DAY + 1
    w.to_day(day)
    # Zero archive card text leaked into global `Vectors._cache`!
    global_cache = inst.matching.match.engines.vectors._cache
    for c in cards:
        assert c["text"] not in global_cache

    # Withdraw Bob -> immediate RAM purge from VectorIndex!
    w_digest = w.withdraw(bob)
    assert not inst.vector_index.has_subject(bob.subject)
    assert inst.vector_index.card_count() == 0
    assert inst.vector_index._packed is None
    assert _settle(w, bob, w_digest)["status"] == "accepted"

    # Also verify expiry purges VectorIndex RAM automatically.
    w.advance(DAY)
    dave = w.person("Dave Kim", "B", _lines(UNRELATED_OFFER, UNRELATED_WANT))
    assert _settle(w, dave, _upload_v2(w, dave, archive_delta=delta)[0])["status"] == "accepted"
    assert inst.vector_index.has_subject(dave.subject)
    w.advance(31 * DAY)
    assert not inst.vector_index.has_subject(dave.subject)
    assert inst.vector_index.card_count() == 0


# ---- 5. Sealed Vector Caching on Restart, Plan C1 Legacy, & Model Upgrade ---


class _CountingEmbedder(Embedder):
    def __init__(self, dim: int, salt: str) -> None:
        self.dim = dim
        self.salt = salt
        self.calls = 0

    def embed(self, text: str) -> list[int]:
        self.calls += 1
        base = FakeEmbedder(dim=self.dim).embed(f"{self.salt} {text}")
        return base

    def embed_lines(self, lines: Sequence[JsonObject]) -> list[list[int]]:
        return [self.embed_line(ln) for ln in lines]


def test_sealed_vectors_reload_without_reembedding_and_upgrade_recomputes(tmp_path: Path) -> None:
    """Same `embed_digest` reloads cached int8 vectors with zero embedder calls;
    Plan C1 legacy blobs and upgraded `embed_digest` (even changing dim 256->384)
    transparently recompute vectors inside the TEE."""
    blobs = DiskBlobs(tmp_path / "blobs")
    cards = [_archive_card(i) for i in range(15)]
    delta: JsonObject = {
        "archive_root": pack_v2.compute_archive_root(cards),
        "base_seq": 0,
        "deletes": [],
        "seq": 1,
        "upserts": sorted(cards, key=lambda c: c["id"]),
    }

    # 1. Seal with embedder v1 (dim=256).
    emb_v1 = _CountingEmbedder(dim=256, salt="v1")
    store_v1 = ArchiveStore(blobs, embedder=emb_v1, embed_digest="sha256:" + "1" * 64)
    aid, seq, root, subkey, _, vecs_v1 = store_v1.apply_delta_with_vectors(None, delta, "person")
    assert emb_v1.calls == 15
    assert vecs_v1.shape == (15, 256)

    ledger = Ledger()
    subj_id = "aa" * 32
    ledger.keep_pack(
        subj_id,
        {"reply_key": "bb" * 32, "version": 1},
        {},
        True,
        "node-a",
        100,
        archive_id=aid,
        archive_seq=seq,
        archive_root=root,
        archive_subkey=subkey,
        archive_embed_digest=store_v1.blob_embed_digest,
    )
    subj = ledger.subjects[subj_id]

    # 2. Restart on SAME release -> ZERO embedder calls!
    emb_v1_restart = _CountingEmbedder(dim=256, salt="v1")
    store_restart = ArchiveStore(blobs, embedder=emb_v1_restart, embed_digest="sha256:" + "1" * 64)
    loaded_cards, loaded_vecs = store_restart.load_with_vectors(subj)
    assert emb_v1_restart.calls == 0
    assert len(loaded_cards) == 15
    assert np.array_equal(loaded_vecs, vecs_v1)

    # 3. Release upgrades embedding model (dim=256 -> dim=384, new embed_digest) -> recomputes in TEE!
    emb_v2 = _CountingEmbedder(dim=384, salt="v2")
    store_v2 = ArchiveStore(blobs, embedder=emb_v2, embed_digest="sha256:" + "2" * 64)
    upgraded_cards, upgraded_vecs = store_v2.load_with_vectors(subj)
    assert emb_v2.calls == 15
    assert len(upgraded_cards) == 15
    assert upgraded_vecs.shape == (15, 384)

    # 4. Backward compatibility with Plan C1 legacy blob (no cached vectors, archive_embed_digest=None).
    legacy_blobs = DiskBlobs(tmp_path / "legacy-blobs")
    store_c1 = ArchiveStore(legacy_blobs)  # Plan C1: no embedder, no embed_digest
    aid_c1, seq_c1, root_c1, subkey_c1 = store_c1.apply_delta(None, delta, "person")
    ledger_c1 = Ledger()
    ledger_c1.keep_pack(
        subj_id,
        {"reply_key": "bb" * 32, "version": 1},
        {},
        True,
        "node-a",
        100,
        archive_id=aid_c1,
        archive_seq=seq_c1,
        archive_root=root_c1,
        archive_subkey=subkey_c1,
        archive_embed_digest=None,
    )
    emb_c2 = _CountingEmbedder(dim=384, salt="c2")
    store_c2 = ArchiveStore(legacy_blobs, embedder=emb_c2, embed_digest="sha256:" + "3" * 64)
    c1_cards, c1_vecs = store_c2.load_with_vectors(ledger_c1.subjects[subj_id])
    assert emb_c2.calls == 15
    assert len(c1_cards) == 15
    assert c1_vecs.shape == (15, 384)
    assert blob_key(aid_c1, seq_c1) in legacy_blobs


# ---- 6. Client Delta-Sync Backfill, old_version Resync, & 30+ Day Cards -----


def test_client_delta_sync_500_cards_old_version_resync_and_months_later_card_lookup(
    tmp_path: Path,
) -> None:
    """`EnclaveMatching` backfills 500 evergreen cards across multiple daily
    65,536-byte uploads, automatically resets to `base_seq = 0` on `old_version`,
    and resolves matched `a*` card IDs (and `basis_ids`) even 45+ days later
    after `st['packs']` has been pruned."""
    blobs = DiskBlobs(tmp_path / "blobs")
    w = World(min_people=2, min_nodes=1, accepted_schemas=V2_SCHEMAS, blobs=blobs)
    em, upload_reqs = _app_matching(w, "A", "alice")

    draft = {
        "offers": [
            {"class": "method", "match_types": ["T1"], "scope": "both", "text": TRANSPORTER_MD}
        ],
        "wants": [
            {"class": "skill", "match_types": ["T1"], "scope": "both", "text": GRAPHENE_WANT}
        ],
    }
    em.set_draft(draft)
    consent = em.consent()
    em.approve(consent["statement_hash"])

    cards = _make_500_cards_with_450_match()
    card_450_id = cards[450]["id"]
    em.set_archive_cards(cards, card_basis={card_450_id: ["note-cryo-450", "exp-2025-11"]})

    # Day 1: turn_on triggers first <=40 KiB chunk (base_seq=0, seq=1).
    em.turn_on()
    w.advance(HOUR)

    # Run daily ticks until all 500 cards are acknowledged by the enclave.
    for _ in range(10):
        w.advance(DAY)
        em.run()
        w.advance(HOUR)
        st = em._load()
        if st["archive_sync"]["acked_seq"] > 0 and len(st["archive_sync"]["acked_cards"]) == 500:
            break

    assert len(upload_reqs) >= 3
    assert all(len(req) == m.SIZES[m.CLASS_UPLOAD] == 65_536 for req in upload_reqs)

    subj_hex = em.person_key().public_bytes().hex()
    enclave_subj = w.writer().ledger.subjects[subj_hex]
    assert len(w.writer().archive.load(enclave_subj)) == 500
    assert enclave_subj.archive_root == pack_v2.compute_archive_root(cards)
    assert w.writer().vector_index.has_subject(subj_hex)
    assert w.writer().vector_index.card_count() == 500

    # Simulate enclave state rollback / archive_seq mismatch while client pack.version is newer:
    # force client to send an incremental delta (base_seq=acked_seq) against a mismatched enclave seq.
    cards_plus = [*cards, _archive_card(501, text="Additional evergreen spectroscopy protocol 501")]
    em.set_archive_cards(cards_plus, card_basis={card_450_id: ["note-cryo-450", "exp-2025-11"]})
    enclave_subj.archive_seq = 1  # enclave behind client's acked_seq -> triggers `old_version`!

    w.advance(DAY)
    em.run()  # sends incremental delta with stale base_seq
    w.advance(HOUR)
    # Next day's run polls the `old_version` receipt BEFORE uploading -> resets acked_seq=0
    # and immediately starts a clean `base_seq = 0` full resync!
    w.advance(DAY)
    em.run()
    w.advance(HOUR)
    st_resync = em._load()
    assert any(
        r["status"] == "rejected" and r["reason"] == "old_version"
        for r in st_resync["receipts"].values()
    )

    # Continue daily ticks until all 501 cards are cleanly resynced.
    for _ in range(10):
        w.advance(DAY)
        em.run()
        w.advance(HOUR)
        st_cur = em._load()
        if len(st_cur["archive_sync"]["acked_cards"]) == 501:
            break

    enclave_subj_after = w.writer().ledger.subjects[subj_hex]
    assert len(w.writer().archive.load(enclave_subj_after)) == 501
    assert enclave_subj_after.archive_root == pack_v2.compute_archive_root(cards_plus)

    # Verify `cards()` resolves matched `a*` card IDs and `reason_basis` even 45+ days later
    # when `st["packs"]` has been pruned!
    st_months = em._load()
    old_day = w.now() // DAY
    future_day = old_day + KEEP_DAYS + 15
    old_pack_version = st_months["version"]
    assert str(old_pack_version) in st_months["packs"]
    _prune(st_months, future_day)
    assert str(old_pack_version) not in st_months["packs"]
    assert card_450_id in st_months["archive_cards"]  # NOT pruned!

    st_months["items"].append(
        {
            "day": future_day,
            "item": {
                "checkpoints": [fmt_time((future_day + 2) * DAY)],
                "expires": fmt_time((future_day + 7) * DAY),
                "id": "prop-months-later",
                "kind": "proposal",
                "pack_version": old_pack_version,
                "protocol": f"anagram.fit.{TYPE}.v1",
                "reasons": [card_450_id],
                "type": TYPE,
            },
        }
    )
    rendered = em.cards(st_months)
    assert len(rendered) == 1
    assert rendered[0]["reasons"] == [GRAPHENE_CARD]
    assert rendered[0]["reason_basis"] == {card_450_id: ["exp-2025-11", "note-cryo-450"]}

    # Also verify explicit `total_loss` reset.
    em.reset_archive_sync()
    assert em._load()["archive_sync"]["acked_seq"] == 0


# ---- 7. Performance Benchmark: 1,000 Subjects x 200 Cards = 200,000 Cards ---


def test_vector_index_200k_cards_stage1_query_under_50ms() -> None:
    """1,000 synthetic subjects x 200 cards (200,000 cards, dim=384) in `VectorIndex`
    -> Stage-1 query completes in < 50 ms on CPU and retrieves the planted match."""
    rng = np.random.default_rng(42)
    n_subjects = 1_000
    cards_per_subject = 200
    dim = 384

    idx = VectorIndex()
    # Plant a known target vector at subject #777, card #150.
    query_vec = rng.integers(-127, 128, size=(dim,), dtype=np.int8)
    query_vec[0] = 127  # guarantee non-zero norm
    target_subject = f"{777:064x}"
    target_card_id = ""

    for s_i in range(n_subjects):
        subj = f"{s_i:064x}"
        cards: dict[str, JsonObject] = {}
        for c_i in range(cards_per_subject):
            cid = f"a{s_i:08x}{c_i:08x}"
            cards[cid] = {
                "class": "method",
                "concepts": [],
                "id": cid,
                "kind": "solved_problem",
                "scope": "both",
                "text": "x",
                "types": [TYPE],
                "year": 2025,
            }
        vecs = rng.integers(-127, 128, size=(cards_per_subject, dim), dtype=np.int8)
        if s_i == 777:
            ordered_ids = sorted(cards)
            target_card_id = ordered_ids[150]
            vecs[150] = query_vec
        idx.upsert_subject(subj, cards, vecs)

    assert idx.subject_count() == n_subjects
    assert idx.card_count() == n_subjects * cards_per_subject == 200_000
    assert idx.dim == dim

    # Compact once (amortized across the sweep) and warm up BLAS.
    idx.compact()
    _ = idx.query(query_vec, top_k=50, kind=TYPE)

    allowed = idx.indexed_subjects() - {f"{0:064x}"}
    same_node = {f"{s_i:064x}" for s_i in range(0, 100)}

    best_ms = float("inf")
    hits: list[tuple[float, str, str]] = []
    for _ in range(3):
        t0 = time.perf_counter()
        hits = idx.query(
            query_vec,
            top_k=50,
            min_score=0.3,
            kind=TYPE,
            allowed_subjects=allowed,
            same_node_subjects=same_node,
        )
        best_ms = min(best_ms, (time.perf_counter() - t0) * 1000.0)

    assert hits, "expected Stage-1 hits"
    assert hits[0][1] == target_subject
    assert hits[0][2] == target_card_id
    assert hits[0][0] > 0.999
    # Dedicated CPU target is < 50 ms (~2-5 ms locally); allow 250 ms under shared CI
    # or coverage contention while still catching any pure-Python O(N) regression (>3,000 ms).
    budget_ms = 250.0 if (os.environ.get("CI") or sys.gettrace() is not None) else 50.0
    assert best_ms < budget_ms, f"Stage-1 200k-card query took {best_ms:.2f} ms (>= {budget_ms} ms)"


def test_archive_sync_unit_edge_cases() -> None:
    """Unit coverage for ArchiveSyncManager chunking, incremental deletes/updates,
    reseal re-keying, and non-resyncing rejections."""
    mgr = ArchiveSyncManager(max_delta_bytes=1_024)
    c1 = _archive_card(1, text="First evergreen solved problem card")
    c2 = _archive_card(2, text="Second evergreen solved problem card")
    c3 = _archive_card(3, text="Third evergreen solved problem card")
    local = {c["id"]: c for c in (c1, c2, c3)}

    d1, proj1 = mgr.plan_delta(local)
    assert d1 is not None and d1["base_seq"] == 0 and d1["seq"] == 1
    assert len(canonical_json(d1)) <= 1_024
    assert proj1 == {c["id"]: c for c in d1["upserts"]}

    mgr.record_upload("dig-1", 10, d1)
    mgr.on_reseal("dig-1", "dig-1-resealed")
    assert mgr.on_receipt("dig-1-resealed", "accepted", None) is False
    assert mgr.state.acked_seq == 1

    # Delete one card and update another -> incremental delta base_seq=1, seq=2.
    c1_mod = {**c1, "text": "Updated evergreen solved problem card"}
    local2 = {c1_mod["id"]: c1_mod, c3["id"]: c3}
    d2, proj2 = mgr.plan_delta(local2)
    assert d2 is not None and d2["base_seq"] == 1 and d2["seq"] == 2
    assert c2["id"] in d2["deletes"]
    assert proj2[c1_mod["id"]]["text"] == c1_mod["text"]
    mgr.record_upload("dig-2", 20, d2)
    assert mgr.on_receipt("dig-2", "accepted", None) is False
    assert mgr.state.acked_seq == 2

    # When already in sync, plan_delta returns None.
    assert mgr.plan_delta(local2)[0] is None

    # A rate_limited rejection does NOT reset acked_seq.
    c4 = _archive_card(4, text="Fourth card")
    local3 = {**local2, c4["id"]: c4}
    d3, _ = mgr.plan_delta(local3)
    assert d3 is not None
    mgr.record_upload("dig-3", 30, d3)
    assert mgr.on_receipt("dig-3", "rejected", "rate_limited") is False
    assert mgr.state.acked_seq == 2

    # An old_version rejection with strictly newer pack_version DOES reset acked_seq to 0.
    mgr.record_upload("dig-4", 40, d3)
    assert mgr.on_receipt("dig-4", "rejected", "old_version") is True
    assert mgr.state.acked_seq == 0
    assert mgr.state.acked_cards == {}
