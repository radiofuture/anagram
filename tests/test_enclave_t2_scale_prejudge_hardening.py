"""Tests for Plan T2: snapshot/archive scaling, crash-safe & erasure-safe
background pre-judging, daily traffic jitter, node 429 relay rate limits,
and Google Confidential Space GPU attestation checks."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import gcpkit
import httpx
import numpy as np
import pytest
from enclavekit import HOUR, TYPE, World, line
from fastapi import FastAPI
from fastapi.testclient import TestClient

from anagram.core.canonical import JsonObject, canonical_json, loads_canonical
from anagram.core.crypto import aead
from anagram.core.crypto.signing import SigningKey
from anagram.network.formats import enclave as m
from anagram.network.formats import pack_v2
from anagram.network.formats.strict import DAY, Refused, fmt_time
from anagram.network.matching.app.enclave_matching import (
    JITTER_KEY,
    JITTER_MAX_MINUTES,
    daily_jitter_minute,
)
from anagram.network.matching.enclave.archive import (
    ARCHIVE_BUCKETS,
    ArchiveStore,
    choose_bucket,
)
from anagram.network.matching.enclave.funnel import (
    SCORE_SCALE,
    JointJudge,
    Side,
)
from anagram.network.matching.enclave.journal import Journal
from anagram.network.matching.enclave.ledger import (
    DECLINE_LIFE,
    NOT_NOW_GAP,
    Ledger,
    Subject,
    cut,
    pair_key,
)
from anagram.network.matching.enclave.real_engines import LlmJointJudge, real_engines
from anagram.network.matching.enclave.state import SNAPSHOT_SIZES, Host, Role
from anagram.network.matching.hosting.enclave import (
    PREJUDGE_INTERVAL,
    EnclaveHost,
    EphemeralSeal,
)
from anagram.network.matching.hosting.gcs import MAX_BLOB_BYTES, MAX_SNAPSHOT_BYTES
from anagram.network.matching.hosting.tools.network import init_network
from anagram.network.matching.hosting.tools.operator import (
    DEFAULT_GCP_CONTAINER_ARGS,
    Operator,
)
from anagram.network.matching.node.enclave_relay import (
    EnclaveRelay,
    RelayRateLimiter,
    enclave_router,
)
from anagram.network.matching.trust import snapshot as snap
from anagram.network.matching.trust.attestation import verify_attestation
from anagram.network.matching.trust.devtrust import SimulatedLog, WitnessKeys, line_entry
from anagram.network.matching.trust.policy import POLICY_CODES, check_policy
from anagram.network.matching.trust.profiles.gcp import (
    PROFILE as GCP_PROFILE,
)
from anagram.network.matching.trust.profiles.gcp import (
    GcpConfidentialSpacePlatform,
    gcp_claims,
)
from anagram.network.matching.trust.release import NOTICE, accept_release

NOW = 1_795_608_000
T = "research_fit"


class _WorldLogAdapter:
    """Adapts `SimulatedLog` to `HttpLog` shape expected by `EnclaveHost`."""

    def __init__(self, sim_log: Any) -> None:
        self._sim = sim_log
        self.origin = sim_log.origin

    def view(self) -> Any:
        return self._sim.view()

    def checkpoint(self) -> str:
        cp: str = self._sim.checkpoint()
        return cp

    def append(self, entry: JsonObject) -> int:
        idx: int = self._sim.append(entry)
        return idx

    def append_instance_key(self, entry: JsonObject, document: JsonObject) -> int:
        idx: int = self._sim.append_instance_key(entry, document)
        return idx

    def root_at(self, size: int) -> bytes:
        root: bytes = self._sim.root_at(size)
        return root


# ---- 1. Snapshot & archive scaling cliffs ------------------------------------


def test_ledger_expire_prunes_dead_decided_and_expired_history_preserving_live() -> None:
    """`Ledger.expire()` drops `decided` for dead/erased subjects (never live
    expired-credential packs) and drops expired `not_now`/`no` history while
    preserving `"met"` for live pairs."""
    led = Ledger()
    a, b, c, dead = "a" * 64, "b" * 64, "c" * 64, "d" * 64
    live_pack = {"expires": fmt_time(NOW + 10 * DAY), "reply_key": "11" * 32, "version": 1}
    # A has live pack & valid credential; B has live pack & TEMPORARILY expired credential!
    led.subjects[a] = Subject(version=1, pack=live_pack, facts={"expires": NOW + DAY})
    led.subjects[b] = Subject(version=1, pack=live_pack, facts={"expires": NOW - 60})
    # C has slot record only (pack is None); `dead` is absent from subjects.
    led.subjects[c] = Subject(version=1, pack=None, facts=None)

    led.decided[pair_key(a, b)] = ["da", "db"]
    led.decided[pair_key(a, c)] = ["da", "dc"]
    led.decided[pair_key(a, dead)] = ["da", "dd"]

    led.history[pair_key(a, b, T)] = {"outcome": "met", "time": NOW - 500 * DAY}
    led.history[pair_key(a, b, "method_help")] = {
        "outcome": "not_now",
        "time": NOW - NOT_NOW_GAP - 1,
    }
    led.history[pair_key(a, b, "replication")] = {
        "outcome": "not_now",
        "time": NOW - NOT_NOW_GAP + 60,
    }
    led.history[pair_key(a, b, "instrument_access")] = {
        "outcome": "no",
        "time": NOW - DECLINE_LIFE - 1,
    }
    led.history[pair_key(a, b, "data_material_share")] = {
        "outcome": "no",
        "time": NOW - DECLINE_LIFE + 60,
    }
    led.history[pair_key(a, c, T)] = {"outcome": "met", "time": NOW}
    led.history[pair_key(a, dead, T)] = {"outcome": "met", "time": NOW}

    led.expire(NOW)

    # Live pair (including B with temporarily expired credential) is preserved!
    assert pair_key(a, b) in led.decided
    # Dead/pack-None subjects are pruned from decided.
    assert pair_key(a, c) not in led.decided
    assert pair_key(a, dead) not in led.decided

    # "met" is preserved for live pairs, pruned for dead pairs.
    assert pair_key(a, b, T) in led.history
    assert pair_key(a, c, T) not in led.history
    assert pair_key(a, dead, T) not in led.history
    # Expired not_now & no are pruned; active ones stay.
    assert pair_key(a, b, "method_help") not in led.history
    assert pair_key(a, b, "replication") in led.history
    assert pair_key(a, b, "instrument_access") not in led.history
    assert pair_key(a, b, "data_material_share") in led.history


def test_journal_cosign_uses_cached_archive_refs_with_zero_unseals() -> None:
    """`Journal.cosign()` uses cached `archive_refs` with 0 `unseal` calls,
    prunes stale cache entries, and falls back cleanly on cold restart."""
    blobs: dict[str, bytes] = {}
    store = ArchiveStore(blobs)
    aid = "ab" * 16
    subkey = aead.new_key().hex()
    card1: JsonObject = {
        "class": "method",
        "concepts": [],
        "id": pack_v2.make_card_id("card1"),
        "kind": "method",
        "scope": "both",
        "text": "Cryo-EM particle classification",
        "types": [T],
        "year": 2024,
    }
    cards1 = {card1["id"]: card1}
    root1 = pack_v2.compute_archive_root(cards1)
    store.save(aid, 1, root1, subkey, cards1)

    unseal_calls = 0

    def counting_unseal(_counter: int, data: bytes) -> bytes:
        nonlocal unseal_calls
        unseal_calls += 1
        return data

    led = Ledger()
    led.subjects["a" * 64] = Subject(
        version=1,
        archive_id=aid,
        archive_seq=1,
        archive_root=root1,
        archive_subkey=subkey,
    )
    j = Journal(ledger=led, blobs=blobs, unseal=counting_unseal)
    ep0, _ = j.epoch()
    assert j.archive_refs[ep0] == {aid: 1}

    # Update to seq=2 and write ep1 before cosigning ep0.
    store.save(aid, 2, root1, subkey, cards1)
    led.subjects["a" * 64].archive_seq = 2
    ep1, _ = j.epoch()
    assert j.archive_refs[ep1] == {aid: 2}

    # Cosign ep0 then ep1 -> ZERO unseal calls, old seq=1 blob GC'd, old cache pruned!
    j.cosign(ep0)
    assert unseal_calls == 0
    assert f"{aid}.{1:012d}" in blobs
    assert f"{aid}.{2:012d}" in blobs

    j.cosign(ep1)
    assert unseal_calls == 0
    assert ep0 not in j.archive_refs
    assert ep1 in j.archive_refs
    assert f"{aid}.{1:012d}" not in blobs
    assert f"{aid}.{2:012d}" in blobs

    # Cold restart with empty cache falls back to unseal only once for restored epoch.
    j_cold = Journal(
        counter=j.counter,
        cosigned=j.cosigned,
        snapshots=dict(j.snapshots),
        blobs=blobs,
        unseal=counting_unseal,
    )
    j_cold.restart()
    assert unseal_calls == 1
    assert j_cold.archive_refs[ep1] == {aid: 2}

    # Regression (Review Medium #4): restart(keep_pending=True) MUST clear stale
    # cached archive_refs for pending epochs (c > cosigned) so shared-storage
    # pending snapshots are freshly unsealed and verified.
    led.subjects["a" * 64].archive_seq = 3
    store.save(aid, 3, root1, subkey, cards1)
    ep2, _ = j.epoch()
    assert ep2 > j.cosigned
    # Poison cached ref for pending ep2 before restart(keep_pending=True).
    j.archive_refs[ep2] = {"deadbeef" * 4: 999}
    before_unseals = unseal_calls
    j.restart(keep_pending=True)
    # Restored ep1 + freshly unsealed pending ep2 -> stale cache cleared and replaced!
    assert unseal_calls == before_unseals + 2
    assert j.archive_refs[ep2] == {aid: 3}
    assert f"{aid}.{3:012d}" in blobs


def test_archive_buckets_fit_5000_card_1024_dim_group_archive() -> None:
    """5,000-card 1024-dim quantized archive fits cleanly inside `16 MiB`
    `ARCHIVE_BUCKETS` and `gcs.MAX_BLOB_BYTES`."""
    assert (1 << 23) in ARCHIVE_BUCKETS
    assert (1 << 24) in ARCHIVE_BUCKETS
    assert MAX_BLOB_BYTES >= (1 << 24)

    n_cards = 5_000
    dim = 1024
    cards: dict[str, JsonObject] = {}
    for i in range(n_cards):
        cid = f"a{i:016x}"
        cards[cid] = {
            "class": "method",
            "concepts": [],
            "id": cid,
            "kind": "tacit_skill",
            "scope": "both",
            "text": f"Method card {i:04d} for single-particle cryo-EM reconstruction",
            "types": [T],
            "year": 2024,
        }
    vecs = np.zeros((n_cards, dim), dtype=np.int8)
    vecs[:, 0] = 127
    root = pack_v2.compute_archive_root(cards)
    aid = "cd" * 16
    subkey = aead.new_key().hex()
    embed_digest = "sha256:" + "e" * 64

    blobs: dict[str, bytes] = {}
    store = ArchiveStore(blobs, embed_digest=embed_digest)
    key = store.save(aid, 1, root, subkey, cards, vectors=vecs, embed_digest=embed_digest)
    raw_blob = blobs[key]
    bucket_len = len(raw_blob) - aead.NONCE_LEN - 16
    assert bucket_len in (1 << 23, 1 << 24)
    assert len(raw_blob) <= MAX_BLOB_BYTES

    subj = Subject(
        archive_id=aid,
        archive_seq=1,
        archive_root=root,
        archive_subkey=subkey,
        archive_embed_digest=embed_digest,
    )
    loaded_cards, loaded_vecs = store.load_with_vectors(subj)
    assert len(loaded_cards) == n_cards
    assert loaded_vecs.shape == (n_cards, dim)
    assert choose_bucket((1 << 24) - 4) == (1 << 24)


def test_snapshot_sizes_seal_above_64_mib_cleanly() -> None:
    """Snapshots above 64 MiB select the 256 MiB / 512 MiB buckets and seal
    cleanly without hitting `too_large`."""
    assert SNAPSHOT_SIZES == (1 << 20, 1 << 22, 1 << 24, 1 << 26, 1 << 28, 1 << 29)
    assert MAX_SNAPSHOT_BYTES >= (1 << 29)
    # Test sealing a body just above 64 MiB (64 MiB + 16 B) into the 256 MiB bucket.
    key = aead.new_key()
    body = b"x" * ((1 << 26) + 16)
    size = next(s for s in SNAPSHOT_SIZES if s >= len(body) + 4)
    assert size == 1 << 28
    sealed = snap.seal(key, "11" * 16, 0, size, body)
    assert len(sealed) <= MAX_SNAPSHOT_BYTES
    head, opened = snap.open_snapshot(key, sealed)
    assert head["size"] == 1 << 28
    assert len(opened) == len(body)


# ---- 2. Crash-safe, erasure-safe background pre-judging ----------------------


class _CountingMutualJudge(JointJudge):
    def __init__(self, *, mutual: bool = True) -> None:
        self.name = "counting-judge"
        self.digest = "sha256:" + "9" * 64
        self.calls = 0
        self.mutual = mutual

    def decide(self, first: Side, second: Side, kinds: list[str]) -> JsonObject:
        self.calls += 1
        fit = "fit" if self.mutual else "pass"
        return {"fit_a": fit, "fit_b": fit, "type": kinds[0]}


def test_prejudge_before_cut_crash_restart_and_zero_extra_llm_calls_at_cut() -> None:
    """Pre-judge commits `decided` + `prejudged` before 23:00 UTC with 0 early
    proposals/batches and `s.changed` preserved; simulated crash + `Journal.restart()`
    still emits the exact match at 23:00 UTC with 0 extra LLM calls!"""
    w = World()
    writer = w.writer()
    judge = _CountingMutualJudge(mutual=True)
    writer.matching.match.engines.judge = judge

    alice = w.person(
        "alice",
        "A",
        {"offers": [line("o01", "Cryo-EM")], "wants": [line("w01", "Mass spec")]},
    )
    bob = w.person(
        "bob",
        "B",
        {"offers": [line("o01", "Mass spec")], "wants": [line("w01", "Cryo-EM")]},
    )
    observer = w.person(
        "observer",
        "B",
        {"offers": [line("o01", "Zebra linguistics")], "wants": [line("w01", "Paleography")]},
    )
    w.upload(alice)
    w.upload(bob)
    w.upload(observer)
    # Move to 14:00 UTC (well before 23:00 UTC cut).
    day = w.t // DAY + 1
    w.t = (day - 1) * DAY + 14 * HOUR
    w.publish()

    writer.host.log = _WorldLogAdapter(w.log)  # type: ignore[assignment]
    host = EnclaveHost(writer, EphemeralSeal())
    try:
        host.tick()
        assert host.wait_for_prejudge(timeout=5.0)
        calls_after_prejudge = judge.calls
        assert calls_after_prejudge >= 2  # at least Alice-Bob mutual pair judged

        # Strict pre-cut privacy invariants: ZERO proposals, ZERO batches, changed STILL True!
        assert writer.ledger.pairs == {}
        assert writer.ledger.proposals == {}
        assert writer.ledger.batches == {}
        assert writer.ledger.subjects[alice.subject].changed is True
        assert writer.ledger.subjects[bob.subject].changed is True
        assert pair_key(alice.subject, bob.subject) in writer.ledger.decided
        pk = pair_key(alice.subject, bob.subject, TYPE)
        assert pk in writer.ledger.prejudged
        assert type(writer.ledger.prejudged[pk]["score"]) is int
        # Verify canonical JSON serialization (zero floats!).
        raw_snap = canonical_json(writer.ledger.to_json())
        assert Ledger.from_json(loads_canonical(raw_snap)).prejudged == writer.ledger.prejudged

        # Write & cosign an epoch so pre-judged results are durable on disk.
        w.t += 660
        w.publish()
        host.tick()
        assert host.wait_for_prejudge(timeout=5.0)
        assert judge.calls == calls_after_prejudge  # idle: already pre-judged!
        w.publish()
        host.tick()  # cosigns the epoch

        # Simulate crash + Journal.restart() before 23:00 UTC!
        assert writer.journal is not None
        writer.restart()
        assert pk in writer.ledger.prejudged
        assert pair_key(alice.subject, bob.subject) in writer.ledger.decided
        assert writer.ledger.subjects[alice.subject].changed is True

        # Advance to 23:00 UTC cut -> emits the exact match with ZERO extra LLM calls!
        w.t = cut(day)
        w.publish()
        host.tick()
        assert host.wait_for_sweep(timeout=5.0)
        assert judge.calls == calls_after_prejudge  # ZERO extra LLM calls!
        paired_sets = [{p.a, p.b} for p in writer.ledger.pairs.values()]
        assert {alice.subject, bob.subject} in paired_sets
        assert writer.ledger.prejudged == {}
        assert writer.ledger.subjects[alice.subject].changed is False
        assert writer.ledger.subjects[bob.subject].changed is False
        assert str(day) in writer.ledger.batches
    finally:
        host.close()


def test_prejudge_invalidated_on_withdrawal_edit_node_move_and_dormant_peer_caught() -> None:
    """Mid-day withdrawal purges `prejudged` with zero traces; mid-day edit and
    node move invalidate `prejudged`; dormant peer renewing credential mid-day
    is still caught at 23:00 UTC because `s.changed` was preserved."""
    w = World()
    writer = w.writer()
    judge = _CountingMutualJudge(mutual=True)
    writer.matching.match.engines.judge = judge

    alice = w.person(
        "alice",
        "A",
        {"offers": [line("o01", "Cryo-EM")], "wants": [line("w01", "Mass spec")]},
    )
    bob = w.person(
        "bob",
        "B",
        {"offers": [line("o01", "Mass spec")], "wants": [line("w01", "Cryo-EM")]},
    )
    carol = w.person(
        "carol",
        "A",
        {"offers": [line("o01", "Mass spec")], "wants": [line("w01", "Cryo-EM")]},
    )
    dave = w.person(
        "dave",
        "B",
        {"offers": [line("o01", "Mass spec")], "wants": [line("w01", "Cryo-EM")]},
    )
    for p in (alice, bob, carol, dave):
        w.upload(p)

    # Make Dave temporarily dormant (expired credential) during pre-judge!
    day = w.t // DAY + 1
    mid_day = (day - 1) * DAY + 14 * HOUR
    w.t = mid_day
    assert writer.ledger.subjects[dave.subject].facts is not None
    writer.ledger.subjects[dave.subject].facts["expires"] = mid_day - 60  # type: ignore[index]
    writer.ledger.subjects[dave.subject].changed = False
    w.publish()

    writer.host.log = _WorldLogAdapter(w.log)  # type: ignore[assignment]
    host = EnclaveHost(writer, EphemeralSeal())
    try:
        host.tick()
        assert host.wait_for_prejudge(timeout=5.0)
        assert pair_key(alice.subject, bob.subject, TYPE) in writer.ledger.prejudged
        assert pair_key(alice.subject, carol.subject, TYPE) in writer.ledger.prejudged
        assert pair_key(alice.subject, dave.subject, TYPE) not in writer.ledger.prejudged

        # 1. Mid-day withdrawal of Carol -> zero traces in prejudged/decided/history/waiting,
        # AND immediate pruning from EnclaveHost._prejudged_state in RAM on tick!
        assert carol.subject in host._prejudged_state
        writer.ledger.withdraw(carol.subject, 99, carol.node.id, "22" * 32, mid_day + 60)
        for tbl in (
            writer.ledger.prejudged,
            writer.ledger.decided,
            writer.ledger.history,
            writer.ledger.waiting,
        ):
            assert carol.subject not in json.dumps(tbl)
        assert writer.ledger.subjects[carol.subject].pack is None
        host.tick()
        assert host.wait_for_prejudge(timeout=5.0)
        assert carol.subject not in host._prejudged_state

        # 2. Mid-day node move / pid change on Bob -> invalidates Bob's prejudged entry!
        assert writer.ledger.subjects[bob.subject].facts is not None
        writer.ledger.subjects[bob.subject].facts["pid"] = "pid:" + "f" * 32  # type: ignore[index]

        # 3. Dormant Dave renews credential mid-day (unchanged pack -> Dave.changed stays False!).
        writer.ledger.subjects[dave.subject].facts["expires"] = cut(day) + HOUR  # type: ignore[index]

        # At 23:00 UTC cut:
        # - Carol was withdrawn -> NEVER proposed!
        # - Bob's pid changed -> stale prejudged dropped, not proposed from stale prejudged!
        # - Dave renewed credential -> caught because Alice.changed stayed True!
        w.t = cut(day)
        w.publish()
        host.tick()
        assert host.wait_for_sweep(timeout=5.0)
        paired_sets = [{p.a, p.b} for p in writer.ledger.pairs.values()]
        assert {alice.subject, dave.subject} in paired_sets
        assert {alice.subject, bob.subject} not in paired_sets
        assert all(carol.subject not in pair for pair in paired_sets)
    finally:
        host.close()


def test_prejudge_keep_pack_edit_and_legacy_ledger_from_json() -> None:
    """Material pack edit purges `ledger.prejudged` immediately, and
    `Ledger.from_json()` loads legacy snapshots without a `prejudged` key."""
    led = Ledger()
    a, b = "a" * 64, "b" * 64
    pack1 = {"expires": fmt_time(NOW + 10 * DAY), "reply_key": "11" * 32, "version": 1}
    facts1 = {"node": "n1", "pid": "pid:" + "1" * 32, "expires": NOW + DAY}
    led.keep_pack(a, pack1, facts1, True, "n1", NOW)
    led.keep_pack(b, pack1, facts1, True, "n2", NOW)
    led.prejudged[pair_key(a, b, T)] = {
        "a": a,
        "b": b,
        "digests": ["d1", "d2"],
        "kind": T,
        "nodes": {a: "n1", b: "n2"},
        "pids": {a: facts1["pid"], b: facts1["pid"]},
        "reasons": {a: ["o01"], b: ["w01"]},
        "score": round(0.9 * SCORE_SCALE),
    }

    # Unchanged re-upload on same node/pid keeps prejudged.
    pack2 = {**pack1, "version": 2}
    led.keep_pack(a, pack2, facts1, False, "n1", NOW + DAY)
    assert pair_key(a, b, T) in led.prejudged

    # Material edit purges prejudged immediately!
    pack3 = {**pack1, "version": 3}
    led.keep_pack(a, pack3, facts1, True, "n1", NOW + 2 * DAY)
    assert led.prejudged == {}

    # Regression (Review Medium #2): mid-day node move / pid change (even with
    # unchanged lines, changed=False) MUST purge BOTH prejudged AND decided
    # and set s.changed = True so the moved peer is re-judged at 23:00 UTC!
    led.decided[pair_key(a, b)] = ["d1", "d2"]
    led.prejudged[pair_key(a, b, T)] = {
        "a": a,
        "b": b,
        "digests": ["d1", "d2"],
        "kind": T,
        "nodes": {a: "n1", b: "n2"},
        "pids": {a: facts1["pid"], b: facts1["pid"]},
        "reasons": {a: ["o01"], b: ["w01"]},
        "score": round(0.9 * SCORE_SCALE),
    }
    led.subjects[a].changed = False
    facts_moved = {**facts1, "node": "n3"}
    led.keep_pack(a, {**pack1, "version": 4}, facts_moved, False, "n3", NOW + 3 * DAY)
    assert pair_key(a, b, T) not in led.prejudged
    assert pair_key(a, b) not in led.decided
    assert led.subjects[a].changed is True

    # Same for pid change without changing node or pack lines.
    led.decided[pair_key(a, b)] = ["d1", "d2"]
    led.prejudged[pair_key(a, b, T)] = {
        "a": a,
        "b": b,
        "digests": ["d1", "d2"],
        "kind": T,
        "nodes": {a: "n3", b: "n2"},
        "pids": {a: facts1["pid"], b: facts1["pid"]},
        "reasons": {a: ["o01"], b: ["w01"]},
        "score": round(0.9 * SCORE_SCALE),
    }
    led.subjects[a].changed = False
    facts_reid = {**facts_moved, "pid": "pid:" + "2" * 32}
    led.keep_pack(a, {**pack1, "version": 5}, facts_reid, False, "n3", NOW + 4 * DAY)
    assert pair_key(a, b, T) not in led.prejudged
    assert pair_key(a, b) not in led.decided
    assert led.subjects[a].changed is True

    # Legacy snapshot without "prejudged" key loads cleanly.
    legacy = led.to_json()
    del legacy["prejudged"]
    restored = Ledger.from_json(legacy)
    assert restored.prejudged == {}


def test_midday_node_move_after_prejudge_rejudges_and_matches_at_cut() -> None:
    """End-to-end regression (Review Medium #2): a mid-day node move via
    `keep_pack` after pre-judging clears both `prejudged` and `decided` and
    sets `changed = True`, so the valid match is re-judged and emitted at 23:00 UTC."""
    w = World()
    writer = w.writer()
    judge = _CountingMutualJudge(mutual=True)
    writer.matching.match.engines.judge = judge

    alice = w.person(
        "alice",
        "A",
        {"offers": [line("o01", "Cryo-EM")], "wants": [line("w01", "Mass spec")]},
    )
    bob = w.person(
        "bob",
        "B",
        {"offers": [line("o01", "Mass spec")], "wants": [line("w01", "Cryo-EM")]},
    )
    observer = w.person(
        "observer",
        "B",
        {"offers": [line("o01", "Zebra linguistics")], "wants": [line("w01", "Paleography")]},
    )
    for p in (alice, bob, observer):
        w.upload(p)

    day = w.t // DAY + 1
    mid_day = (day - 1) * DAY + 14 * HOUR
    w.t = mid_day
    w.publish()
    writer.host.log = _WorldLogAdapter(w.log)  # type: ignore[assignment]
    host = EnclaveHost(writer, EphemeralSeal())
    try:
        host.tick()
        assert host.wait_for_prejudge(timeout=5.0)
        assert pair_key(alice.subject, bob.subject, TYPE) in writer.ledger.prejudged
        assert pair_key(alice.subject, bob.subject) in writer.ledger.decided
        calls_before_move = judge.calls

        # Bob moves from node B to node A mid-day with unchanged pack lines (changed=False).
        bob_rec = writer.ledger.subjects[bob.subject]
        assert bob_rec.pack is not None and bob_rec.facts is not None
        moved_facts = {**bob_rec.facts, "node": alice.node.id}
        # Bypass daily rate limit only for simulating a same-day credential/node update in ledger.
        writer.ledger.keep_pack(
            bob.subject,
            {**bob_rec.pack, "version": bob_rec.version + 1},
            moved_facts,
            False,
            alice.node.id,
            mid_day + 60,
        )
        assert pair_key(alice.subject, bob.subject, TYPE) not in writer.ledger.prejudged
        assert pair_key(alice.subject, bob.subject) not in writer.ledger.decided
        assert writer.ledger.subjects[bob.subject].changed is True

        # At 23:00 UTC cut, (Alice, Bob) is re-judged and matched instead of silently dropped!
        w.t = cut(day)
        w.publish()
        host.tick()
        assert host.wait_for_sweep(timeout=5.0)
        assert judge.calls > calls_before_move
        paired_sets = [{p.a, p.b} for p in writer.ledger.pairs.values()]
        assert {alice.subject, bob.subject} in paired_sets
    finally:
        host.close()


def test_in_flight_prejudge_cancelled_at_cut_and_on_close() -> None:
    """In-flight background pre-judge is cancelled immediately when `now >= cut(day)`
    or when `EnclaveHost.close()` is called."""
    entered = threading.Event()
    release = threading.Event()

    class BlockingJudge(LlmJointJudge):
        def decide_checked(
            self, first: Side, second: Side, kinds: list[str]
        ) -> tuple[JsonObject, str]:
            entered.set()
            release.wait(timeout=3.0)
            return {"fit_a": "fit", "fit_b": "fit", "type": kinds[0]}, "ok"

    w = World()
    writer = w.writer()
    base = writer.matching.match.engines.judge
    writer.matching.match.engines.judge = BlockingJudge(
        model="block",
        complete_fn=lambda _s, _u: '{"fit_a":"fit","fit_b":"fit","type":"research_fit"}',
        name=base.name,
        digest=base.digest,
    )
    alice = w.person(
        "alice",
        "A",
        {"offers": [line("o01", "Cryo-EM")], "wants": [line("w01", "Mass spec")]},
    )
    bob = w.person(
        "bob",
        "B",
        {"offers": [line("o01", "Mass spec")], "wants": [line("w01", "Cryo-EM")]},
    )
    observer = w.person(
        "observer",
        "B",
        {"offers": [line("o01", "Mass spec")], "wants": [line("w01", "Cryo-EM")]},
    )
    w.upload(alice)
    w.upload(bob)
    w.upload(observer)
    day = w.t // DAY + 1
    w.t = (day - 1) * DAY + 14 * HOUR
    w.publish()

    writer.host.log = _WorldLogAdapter(w.log)  # type: ignore[assignment]
    host = EnclaveHost(writer, EphemeralSeal())
    host.tick()
    assert entered.wait(timeout=3.0)
    assert PREJUDGE_INTERVAL == 300

    # Advance to cut(day) while pre-judge is in flight -> cancels pre-judge immediately!
    w.t = cut(day)
    w.publish()
    host.tick()
    assert host._prejudge_cancel.is_set()
    release.set()
    assert host.wait_for_prejudge(timeout=5.0)
    assert writer.ledger.prejudged == {}
    assert writer.ledger.pairs == {}

    # Next tick at cut(day) launches the daily sweep cleanly.
    host.tick()
    assert host.wait_for_sweep(timeout=5.0)
    assert len(writer.ledger.pairs) >= 1
    host.close()


def test_in_flight_prejudge_cancelled_on_midnight_rollover() -> None:
    """Regression (Review Low #5): midnight rollover cancels a stale previous-day
    pre-judge (`plan.day == D`) even when `signed_now` has rolled into day D
    (`signed_now >= cut(D)` while `signed_now < cut(D + 1)`)."""
    entered = threading.Event()
    release = threading.Event()

    class BlockingJudge(LlmJointJudge):
        def decide_checked(
            self, first: Side, second: Side, kinds: list[str]
        ) -> tuple[JsonObject, str]:
            entered.set()
            release.wait(timeout=3.0)
            return {"fit_a": "fit", "fit_b": "fit", "type": kinds[0]}, "ok"

    w = World()
    writer = w.writer()
    base = writer.matching.match.engines.judge
    writer.matching.match.engines.judge = BlockingJudge(
        model="block",
        complete_fn=lambda _s, _u: '{"fit_a":"fit","fit_b":"fit","type":"research_fit"}',
        name=base.name,
        digest=base.digest,
    )
    alice = w.person(
        "alice",
        "A",
        {"offers": [line("o01", "Cryo-EM")], "wants": [line("w01", "Mass spec")]},
    )
    bob = w.person(
        "bob",
        "B",
        {"offers": [line("o01", "Mass spec")], "wants": [line("w01", "Cryo-EM")]},
    )
    observer = w.person(
        "observer",
        "B",
        {"offers": [line("o01", "Mass spec")], "wants": [line("w01", "Cryo-EM")]},
    )
    for p in (alice, bob, observer):
        w.upload(p)
    day = w.t // DAY + 1
    w.t = (day - 1) * DAY + 14 * HOUR
    w.publish()

    writer.host.log = _WorldLogAdapter(w.log)  # type: ignore[assignment]
    host = EnclaveHost(writer, EphemeralSeal())
    try:
        host.tick()
        assert entered.wait(timeout=3.0)
        assert host._prejudge_day == day

        # Jump past midnight into `day` 00:05 UTC: past cut(day) but before cut(day + 1).
        w.t = day * DAY + 300
        assert w.t >= cut(day) and w.t < cut(day + 1)
        w.publish()
        host.tick()
        assert host._prejudge_cancel.is_set()
        release.set()
        assert host.wait_for_prejudge(timeout=5.0)
        assert host._prejudge_day is None
    finally:
        release.set()
        host.close()


# ---- 3. Daily jitter, node 429 relay limits & GCP GPU attestation ------------


def test_daily_jitter_defers_before_offset_and_runs_after_offset(tmp_path: Path) -> None:
    """`run(use_jitter=True)` defers automated daily traffic until the
    deterministic per-device/day offset minute (`0..720`), while `use_jitter=False`
    runs immediately."""
    from enclavestack import Stack

    stack = Stack(tmp_path)
    try:
        alice_client = stack.net.join(tmp_path / "people" / "alice", "fake-alice", "Alice").client
        alice = alice_client.enclave
        alice.connect = stack.connect
        alice.set_settings("http://log.test", stack.pins.to_json())
        alice.set_draft(
            {
                "offers": [{"class": "method", "scope": "both", "text": "Cryo-EM"}],
                "wants": [{"class": "skill", "scope": "both", "text": "Mass spec"}],
            }
        )
        alice.approve(alice.consent()["statement_hash"])
        alice.turn_on()
        stack.tick()

        # Regression (Review High #1): jitter MUST be keyed by a device-private
        # 32-byte keystore secret (NOT public subject key) so the relay node
        # cannot predict upload times!
        secret = alice._jitter_secret()
        assert len(secret) == 32
        assert alice.device.keystore.get(JITTER_KEY) == secret
        pub = alice.person_key().public_bytes()
        assert secret != pub
        # Two different secrets (or public key vs secret) produce independent schedules.
        other_secret = b"\x42" * 32
        assert any(
            daily_jitter_minute(secret, d) != daily_jitter_minute(pub, d) for d in range(1, 20)
        )
        assert any(
            daily_jitter_minute(secret, d) != daily_jitter_minute(other_secret, d)
            for d in range(1, 20)
        )

        # Pick a future day whose deterministic offset is >= 5 min so we can test before & after.
        base_day = stack.now() // DAY + 1
        target_day = next(
            d for d in range(base_day, base_day + 30) if daily_jitter_minute(secret, d) >= 5
        )
        offset = daily_jitter_minute(secret, target_day)
        assert 0 <= offset <= JITTER_MAX_MINUTES
        assert daily_jitter_minute(secret, target_day) == offset  # deterministic

        # Before offset minute: use_jitter=True defers upload!
        stack.clock.t = target_day * DAY + (offset - 1) * 60
        stack.tick()
        st_before = alice.run(use_jitter=True)
        assert st_before["uploaded_day"] < target_day

        # At/after offset minute: use_jitter=True performs the upload!
        stack.clock.t = target_day * DAY + offset * 60
        stack.tick()
        st_after = alice.run(use_jitter=True)
        assert st_after["uploaded_day"] == target_day

        # Next day before offset minute: use_jitter=False runs immediately!
        next_day = next(
            d for d in range(target_day + 1, target_day + 30) if daily_jitter_minute(secret, d) >= 5
        )
        stack.clock.t = next_day * DAY + 60
        stack.tick()
        st_manual = alice.run(use_jitter=False)
        assert st_manual["uploaded_day"] == next_day
    finally:
        alice_client.close()


def test_enclave_ui_tick_enables_jitter_only_for_real_production_clients() -> None:
    """`EnclaveUI.tick()` passes `use_jitter=True` for real non-simulated clients
    with no test transport, and `use_jitter=False` for simulated/test UIs."""
    from contextlib import contextmanager

    from anagram.shell.ui.enclave import EnclaveUI

    seen_calls: list[bool] = []

    class _FakeEnclave:
        def __init__(self, pins: dict[str, Any]) -> None:
            self._pins = pins

        def settings(self) -> dict[str, Any]:
            return {"log_url": "https://log.example.org", "pins": self._pins}

        def status(self) -> dict[str, Any]:
            return {"enrolled": True}

        def summary(self) -> dict[str, Any]:
            return {"unread_reveals": 0}

        def sync_trust_policy(self, _deny: Any) -> None:
            return None

        def known_upload_due(self) -> bool:
            return False

        def basis_item_ids(self) -> set[str]:
            return set()

        def run(self, *, private_items: Any = None, use_jitter: bool = False) -> dict[str, Any]:
            _ = private_items
            seen_calls.append(use_jitter)
            return {}

        def ambient_active(self) -> bool:
            return False

    class _FakeUI:
        def __init__(self, pins: dict[str, Any], transport: object | None) -> None:
            self.transport = transport
            self.embedder = None
            self._enclave = _FakeEnclave(pins)

        def joined(self) -> bool:
            return True

        def publish(self, *_args: Any) -> None:
            return None

        @contextmanager
        def open_client(self, index: bool = False):
            _ = index
            fake_device = SimpleNamespace(
                subject="pid:" + "1" * 32,
                device_key=lambda: SigningKey.generate(),
            )
            fake_idx = SimpleNamespace(store=None)
            yield SimpleNamespace(enclave=self._enclave, device=fake_device), fake_idx

    import anagram.shell.ui.enclave as ui_mod

    orig_policy = ui_mod._trust_policy
    try:
        ui_mod._trust_policy = lambda _c, _idx: SimpleNamespace(  # type: ignore[assignment]
            subjects=lambda _k: {"orgs": [], "people": []}
        )
        # 1. Production (gcp-cs, transport=None) -> use_jitter=True
        EnclaveUI(_FakeUI({"profile": "gcp-cs"}, None)).tick()  # type: ignore[arg-type]
        # 2. Simulated (dev_root, transport=None) -> use_jitter=False
        EnclaveUI(_FakeUI({"profile": "simulated", "dev_root": "aa" * 32}, None)).tick()  # type: ignore[arg-type]
        # 3. Test transport attached (gcp-cs, transport=object()) -> use_jitter=False
        EnclaveUI(_FakeUI({"profile": "gcp-cs"}, object())).tick()  # type: ignore[arg-type]
    finally:
        ui_mod._trust_policy = orig_policy

    assert seen_calls == [True, False, False]


def test_enclave_router_returns_429_with_retry_after_and_isolates_members() -> None:
    """`enclave_router` enforces sliding-window rate limits per key, returns
    HTTP `429` with `Retry-After`, and resets after the window expires."""
    t_box = [100.0]

    class _DummyLink:
        def request(self, method: str, path: str, /, *, content: bytes, headers: dict[str, str]):
            _ = content, headers
            if method == "POST":
                return httpx.Response(202)
            if path == "/v1/attestation":
                return httpx.Response(200, json={"schema": "test"})
            return httpx.Response(404)

    relay = EnclaveRelay(
        node="node-1",
        key=SigningKey.generate(),
        audience="log.example/v1",
        link=_DummyLink(),
        clock=lambda: NOW,
        slot_secret=b"\x01" * 32,
        timer=lambda: t_box[0],
    )
    app = FastAPI()
    app.include_router(
        enclave_router(
            relay,
            key_fn=lambda req: req.headers.get("x-member", "anon"),
            limits={"write": (2, 60), "read": (3, 60)},
        )
    )
    client = TestClient(app)
    addr = "ab" * 32

    # 3 reads allowed for member-a, 4th returns 429 with Retry-After >= 1.
    for _ in range(3):
        r = client.get(f"/enclave/slots/{addr}", headers={"x-member": "member-a"})
        assert r.status_code == 200
    r429 = client.get(f"/enclave/slots/{addr}", headers={"x-member": "member-a"})
    assert r429.status_code == 429
    assert int(r429.headers["retry-after"]) >= 1

    # Member-b has an independent bucket and is NOT blocked by member-a!
    r_other = client.get(f"/enclave/slots/{addr}", headers={"x-member": "member-b"})
    assert r_other.status_code == 200

    # Write bucket enforces its own limit (2 writes/60s -> 3rd returns 429).
    body = b"\x00" * m.SIZES[m.CLASS_ANSWER]
    for _ in range(2):
        rw = client.post("/enclave/answers", content=body, headers={"x-member": "member-a"})
        assert rw.status_code == 202
    rw429 = client.post("/enclave/answers", content=body, headers={"x-member": "member-a"})
    assert rw429.status_code == 429
    assert int(rw429.headers["retry-after"]) >= 1

    # After the 60s sliding window passes, member-a is allowed again.
    t_box[0] += 61.0
    assert client.get(f"/enclave/slots/{addr}", headers={"x-member": "member-a"}).status_code == 200

    # Bounded bucket cap uses LRU eviction (hot key survives while LRU key is evicted).
    lim = RelayRateLimiter({"read": (5, 60)}, clock=lambda: t_box[0], max_buckets=3)
    assert lim.check("read", "hot") is None
    assert lim.check("read", "cold") is None
    assert lim.check("read", "warm") is None
    # Refresh "hot" so "cold" becomes LRU.
    assert lim.check("read", "hot") is None
    assert lim.check("read", "new-key") is None
    assert len(lim._buckets) == 3
    assert ("read", "hot") in lim._buckets
    assert ("read", "cold") not in lim._buckets


def test_gcp_gpu_policy_checks_cc_feature_hwmodels_and_optional_pin(tmp_path: Path) -> None:
    """`gcp-cs` GPU policy rejects bad/missing `cc_feature` or non-`GCP_NVIDIA_*`
    `hwmodels` with `policy_refused`, enforces optional `gpu_hwmodels` pin on
    GPU releases, preserves `POLICY_CODES`, and leaves CPU `reference` untouched."""
    assert POLICY_CODES == (
        "policy_refused",
        "smt_allowed",
        "ciphertext_hiding_off",
        "page_swap_allowed",
        "secure_boot_off",
        "image_not_stable",
        "launch_override",
    )

    google = gcpkit.FakeGoogle()
    roots_ns = SimpleNamespace(gcp_cs_root=google.pin())
    base_claims = gcp_claims(
        {
            "token": google.token(
                gcpkit.changed(
                    submods__nvidia_gpu=gcpkit.gpu_submod(("590.48.01", "96.00.CF.00.01"))
                )
            )
        },
        None,
        roots_ns,  # type: ignore[arg-type]
    )
    cpu, gpu = base_claims.cpu, base_claims.gpu
    assert gpu is not None

    # Valid SPT and PPCIE pass.
    check_policy("gcp-cs", cpu, gpu)
    check_policy("gcp-cs", cpu, {**gpu, "cc_feature": "PPCIE"})
    check_policy("gcp-cs", cpu, gpu, reference={"gpu_hwmodels": ["GCP_NVIDIA_H100"]})

    # Bad or missing cc_feature, bare prefix "GCP_NVIDIA_", or non-GCP hwmodels -> policy_refused.
    for bad_gpu in (
        {**gpu, "cc_feature": "OFF"},
        {**gpu, "cc_feature": ""},
        {k: v for k, v in gpu.items() if k != "cc_feature"},
        {**gpu, "hwmodels": []},
        {**gpu, "hwmodels": ["GCP_NVIDIA_"]},
        {**gpu, "hwmodels": ["NVIDIA_H100"]},
        {**gpu, "hwmodels": ["GCP_NVIDIA_H100", "OTHER_GPU"]},
        {k: v for k, v in gpu.items() if k != "hwmodels"},
    ):
        with pytest.raises(Refused) as exc:
            check_policy("gcp-cs", cpu, bad_gpu)
        assert exc.value.code == "policy_refused"

    # Optional gpu_hwmodels pin mismatch or bare prefix -> policy_refused.
    for bad_pin in (["GCP_NVIDIA_B200"], ["GCP_NVIDIA_"]):
        with pytest.raises(Refused) as exc_pin:
            check_policy("gcp-cs", cpu, gpu, reference={"gpu_hwmodels": bad_pin})
        assert exc_pin.value.code == "policy_refused"

    # Shared constant definitions stay deduplicated between policy.py and gcp.py.
    from anagram.network.matching.trust import policy as policy_mod
    from anagram.network.matching.trust.profiles import gcp as gcp_mod

    assert gcp_mod.GPU_CC_FEATURES is policy_mod.GCP_GPU_CC_FEATURES
    assert gcp_mod.GPU_HWMODEL_PREFIX is policy_mod.GCP_GPU_HWMODEL_PREFIX

    # Full end-to-end Operator.release_gcp(..., gpu=True, gpu_hwmodels=["GCP_NVIDIA_H100"])!
    net = init_network(
        tmp_path / "net", "net.example.org", "example.org/enclave", profile=GCP_PROFILE
    )
    pins = net.pins()
    release_time = gcpkit.T0 - NOTICE - 7200
    clock_box = [release_time]
    witness_keys = [
        WitnessKeys(
            w.name,
            net.witness_keys(i)[0],
            net.witness_keys(i)[1],
            w.independent,
            w.reads_entries,
        )
        for i, w in enumerate(pins.witnesses, start=1)
    ]
    roots = dataclasses.replace(pins.roots, gcp_cs_root=google.pin())
    sim_log = SimulatedLog(
        "example.org/enclave",
        log_key=net.key("log"),
        witnesses=witness_keys,
        roots=roots,
        clock=lambda: clock_box[0],
    )

    class _DirectLog:
        origin = sim_log.origin

        def append(self, entry: JsonObject) -> int:
            return sim_log.append(entry)

    op = Operator(net, _DirectLog(), [], lambda: clock_box[0])  # type: ignore[arg-type]
    image_digest = "sha256:" + "12" * 32
    embed_digest = "sha256:" + hashlib.sha256(b"e").hexdigest()
    judge_digest = "sha256:" + hashlib.sha256(b"j").hexdigest()

    # Reject gpu_hwmodels when gpu=False, bare prefix when gpu=True, and confirm CPU reference is untouched.
    with pytest.raises(ValueError, match="gpu_hwmodels"):
        op.release_gcp(
            image_digest=image_digest,
            project_numbers=["100"],
            zones=["us-central1-a"],
            embed_digest=embed_digest,
            judge_digest=judge_digest,
            gpu=False,
            gpu_hwmodels=["GCP_NVIDIA_H100"],
        )
    with pytest.raises(ValueError, match="gpu_hwmodels"):
        op.release_gcp(
            image_digest=image_digest,
            project_numbers=["100"],
            zones=["us-central1-a"],
            embed_digest=embed_digest,
            judge_digest=judge_digest,
            gpu=True,
            gpu_hwmodels=["GCP_NVIDIA_"],
        )
    cpu_rel = op.release_gcp(
        image_digest=image_digest,
        project_numbers=["100"],
        zones=["us-central1-a"],
        embed_digest=embed_digest,
        judge_digest=judge_digest,
        gpu=False,
    )
    assert "gpu_hwmodels" not in cpu_rel.release["profiles"][GCP_PROFILE]["reference"]

    # Pinned GPU release succeeds end-to-end with matching H100 token!
    env_map = {"ANAGRAM_ENCLAVE_ENGINE": "real"}
    gpu_rel = op.release_gcp(
        image_digest=image_digest,
        project_numbers=["100"],
        zones=["us-central1-a"],
        embed_digest=embed_digest,
        judge_digest=judge_digest,
        container_args=list(DEFAULT_GCP_CONTAINER_ARGS),
        container_env=env_map,
        gpu=True,
        gpu_hwmodels=["GCP_NVIDIA_H100"],
    )
    assert gpu_rel.release["profiles"][GCP_PROFILE]["reference"]["gpu_hwmodels"] == [
        "GCP_NVIDIA_H100"
    ]
    sim_log.publish()

    clock_box[0] = gcpkit.T0
    le = line_entry(net.key("release"), gpu_rel.release, gpu_rel.line_id)
    sim_log.append(le)
    sim_log.cosign_entry(le, tuple(w.name for w in witness_keys if w.independent))
    sim_log.publish()
    accept_release(gpu_rel.release, sim_log.view(), roots, "1.0.0", clock_box[0])

    def teeserver(request: httpx.Request) -> httpx.Response:
        nonce = json.loads(request.content)["nonces"][0]
        tok = google.token(
            gcpkit.changed(
                eat_nonce=[nonce],
                submods__container__args=list(DEFAULT_GCP_CONTAINER_ARGS),
                submods__container__env=env_map,
                submods__container__image_digest=image_digest,
                submods__gce__project_number="100",
                submods__gce__zone="us-central1-a",
                submods__nvidia_gpu=gcpkit.gpu_submod(("560.35.03", "96.00.90.00.01")),
            )
        )
        return httpx.Response(200, text=tok)

    from anagram.network.matching.enclave.instance import EnclaveInstance
    from anagram.network.matching.enclave.state import Release

    class _EmptyFeed:
        def events(self, _chain: str, _after: int) -> list[JsonObject]:
            return []

    embed_dir = tmp_path / "e"
    embed_dir.mkdir()
    (embed_dir / "model.onnx").write_bytes(b"e")
    judge_file = tmp_path / "j.gguf"
    judge_file.write_bytes(b"j")
    factory = real_engines(
        judge_model="Qwen2.5-3B-Instruct-Q4_K_M",
        embed_model_path=embed_dir,
        judge_model_path=judge_file,
        embed_fn=lambda texts: [[1.0, 0.0, 0.0, 0.0] for _ in texts],
        judge_complete_fn=lambda _s, _u: '{"fit_a":"pass","fit_b":"pass","type":"research_fit"}',
        strict_descriptors=False,
    )
    inst = EnclaveInstance(
        release=Release(gpu_rel.release, tuple(gpu_rel.descriptors)),
        platform=GcpConfidentialSpacePlatform(transport=httpx.MockTransport(teeserver)),
        roots=roots,
        host=Host(sim_log, _EmptyFeed(), lambda: clock_box[0]),  # type: ignore[arg-type]
        line_id=gpu_rel.line_id,
        engines=factory,
    )
    inst.register()
    inst.start_line()
    sim_log.publish()
    assert inst.document is not None
    assert inst.role == Role.WRITER
    verified = verify_attestation(
        inst.document, gpu_rel.release, sim_log.view(), roots, clock_box[0]
    )
    assert verified["intake_key"] == inst.document["intake_key"]

    # A token reporting a different GPU model against the pinned release is refused with policy_refused!
    wrong_gpu_submod = gcpkit.gpu_submod(("560.35.03", "96.00.90.00.01"))
    wrong_gpu_submod["gpus"][0]["hwmodel"] = "GCP_NVIDIA_B200"

    def wrong_teeserver(request: httpx.Request) -> httpx.Response:
        nonce = json.loads(request.content)["nonces"][0]
        tok = google.token(
            gcpkit.changed(
                eat_nonce=[nonce],
                submods__container__args=list(DEFAULT_GCP_CONTAINER_ARGS),
                submods__container__env=env_map,
                submods__container__image_digest=image_digest,
                submods__gce__project_number="100",
                submods__gce__zone="us-central1-a",
                submods__nvidia_gpu=wrong_gpu_submod,
            )
        )
        return httpx.Response(200, text=tok)

    bad_inst = EnclaveInstance(
        release=Release(gpu_rel.release, tuple(gpu_rel.descriptors)),
        platform=GcpConfidentialSpacePlatform(transport=httpx.MockTransport(wrong_teeserver)),
        roots=roots,
        host=Host(sim_log, _EmptyFeed(), lambda: clock_box[0]),  # type: ignore[arg-type]
        line_id=gpu_rel.line_id,
        engines=factory,
    )
    with pytest.raises(Refused) as bad_exc:
        bad_inst.register()
    assert bad_exc.value.code == "policy_refused"


def test_enclave_instance_write_epoch_caches_archive_refs_zero_unseal_on_cosign() -> None:
    """Live `EnclaveInstance._write_epoch()` populates `journal.archive_refs` so
    `observe()` -> `journal.cosign()` performs 0 snapshot unseals."""
    w = World()
    writer = w.writer()
    assert writer.journal is not None

    # Seed a Tier-2 blob + subject archive metadata so _gc_blobs_on_cosign runs!
    aid = "fe" * 16
    subkey = aead.new_key().hex()
    card: JsonObject = {
        "class": "method",
        "concepts": [],
        "id": pack_v2.make_card_id("live-ep"),
        "kind": "tacit_skill",
        "scope": "both",
        "text": "Cryo-EM screening",
        "types": [T],
        "year": 2024,
    }
    cards = {card["id"]: card}
    root = pack_v2.compute_archive_root(cards)
    ArchiveStore(writer.host.blobs).save(aid, 1, root, subkey, cards)
    writer.ledger.subjects["a" * 64] = Subject(
        version=1,
        archive_id=aid,
        archive_seq=1,
        archive_root=root,
        archive_subkey=subkey,
    )

    unseal_calls = 0
    orig_unseal = writer.journal.unseal

    def spy_unseal(counter: int, data: bytes) -> bytes:
        nonlocal unseal_calls
        unseal_calls += 1
        return orig_unseal(counter, data)

    writer.journal.unseal = spy_unseal
    w.advance(660)
    assert writer.journal.cosigned >= 1
    assert unseal_calls == 0


def test_node_app_wires_authenticated_member_subject_into_enclave_rate_limiter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`shell/node/app.py` sets `request.state.member_subject` via `member_check`
    and passes it into `enclave_router(..., key_fn=...)` so 429 limits isolate
    each authenticated member."""
    from enclavestack import Stack

    import anagram.network.matching.node.enclave_relay as relay_mod

    monkeypatch.setattr(relay_mod, "DEFAULT_RATE_LIMITS", {"read": (2, 60), "write": (2, 60)})
    stack = Stack(tmp_path)
    alice = stack.net.join(tmp_path / "p" / "alice", "fake-alice", "Alice").client
    bob = stack.net.join(tmp_path / "p" / "bob", "fake-bob", "Bob").client
    addr = "ab" * 32
    alice_http = stack.connect(alice.device.http.base_url, alice.device.http.token)
    bob_http = stack.connect(bob.device.http.base_url, bob.device.http.token)
    try:
        assert alice_http.get(f"/enclave/slots/{addr}").status_code == 200
        assert alice_http.get(f"/enclave/slots/{addr}").status_code == 200
        r429 = alice_http.get(f"/enclave/slots/{addr}")
        assert r429.status_code == 429
        assert int(r429.headers["retry-after"]) >= 1
        # Bob is a different authenticated member -> still allowed!
        assert bob_http.get(f"/enclave/slots/{addr}").status_code == 200
    finally:
        alice_http.close()
        bob_http.close()
        alice.close()
        bob.close()
