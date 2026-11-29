"""Two-tier sealed enclave archive store, crash-safety, tamper detection,
$O(1)$ cryptographic erasure, and `slot_release` `a*` checks (spec/pack-v2.md)."""

from __future__ import annotations

from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from enclavekit import HOUR, TYPE, Person, World, line

from anagram.core.canonical import JsonObject, canonical_json
from anagram.core.crypto import aead, hpke
from anagram.network.formats import enclave as m
from anagram.network.formats import pack as packs
from anagram.network.formats import pack_v2
from anagram.network.formats.strict import DAY, fmt_time
from anagram.network.matching.app.enclave_client import pack_doc
from anagram.network.matching.enclave.archive import (
    AEAD_TAG_LEN,
    ARCHIVE_BUCKETS,
    ArchiveError,
    ArchiveStore,
    archive_aad,
    blob_key,
)
from anagram.network.matching.enclave.funnel import line_digest
from anagram.network.matching.enclave.journal import Journal
from anagram.network.matching.enclave.ledger import Ledger
from anagram.network.matching.enclave.slot_release import ReleaseDenied, check_item
from anagram.network.matching.hosting.enclave import DiskBlobs

V2_SCHEMAS = ("anagram.known.v1", "anagram.pack.v1", "anagram.pack.v2")
CRYO = "Single-particle cryo-EM data collection and map refinement"
MD = "Molecular dynamics simulations of membrane transporters"


def _lines(offer: str = CRYO, want: str = MD) -> dict:
    return {"offers": [line("o01", offer)], "wants": [line("w01", want)]}


def _card(idx: int, *, kind: str = "solved_problem", text: str | None = None) -> JsonObject:
    return {
        "class": "method",
        "concepts": [101, 2000 + (idx % 50)],
        "id": pack_v2.make_card_id(f"backfill-card-{idx:04d}"),
        "kind": kind,
        "scope": "both",
        "text": text or f"Solved assay protocol #{idx:04d} with reproducible cryogenic workflow",
        "types": [TYPE],
        "year": 2020 + (idx % 7),
    }


def _build_pack_v2(
    w: World,
    p: Person,
    *,
    archive_delta: JsonObject | None = None,
) -> JsonObject:
    target = p.client.refresh()
    p.version += 1
    charter = {"disclosure": "d0", "protocols": [TYPE], "rules": {TYPE: "any"}, "weekly_cap": 3}
    doc = pack_doc(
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
    )
    v2_doc: JsonObject = {
        **{k: v for k, v in doc.items() if k != "signature"},
        "archive_delta": archive_delta,
        "schema": pack_v2.SCHEMA_V2,
    }
    return pack_v2.sign_pack_v2(v2_doc, p.key)


def _upload_v2(w: World, p: Person, *, archive_delta: JsonObject | None = None) -> tuple[str, int]:
    """Seal and upload a `pack.v2` through the real 65,536-byte relay route.
    Return `(request_digest_hex, wire_bytes_len)`."""
    doc = _build_pack_v2(w, p, archive_delta=archive_delta)
    body = canonical_json(doc)
    assert len(body) <= pack_v2.PACK_MAX_V2
    before = len(p.node.http.seen)
    digest = p.client.upload_pack(doc)
    upload_reqs = [
        req
        for method, path, req, _ in p.node.http.seen[before:]
        if method == "POST" and path == "/enclave/uploads"
    ]
    assert len(upload_reqs) == 1
    return digest, len(upload_reqs[0])


def _settled(w: World, p: Person, digest: str) -> JsonObject:
    w.advance(HOUR)
    r = w.receipt(p, digest)
    assert r is not None
    return r


def test_multi_day_500_card_delta_backfill_in_65536_byte_envelopes(tmp_path: Path) -> None:
    """500 cards backfilled across 3 daily 65,536-byte uploads: exact wire size,
    compact Hot Ledger, power-of-2 blob padding, cosign GC, material change
    detection, stale `base_seq` -> `old_version`, and idempotent `base_seq == 0`."""
    blobs = DiskBlobs(tmp_path / "blobs")
    w = World(accepted_schemas=V2_SCHEMAS, blobs=blobs)
    alice = w.person("Alice Chen", "A", _lines())
    all_cards = [_card(i) for i in range(500)]
    batches = [all_cards[:170], all_cards[170:340], all_cards[340:]]

    accumulated: dict[str, JsonObject] = {}
    prev_root: str | None = None

    for seq, batch in enumerate(batches, start=1):
        for c in batch:
            accumulated[c["id"]] = c
        root = pack_v2.compute_archive_root(accumulated)
        delta: JsonObject = {
            "archive_root": root,
            "base_seq": seq - 1,
            "deletes": [],
            "seq": seq,
            "upserts": sorted(batch, key=lambda c: c["id"]),
        }
        digest, wire_len = _upload_v2(w, alice, archive_delta=delta)
        # Exact 65,536-byte 0x01 upload invariant on every daily backfill upload.
        assert wire_len == m.SIZES[m.CLASS_UPLOAD] == 65_536

        # Material change detection: archive_root changes digest even though Tier-1 lines did not.
        subj_pre = w.writer().ledger.subjects[alice.subject]
        assert subj_pre.changed is True
        assert subj_pre.pack is not None
        assert subj_pre.pack["archive_delta"] is None  # Hot Ledger stays compact!
        assert line_digest(subj_pre.pack, root) != line_digest(subj_pre.pack, prev_root)
        prev_root = root

        receipt = _settled(w, alice, digest)
        assert receipt["status"] == "accepted" and receipt["reason"] is None

        # After cosign, only the latest seq blob remains on disk.
        subj = w.writer().ledger.subjects[alice.subject]
        assert subj.archive_id is not None
        assert subj.archive_seq == seq
        assert subj.archive_root == root
        assert list(blobs) == [blob_key(subj.archive_id, seq)]
        raw_blob = blobs[blob_key(subj.archive_id, seq)]
        assert (len(raw_blob) - aead.NONCE_LEN - AEAD_TAG_LEN) in ARCHIVE_BUCKETS

        # Advance to the next UTC day for the next daily upload.
        w.advance(DAY)

    # All 500 cards verify and load cleanly from Tier-2 DiskBlobs.
    subj = w.writer().ledger.subjects[alice.subject]
    loaded = w.writer().archive.load(subj)
    assert len(loaded) == 500
    assert loaded == accumulated
    old_archive_id = subj.archive_id
    assert old_archive_id is not None

    # Stale base_seq > 0 is rejected with existing `old_version`.
    stale_card = _card(999)
    stale_delta: JsonObject = {
        "archive_root": pack_v2.compute_archive_root({**accumulated, stale_card["id"]: stale_card}),
        "base_seq": 1,
        "deletes": [],
        "seq": 2,
        "upserts": [stale_card],
    }
    digest, wire_len = _upload_v2(w, alice, archive_delta=stale_delta)
    assert wire_len == 65_536
    assert _settled(w, alice, digest)["reason"] == "old_version"
    assert w.writer().ledger.subjects[alice.subject].archive_seq == 3

    # Idempotent `base_seq == 0` full replace resets cleanly under a new archive_id
    # and cosign GC deletes the old archive_id blob.
    w.advance(DAY)
    fresh = [_card(700), _card(701)]
    reset_root = pack_v2.compute_archive_root(fresh)
    reset_delta: JsonObject = {
        "archive_root": reset_root,
        "base_seq": 0,
        "deletes": [],
        "seq": 1,
        "upserts": sorted(fresh, key=lambda c: c["id"]),
    }
    digest, wire_len = _upload_v2(w, alice, archive_delta=reset_delta)
    assert wire_len == 65_536
    assert _settled(w, alice, digest)["status"] == "accepted"

    subj_after = w.writer().ledger.subjects[alice.subject]
    assert subj_after.archive_id is not None and subj_after.archive_id != old_archive_id
    assert subj_after.archive_seq == 1
    assert subj_after.archive_root == reset_root
    assert list(blobs) == [blob_key(subj_after.archive_id, 1)]
    assert w.writer().archive.load(subj_after) == {c["id"]: c for c in fresh}


def test_crash_before_cosign_restores_seq1_and_gcs_abandoned_seq2(tmp_path: Path) -> None:
    """Apply seq=2, simulate crash before cosign, restart from cosigned seq=1:
    seq=1 blob loads cleanly and abandoned seq=2 blob is GC'd."""
    # Part 1: Full EnclaveInstance crash before epoch/cosign.
    blobs = DiskBlobs(tmp_path / "blobs")
    w = World(accepted_schemas=V2_SCHEMAS, blobs=blobs)
    alice = w.person("Alice Chen", "A", _lines())

    c1 = _card(1)
    d1: JsonObject = {
        "archive_root": pack_v2.compute_archive_root([c1]),
        "base_seq": 0,
        "deletes": [],
        "seq": 1,
        "upserts": [c1],
    }
    digest1, _ = _upload_v2(w, alice, archive_delta=d1)
    assert _settled(w, alice, digest1)["status"] == "accepted"

    subj1 = w.writer().ledger.subjects[alice.subject]
    aid = subj1.archive_id
    assert aid is not None and subj1.archive_seq == 1
    assert list(blobs) == [blob_key(aid, 1)]

    # Advance to next day and upload seq=2 WITHOUT cosigning.
    w.advance(DAY)
    c2 = _card(2)
    d2: JsonObject = {
        "archive_root": pack_v2.compute_archive_root([c1, c2]),
        "base_seq": 1,
        "deletes": [],
        "seq": 2,
        "upserts": [c2],
    }
    _upload_v2(w, alice, archive_delta=d2)
    # Both immutable blobs exist before cosign: seq=1 was never overwritten!
    assert sorted(blobs) == [blob_key(aid, 1), blob_key(aid, 2)]
    assert w.writer().ledger.subjects[alice.subject].archive_seq == 2

    # Simulate crash before cosign -> restart from latest cosigned epoch (seq=1).
    w.writer().restart()
    restored = w.writer().ledger.subjects[alice.subject]
    assert restored.archive_id == aid
    assert restored.archive_seq == 1
    assert restored.archive_root == d1["archive_root"]
    # Abandoned seq=2 blob is GC'd; seq=1 blob loads cleanly!
    assert list(blobs) == [blob_key(aid, 1)]
    assert w.writer().archive.load(restored) == {c1["id"]: c1}

    # Part 2: Direct Journal test with uncosigned epoch written to snapshots.
    j_blobs = DiskBlobs(tmp_path / "journal-blobs")
    journal = Journal(blobs=j_blobs)
    store = ArchiveStore(j_blobs)
    subject = "aa" * 32
    aid1, seq1, root1, subkey1 = store.apply_delta(None, d1, "person")
    journal.ledger.keep_pack(
        subject,
        {"reply_key": "bb" * 32, "version": 1},
        {},
        True,
        "node-a",
        100,
        archive_id=aid1,
        archive_seq=seq1,
        archive_root=root1,
        archive_subkey=subkey1,
    )
    ep0, _ = journal.epoch()
    journal.cosign(ep0)

    s_cur = journal.ledger.subjects[subject]
    aid2, seq2, root2, subkey2 = store.apply_delta(s_cur, d2, "person")
    journal.ledger.keep_pack(
        subject,
        {"reply_key": "bb" * 32, "version": 2},
        {},
        True,
        "node-a",
        200,
        archive_id=aid2,
        archive_seq=seq2,
        archive_root=root2,
        archive_subkey=subkey2,
    )
    journal.epoch()  # written to snapshots[1], NOT cosigned!
    assert sorted(j_blobs) == [blob_key(aid1, 1), blob_key(aid1, 2)]

    journal.restart()
    assert journal.ledger.subjects[subject].archive_seq == 1
    assert list(j_blobs) == [blob_key(aid1, 1)]
    assert store.load(journal.ledger.subjects[subject]) == {c1["id"]: c1}


def test_disk_tamper_and_rollback_fail_closed(tmp_path: Path) -> None:
    """Host blob corruption, rollback swap, bad size, and root mismatch all fail closed."""
    blobs = DiskBlobs(tmp_path / "blobs")
    store = ArchiveStore(blobs)
    ledger = Ledger()
    subject = "11" * 32

    c1, c2 = _card(1), _card(2)
    d1: JsonObject = {
        "archive_root": pack_v2.compute_archive_root([c1]),
        "base_seq": 0,
        "deletes": [],
        "seq": 1,
        "upserts": [c1],
    }
    aid, seq1, root1, subkey = store.apply_delta(None, d1, "person")
    ledger.keep_pack(
        subject,
        {"reply_key": "22" * 32, "version": 1},
        {},
        True,
        "node-a",
        100,
        archive_id=aid,
        archive_seq=seq1,
        archive_root=root1,
        archive_subkey=subkey,
    )
    blob1_bytes = blobs[blob_key(aid, 1)]

    d2: JsonObject = {
        "archive_root": pack_v2.compute_archive_root([c1, c2]),
        "base_seq": 1,
        "deletes": [],
        "seq": 2,
        "upserts": [c2],
    }
    aid2, seq2, root2, subkey2 = store.apply_delta(ledger.subjects[subject], d2, "person")
    assert aid2 == aid and subkey2 == subkey and seq2 == 2
    ledger.keep_pack(
        subject,
        {"reply_key": "22" * 32, "version": 2},
        {},
        True,
        "node-a",
        200,
        archive_id=aid2,
        archive_seq=seq2,
        archive_root=root2,
        archive_subkey=subkey2,
    )
    subj = ledger.subjects[subject]
    key2 = blob_key(aid, 2)
    good_blob2 = blobs[key2]
    assert store.load(subj) == {c1["id"]: c1, c2["id"]: c2}

    # 1. Bit-flip tamper on ciphertext fails closed.
    tampered = bytearray(good_blob2)
    tampered[-1] ^= 0x01
    blobs[key2] = bytes(tampered)
    with pytest.raises(ArchiveError):
        store.load(subj)

    # 2. Rollback attack: host swaps seq=1 blob into seq=2 slot -> AAD mismatch fails closed.
    blobs[key2] = blob1_bytes
    with pytest.raises(ArchiveError):
        store.load(subj)

    # 3. Invalid non-bucket length fails closed.
    blobs[key2] = good_blob2 + b"\x00"
    with pytest.raises(ArchiveError):
        store.load(subj)

    # 4. Valid AEAD sealed under right AAD but wrong payload cards -> archive_root check fails closed.
    store.save(aid, 2, root2, subkey, {c1["id"]: c1})
    with pytest.raises(ArchiveError, match="archive_root mismatch"):
        store.load(subj)

    # 5. Missing blob on disk fails closed.
    del blobs[key2]
    with pytest.raises(ArchiveError, match="missing archive blob"):
        store.load(subj)


def test_withdrawal_cryptographic_erasure_and_zero_subject_hex_on_disk(tmp_path: Path) -> None:
    """Withdrawal wipes `archive_subkey` & `archive_id` from Hot Ledger, leaves
    zero subject hex strings on disk filenames, deletes blobs, and renders any
    host-retained ciphertext copy cryptographically unreadable."""
    blob_dir = tmp_path / "blobs"
    blobs = DiskBlobs(blob_dir)
    w = World(accepted_schemas=V2_SCHEMAS, blobs=blobs)
    alice = w.person("Alice Chen", "A", _lines())

    cards = [_card(i) for i in range(10)]
    delta: JsonObject = {
        "archive_root": pack_v2.compute_archive_root(cards),
        "base_seq": 0,
        "deletes": [],
        "seq": 1,
        "upserts": sorted(cards, key=lambda c: c["id"]),
    }
    digest, _ = _upload_v2(w, alice, archive_delta=delta)
    assert _settled(w, alice, digest)["status"] == "accepted"

    subj_before = w.writer().ledger.subjects[alice.subject]
    assert subj_before.archive_id is not None
    assert subj_before.archive_subkey is not None
    assert subj_before.archive_root == delta["archive_root"]
    old_aid = subj_before.archive_id
    old_root = subj_before.archive_root
    old_key = blob_key(old_aid, 1)

    # Host saves a copy of the ciphertext before withdrawal.
    retained_ciphertext = blobs[old_key]

    # Zero subject-key traces on untrusted host disk filenames!
    disk_files = [p.name for p in blob_dir.iterdir()]
    assert disk_files == [f"{old_key}.blob"]
    for name in disk_files:
        assert alice.subject not in name
        assert alice.subject[:16] not in name
        assert alice.subject[-16:] not in name

    # Submit withdrawal and settle.
    w_digest = w.withdraw(alice)
    assert _settled(w, alice, w_digest)["status"] == "accepted"

    # Hot Ledger has wiped archive_subkey, archive_id, archive_seq, archive_root.
    subj_after = w.writer().ledger.subjects[alice.subject]
    assert subj_after.archive_subkey is None
    assert subj_after.archive_id is None
    assert subj_after.archive_seq == 0
    assert subj_after.archive_root is None

    # Blob deleted from disk.
    assert list(blobs) == []
    assert list(blob_dir.iterdir()) == []

    # Even if the host kept the ciphertext, without `archive_subkey` it is unreadable ($O(1)$ erasure).
    wrong_key = aead.new_key()
    aad = archive_aad(old_aid, 1, old_root)
    with pytest.raises(InvalidTag):
        aead.open_sealed(
            wrong_key,
            retained_ciphertext[: aead.NONCE_LEN],
            retained_ciphertext[aead.NONCE_LEN :],
            aad,
        )

    # Also verify expiry wipes archive_subkey and deletes disk blobs.
    w.advance(DAY)
    bob = w.person("Bob Rivera", "B", _lines())
    b_digest, _ = _upload_v2(w, bob, archive_delta=delta)
    assert _settled(w, bob, b_digest)["status"] == "accepted"
    bob_aid = w.writer().ledger.subjects[bob.subject].archive_id
    assert bob_aid is not None and list(blobs) == [blob_key(bob_aid, 1)]
    w.advance(31 * DAY)  # past 30-day pack expiry
    bob_subj = w.writer().ledger.subjects.get(bob.subject)
    assert bob_subj is None or bob_subj.archive_subkey is None
    assert list(blobs) == []


def test_slot_release_verifies_archive_card_reasons(tmp_path: Path) -> None:
    """`slot_release.py:_check_proposal` verifies `a*` reason IDs against the
    recipient's root-verified `ArchiveStore` and refuses unknown IDs or tampered blobs."""
    blobs = DiskBlobs(tmp_path / "blobs")
    store = ArchiveStore(blobs)
    ledger = Ledger()
    alice = "aa" * 32
    bob = "bb" * 32
    now = 1_795_608_000

    c1, c2 = _card(1), _card(2)
    delta: JsonObject = {
        "archive_root": pack_v2.compute_archive_root([c1, c2]),
        "base_seq": 0,
        "deletes": [],
        "seq": 1,
        "upserts": sorted([c1, c2], key=lambda c: c["id"]),
    }
    aid, seq, root, subkey = store.apply_delta(None, delta, "person")
    alice_pack: JsonObject = {
        "lines": {"offers": [line("o01", CRYO)], "wants": [line("w01", MD)]},
        "reply_key": hpke.public_bytes(hpke.private_from_bytes(b"\x11" * 32)).hex(),
        "version": 5,
    }
    bob_pack: JsonObject = {
        "lines": {"offers": [line("o01", MD)], "wants": [line("w01", CRYO)]},
        "reply_key": hpke.public_bytes(hpke.private_from_bytes(b"\x22" * 32)).hex(),
        "version": 1,
    }
    ledger.keep_pack(
        alice,
        alice_pack,
        {},
        True,
        "node-a",
        now,
        archive_id=aid,
        archive_seq=seq,
        archive_root=root,
        archive_subkey=subkey,
    )
    ledger.keep_pack(bob, bob_pack, {}, True, "node-b", now)

    def _deliver_with_reasons(reasons: list[str]) -> JsonObject:
        pair_id = ledger.propose(
            alice,
            bob,
            TYPE,
            {alice: reasons, bob: ["o01"]},
            now,
            nodes={alice: "node-a", bob: "node-b"},
            answer_day=2,
        )
        pid = ledger.pairs[pair_id].copies[alice]
        day = now // DAY + 1
        item = ledger._deliver(pid, day)
        return item

    # Valid `a*` + `o01` reasons pass release check when archive matches.
    ok_item = _deliver_with_reasons(sorted([c1["id"], "o01"]))
    assert check_item(ledger, alice, ok_item, archive=store) == ok_item

    # Missing archive store raises ReleaseDenied for `a*` reasons.
    with pytest.raises(ReleaseDenied, match="archive store unavailable"):
        check_item(ledger, alice, ok_item, archive=None)

    # Unknown `a*` card ID (valid format, absent from recipient's archive) raises ReleaseDenied.
    unknown_id = pack_v2.make_card_id("not-in-alice-archive")
    bad_item = _deliver_with_reasons([unknown_id])
    with pytest.raises(ReleaseDenied, match="not a card of the recipient's archive"):
        check_item(ledger, alice, bad_item, archive=store)

    # Tampered blob on disk fails closed inside slot_release.
    k = blob_key(aid, seq)
    raw = bytearray(blobs[k])
    raw[-1] ^= 0xFF
    blobs[k] = bytes(raw)
    with pytest.raises(ReleaseDenied, match="archive verification failed"):
        check_item(ledger, alice, ok_item, archive=store)


def test_v1_and_v2_coexistence_and_v1_only_rejection(tmp_path: Path) -> None:
    """Dual-schema release accepts both pack.v1 and pack.v2; v1-only release
    refuses pack.v2 with `unsupported_schema`."""
    # Dual-schema release accepts both v1 and v2 transparently.
    w_dual = World(accepted_schemas=V2_SCHEMAS, blobs=DiskBlobs(tmp_path / "dual"))
    alice = w_dual.person("Alice Chen", "A", _lines())
    bob = w_dual.person("Bob Rivera", "B", _lines(MD, CRYO))

    d_v1 = w_dual.upload(alice)  # anagram.pack.v1
    d_v2, wire_len = _upload_v2(w_dual, bob, archive_delta=None)  # anagram.pack.v2
    assert wire_len == 65_536
    assert _settled(w_dual, alice, d_v1)["status"] == "accepted"
    assert _settled(w_dual, bob, d_v2)["status"] == "accepted"
    assert w_dual.writer().ledger.subjects[alice.subject].pack["schema"] == packs.SCHEMA
    assert w_dual.writer().ledger.subjects[bob.subject].pack["schema"] == pack_v2.SCHEMA_V2

    # v1-only release rejects pack.v2 with `unsupported_schema`.
    w_v1 = World()
    carol = w_v1.person("Carol Patel", "A", _lines())
    d_refused, wire_len = _upload_v2(w_v1, carol, archive_delta=None)
    assert wire_len == 65_536
    assert _settled(w_v1, carol, d_refused)["reason"] == "unsupported_schema"


def test_disk_blobs_rejects_invalid_keys(tmp_path: Path) -> None:
    blobs = DiskBlobs(tmp_path / "blobs")
    for bad in ("../escape", "subject-hex", "zz" * 16 + ".000000000001", "a" * 32 + ".1"):
        with pytest.raises(KeyError):
            blobs[bad] = b"x"
        assert bad not in blobs
    assert len(blobs) == 0


def test_pack_v2_timestamps_helper_sanity() -> None:
    assert fmt_time(1_795_608_000) == "2026-11-25T12:00:00Z"
