"""Two-tier sealed Tier-2 archive store (spec/pack-v2.md section 5).

Immutable blobs keyed by `f"{archive_id}.{seq:012d}"` live on untrusted host
disk (`Host.blobs` / `DiskBlobs`), padded to power-of-2 buckets (4 KiB..16 MiB)
and encrypted with ChaCha20-Poly1305 under each subject's per-archive random
32-byte `archive_subkey` stored in the Hot Ledger.

When an in-TEE embedder and `embed_digest` are attached (Plan C2), each sealed
blob stores `(canonical_cards, quantized_int8_vectors, embed_digest)` with
`embed_digest` bound in the AEAD AAD so restarts reload precomputed vectors in
milliseconds. Plan C1 blobs (without cached vectors) and blobs from an older
`embed_digest` load transparently and recompute vectors strictly inside the TEE.

Security & crash-safety properties:
- Zero subject-key traces on untrusted disk (`archive_id` is 16 random bytes).
- Never overwrites an existing committed `(archive_id, seq)` blob in place;
  `base_seq == 0` full replaces allocate a fresh random `archive_id` and
  `archive_subkey`.
- Fail-closed verification on every load: bucket size, AEAD tag under
  unambiguous `tagged_message` AAD, zero padding, canonical JSON, card schema,
  and `SHA-256` `archive_root`.
- $O(1)$ cryptographic erasure: wiping `archive_subkey` and `archive_id` from
  the Hot Ledger renders any host-retained ciphertext permanently unreadable,
  and `delete_archive` removes the disk files.
"""

from __future__ import annotations

import base64
import binascii
import re
import secrets
from collections.abc import Iterable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass
from typing import Protocol

import numpy as np
from cryptography.exceptions import InvalidTag

from anagram.core.canonical import CanonicalError, JsonObject, canonical_json, loads_canonical
from anagram.core.crypto import aead
from anagram.core.crypto.hashing import tagged_message
from anagram.network.formats import pack_v2
from anagram.network.formats.strict import Refused, need, pad, unpad
from anagram.network.matching.enclave.ledger import Subject
from anagram.network.matching.enclave.vector_index import Int8Array, int8_matrix

TAG_ARCHIVE_AAD = "anagram/v1/enclave/archive"
# Power-of-2 padding buckets from 4 KiB to 16 MiB inclusive.
ARCHIVE_BUCKETS: tuple[int, ...] = tuple(1 << k for k in range(12, 25))
BLOB_KEY = re.compile(r"^([0-9a-f]{32})\.([0-9]{12})$")
AEAD_TAG_LEN = 16
_C2_BLOB_FIELDS = frozenset({"cards", "dim", "embed_digest", "vectors_b64"})


class CardEmbedder(Protocol):
    """Minimal in-TEE embedder protocol for archive cards."""

    def embed_line(self, line: JsonObject) -> list[int]: ...

    def embed_lines(self, lines: Sequence[JsonObject]) -> list[list[int]]: ...


class ArchiveError(Refused):
    """Fail-closed refusal when a Tier-2 archive blob is missing, tampered,
    corrupted, or rolled back."""

    def __init__(self, detail: str) -> None:
        super().__init__("archive_corrupt", detail)


def blob_key(archive_id: str, seq: int) -> str:
    """Immutable host storage key for `(archive_id, seq)`."""
    return f"{archive_id}.{seq:012d}"


def parse_blob_key(key: str) -> tuple[str, int] | None:
    """Parse `f"{archive_id}.{seq:012d}"`, or return None for other keys."""
    match = BLOB_KEY.match(key)
    if match is None:
        return None
    return match.group(1), int(match.group(2))


def archive_aad(
    archive_id: str,
    seq: int,
    archive_root: str,
    embed_digest: str | None = None,
) -> bytes:
    """Unambiguous AEAD associated data binding `(archive_id, seq, archive_root[, embed_digest])`."""
    meta: JsonObject = {"archive_id": archive_id, "archive_root": archive_root, "seq": seq}
    if embed_digest is not None:
        meta["embed_digest"] = embed_digest
    return tagged_message(TAG_ARCHIVE_AAD, canonical_json(meta))


def choose_bucket(plaintext_len: int) -> int:
    """Smallest power-of-2 bucket (4 KiB..16 MiB) holding `u32(len) || plaintext`."""
    for bucket in ARCHIVE_BUCKETS:
        if plaintext_len + 4 <= bucket:
            return bucket
    raise Refused("too_large", f"archive of {plaintext_len} bytes exceeds largest bucket")


def _validate_cards(items: object, expected_root: str) -> dict[str, JsonObject]:
    if not isinstance(items, list):
        raise ArchiveError("archive payload is not a list")
    cards: dict[str, JsonObject] = {}
    ids: list[str] = []
    for entry in items:
        try:
            cid = pack_v2.check_archive_card(entry)
        except Refused as exc:
            raise ArchiveError(f"invalid archive card: {exc.detail}") from exc
        ids.append(cid)
        cards[cid] = entry
    if ids != sorted(set(ids)):
        raise ArchiveError("archive cards not sorted or duplicate")
    if pack_v2.compute_archive_root(cards) != expected_root:
        raise ArchiveError("archive_root mismatch")
    return cards


def _decode_cached_vectors(
    payload: JsonObject,
    count: int,
    expected_digest: str | None,
) -> tuple[str, Int8Array]:
    if set(payload.keys()) != _C2_BLOB_FIELDS:
        raise ArchiveError("invalid archive vector payload fields")
    digest = payload["embed_digest"]
    dim = payload["dim"]
    raw_b64 = payload["vectors_b64"]
    if (
        not isinstance(digest, str)
        or not digest
        or expected_digest is None
        or digest != expected_digest
    ):
        raise ArchiveError("archive embed_digest mismatch")
    if type(dim) is not int or dim < 0 or not isinstance(raw_b64, str):
        raise ArchiveError("invalid archive vector metadata")
    if count == 0:
        if raw_b64 != "":
            raise ArchiveError("non-empty vectors for empty archive")
        return digest, np.empty((0, dim), dtype=np.int8)
    if dim <= 0:
        raise ArchiveError("archive vector dim must be positive")
    try:
        raw_bytes = base64.b64decode(raw_b64.encode("ascii"), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ArchiveError("corrupt archive vector encoding") from exc
    if len(raw_bytes) != count * dim:
        raise ArchiveError("archive vector length mismatch")
    vecs = np.frombuffer(raw_bytes, dtype=np.int8).reshape((count, dim)).copy()
    return digest, vecs


def _embed_cards(
    embedder: CardEmbedder,
    ordered_cards: Sequence[JsonObject],
    reusable: Mapping[str, Int8Array] | None = None,
) -> Int8Array:
    if not ordered_cards:
        return np.empty((0, 0), dtype=np.int8)
    to_compute_idx: list[int] = []
    to_compute_cards: list[JsonObject] = []
    rows: list[Int8Array | None] = []
    dim: int | None = None
    for idx, card in enumerate(ordered_cards):
        cid = str(card["id"])
        cached = reusable.get(cid) if reusable is not None else None
        if cached is not None:
            if dim is None:
                dim = int(cached.shape[0])
            rows.append(cached)
        else:
            to_compute_idx.append(idx)
            to_compute_cards.append(card)
            rows.append(None)
    if to_compute_cards:
        computed = embedder.embed_lines(to_compute_cards)
        if len(computed) != len(to_compute_cards):
            raise ArchiveError("embedder returned unexpected vector count")
        if dim is None:
            dim = len(computed[0])
        computed_mat = int8_matrix(computed, dim)
        for pos, row_idx in enumerate(to_compute_idx):
            rows[row_idx] = computed_mat[pos]
    assert dim is not None  # noqa: S101 - non-empty ordered_cards sets dim
    out = np.empty((len(ordered_cards), dim), dtype=np.int8)
    for idx, row in enumerate(rows):
        assert row is not None  # noqa: S101 - every row filled above
        out[idx] = row
    return out


@dataclass
class ArchiveStore:
    """Seals, loads, updates, and garbage-collects Tier-2 archive blobs."""

    blobs: MutableMapping[str, bytes]
    embedder: CardEmbedder | None = None
    embed_digest: str | None = None

    @property
    def blob_embed_digest(self) -> str | None:
        """The `embed_digest` bound into newly sealed blobs, or None if vectors
        are not being cached."""
        if self.embedder is not None and self.embed_digest is not None:
            return self.embed_digest
        return None

    def _open_payload(
        self, subject: Subject
    ) -> tuple[dict[str, JsonObject], str | None, Int8Array | None]:
        if subject.archive_id is None and subject.archive_seq == 0:
            if subject.archive_root is not None or subject.archive_subkey is not None:
                raise ArchiveError("inconsistent archive metadata")
            return {}, None, None
        if (
            subject.archive_id is None
            or subject.archive_seq <= 0
            or subject.archive_root is None
            or subject.archive_subkey is None
        ):
            raise ArchiveError("incomplete archive metadata")

        key = blob_key(subject.archive_id, subject.archive_seq)
        raw = self.blobs.get(key)
        if raw is None:
            raise ArchiveError(f"missing archive blob {key}")
        bucket_len = len(raw) - aead.NONCE_LEN - AEAD_TAG_LEN
        if bucket_len not in ARCHIVE_BUCKETS:
            raise ArchiveError("invalid archive blob bucket size")

        nonce = raw[: aead.NONCE_LEN]
        ciphertext = raw[aead.NONCE_LEN :]
        aad = archive_aad(
            subject.archive_id,
            subject.archive_seq,
            subject.archive_root,
            subject.archive_embed_digest,
        )
        try:
            subkey = bytes.fromhex(subject.archive_subkey)
            padded = aead.open_sealed(subkey, nonce, ciphertext, aad)
        except (InvalidTag, ValueError) as exc:
            raise ArchiveError("archive decryption or authentication failed") from exc
        try:
            plain = unpad(padded)
            decoded = loads_canonical(plain)
        except (Refused, CanonicalError, ValueError) as exc:
            raise ArchiveError("corrupt archive payload") from exc

        if isinstance(decoded, list):
            if subject.archive_embed_digest is not None:
                raise ArchiveError("expected vector-cached archive payload")
            return _validate_cards(decoded, subject.archive_root), None, None
        if isinstance(decoded, dict):
            cards = _validate_cards(decoded.get("cards"), subject.archive_root)
            digest, vecs = _decode_cached_vectors(decoded, len(cards), subject.archive_embed_digest)
            return cards, digest, vecs
        raise ArchiveError("archive payload is neither list nor object")

    def load(self, subject: Subject) -> dict[str, JsonObject]:
        """Load and fail-closed verify all archive cards for `subject`.

        Returns `{}` when the subject has no archive (`archive_id is None` and
        `archive_seq == 0`). Raises `ArchiveError` on any missing blob,
        tampering, rollback, or `archive_root` mismatch.
        """
        cards, _, _ = self._open_payload(subject)
        return cards

    def load_with_vectors(self, subject: Subject) -> tuple[dict[str, JsonObject], Int8Array]:
        """Load verified archive cards AND quantized `int8` vectors for `subject`.

        Uses cached vectors directly when `embed_digest` matches the current
        release's embedder; transparently recomputes vectors inside the TEE if
        the blob is a Plan C1 blob (no cached vectors) or was sealed under an
        older `embed_digest`.
        """
        cards, cached_digest, cached_vecs = self._open_payload(subject)
        if not cards:
            return {}, np.empty((0, 0), dtype=np.int8)
        want_digest = self.blob_embed_digest
        if (
            cached_vecs is not None
            and cached_digest is not None
            and (want_digest is None or cached_digest == want_digest)
        ):
            return cards, cached_vecs
        if self.embedder is None:
            return cards, np.empty((0, 0), dtype=np.int8)
        ordered = [cards[k] for k in sorted(cards)]
        return cards, _embed_cards(self.embedder, ordered)

    def save(
        self,
        archive_id: str,
        seq: int,
        archive_root: str,
        archive_subkey: str,
        cards: Mapping[str, JsonObject],
        *,
        vectors: Int8Array | None = None,
        embed_digest: str | None = None,
    ) -> str:
        """Seal `cards` (and optional quantized `vectors` bound to `embed_digest`)
        into an immutable bucket-padded blob and write to `blobs`."""
        ordered = [cards[k] for k in sorted(cards)]
        if embed_digest is not None and vectors is not None:
            if vectors.ndim != 2 or vectors.shape[0] != len(ordered):
                raise ArchiveError("vector count does not match card count")
            dim = int(vectors.shape[1]) if ordered else 0
            vec_bytes = np.ascontiguousarray(vectors, dtype=np.int8).tobytes() if ordered else b""
            payload: object = {
                "cards": ordered,
                "dim": dim,
                "embed_digest": embed_digest,
                "vectors_b64": base64.b64encode(vec_bytes).decode("ascii"),
            }
            raw = canonical_json(payload)
            aad = archive_aad(archive_id, seq, archive_root, embed_digest)
        else:
            raw = canonical_json(ordered)
            aad = archive_aad(archive_id, seq, archive_root)
        bucket = choose_bucket(len(raw))
        padded = pad(raw, bucket)
        nonce, ct = aead.seal(bytes.fromhex(archive_subkey), padded, aad)
        key = blob_key(archive_id, seq)
        self.blobs[key] = nonce + ct
        return key

    def apply_delta_with_vectors(
        self,
        subject: Subject | None,
        delta: JsonObject,
        kind: str,
    ) -> tuple[str, int, str, str, dict[str, JsonObject], Int8Array]:
        """Apply a validated `archive_delta`, compute/reuse in-TEE vectors,
        persist an immutable blob, and return
        `(archive_id, seq, archive_root, archive_subkey, next_cards, next_vectors)`."""
        base_seq: int = delta["base_seq"]
        reusable: dict[str, Int8Array] = {}
        if base_seq == 0:
            cur_cards: dict[str, JsonObject] = {}
            cur_seq = 0
        else:
            cur_seq = subject.archive_seq if subject is not None else 0
            need(base_seq == cur_seq, "old_version", "stale archive base_seq")
            assert subject is not None  # noqa: S101 - base_seq > 0 == cur_seq implies subject exists
            cur_cards, cached_digest, cached_vecs = self._open_payload(subject)
            want_digest = self.blob_embed_digest
            if (
                cached_vecs is not None
                and cached_digest is not None
                and want_digest is not None
                and cached_digest == want_digest
            ):
                for idx, cid in enumerate(sorted(cur_cards)):
                    reusable[cid] = cached_vecs[idx]

        next_cards, new_seq, new_root = pack_v2.apply_archive_delta(cur_cards, cur_seq, delta, kind)

        if (
            base_seq == 0
            or subject is None
            or subject.archive_id is None
            or subject.archive_subkey is None
        ):
            archive_id = secrets.token_hex(16)
            archive_subkey = aead.new_key().hex()
        else:
            archive_id = subject.archive_id
            archive_subkey = subject.archive_subkey

        ordered_next = [next_cards[k] for k in sorted(next_cards)]
        unchanged = {
            cid: vec
            for cid, vec in reusable.items()
            if cid in next_cards and cur_cards.get(cid) == next_cards[cid]
        }
        if self.embedder is not None:
            next_vecs = _embed_cards(self.embedder, ordered_next, unchanged)
        else:
            next_vecs = np.empty((0, 0), dtype=np.int8)

        digest_to_bind = self.blob_embed_digest
        self.save(
            archive_id,
            new_seq,
            new_root,
            archive_subkey,
            next_cards,
            vectors=next_vecs if digest_to_bind is not None else None,
            embed_digest=digest_to_bind,
        )
        return archive_id, new_seq, new_root, archive_subkey, next_cards, next_vecs

    def apply_delta(
        self,
        subject: Subject | None,
        delta: JsonObject,
        kind: str,
    ) -> tuple[str, int, str, str]:
        """Apply a validated `archive_delta`, persist an immutable blob, and
        return `(archive_id, seq, archive_root, archive_subkey)`.

        Existing committed blobs are never overwritten in place.
        """
        archive_id, new_seq, new_root, archive_subkey, _, _ = self.apply_delta_with_vectors(
            subject, delta, kind
        )
        return archive_id, new_seq, new_root, archive_subkey

    def delete_archive(self, archive_id: str) -> int:
        """Delete all blobs belonging to `archive_id`. Return number deleted."""
        removed = 0
        for key in list(self.blobs):
            parsed = parse_blob_key(key)
            if parsed is not None and parsed[0] == archive_id:
                del self.blobs[key]
                removed += 1
        return removed

    def gc_after_cosign(
        self,
        committed: Mapping[str, int],
        working: Mapping[str, int],
        pending: Iterable[Mapping[str, int]] = (),
    ) -> int:
        """Delete superseded `seq < committed_seq` blobs and unreferenced
        archive IDs after an epoch is cosigned."""
        pending_ids: set[str] = set()
        for snap_refs in pending:
            pending_ids.update(snap_refs)
        removed = 0
        for key in list(self.blobs):
            parsed = parse_blob_key(key)
            if parsed is None:
                continue
            aid, seq = parsed
            if aid in committed:
                if seq < committed[aid]:
                    del self.blobs[key]
                    removed += 1
            elif aid not in working and aid not in pending_ids:
                del self.blobs[key]
                removed += 1
        return removed

    def gc_after_restart(self, keep_pairs: set[tuple[str, int]]) -> int:
        """Delete abandoned blobs not referenced by the restored epoch (or any
        retained pending epochs)."""
        removed = 0
        for key in list(self.blobs):
            parsed = parse_blob_key(key)
            if parsed is not None and parsed not in keep_pairs:
                del self.blobs[key]
                removed += 1
        return removed
