"""Two-tier sealed Tier-2 archive store (spec/pack-v2.md section 5).

Immutable blobs keyed by `f"{archive_id}.{seq:012d}"` live on untrusted host
disk (`Host.blobs` / `DiskBlobs`), padded to power-of-2 buckets (4 KiB..4 MiB)
and encrypted with ChaCha20-Poly1305 under each subject's per-archive random
32-byte `archive_subkey` stored in the Hot Ledger.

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

import re
import secrets
from collections.abc import Iterable, Mapping, MutableMapping
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag

from anagram.core.canonical import CanonicalError, JsonObject, canonical_json, loads_canonical
from anagram.core.crypto import aead
from anagram.core.crypto.hashing import tagged_message
from anagram.network.formats import pack_v2
from anagram.network.formats.strict import Refused, need, pad, unpad
from anagram.network.matching.enclave.ledger import Subject

TAG_ARCHIVE_AAD = "anagram/v1/enclave/archive"
# Power-of-2 padding buckets from 4 KiB to 4 MiB inclusive.
ARCHIVE_BUCKETS: tuple[int, ...] = tuple(1 << k for k in range(12, 23))
BLOB_KEY = re.compile(r"^([0-9a-f]{32})\.([0-9]{12})$")
AEAD_TAG_LEN = 16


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


def archive_aad(archive_id: str, seq: int, archive_root: str) -> bytes:
    """Unambiguous AEAD associated data binding `(archive_id, seq, archive_root)`."""
    meta = {"archive_id": archive_id, "archive_root": archive_root, "seq": seq}
    return tagged_message(TAG_ARCHIVE_AAD, canonical_json(meta))


def choose_bucket(plaintext_len: int) -> int:
    """Smallest power-of-2 bucket (4 KiB..4 MiB) holding `u32(len) || plaintext`."""
    for bucket in ARCHIVE_BUCKETS:
        if plaintext_len + 4 <= bucket:
            return bucket
    raise Refused("too_large", f"archive of {plaintext_len} bytes exceeds largest bucket")


@dataclass
class ArchiveStore:
    """Seals, loads, updates, and garbage-collects Tier-2 archive blobs."""

    blobs: MutableMapping[str, bytes]

    def load(self, subject: Subject) -> dict[str, JsonObject]:
        """Load and fail-closed verify all archive cards for `subject`.

        Returns `{}` when the subject has no archive (`archive_id is None` and
        `archive_seq == 0`). Raises `ArchiveError` on any missing blob,
        tampering, rollback, or `archive_root` mismatch.
        """
        if subject.archive_id is None and subject.archive_seq == 0:
            if subject.archive_root is not None or subject.archive_subkey is not None:
                raise ArchiveError("inconsistent archive metadata")
            return {}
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
        aad = archive_aad(subject.archive_id, subject.archive_seq, subject.archive_root)
        try:
            subkey = bytes.fromhex(subject.archive_subkey)
            padded = aead.open_sealed(subkey, nonce, ciphertext, aad)
        except (InvalidTag, ValueError) as exc:
            raise ArchiveError("archive decryption or authentication failed") from exc
        try:
            plain = unpad(padded)
            items = loads_canonical(plain)
        except (Refused, CanonicalError, ValueError) as exc:
            raise ArchiveError("corrupt archive payload") from exc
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
        if pack_v2.compute_archive_root(cards) != subject.archive_root:
            raise ArchiveError("archive_root mismatch")
        return cards

    def save(
        self,
        archive_id: str,
        seq: int,
        archive_root: str,
        archive_subkey: str,
        cards: Mapping[str, JsonObject],
    ) -> str:
        """Seal `cards` into an immutable bucket-padded blob and write to `blobs`."""
        ordered = [cards[k] for k in sorted(cards)]
        raw = canonical_json(ordered)
        bucket = choose_bucket(len(raw))
        padded = pad(raw, bucket)
        aad = archive_aad(archive_id, seq, archive_root)
        nonce, ct = aead.seal(bytes.fromhex(archive_subkey), padded, aad)
        key = blob_key(archive_id, seq)
        self.blobs[key] = nonce + ct
        return key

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
        base_seq: int = delta["base_seq"]
        if base_seq == 0:
            cur_cards: dict[str, JsonObject] = {}
            cur_seq = 0
        else:
            cur_seq = subject.archive_seq if subject is not None else 0
            need(base_seq == cur_seq, "old_version", "stale archive base_seq")
            assert subject is not None  # noqa: S101 - base_seq > 0 == cur_seq implies subject exists
            cur_cards = self.load(subject)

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

        self.save(archive_id, new_seq, new_root, archive_subkey, next_cards)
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
