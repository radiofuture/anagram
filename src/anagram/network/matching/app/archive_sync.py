"""Client-side Tier-2 archive delta-sync manager (spec/pack-v2.md section 3).

Computes `(upserts, deletes)` diffs between the local evergreen archive and the
last-acknowledged enclave snapshot, chunks each daily upload into a canonical
JSON `archive_delta` frame of at most 40 KiB (`MAX_DELTA_BYTES`) so every
`anagram.pack.v2` upload fits strictly inside the 65,536-byte `0x01` envelope,
computes the post-delta `archive_root`, and automatically resets `acked_seq = 0`
for a clean `base_seq = 0` resync on `old_version` (when `pack.version` was
strictly newer than the last accepted pack) or after `total_loss`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from anagram.core.canonical import JsonObject, canonical_json
from anagram.network.formats import pack_v2

MAX_DELTA_BYTES = 40 * 1024  # 40 KiB canonical JSON ceiling per daily pack.v2 delta


@dataclass
class InflightDelta:
    """In-flight `pack.v2` upload metadata awaiting its enclave receipt."""

    pack_version: int
    base_seq: int
    seq: int
    archive_root: str | None
    deletes: list[str] = field(default_factory=list)
    upserts: dict[str, JsonObject] = field(default_factory=dict)

    def to_json(self) -> JsonObject:
        return {
            "archive_root": self.archive_root,
            "base_seq": self.base_seq,
            "deletes": list(self.deletes),
            "pack_version": self.pack_version,
            "seq": self.seq,
            "upserts": dict(self.upserts),
        }

    @classmethod
    def from_json(cls, raw: JsonObject) -> InflightDelta:
        return cls(
            pack_version=int(raw["pack_version"]),
            base_seq=int(raw["base_seq"]),
            seq=int(raw["seq"]),
            archive_root=raw.get("archive_root"),
            deletes=list(raw.get("deletes") or ()),
            upserts=dict(raw.get("upserts") or {}),
        )


@dataclass
class ArchiveSyncState:
    """Persisted client delta-sync state (stored inside encrypted app KV)."""

    acked_seq: int = 0
    acked_root: str | None = None
    acked_cards: dict[str, JsonObject] = field(default_factory=dict)
    last_accepted_version: int = 0
    inflight: dict[str, InflightDelta] = field(default_factory=dict)

    def to_json(self) -> JsonObject:
        return {
            "acked_cards": dict(self.acked_cards),
            "acked_root": self.acked_root,
            "acked_seq": self.acked_seq,
            "inflight": {d: entry.to_json() for d, entry in self.inflight.items()},
            "last_accepted_version": self.last_accepted_version,
        }

    @classmethod
    def from_json(cls, raw: object) -> ArchiveSyncState:
        if not isinstance(raw, dict):
            return cls()
        raw_inflight = raw.get("inflight")
        inflight: dict[str, InflightDelta] = {}
        if isinstance(raw_inflight, dict):
            for digest, item in raw_inflight.items():
                if isinstance(digest, str) and isinstance(item, dict):
                    inflight[digest] = InflightDelta.from_json(item)
        raw_acked = raw.get("acked_cards")
        acked_cards: dict[str, JsonObject] = dict(raw_acked) if isinstance(raw_acked, dict) else {}
        acked_root = raw.get("acked_root")
        return cls(
            acked_seq=int(raw.get("acked_seq", 0)),
            acked_root=acked_root if isinstance(acked_root, str) else None,
            acked_cards=acked_cards,
            last_accepted_version=int(raw.get("last_accepted_version", 0)),
            inflight=inflight,
        )


def _delta_size(
    base_seq: int,
    seq: int,
    deletes: list[str],
    upserts: list[JsonObject],
) -> int:
    probe: JsonObject = {
        "archive_root": "0" * 64,
        "base_seq": base_seq,
        "deletes": deletes,
        "seq": seq,
        "upserts": upserts,
    }
    return len(canonical_json(probe))


def _delta_frame_overhead(base_seq: int, seq: int) -> int:
    return _delta_size(base_seq, seq, [], [])


class ArchiveSyncManager:
    """Computes chunked `<= 40 KiB` `pack.v2` archive deltas and tracks receipts."""

    def __init__(
        self,
        state: ArchiveSyncState | None = None,
        *,
        max_delta_bytes: int = MAX_DELTA_BYTES,
    ) -> None:
        self.state = state if state is not None else ArchiveSyncState()
        self.max_delta_bytes = max_delta_bytes

    def reset(self) -> None:
        """Reset sync state to `acked_seq = 0` so the next upload performs a
        clean `base_seq = 0` full resync."""
        self.state.acked_seq = 0
        self.state.acked_root = None
        self.state.acked_cards = {}
        self.state.inflight.clear()

    def on_total_loss(self) -> None:
        """Reset after an enclave `total_loss` event."""
        self.reset()

    def remaining_changes(self, local_cards: Mapping[str, JsonObject]) -> tuple[int, int]:
        """Return `(pending_upserts, pending_deletes)` against acknowledged state."""
        if self.state.acked_seq == 0:
            return len(local_cards), 0
        acked = self.state.acked_cards
        deletes = sum(1 for cid in acked if cid not in local_cards)
        upserts = sum(1 for cid, card in local_cards.items() if acked.get(cid) != card)
        return upserts, deletes

    def _pack_chunk(
        self,
        base_seq: int,
        seq: int,
        pending_deletes: list[str],
        pending_upserts: list[JsonObject],
        acked_count: int,
        acked_ids: set[str],
        max_cards: int,
        budget: int,
    ) -> tuple[list[str], list[JsonObject]]:
        used = _delta_frame_overhead(base_seq, seq)
        chosen_deletes: list[str] = []
        for cid in pending_deletes:
            add = len(canonical_json(cid)) + (1 if chosen_deletes else 0)
            if used + add > budget:
                break
            chosen_deletes.append(cid)
            used += add

        chosen_upserts: list[JsonObject] = []
        net_count = acked_count - len(chosen_deletes)
        for card in pending_upserts:
            cid = str(card["id"])
            is_new = cid not in acked_ids
            if is_new and net_count + 1 > max_cards:
                continue
            add = len(canonical_json(card)) + (1 if chosen_upserts else 0)
            if used + add > budget:
                break
            chosen_upserts.append(card)
            used += add
            if is_new:
                net_count += 1

        while (
            chosen_upserts and _delta_size(base_seq, seq, chosen_deletes, chosen_upserts) > budget
        ):
            chosen_upserts.pop()
        while (
            chosen_deletes and _delta_size(base_seq, seq, chosen_deletes, chosen_upserts) > budget
        ):
            chosen_deletes.pop()
        return chosen_deletes, chosen_upserts

    def plan_delta(
        self,
        local_cards: Mapping[str, JsonObject],
        *,
        kind: str = "person",
        max_bytes: int | None = None,
    ) -> tuple[JsonObject | None, dict[str, JsonObject]]:
        """Build the next `<= 40 KiB` canonical JSON `archive_delta` frame.

        Returns `(delta, projected_cards)`, or `(None, acked_cards)` when the
        enclave archive already matches `local_cards`.
        """
        max_cards = pack_v2.ARCHIVE_MAX_CARDS[kind]
        if len(local_cards) > max_cards:
            raise ValueError(
                f"local archive has {len(local_cards)} cards, exceeding cap {max_cards}"
            )
        budget = (
            min(self.max_delta_bytes, max_bytes) if max_bytes is not None else self.max_delta_bytes
        )

        if self.state.acked_seq == 0:
            if not local_cards:
                return None, {}
            base_seq, seq = 0, 1
            base_cards: dict[str, JsonObject] = {}
            pending_deletes: list[str] = []
            pending_upserts = [local_cards[cid] for cid in sorted(local_cards)]
        else:
            base_seq = self.state.acked_seq
            seq = base_seq + 1
            base_cards = dict(self.state.acked_cards)
            pending_deletes = sorted(cid for cid in base_cards if cid not in local_cards)
            pending_upserts = [
                local_cards[cid]
                for cid in sorted(local_cards)
                if base_cards.get(cid) != local_cards[cid]
            ]
            if not pending_deletes and not pending_upserts:
                return None, base_cards

        chosen_deletes, chosen_upserts = self._pack_chunk(
            base_seq=base_seq,
            seq=seq,
            pending_deletes=pending_deletes,
            pending_upserts=pending_upserts,
            acked_count=len(base_cards),
            acked_ids=set(base_cards),
            max_cards=max_cards,
            budget=budget,
        )
        if not chosen_deletes and not chosen_upserts:
            raise ValueError("archive delta entry exceeds max_delta_bytes budget")

        projected = dict(base_cards)
        for cid in chosen_deletes:
            projected.pop(cid, None)
        for card in chosen_upserts:
            projected[str(card["id"])] = card

        archive_root = pack_v2.compute_archive_root(projected)
        delta: JsonObject = {
            "archive_root": archive_root,
            "base_seq": base_seq,
            "deletes": chosen_deletes,
            "seq": seq,
            "upserts": chosen_upserts,
        }
        return delta, projected

    def record_upload(self, digest: str, pack_version: int, delta: JsonObject | None) -> None:
        """Record an in-flight `pack.v2` upload keyed by its request `digest`."""
        if delta is None:
            self.state.inflight[digest] = InflightDelta(
                pack_version=pack_version,
                base_seq=self.state.acked_seq,
                seq=0,
                archive_root=None,
            )
            return
        self.state.inflight[digest] = InflightDelta(
            pack_version=pack_version,
            base_seq=int(delta["base_seq"]),
            seq=int(delta["seq"]),
            archive_root=str(delta["archive_root"]),
            deletes=list(delta["deletes"]),
            upserts={str(c["id"]): c for c in delta["upserts"]},
        )

    def on_reseal(self, old_digest: str, new_digest: str) -> None:
        """Re-key an in-flight delta after `EnclaveClient.reseal`."""
        entry = self.state.inflight.pop(old_digest, None)
        if entry is not None:
            self.state.inflight[new_digest] = entry

    def on_receipt(self, digest: str, status: str, reason: str | None) -> bool:
        """Apply an enclave receipt for `digest`.

        Returns `True` if `old_version` triggered an automatic reset to
        `acked_seq = 0` for a clean `base_seq = 0` resync.
        """
        entry = self.state.inflight.pop(digest, None)
        if entry is None:
            return False
        if status == "accepted":
            self.state.last_accepted_version = max(
                self.state.last_accepted_version, entry.pack_version
            )
            if entry.seq > 0:
                if entry.base_seq == 0:
                    self.state.acked_cards = dict(entry.upserts)
                else:
                    next_acked = dict(self.state.acked_cards)
                    for cid in entry.deletes:
                        next_acked.pop(cid, None)
                    next_acked.update(entry.upserts)
                    self.state.acked_cards = next_acked
                self.state.acked_seq = entry.seq
                self.state.acked_root = entry.archive_root
            return False
        if (
            status == "rejected"
            and reason == "old_version"
            and entry.pack_version > self.state.last_accepted_version
        ):
            self.reset()
            return True
        return False
