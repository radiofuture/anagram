"""State epochs and commit before output (spec/enclave-trust.md 6.2, 6.3).

The writer keeps the ledger in memory and writes one whole snapshot at each
10-minute epoch. Nothing that leaves the enclave (a receipt, a day batch)
is released before a cosigned checkpoint holds an epoch that holds it. A
restart goes back to the latest cosigned epoch, so "both or neither" holds
across a crash: either both reveal items are in that epoch, or neither is
(W4 findings H-b, H-c).

`Journal` does not seal: the caller passes `seal` and `unseal` (the
enclave seals each snapshot with the line's state key; the reference
script of the vectors keeps plain bytes).

When `blobs` is attached (Tier-2 archive storage, spec/pack-v2.md section 5),
`cosign()` garbage-collects superseded `seq < committed_seq` blobs after an
epoch is cosigned, and `restart()` cleans abandoned `seq > committed_seq`
blobs.
"""

from __future__ import annotations

from collections.abc import Callable, MutableMapping
from dataclasses import dataclass, field

from anagram.core.canonical import CanonicalError, JsonObject, canonical_json, loads_canonical
from anagram.network.formats.strict import Refused
from anagram.network.matching.enclave.archive import ArchiveStore
from anagram.network.matching.enclave.ledger import Ledger


def _same(_counter: int, data: bytes) -> bytes:
    return data


def _ledger_archives(ledger: Ledger) -> dict[str, int]:
    return {
        s.archive_id: s.archive_seq
        for s in ledger.subjects.values()
        if s.archive_id is not None and s.archive_seq > 0
    }


def _json_archives(obj: JsonObject) -> dict[str, int]:
    out: dict[str, int] = {}
    subjects = obj.get("subjects")
    if not isinstance(subjects, dict):
        return out
    for v in subjects.values():
        if not isinstance(v, dict):
            continue
        aid = v.get("archive_id")
        seq = v.get("archive_seq", 0)
        if isinstance(aid, str) and isinstance(seq, int) and seq > 0:
            out[aid] = seq
    return out


@dataclass
class Journal:
    ledger: Ledger = field(default_factory=Ledger)
    counter: int = 0  # the counter of the next state epoch
    cosigned: int = -1  # the latest counter in a cosigned checkpoint
    snapshots: MutableMapping[int, bytes] = field(default_factory=dict)  # host storage (sealed)
    blobs: MutableMapping[str, bytes] = field(default_factory=dict)  # host storage (Tier-2 blobs)
    seal: Callable[[int, bytes], bytes] = _same
    unseal: Callable[[int, bytes], bytes] = _same

    def epoch(self) -> tuple[int, bytes]:
        """Write the snapshot of the next epoch. Return (counter, stored bytes)."""
        stored = self.seal(self.counter, canonical_json(self.ledger.to_json()))
        self.snapshots[self.counter] = stored
        self.counter += 1
        return self.counter - 1, stored

    def _snapshot_archives(self, counter: int) -> dict[str, int] | None:
        raw_sealed = self.snapshots.get(counter)
        if raw_sealed is None:
            return None
        try:
            raw = self.unseal(counter, raw_sealed)
            obj = loads_canonical(raw)
        except (Refused, CanonicalError, ValueError):
            return None
        return _json_archives(obj) if isinstance(obj, dict) else None

    def cosign(self, counter: int) -> None:
        """A cosigned checkpoint holds the epoch `counter`."""
        if counter >= self.counter:
            raise ValueError("an epoch that was not written cannot be cosigned")
        self.cosigned = max(self.cosigned, counter)
        for old in [c for c in self.snapshots if c < self.cosigned]:
            del self.snapshots[old]
        self._gc_blobs_on_cosign()

    def _gc_blobs_on_cosign(self) -> None:
        if not self.blobs or self.cosigned < 0:
            return
        committed = self._snapshot_archives(self.cosigned)
        if committed is None:
            return
        pending = [
            refs
            for c in sorted(self.snapshots)
            if c > self.cosigned and (refs := self._snapshot_archives(c)) is not None
        ]
        ArchiveStore(self.blobs).gc_after_cosign(committed, _ledger_archives(self.ledger), pending)

    def gc_blobs_on_restart(self, *, keep_pending: bool = False) -> None:
        """Remove abandoned blobs not referenced by the restored epoch (or
        retained pending epochs when `keep_pending` is True)."""
        if not self.blobs:
            return
        keep_pairs: set[tuple[str, int]] = set(_ledger_archives(self.ledger).items())
        if keep_pending:
            for c in sorted(self.snapshots):
                if c > self.cosigned:
                    refs = self._snapshot_archives(c)
                    if refs is not None:
                        keep_pairs.update(refs.items())
        ArchiveStore(self.blobs).gc_after_restart(keep_pairs)

    def restart(self, *, keep_pending: bool = False) -> None:
        """Lose the working state; load the latest cosigned snapshot.
        When `keep_pending` is True, snapshots with counter > cosigned are kept
        on disk so an already-logged pre-crash epoch can still be loaded once
        cosigned."""
        if self.cosigned < 0:
            self.ledger = Ledger()
        else:
            raw = self.unseal(self.cosigned, self.snapshots[self.cosigned])
            self.ledger = Ledger.from_json(loads_canonical(raw))
        if not keep_pending:
            for later in [c for c in self.snapshots if c > self.cosigned]:
                del self.snapshots[later]
        self.gc_blobs_on_restart(keep_pending=keep_pending)
        self.counter = self.cosigned + 1
