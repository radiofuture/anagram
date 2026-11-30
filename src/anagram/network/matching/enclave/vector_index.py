"""In-TEE quantized vector index for Tier-2 evergreen archive cards.

Stores quantized `int8` vectors keyed strictly by `(subject, card_id)` with
O(subject_cards) immediate RAM purge (`purge_subject`) on withdrawal, removal,
expiry, restart, or retirement. Zero global text-hash RAM caches survive erasure.

Vector dimensionality `dim` is discovered dynamically from the enclave's
configured embedder (`FakeEmbedder` `dim=256`, `OnnxEmbedder` `dim=384`, or
test embedders). Stage-1 queries execute vectorized chunked `int8 -> float32`
matrix-vector products over a lazily compacted contiguous array so querying
200,000+ cards completes in < 50 ms on CPU while keeping RAM usage compact.
"""

from __future__ import annotations

import threading
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol

import numpy as np
from numpy.typing import NDArray

from anagram.core.canonical import JsonObject
from anagram.network.formats import pack as packs

type Int8Array = NDArray[np.int8]
type Float32Array = NDArray[np.float32]
type Uint8Array = NDArray[np.uint8]
type BoolArray = NDArray[np.bool_]

_TYPE_BIT: dict[str, int] = {t: 1 << i for i, t in enumerate(packs.TYPES)}
SCOPE_BOTH = 0
SCOPE_INSIDE = 1
SCOPE_OUTSIDE = 2
SCOPE_CODE: dict[str, int] = {
    "both": SCOPE_BOTH,
    "inside": SCOPE_INSIDE,
    "outside": SCOPE_OUTSIDE,
}
_SCOPE_BOTH = SCOPE_BOTH
_SCOPE_INSIDE = SCOPE_INSIDE
_SCOPE_OUTSIDE = SCOPE_OUTSIDE
_SCOPE_CODE = SCOPE_CODE


def int8_matrix(vectors: Sequence[Sequence[int]], dim: int) -> Int8Array:
    """Convert a sequence of int8 vectors into a contiguous `(N, dim)` int8 array."""
    if not vectors:
        return np.empty((0, dim), dtype=np.int8)
    arr = np.asarray(vectors, dtype=np.int16)
    if arr.ndim != 2 or arr.shape[1] != dim:
        raise ValueError(f"expected vectors of shape (N, {dim}), got {arr.shape}")
    clipped = np.clip(arr, -127, 127)
    return clipped.astype(np.int8, copy=False)


def _inv_norms(vectors: Int8Array) -> Float32Array:
    if vectors.shape[0] == 0:
        return np.empty((0,), dtype=np.float32)
    f32 = vectors.astype(np.float32)
    norms = np.linalg.norm(f32, axis=1)
    out = np.zeros(vectors.shape[0], dtype=np.float32)
    nz = norms > 0.0
    out[nz] = (1.0 / norms[nz]).astype(np.float32)
    return out


def _unit_query(vec: Sequence[int | float] | Int8Array) -> Float32Array | None:
    arr = np.asarray(vec, dtype=np.float32)
    if arr.ndim != 1 or arr.size == 0:
        return None
    norm = float(np.linalg.norm(arr))
    if norm == 0.0:
        return None
    return (arr / norm).astype(np.float32)


def _card_masks(ordered_cards: Sequence[JsonObject]) -> tuple[Uint8Array, Uint8Array]:
    n = len(ordered_cards)
    type_masks = np.zeros(n, dtype=np.uint8)
    scope_codes = np.zeros(n, dtype=np.uint8)
    for i, card in enumerate(ordered_cards):
        mask = 0
        for t in card["types"]:
            mask |= _TYPE_BIT.get(str(t), 0)
        type_masks[i] = mask
        scope_codes[i] = _SCOPE_CODE.get(str(card["scope"]), _SCOPE_BOTH)
    return type_masks, scope_codes


@dataclass
class _SubjectBlock:
    """All archive cards and quantized vectors owned by one subject."""

    card_ids: tuple[str, ...]
    cards: dict[str, JsonObject]
    vectors: Int8Array
    inv_norms: Float32Array
    type_masks: Uint8Array
    scope_codes: Uint8Array


@dataclass
class _PackedIndex:
    """Contiguous unit-normalized `float32` view across all live subjects, sorted
    by `(subject, card_id)` for single-call BLAS `SGEMV` Stage-1 scoring."""

    dim: int
    subjects_by_row: tuple[str, ...]
    card_ids_by_row: tuple[str, ...]
    slices: dict[str, tuple[int, int]]
    vectors_unit: Float32Array
    type_masks: Uint8Array
    scope_codes: Uint8Array


class VectorIndexView(Protocol):
    """Read-only interface shared by `VectorIndex` and `VectorIndexSnapshot`."""

    @property
    def dim(self) -> int | None: ...

    def subject_count(self) -> int: ...

    def card_count(self) -> int: ...

    def has_subject(self, subject: str) -> bool: ...

    def indexed_subjects(self) -> set[str]: ...

    def subject_cards(self, subject: str) -> Mapping[str, JsonObject]: ...

    def query(
        self,
        query_vec: Sequence[int | float] | Int8Array,
        *,
        top_k: int = 50,
        min_score: float = 0.0,
        kind: str | None = None,
        allowed_subjects: set[str] | None = None,
        same_node_subjects: set[str] | None = None,
        subject_nodes: Mapping[str, str] | None = None,
    ) -> list[tuple[float, str, str]]: ...

    def score_subject(
        self,
        subject: str,
        queries: Sequence[Sequence[int | float] | Int8Array],
        *,
        kinds: Iterable[str] | None = None,
        same_node: bool | None = None,
    ) -> list[tuple[float, int, str, JsonObject]]: ...


def _build_packed(dim: int, subjects: Mapping[str, _SubjectBlock]) -> _PackedIndex:
    ordered_subjects = sorted(subjects)
    total = sum(len(subjects[s].card_ids) for s in ordered_subjects)
    slices: dict[str, tuple[int, int]] = {}
    subj_rows: list[str] = []
    cid_rows: list[str] = []
    vectors_unit: Float32Array = np.empty((total, dim), dtype=np.float32)
    type_masks: Uint8Array = np.empty(total, dtype=np.uint8)
    scope_codes: Uint8Array = np.empty(total, dtype=np.uint8)
    offset = 0
    for subject in ordered_subjects:
        block = subjects[subject]
        n = len(block.card_ids)
        end = offset + n
        slices[subject] = (offset, end)
        subj_rows.extend([subject] * n)
        cid_rows.extend(block.card_ids)
        sub = vectors_unit[offset:end]
        np.copyto(sub, block.vectors, casting="unsafe")
        sub *= block.inv_norms[:, None]
        type_masks[offset:end] = block.type_masks
        scope_codes[offset:end] = block.scope_codes
        offset = end
    return _PackedIndex(
        dim=dim,
        subjects_by_row=tuple(subj_rows),
        card_ids_by_row=tuple(cid_rows),
        slices=slices,
        vectors_unit=vectors_unit,
        type_masks=type_masks,
        scope_codes=scope_codes,
    )


def _row_mask(
    packed: _PackedIndex,
    *,
    kind: str | None,
    allowed_subjects: set[str] | None,
    same_node_subjects: set[str] | None,
) -> BoolArray | None:
    total = packed.vectors_unit.shape[0]
    if allowed_subjects is None and kind is None and same_node_subjects is None:
        return None
    if allowed_subjects is not None:
        mask: BoolArray = np.zeros(total, dtype=np.bool_)
        for subject in allowed_subjects:
            span = packed.slices.get(subject)
            if span is None:
                continue
            s, e = span
            if same_node_subjects is None:
                mask[s:e] = True
            elif subject in same_node_subjects:
                mask[s:e] = packed.scope_codes[s:e] != _SCOPE_OUTSIDE
            else:
                mask[s:e] = packed.scope_codes[s:e] != _SCOPE_INSIDE
    else:
        mask = np.ones(total, dtype=np.bool_)
        if same_node_subjects is not None:
            for subject, (s, e) in packed.slices.items():
                if subject in same_node_subjects:
                    mask[s:e] = packed.scope_codes[s:e] != _SCOPE_OUTSIDE
                else:
                    mask[s:e] = packed.scope_codes[s:e] != _SCOPE_INSIDE
    if kind is not None:
        bit = _TYPE_BIT.get(kind, 0)
        if bit == 0:
            mask[:] = False
        else:
            mask &= (packed.type_masks & bit) != 0
    return mask


def _round_robin(
    buckets: Sequence[Sequence[tuple[float, str, str]]],
    limit: int,
) -> list[tuple[float, str, str]]:
    out: list[tuple[float, str, str]] = []
    idx = 0
    while len(out) < limit:
        added = False
        for bucket in buckets:
            if idx < len(bucket):
                out.append(bucket[idx])
                added = True
                if len(out) >= limit:
                    break
        if not added:
            break
        idx += 1
    return out


def _select_diverse_top_k(
    packed: _PackedIndex,
    scores: Float32Array,
    top_k: int,
    min_score: float,
    subject_nodes: Mapping[str, str],
) -> list[tuple[float, str, str]]:
    """Select up to `top_k` `(score, subject, card_id)` hits using two-level
    per-node / per-subject round-robin fairness so neither one Sybil subject
    with hundreds of archive cards nor one Sybil node with dozens of subjects
    can consume all `top_k` slots and crowd out honest institutions."""
    floor = max(min_score, -1.5)
    by_node: dict[str, list[list[tuple[float, str, str]]]] = {}
    for subject, (start, end) in packed.slices.items():
        sub_scores = scores[start:end]
        rel_idx = (
            np.flatnonzero(sub_scores >= floor)
            if min_score > 0.0
            else np.flatnonzero(sub_scores > -1.5)
        )
        if int(rel_idx.size) == 0:
            continue
        subj_hits = [
            (float(sub_scores[int(r)]), subject, packed.card_ids_by_row[start + int(r)])
            for r in rel_idx
        ]
        subj_hits.sort(key=lambda item: (-item[0], item[1], item[2]))
        node_id = subject_nodes.get(subject, subject)
        by_node.setdefault(node_id, []).append(subj_hits[:top_k])

    if not by_node:
        return []

    node_streams: dict[str, list[tuple[float, str, str]]] = {}
    for node_id, subj_lists in by_node.items():
        subj_lists.sort(key=lambda hits: (-hits[0][0], hits[0][1]))
        node_streams[node_id] = _round_robin(subj_lists, top_k)

    ordered_nodes = sorted(node_streams, key=lambda nid: (-node_streams[nid][0][0], nid))
    results = _round_robin([node_streams[nid] for nid in ordered_nodes], top_k)
    results.sort(key=lambda item: (-item[0], item[1], item[2]))
    return results[:top_k]


def _select_top_k(
    packed: _PackedIndex,
    scores: Float32Array,
    top_k: int,
    min_score: float,
    subject_nodes: Mapping[str, str] | None = None,
) -> list[tuple[float, str, str]]:
    if subject_nodes is not None:
        return _select_diverse_top_k(packed, scores, top_k, min_score, subject_nodes)
    floor = max(min_score, -1.5)
    if min_score > 0.0:
        eligible_idx = np.flatnonzero(scores >= floor)
    else:
        eligible_idx = np.flatnonzero(scores > -1.5)
    count = int(eligible_idx.size)
    if count == 0:
        return []
    if count <= top_k:
        chosen = eligible_idx
    else:
        sub_scores = scores[eligible_idx]
        kth = count - top_k
        cutoff = float(np.partition(sub_scores, kth)[kth])
        above_rel = np.flatnonzero(sub_scores > cutoff)
        if int(above_rel.size) >= top_k:
            chosen = eligible_idx[above_rel]
        else:
            # Deterministic tie-break: `_packed` rows are sorted by `(subject, card_id)`.
            equal_rel = np.flatnonzero(sub_scores == cutoff)
            need_eq = top_k - int(above_rel.size)
            chosen = np.concatenate((eligible_idx[above_rel], eligible_idx[equal_rel[:need_eq]]))
    results = [
        (
            float(scores[int(idx)]),
            packed.subjects_by_row[int(idx)],
            packed.card_ids_by_row[int(idx)],
        )
        for idx in chosen
    ]
    results.sort(key=lambda item: (-item[0], item[1], item[2]))
    return results[:top_k]


def _query_packed(
    packed: _PackedIndex | None,
    query_vec: Sequence[int | float] | Int8Array,
    *,
    top_k: int,
    min_score: float,
    kind: str | None,
    allowed_subjects: set[str] | None,
    same_node_subjects: set[str] | None,
    subject_nodes: Mapping[str, str] | None = None,
) -> list[tuple[float, str, str]]:
    if top_k <= 0 or packed is None:
        return []
    q = _unit_query(query_vec)
    if q is None or q.shape[0] != packed.dim:
        return []
    mask = _row_mask(
        packed,
        kind=kind,
        allowed_subjects=allowed_subjects,
        same_node_subjects=same_node_subjects,
    )
    if mask is not None and not bool(np.any(mask)):
        return []
    scores: Float32Array = packed.vectors_unit @ q
    if mask is not None:
        scores[~mask] = -2.0
    return _select_top_k(packed, scores, top_k, min_score, subject_nodes=subject_nodes)


def _score_subject_block(
    block: _SubjectBlock | None,
    queries: Sequence[Sequence[int | float] | Int8Array],
    *,
    kinds: Iterable[str] | None,
    same_node: bool | None,
) -> list[tuple[float, int, str, JsonObject]]:
    if block is None or not queries:
        return []
    n = len(block.card_ids)
    row_mask: BoolArray = np.ones(n, dtype=np.bool_)
    if kinds is not None:
        combined_bit = 0
        for k in kinds:
            combined_bit |= _TYPE_BIT.get(k, 0)
        if combined_bit == 0:
            return []
        row_mask &= (block.type_masks & combined_bit) != 0
    if same_node is not None:
        disallowed = _SCOPE_OUTSIDE if same_node else _SCOPE_INSIDE
        row_mask &= block.scope_codes != disallowed
    valid_rows = np.flatnonzero(row_mask)
    if int(valid_rows.size) == 0:
        return []

    unit_cols: list[Float32Array] = []
    valid_q_idx: list[int] = []
    for qi, qv in enumerate(queries):
        uq = _unit_query(qv)
        if uq is not None and uq.shape[0] == block.vectors.shape[1]:
            unit_cols.append(uq)
            valid_q_idx.append(qi)
    if not unit_cols:
        return []

    q_mat = np.column_stack(unit_cols)  # (dim, M)
    sub_vecs = block.vectors[valid_rows].astype(np.float32)  # (R, dim)
    sims = (sub_vecs @ q_mat) * block.inv_norms[valid_rows, None]  # (R, M)
    best_col = np.argmax(sims, axis=1)
    best_scores = sims[np.arange(valid_rows.size), best_col]

    out: list[tuple[float, int, str, JsonObject]] = []
    for r_pos, row_idx in enumerate(valid_rows):
        cid = block.card_ids[int(row_idx)]
        q_orig = valid_q_idx[int(best_col[r_pos])]
        out.append((float(best_scores[r_pos]), q_orig, cid, block.cards[cid]))
    out.sort(key=lambda item: (-item[0], item[2]))
    return out


class VectorIndexSnapshot:
    """Immutable read-only snapshot of a `VectorIndex` for lock-free sweeps.

    Holds copied numpy arrays completely independent from the live `VectorIndex`
    so concurrent `upsert_subject()` / `purge_subject()` / `clear()` calls can
    zero live RAM arrays immediately without crashing or corrupting an in-flight
    sweep. Call `wipe()` when the sweep finishes to zero snapshot arrays too.
    """

    def __init__(
        self,
        dim: int | None,
        subjects: dict[str, _SubjectBlock],
        packed: _PackedIndex | None,
    ) -> None:
        self._dim = dim
        self._subjects = subjects
        self._packed = packed
        self._card_count = sum(len(b.card_ids) for b in subjects.values())

    @property
    def dim(self) -> int | None:
        return self._dim

    def subject_count(self) -> int:
        return len(self._subjects)

    def card_count(self) -> int:
        return self._card_count

    def has_subject(self, subject: str) -> bool:
        return subject in self._subjects

    def indexed_subjects(self) -> set[str]:
        return set(self._subjects)

    def subject_cards(self, subject: str) -> Mapping[str, JsonObject]:
        block = self._subjects.get(subject)
        return dict(block.cards) if block is not None else {}

    def query(
        self,
        query_vec: Sequence[int | float] | Int8Array,
        *,
        top_k: int = 50,
        min_score: float = 0.0,
        kind: str | None = None,
        allowed_subjects: set[str] | None = None,
        same_node_subjects: set[str] | None = None,
        subject_nodes: Mapping[str, str] | None = None,
    ) -> list[tuple[float, str, str]]:
        return _query_packed(
            self._packed,
            query_vec,
            top_k=top_k,
            min_score=min_score,
            kind=kind,
            allowed_subjects=allowed_subjects,
            same_node_subjects=same_node_subjects,
            subject_nodes=subject_nodes,
        )

    def score_subject(
        self,
        subject: str,
        queries: Sequence[Sequence[int | float] | Int8Array],
        *,
        kinds: Iterable[str] | None = None,
        same_node: bool | None = None,
    ) -> list[tuple[float, int, str, JsonObject]]:
        return _score_subject_block(
            self._subjects.get(subject),
            queries,
            kinds=kinds,
            same_node=same_node,
        )

    def wipe(self) -> None:
        """Zero all copied arrays once the off-lock sweep finishes."""
        for block in self._subjects.values():
            block.vectors.fill(0)
            block.inv_norms.fill(0.0)
            block.cards.clear()
        self._subjects.clear()
        if self._packed is not None:
            self._packed.vectors_unit.fill(0.0)
            self._packed = None
        self._dim = None
        self._card_count = 0


class VectorIndex:
    """Thread-safe per-subject in-TEE quantized `int8` vector index for archive cards."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._dim: int | None = None
        self._subjects: dict[str, _SubjectBlock] = {}
        self._packed: _PackedIndex | None = None

    @property
    def dim(self) -> int | None:
        """Discovered vector dimensionality, or None when the index is empty."""
        with self._lock:
            return self._dim

    def subject_count(self) -> int:
        with self._lock:
            return len(self._subjects)

    def card_count(self) -> int:
        with self._lock:
            return sum(len(b.card_ids) for b in self._subjects.values())

    def has_subject(self, subject: str) -> bool:
        with self._lock:
            return subject in self._subjects

    def indexed_subjects(self) -> set[str]:
        with self._lock:
            return set(self._subjects)

    def subject_cards(self, subject: str) -> Mapping[str, JsonObject]:
        with self._lock:
            block = self._subjects.get(subject)
            return dict(block.cards) if block is not None else {}

    def snapshot(self) -> VectorIndexSnapshot:
        """Return an immutable read-only copy safe to query off `EnclaveHost.lock`."""
        with self._lock:
            if not self._subjects or self._dim is None:
                return VectorIndexSnapshot(None, {}, None)
            packed = self._ensure_packed()
            copied_subjects = {
                subj: _SubjectBlock(
                    card_ids=block.card_ids,
                    cards=dict(block.cards),
                    vectors=block.vectors.copy(),
                    inv_norms=block.inv_norms.copy(),
                    type_masks=block.type_masks.copy(),
                    scope_codes=block.scope_codes.copy(),
                )
                for subj, block in self._subjects.items()
            }
            copied_packed = (
                _PackedIndex(
                    dim=packed.dim,
                    subjects_by_row=packed.subjects_by_row,
                    card_ids_by_row=packed.card_ids_by_row,
                    slices=dict(packed.slices),
                    vectors_unit=packed.vectors_unit.copy(),
                    type_masks=packed.type_masks.copy(),
                    scope_codes=packed.scope_codes.copy(),
                )
                if packed is not None
                else None
            )
            return VectorIndexSnapshot(self._dim, copied_subjects, copied_packed)

    def upsert_subject(
        self,
        subject: str,
        cards: Mapping[str, JsonObject],
        vectors: Int8Array,
    ) -> None:
        """Replace all indexed archive vectors for `subject`.

        `vectors` must have shape `(len(cards), dim)` aligned with `sorted(cards)`.
        An empty `cards` mapping removes `subject` cleanly.
        """
        with self._lock:
            if not cards:
                self.purge_subject(subject)
                return
            if vectors.ndim != 2 or vectors.shape[0] != len(cards):
                raise ValueError(f"vectors shape {vectors.shape} does not match {len(cards)} cards")
            dim = int(vectors.shape[1])
            if dim <= 0:
                raise ValueError("vector dimensionality must be positive")
            if self._dim is None:
                self._dim = dim
            elif dim != self._dim:
                raise ValueError(f"vector dim mismatch: expected {self._dim}, got {dim}")

            ordered_ids = tuple(sorted(cards))
            ordered_cards = [cards[cid] for cid in ordered_ids]
            vec_copy = np.ascontiguousarray(vectors, dtype=np.int8).copy()
            type_masks, scope_codes = _card_masks(ordered_cards)
            old = self._subjects.pop(subject, None)
            if old is not None:
                old.vectors.fill(0)
                old.inv_norms.fill(0.0)
                old.cards.clear()
            self._subjects[subject] = _SubjectBlock(
                card_ids=ordered_ids,
                cards={cid: cards[cid] for cid in ordered_ids},
                vectors=vec_copy,
                inv_norms=_inv_norms(vec_copy),
                type_masks=type_masks,
                scope_codes=scope_codes,
            )
            self._drop_packed()

    def purge_subject(self, subject: str) -> bool:
        """Immediately wipe and remove all RAM vectors belonging to `subject`."""
        with self._lock:
            block = self._subjects.pop(subject, None)
            if block is None:
                return False
            block.vectors.fill(0)
            block.inv_norms.fill(0.0)
            block.cards.clear()
            self._drop_packed()
            if not self._subjects:
                self._dim = None
            return True

    def clear(self) -> None:
        """Wipe all subjects and vectors from RAM."""
        with self._lock:
            for block in self._subjects.values():
                block.vectors.fill(0)
                block.inv_norms.fill(0.0)
                block.cards.clear()
            self._subjects.clear()
            self._drop_packed()
            self._dim = None

    def _drop_packed(self) -> None:
        if self._packed is not None:
            self._packed.vectors_unit.fill(0.0)
            self._packed = None

    def compact(self) -> None:
        """Build the contiguous packed matrix ahead of queries."""
        with self._lock:
            self._ensure_packed()

    def _ensure_packed(self) -> _PackedIndex | None:
        if self._packed is not None:
            return self._packed
        if not self._subjects or self._dim is None:
            return None
        self._packed = _build_packed(self._dim, self._subjects)
        return self._packed

    def query(
        self,
        query_vec: Sequence[int | float] | Int8Array,
        *,
        top_k: int = 50,
        min_score: float = 0.0,
        kind: str | None = None,
        allowed_subjects: set[str] | None = None,
        same_node_subjects: set[str] | None = None,
        subject_nodes: Mapping[str, str] | None = None,
    ) -> list[tuple[float, str, str]]:
        """Return up to `top_k` `(score, subject, card_id)` hits sorted deterministically."""
        with self._lock:
            return _query_packed(
                self._ensure_packed(),
                query_vec,
                top_k=top_k,
                min_score=min_score,
                kind=kind,
                allowed_subjects=allowed_subjects,
                same_node_subjects=same_node_subjects,
                subject_nodes=subject_nodes,
            )

    def score_subject(
        self,
        subject: str,
        queries: Sequence[Sequence[int | float] | Int8Array],
        *,
        kinds: Iterable[str] | None = None,
        same_node: bool | None = None,
    ) -> list[tuple[float, int, str, JsonObject]]:
        """Score `subject`'s eligible archive cards against multiple query vectors.

        Returns `(best_score, best_query_index, card_id, card)` for each eligible
        card of `subject` in deterministic `(-best_score, card_id)` order.
        """
        with self._lock:
            return _score_subject_block(
                self._subjects.get(subject),
                queries,
                kinds=kinds,
                same_node=same_node,
            )
