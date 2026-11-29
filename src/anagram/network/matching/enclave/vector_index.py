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

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

import numpy as np
from numpy.typing import NDArray

from anagram.core.canonical import JsonObject
from anagram.network.formats import pack as packs

type Int8Array = NDArray[np.int8]
type Float32Array = NDArray[np.float32]
type Uint8Array = NDArray[np.uint8]
type BoolArray = NDArray[np.bool_]

_TYPE_BIT: dict[str, int] = {t: 1 << i for i, t in enumerate(packs.TYPES)}
_SCOPE_BOTH = 0
_SCOPE_INSIDE = 1
_SCOPE_OUTSIDE = 2
_SCOPE_CODE: dict[str, int] = {
    "both": _SCOPE_BOTH,
    "inside": _SCOPE_INSIDE,
    "outside": _SCOPE_OUTSIDE,
}
_CHUNK_ROWS = 8_192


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


def _unit_query(vec: Sequence[int] | Int8Array) -> Float32Array | None:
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
    """Contiguous read-only view across all live subjects, sorted by `(subject, card_id)`."""

    dim: int
    subjects_by_row: tuple[str, ...]
    card_ids_by_row: tuple[str, ...]
    slices: dict[str, tuple[int, int]]
    vectors: Int8Array
    inv_norms: Float32Array
    type_masks: Uint8Array
    scope_codes: Uint8Array
    buf: Float32Array


class VectorIndex:
    """Per-subject in-TEE quantized `int8` vector index for archive cards."""

    def __init__(self) -> None:
        self._dim: int | None = None
        self._subjects: dict[str, _SubjectBlock] = {}
        self._packed: _PackedIndex | None = None

    @property
    def dim(self) -> int | None:
        """Discovered vector dimensionality, or None when the index is empty."""
        return self._dim

    def subject_count(self) -> int:
        return len(self._subjects)

    def card_count(self) -> int:
        return sum(len(b.card_ids) for b in self._subjects.values())

    def has_subject(self, subject: str) -> bool:
        return subject in self._subjects

    def indexed_subjects(self) -> set[str]:
        return set(self._subjects)

    def subject_cards(self, subject: str) -> Mapping[str, JsonObject]:
        block = self._subjects.get(subject)
        return block.cards if block is not None else {}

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
        for block in self._subjects.values():
            block.vectors.fill(0)
            block.inv_norms.fill(0.0)
            block.cards.clear()
        self._subjects.clear()
        self._drop_packed()
        self._dim = None

    def _drop_packed(self) -> None:
        if self._packed is not None:
            self._packed.vectors.fill(0)
            self._packed.buf.fill(0.0)
            self._packed = None

    def compact(self) -> None:
        """Build the contiguous packed matrix ahead of queries."""
        self._ensure_packed()

    def _ensure_packed(self) -> _PackedIndex | None:
        if self._packed is not None:
            return self._packed
        if not self._subjects or self._dim is None:
            return None
        dim = self._dim
        ordered_subjects = sorted(self._subjects)
        slices: dict[str, tuple[int, int]] = {}
        subj_rows: list[str] = []
        cid_rows: list[str] = []
        vec_parts: list[Int8Array] = []
        norm_parts: list[Float32Array] = []
        type_parts: list[Uint8Array] = []
        scope_parts: list[Uint8Array] = []
        offset = 0
        for subject in ordered_subjects:
            block = self._subjects[subject]
            n = len(block.card_ids)
            slices[subject] = (offset, offset + n)
            offset += n
            subj_rows.extend([subject] * n)
            cid_rows.extend(block.card_ids)
            vec_parts.append(block.vectors)
            norm_parts.append(block.inv_norms)
            type_parts.append(block.type_masks)
            scope_parts.append(block.scope_codes)
        buf_rows = min(_CHUNK_ROWS, offset)
        self._packed = _PackedIndex(
            dim=dim,
            subjects_by_row=tuple(subj_rows),
            card_ids_by_row=tuple(cid_rows),
            slices=slices,
            vectors=np.ascontiguousarray(np.concatenate(vec_parts, axis=0), dtype=np.int8),
            inv_norms=np.concatenate(norm_parts, axis=0),
            type_masks=np.concatenate(type_parts, axis=0),
            scope_codes=np.concatenate(scope_parts, axis=0),
            buf=np.empty((buf_rows, dim), dtype=np.float32),
        )
        return self._packed

    def _row_mask(
        self,
        packed: _PackedIndex,
        *,
        kind: str | None,
        allowed_subjects: set[str] | None,
        same_node_subjects: set[str] | None,
    ) -> BoolArray | None:
        total = packed.vectors.shape[0]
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

    def _dot_all(self, packed: _PackedIndex, q: Float32Array) -> Float32Array:
        total = packed.vectors.shape[0]
        scores: Float32Array = np.empty(total, dtype=np.float32)
        chunk = packed.buf.shape[0]
        for i in range(0, total, chunk):
            j = min(i + chunk, total)
            sub = packed.buf[: j - i]
            np.copyto(sub, packed.vectors[i:j], casting="unsafe")
            np.matmul(sub, q, out=scores[i:j])
        scores *= packed.inv_norms
        return scores

    def _select_top_k(
        self,
        packed: _PackedIndex,
        scores: Float32Array,
        top_k: int,
        min_score: float,
    ) -> list[tuple[float, str, str]]:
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
                chosen = np.concatenate(
                    (eligible_idx[above_rel], eligible_idx[equal_rel[:need_eq]])
                )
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

    def query(
        self,
        query_vec: Sequence[int] | Int8Array,
        *,
        top_k: int = 50,
        min_score: float = 0.0,
        kind: str | None = None,
        allowed_subjects: set[str] | None = None,
        same_node_subjects: set[str] | None = None,
    ) -> list[tuple[float, str, str]]:
        """Return up to `top_k` `(score, subject, card_id)` hits sorted deterministically."""
        if top_k <= 0:
            return []
        packed = self._ensure_packed()
        if packed is None:
            return []
        q = _unit_query(query_vec)
        if q is None or q.shape[0] != packed.dim:
            return []
        mask = self._row_mask(
            packed,
            kind=kind,
            allowed_subjects=allowed_subjects,
            same_node_subjects=same_node_subjects,
        )
        if mask is not None and not bool(np.any(mask)):
            return []
        scores = self._dot_all(packed, q)
        if mask is not None:
            scores[~mask] = -2.0
        return self._select_top_k(packed, scores, top_k, min_score)

    def score_subject(
        self,
        subject: str,
        queries: Sequence[Sequence[int] | Int8Array],
        *,
        kinds: Iterable[str] | None = None,
        same_node: bool | None = None,
    ) -> list[tuple[float, int, str, JsonObject]]:
        """Score `subject`'s eligible archive cards against multiple query vectors.

        Returns `(best_score, best_query_index, card_id, card)` for each eligible
        card of `subject` in deterministic `(-best_score, card_id)` order.
        """
        block = self._subjects.get(subject)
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
