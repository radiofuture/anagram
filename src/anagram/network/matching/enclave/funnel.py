"""The match protocol `anagram_pack_match.v1`.

The enclave decides pairs from packs only, in three steps:

1. **Filters** before any use of a pack: two different people;
   neither deny list names the peer's ROR ID, verified domain or node;
   neither block list names the peer; the charter rule of each match type
   (`any`, `inside`, `outside`); line scope (`inside` lines only for peers
   of the same node, `outside` only for other nodes); `hide` rules remove a
   line from the pair's input.
2. **Stage 1**: the enclave embeds each line text itself with
   the embedding model of the release, then for each want of a changed pack
   the nearest offers in scope by cosine, and the reverse, per match type;
   top `k`. No app supplies a vector.
3. **Joint judge**: one call reads both sides'
   visible lines and gives `{"fit_a", "fit_b", "type"}`; it is asked twice
   with the order swapped, and both orders must agree.

A pair may be proposed when both sides `fit` for one match type, the pair
may be proposed for that type (no open pair, no decline record of the
type, or a `not_now` that came back after 90 days), and each person's
eligible set for the type passes the anonymity rule of the release
(values from the `matching` descriptor). The sweep then **ranks**
these pairs by their best stage-1 score and takes them in that order while
both people stay under their weekly cap (the person's own value, at most
`weekly_cap_max`) and under the node rule: at most max(1, ceil(m /
50)) proposals to a person with a peer from any one other node in 28 days,
counting the proposals of the sweep itself. m is the number of
parties of that node in the sweep: each party is a live pack whose
member credential the enclave verified, so a pack that fails the check
adds nothing. So 50 fake members of one node give a target at most one
proposal in 4 weeks, and 500 real members of a large node at most 10.
Both people's delivery queues must also deliver the copy before the first
answer checkpoint: one slot item a day, behind the items already queued
and the copies of the same sweep. A
pair that only a cap, the node rule or a full delivery queue stopped
**waits** in the ledger and is ranked again at each later
sweep, best first, with no pack change; the other rules are checked again
each time, and a material change of either pack ends the wait (the pair is
judged again). The reasons of each copy are line
IDs of that person's own pack: the wants and offers of theirs that stage 1
matched (E1 option a).

The decision table (`decisions`, spec/matching.md 4) is one row for
each judged pair, with no pack text and no score; the audit counts its rows.
"""

from __future__ import annotations

import hashlib
import logging
import math
import operator
import threading
from abc import ABC, abstractmethod
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import numpy as np

from anagram.core.canonical import JsonObject, canonical_json
from anagram.core.crypto.hashing import tagged_hash
from anagram.network.matching.enclave.decisions import Decisions, Row
from anagram.network.matching.enclave.ledger import (
    NOT_NOW_GAP,
    Ledger,
    decline_id,
    pair_key,
    tombstone_id,
)
from anagram.network.matching.enclave.vector_index import (
    SCOPE_BOTH,
    SCOPE_CODE,
    SCOPE_INSIDE,
    SCOPE_OUTSIDE,
    BoolArray,
    Float32Array,
    Int8Array,
    QueryVec,
    Uint8Array,
    VectorIndex,
    VectorIndexSnapshot,
    VectorIndexView,
)

log = logging.getLogger(__name__)

PROTOCOL_ID = "anagram_pack_match.v1"
# The domain tag of the evidence hash of a decision row (spec/matching.md
# 4). The name is locked; the node-run matching room used it first.
TAG_EVIDENCE = "anagram/v1/room/evidence"
INPUT_KEY = "pack"
STAGE1_K = 50  # stage-1 default; the harness can override it
DEFAULT_SCREEN_TOP_K = 12  # stage-1.5 cross-encoder default cap per changed user
SCREEN_BATCH_SIZE = 32  # cooperative cancel chunk size for stage-1.5 reranking
MAX_REASONS = 4  # spec/enclave-messages.md 6.4
MAX_JUDGE_READINGS = 10  # constant-size Stage-2 prompt bound for visible readings
MAX_JUDGE_ARCHIVE_CARDS = 5  # constant-size Stage-2 prompt bound for Tier-2 archive cards
# Positive cosine floors for complementarity Stage 1 tracks (Tracks B and C).
TRACK_B_MIN_PROBLEM = 0.35
TRACK_B_MAX_METHOD_SIM = 0.85
TRACK_B_MAX_DIVERGENCE_PENALTY = 0.15
TRACK_C_MIN_SCORE = 0.35
# A waiting pair keeps its scores in the sealed snapshot, and canonical JSON
# has no floats, so the ledger keeps them in millionths.
SCORE_SCALE = 1_000_000
DEFAULT_JUDGE_SCORE = 3.0
MIN_JUDGE_SCORE = 1.0
MAX_JUDGE_SCORE = 5.0
# Overlapping match types whose order-swap disagreement on a mutual fit resolves
# canonically to `method_help` when `method_help` is a candidate for the pair.
_OVERLAPPING_TYPES = frozenset({"research_fit", "method_help"})
_CANONICAL_OVERLAP_TYPE = "method_help"

# A stage-1 hit: (score, subject that owns the line, line ID).
type Hit = tuple[float, str, str]
# Stage-1 candidates: (a, b, type) with a < b -> its hits, best first.
type Candidates = dict[tuple[str, str, str], list[Hit]]


@dataclass(frozen=True)
class Party:
    """A live pack, with the roster record of its credential's node."""

    subject: str
    pid: str | None
    node: JsonObject  # roster node record: "id", "domain", "ror", ...
    pack: JsonObject
    archive_root: str | None = None

    @property
    def node_id(self) -> str:
        node_id: str = self.node["id"]  # a checked roster record
        return node_id

    def refs(self) -> set[str]:
        """The block references that name this person (spec/pack.md 3.8)."""
        out = {f"person:{self.subject}"}
        if self.pid:
            out.add(self.pid)
        return out


def _blocks(me: Party, peer: Party) -> bool:
    return bool(set(me.pack["block"]["people"]) & peer.refs())


def _denies(me: Party, peer: Party) -> bool:
    deny = me.pack["deny"]
    return (
        peer.node_id in deny["nodes"]
        or peer.node.get("domain") in deny["domains"]
        or (peer.node.get("ror") is not None and peer.node["ror"] in deny["rors"])
    )


def eligible(a: Party, b: Party) -> bool:
    """Filters that drop a pair before stage 1 (deny and block both ways)."""
    if a.subject == b.subject or (a.pid is not None and a.pid == b.pid):
        return False
    return not (_blocks(a, b) or _blocks(b, a) or _denies(a, b) or _denies(b, a))


def charter_allows(me: Party, peer: Party, kind: str) -> bool:
    charter = me.pack["charter"]
    if kind not in charter["protocols"]:
        return False
    rule = charter["rules"][kind]
    same = me.node_id == peer.node_id
    return bool(rule == "any" or (rule == "inside") == same)


def visible(me: Party, peer: Party, side: str, kind: str) -> list[JsonObject]:
    """My lines of one side that the pair may use for one match type."""
    same = me.node_id == peer.node_id
    hidden = {h["line"] for h in me.pack["block"]["hide"] if h["from"] in peer.refs()}
    return [
        line
        for line in me.pack["lines"][side]
        if kind in line["types"]
        and line["id"] not in hidden
        and (line["scope"] == "both" or (line["scope"] == "inside") == same)
    ]


def both_allow(a: Party, b: Party, kind: str) -> bool:
    return charter_allows(a, b, kind) and charter_allows(b, a, kind)


def _has_hidden_line_for(me: Party, peer: Party) -> bool:
    refs = peer.refs()
    return any(h["from"] in refs for h in me.pack["block"]["hide"])


def archive_card_visible(me: Party, peer: Party, card: JsonObject, kind: str) -> bool:
    """Whether `me`'s archive `card` may be used for `(me, peer)` under `kind`.

    Fail-closed: suppresses all of `me`'s archive cards for `peer` whenever
    `block.hide` hides any line of `me` from `peer`, and enforces `card.types`
    and `card.scope` (`both` / `inside` / `outside`).
    """
    if _has_hidden_line_for(me, peer):
        return False
    if kind not in card["types"]:
        return False
    same = me.node_id == peer.node_id
    scope = card["scope"]
    return bool(scope == "both" or (scope == "inside") == same)


def visible_readings(me: Party, peer: Party, kinds: Iterable[str]) -> tuple[JsonObject, ...]:
    """Fail-closed readings visibility for `(me, peer)` across `kinds`.

    Readings have no per-reading hide rules in `pack.v1`, so suppress all of
    `me`'s readings for `peer` whenever `block.hide` hides any line of `me`
    from `peer`, or whenever `me` has no visible lines for `peer` in `kinds`.
    """
    if _has_hidden_line_for(me, peer):
        return ()
    kind_list = list(kinds)
    has_visible = any(visible(me, peer, side, k) for k in kind_list for side in ("wants", "offers"))
    if not has_visible:
        return ()
    raw = me.pack.get("readings") or ()
    return tuple(r for r in raw if isinstance(r, dict) and isinstance(r.get("text"), str))


# ---- engines ----------------------------------------------------------------


class Embedder(ABC):
    """An embedding model of a release. It runs inside the enclave, so no
    line text leaves it."""

    @abstractmethod
    def embed(self, text: str) -> list[int]:
        """Return a vector of int8 values (-127 to 127)."""

    def embed_line(self, line: JsonObject) -> list[int]:
        """Embed one pack line. Subclasses may incorporate `line['class']` context."""
        text: str = line["text"]
        return self.embed(text)

    def embed_lines(self, lines: Sequence[JsonObject]) -> list[list[int]]:
        """Embed a batch of pack lines or archive cards."""
        return [self.embed_line(line) for line in lines]


def cosine(u: Sequence[int | float], v: Sequence[int | float]) -> float:
    if len(u) != len(v):
        return 0.0
    dot = sum(map(operator.mul, u, v))
    nu = math.sqrt(sum(a * a for a in u))
    nv = math.sqrt(sum(b * b for b in v))
    return dot / (nu * nv) if nu and nv else 0.0


def _unit(vec: Sequence[int | float]) -> tuple[float, ...]:
    norm = math.sqrt(sum(x * x for x in vec))
    if norm == 0.0:
        return (0.0,) * len(vec)
    inv = 1.0 / norm
    return tuple(x * inv for x in vec)


def _unit_dot(u: tuple[float, ...], v: tuple[float, ...]) -> float:
    if len(u) != len(v):
        return 0.0
    dot = float(sum(map(operator.mul, u, v)))
    if dot > 1.0:
        return 1.0
    if dot < -1.0:
        return -1.0
    return dot


def _line_cache_key(line: JsonObject) -> str:
    cls = line.get("class")
    text: str = line["text"]
    return f"[{cls}] {text}" if isinstance(cls, str) and cls else text


def _to_int8_and_inv_norm(vec: Sequence[int | float]) -> tuple[Int8Array, float]:
    if not vec:
        return np.empty((0,), dtype=np.int8), 0.0
    arr16 = np.asarray(vec, dtype=np.int16)
    arr = np.clip(arr16, -127, 127).astype(np.int8)
    norm = float(np.linalg.norm(arr.astype(np.float64)))
    inv = 1.0 / norm if norm > 0.0 else 0.0
    return arr, inv


def _int8_to_unit_tuple(arr: Int8Array, inv_norm: float) -> tuple[float, ...]:
    if arr.size == 0:
        return ()
    if inv_norm == 0.0:
        return (0.0,) * int(arr.size)
    return tuple((arr.astype(np.float64) * inv_norm).tolist())


def _int8_dot_unit(a: Int8Array, inv_a: float, b: Int8Array, inv_b: float) -> float:
    if a.size != b.size or a.size == 0 or inv_a == 0.0 or inv_b == 0.0:
        return 0.0
    dot = float(np.dot(a.astype(np.float64), b.astype(np.float64))) * inv_a * inv_b
    if dot > 1.0:
        return 1.0
    if dot < -1.0:
        return -1.0
    return dot


class VectorsSnapshot:
    """Immutable read-only snapshot of Tier-1 `Vectors` for lock-free BLAS
    Stage-1 scoring (`SGEMV` / `SGEMM`).

    Holds copied contiguous `int8` and unit-normalized `float32` arrays
    completely decoupled from live `Vectors` so concurrent `purge_subject()` /
    `clear()` calls can zero live RAM immediately without corrupting an
    in-flight sweep. Call `wipe()` when the sweep finishes to zero snapshot
    buffers too (`spec/enclave-trust.md` Rule 7.1).
    """

    def __init__(
        self,
        dim: int | None,
        key_to_row: dict[str, int],
        vectors_int8: Int8Array,
        vectors_unit: Float32Array,
        inv_norms: Float32Array,
        extra: dict[str, tuple[Int8Array, float]] | None = None,
    ) -> None:
        self._dim = dim
        self._key_to_row = key_to_row
        self._vectors_int8 = vectors_int8
        self._vectors_unit = vectors_unit
        self._inv_norms = inv_norms
        self._extra: dict[str, tuple[Int8Array, float]] = extra or {}

    @property
    def dim(self) -> int | None:
        return self._dim

    def __len__(self) -> int:
        return len(self._key_to_row) + len(self._extra)

    def has_key(self, key: str) -> bool:
        return key in self._key_to_row or key in self._extra

    def unit_row(self, key: str) -> Float32Array | None:
        idx = self._key_to_row.get(key)
        if idx is not None:
            row: Float32Array = self._vectors_unit[idx]
            return row
        ex = self._extra.get(key)
        if ex is None:
            return None
        arr, inv = ex
        return (arr.astype(np.float32) * np.float32(inv)).astype(np.float32, copy=False)

    def of_key(self, key: str) -> tuple[float, ...] | None:
        idx = self._key_to_row.get(key)
        if idx is not None:
            return _int8_to_unit_tuple(self._vectors_int8[idx], float(self._inv_norms[idx]))
        ex = self._extra.get(key)
        if ex is None:
            return None
        return _int8_to_unit_tuple(ex[0], ex[1])

    def unit_matrix(self, keys: Sequence[str]) -> Float32Array:
        """Build a contiguous `(len(keys), dim)` unit `float32` matrix for `keys`."""
        dim = self._dim or 0
        if not keys or dim == 0:
            return np.empty((len(keys), dim), dtype=np.float32)
        indices = [self._key_to_row.get(k, -1) for k in keys]
        if all(i >= 0 for i in indices):
            return np.ascontiguousarray(self._vectors_unit[indices], dtype=np.float32)
        out: Float32Array = np.zeros((len(keys), dim), dtype=np.float32)
        for pos, idx in enumerate(indices):
            if idx >= 0:
                out[pos] = self._vectors_unit[idx]
        return out

    def score_matrix(self, keys_a: Sequence[str], keys_b: Sequence[str]) -> Float32Array:
        """Compute `(len(keys_a), len(keys_b))` cosine similarity matrix via BLAS `SGEMM`."""
        na, nb = len(keys_a), len(keys_b)
        if na == 0 or nb == 0 or self._dim is None:
            return np.zeros((na, nb), dtype=np.float32)
        mat_a = self.unit_matrix(keys_a)
        mat_b = self.unit_matrix(keys_b)
        sims: Float32Array = mat_a @ mat_b.T
        np.clip(sims, -1.0, 1.0, out=sims)
        return sims

    def score_one_to_many(self, key_a: str, keys_b: Sequence[str]) -> Float32Array:
        """Compute `(len(keys_b),)` cosine similarities via BLAS `SGEMV`."""
        nb = len(keys_b)
        if nb == 0 or self._dim is None:
            return np.zeros((nb,), dtype=np.float32)
        vec_a = self.unit_row(key_a)
        if vec_a is None or vec_a.shape[0] != self._dim:
            return np.zeros((nb,), dtype=np.float32)
        mat_b = self.unit_matrix(keys_b)
        sims: Float32Array = mat_b @ vec_a
        np.clip(sims, -1.0, 1.0, out=sims)
        return sims

    def wipe(self) -> None:
        """Zero all copied NumPy buffers (`spec/enclave-trust.md` Rule 7.1)."""
        self._vectors_int8.fill(0)
        self._vectors_unit.fill(0.0)
        self._inv_norms.fill(0.0)
        for arr, _ in self._extra.values():
            arr.fill(0)
        self._extra.clear()
        self._key_to_row.clear()
        self._dim = None


class Vectors:
    """Thread-safe Tier-1 line vectors made inside the enclave, stored as
    compact quantized `int8` NumPy arrays with per-subject ownership tracking,
    batch `embed_lines()` ingestion, BLAS `SGEMV`/`SGEMM` scoring helpers,
    immutable snapshots (`snapshot()`), and Rule 7.1 `.fill(0)` zeroization
    (`purge_subject`, `clear`).

    `of()` and `of_line()` preserve the `tuple[float, ...]` unit-vector API.
    Not state: a restart makes them again from the packs."""

    def __init__(self, embedder: Embedder) -> None:
        self.embedder = embedder
        self._lock = threading.Lock()
        self._cache: dict[str, Int8Array] = {}
        self._inv_norms: dict[str, float] = {}
        self._by_subject: dict[str, set[str]] = {}
        self._key_owners: dict[str, set[str]] = {}

    def _track_locked(self, key: str, subject: str | None) -> None:
        if subject is None:
            return
        self._by_subject.setdefault(subject, set()).add(key)
        self._key_owners.setdefault(key, set()).add(subject)

    def _store_locked(
        self, key: str, arr: Int8Array, inv_norm: float, subject: str | None
    ) -> tuple[Int8Array, float]:
        existing = self._cache.get(key)
        if existing is not None:
            arr.fill(0)
            self._track_locked(key, subject)
            return existing, self._inv_norms[key]
        self._cache[key] = arr
        self._inv_norms[key] = inv_norm
        self._track_locked(key, subject)
        return arr, inv_norm

    def _get_entry_copy(self, text: str, *, subject: str | None = None) -> tuple[Int8Array, float]:
        with self._lock:
            arr = self._cache.get(text)
            if arr is not None:
                self._track_locked(text, subject)
                return arr.copy(), self._inv_norms[text]
        computed_arr, computed_inv = _to_int8_and_inv_norm(self.embedder.embed(text))
        with self._lock:
            stored_arr, stored_inv = self._store_locked(text, computed_arr, computed_inv, subject)
            return stored_arr.copy(), stored_inv

    def _get_line_entry_copy(
        self, line: JsonObject, *, subject: str | None = None
    ) -> tuple[Int8Array, float]:
        key = _line_cache_key(line)
        with self._lock:
            arr = self._cache.get(key)
            if arr is not None:
                self._track_locked(key, subject)
                return arr.copy(), self._inv_norms[key]
        computed_arr, computed_inv = _to_int8_and_inv_norm(self.embedder.embed_line(line))
        with self._lock:
            stored_arr, stored_inv = self._store_locked(key, computed_arr, computed_inv, subject)
            return stored_arr.copy(), stored_inv

    def of(self, text: str, *, subject: str | None = None) -> tuple[float, ...]:
        with self._lock:
            arr = self._cache.get(text)
            if arr is not None:
                self._track_locked(text, subject)
                return _int8_to_unit_tuple(arr, self._inv_norms[text])
        computed_arr, computed_inv = _to_int8_and_inv_norm(self.embedder.embed(text))
        with self._lock:
            stored_arr, stored_inv = self._store_locked(text, computed_arr, computed_inv, subject)
            return _int8_to_unit_tuple(stored_arr, stored_inv)

    def of_line(self, line: JsonObject, *, subject: str | None = None) -> tuple[float, ...]:
        key = _line_cache_key(line)
        with self._lock:
            arr = self._cache.get(key)
            if arr is not None:
                self._track_locked(key, subject)
                return _int8_to_unit_tuple(arr, self._inv_norms[key])
        computed_arr, computed_inv = _to_int8_and_inv_norm(self.embedder.embed_line(line))
        with self._lock:
            stored_arr, stored_inv = self._store_locked(key, computed_arr, computed_inv, subject)
            return _int8_to_unit_tuple(stored_arr, stored_inv)

    def ensure_lines(self, lines: Sequence[JsonObject], *, subject: str | None = None) -> list[str]:
        """Ensure every line in `lines` is embedded and cached using batch
        `embedder.embed_lines()` for uncached lines. Returns aligned cache keys."""
        if not lines:
            return []
        keys = [_line_cache_key(ln) for ln in lines]
        missing_keys: list[str] = []
        missing_lines: list[JsonObject] = []
        seen_missing: set[str] = set()
        with self._lock:
            for key, ln in zip(keys, lines, strict=True):
                if key in self._cache:
                    self._track_locked(key, subject)
                elif key not in seen_missing:
                    seen_missing.add(key)
                    missing_keys.append(key)
                    missing_lines.append(ln)
        if missing_lines:
            raw_vecs = self.embedder.embed_lines(missing_lines)
            if len(raw_vecs) != len(missing_lines):
                raise ValueError(
                    f"embedder returned {len(raw_vecs)} vectors for {len(missing_lines)} lines"
                )
            computed = [_to_int8_and_inv_norm(v) for v in raw_vecs]
            with self._lock:
                for key, (arr, inv_norm) in zip(missing_keys, computed, strict=True):
                    self._store_locked(key, arr, inv_norm, subject)
        return keys

    def ensure_texts(self, texts: Sequence[str], *, subject: str | None = None) -> list[str]:
        """Ensure every plain text in `texts` is embedded and cached using batch
        ingestion when supported by `embedder`. Returns aligned cache keys."""
        if not texts:
            return []
        keys = list(texts)
        missing: list[str] = []
        seen_missing: set[str] = set()
        with self._lock:
            for key in keys:
                if key in self._cache:
                    self._track_locked(key, subject)
                elif key not in seen_missing:
                    seen_missing.add(key)
                    missing.append(key)
        if missing:
            if type(self.embedder).embed_lines is not Embedder.embed_lines:
                raw_vecs = self.embedder.embed_lines([{"text": t} for t in missing])
            else:
                raw_vecs = [self.embedder.embed(t) for t in missing]
            if len(raw_vecs) != len(missing):
                raise ValueError(
                    f"embedder returned {len(raw_vecs)} vectors for {len(missing)} texts"
                )
            computed = [_to_int8_and_inv_norm(v) for v in raw_vecs]
            with self._lock:
                for key, (arr, inv_norm) in zip(missing, computed, strict=True):
                    self._store_locked(key, arr, inv_norm, subject)
        return keys

    def score(
        self,
        a: JsonObject,
        b: JsonObject,
        *,
        subject_a: str | None = None,
        subject_b: str | None = None,
    ) -> float:
        arr_a, inv_a = self._get_line_entry_copy(a, subject=subject_a)
        arr_b, inv_b = self._get_line_entry_copy(b, subject=subject_b)
        try:
            return _int8_dot_unit(arr_a, inv_a, arr_b, inv_b)
        finally:
            arr_a.fill(0)
            arr_b.fill(0)

    def score_text(
        self,
        first: str,
        second: str,
        *,
        subject_a: str | None = None,
        subject_b: str | None = None,
    ) -> float:
        arr_a, inv_a = self._get_entry_copy(first, subject=subject_a)
        arr_b, inv_b = self._get_entry_copy(second, subject=subject_b)
        try:
            return _int8_dot_unit(arr_a, inv_a, arr_b, inv_b)
        finally:
            arr_a.fill(0)
            arr_b.fill(0)

    def score_matrix(self, keys_a: Sequence[str], keys_b: Sequence[str]) -> Float32Array:
        """Compute `(len(keys_a), len(keys_b))` BLAS `SGEMM` cosine matrix for cached keys."""
        snap = self.snapshot()
        try:
            return snap.score_matrix(keys_a, keys_b)
        finally:
            snap.wipe()

    def score_one_to_many(self, key_a: str, keys_b: Sequence[str]) -> Float32Array:
        """Compute `(len(keys_b),)` BLAS `SGEMV` cosine vector for cached keys."""
        snap = self.snapshot()
        try:
            return snap.score_one_to_many(key_a, keys_b)
        finally:
            snap.wipe()

    def snapshot(self) -> VectorsSnapshot:
        """Return an immutable copied snapshot safe for lock-free BLAS sweeps."""
        with self._lock:
            if not self._cache:
                return VectorsSnapshot(
                    None,
                    {},
                    np.empty((0, 0), dtype=np.int8),
                    np.empty((0, 0), dtype=np.float32),
                    np.empty((0,), dtype=np.float32),
                )
            ordered_keys = sorted(self._cache)
            dim: int | None = None
            main_keys: list[str] = []
            extra: dict[str, tuple[Int8Array, float]] = {}
            for key in ordered_keys:
                arr = self._cache[key]
                inv = self._inv_norms[key]
                if arr.ndim == 1 and arr.size > 0:
                    if dim is None:
                        dim = int(arr.size)
                    if int(arr.size) == dim:
                        main_keys.append(key)
                        continue
                extra[key] = (arr.copy(), inv)
            if dim is None or not main_keys:
                return VectorsSnapshot(
                    None,
                    {},
                    np.empty((0, 0), dtype=np.int8),
                    np.empty((0, 0), dtype=np.float32),
                    np.empty((0,), dtype=np.float32),
                    extra=extra,
                )
            n = len(main_keys)
            vectors_int8: Int8Array = np.empty((n, dim), dtype=np.int8)
            inv_norms: Float32Array = np.empty((n,), dtype=np.float32)
            key_to_row: dict[str, int] = {}
            for row_idx, key in enumerate(main_keys):
                key_to_row[key] = row_idx
                vectors_int8[row_idx] = self._cache[key]
                inv_norms[row_idx] = np.float32(self._inv_norms[key])
            vectors_unit: Float32Array = vectors_int8.astype(np.float32)
            vectors_unit *= inv_norms[:, None]
            return VectorsSnapshot(
                dim, key_to_row, vectors_int8, vectors_unit, inv_norms, extra=extra
            )

    def tracked_subjects(self) -> set[str]:
        with self._lock:
            return set(self._by_subject)

    def purge_subject(self, subject: str) -> bool:
        """Remove and `.fill(0)`-zero all Tier-1 cache entries owned solely by `subject`."""
        with self._lock:
            keys = self._by_subject.pop(subject, None)
            if keys is None:
                return False
            for key in keys:
                owners = self._key_owners.get(key)
                if owners is not None:
                    owners.discard(subject)
                    if not owners:
                        self._key_owners.pop(key, None)
                        arr = self._cache.pop(key, None)
                        if arr is not None:
                            arr.fill(0)
                        self._inv_norms.pop(key, None)
            return True

    def clear(self) -> None:
        """Zero (`.fill(0)`) and drop all cached Tier-1 texts and vectors from RAM."""
        with self._lock:
            for arr in self._cache.values():
                arr.fill(0)
            self._cache.clear()
            self._inv_norms.clear()
            self._by_subject.clear()
            self._key_owners.clear()


@dataclass(frozen=True)
class Side:
    """One side of a judge call: the visible lines, readings, and top matched
    evergreen archive cards of one person."""

    wants: tuple[JsonObject, ...]
    offers: tuple[JsonObject, ...]
    readings: tuple[JsonObject, ...] = ()
    archive_cards: tuple[JsonObject, ...] = ()


class JointJudge(ABC):
    """Option J: one decision from both sides' visible lines. Output enums
    only (no free text, A6)."""

    name: str = ""
    digest: str = ""

    @abstractmethod
    def decide(self, first: Side, second: Side, kinds: list[str]) -> JsonObject:
        """Return {"fit_a": "fit" | "pass", "fit_b": ..., "type": <kind>}."""

    def decide_checked(self, first: Side, second: Side, kinds: list[str]) -> tuple[JsonObject, str]:
        """Return `(verdict, status)` where `status` is `'ok'`, `'invalid_reply'`,
        or `'transient_error'`. Default delegates to `decide()` for mock/simulated judges."""
        return self.decide(first, second, kinds), "ok"


class Reranker(ABC):
    """Optional Stage-1.5 cross-encoder reranker running strictly inside the
    enclave (`role="screen"` descriptor)."""

    name: str = ""
    digest: str = ""

    @abstractmethod
    def score_pairs(self, pairs: Sequence[tuple[str, str]]) -> list[float]:
        """Score each `(text_a, text_b)` pair; higher means stronger match."""


@dataclass
class Engines:
    """The models of a release: the embedder (as `Vectors`), the joint
    judge, and an optional Stage-1.5 cross-encoder reranker (`screen`). An
    `EngineFactory` builds them from the release's `model` descriptors and
    refuses a descriptor that names a model it does not run, or a digest that
    is not the model's. The host chooses the factory (the `simulated` build:
    `simulated_engines.simulated_engines`)."""

    vectors: Vectors
    judge: JointJudge
    min_score: float = 0.0
    stage1_max_peers: int | None = None
    screen: Reranker | None = None
    screen_top_k: int | None = None


# The port: the `model` descriptors of a release -> its engines.
type EngineFactory = Callable[[Iterable[JsonObject]], Engines]


# ---- the sweep ----------------------------------------------------------------


@dataclass(frozen=True)
class Rules:
    """Values of the `matching` descriptor that the sweep applies."""

    anonymity_min_people: int
    anonymity_min_nodes: int
    weekly_cap_max: int
    answer_day: int

    @classmethod
    def of(cls, matching: JsonObject) -> Rules:
        body = matching["body"]
        return cls(
            body["anonymity_min_people"],
            body["anonymity_min_nodes"],
            body["weekly_cap_max"],
            body["answer_day"],
        )


@dataclass(frozen=True)
class Proposal:
    a: str
    b: str
    kind: str
    reasons: dict[str, list[str]]
    nodes: dict[str, str]  # subject -> node of its credential
    score: float = 0.0  # the best stage-1 score: tie-break rank of the pair
    judge_score: float = DEFAULT_JUDGE_SCORE  # complementarity strength (1..5)


@dataclass
class Taken:
    """What the sweep proposed so far, so the caps count it before the
    ledger does."""

    count: Counter[str] = field(default_factory=Counter)  # subject -> proposals
    nodes: Counter[tuple[str, str]] = field(default_factory=Counter)  # (subject, peer node)


@dataclass
class Sweep:
    """The result of one sweep: proposals to queue and the decision table."""

    proposals: list[Proposal] = field(default_factory=list)
    decisions: Decisions = field(default_factory=Decisions)
    disagreements: int = 0


@dataclass(frozen=True)
class MayProposeSnapshot:
    """Immutable read-only view of ledger proposal eligibility (`open_pairs`,
    `declines`, `history`) for off-lock Stage-2 pre-filtering."""

    open_pairs: frozenset[tuple[str, str, str]]
    declines: dict[str, dict[str, int]]
    history: dict[str, JsonObject]

    @classmethod
    def from_ledger(cls, ledger: Ledger) -> MayProposeSnapshot:
        open_pairs = frozenset(
            (min(p.a, p.b), max(p.a, p.b), p.type)
            for p in ledger.pairs.values()
            if p.state == "open"
        )
        declines = {k: dict(v) for k, v in ledger.declines.items()}
        history = {k: dict(v) for k, v in ledger.history.items()}
        return cls(open_pairs=open_pairs, declines=declines, history=history)

    def _declined(self, decliner: str, other: str, kind: str, now: int) -> bool:
        records = self.declines.get(tombstone_id(decliner), {})
        expiry = records.get(decline_id(decliner, other, kind))
        return expiry is not None and expiry > now

    def may_propose(self, a: str, b: str, kind: str, now: int) -> bool:
        lo, hi = (a, b) if a < b else (b, a)
        if (lo, hi, kind) in self.open_pairs:
            return False
        if self._declined(a, b, kind, now) or self._declined(b, a, kind, now):
            return False
        h = self.history.get(pair_key(a, b, kind))
        if h is None or h["outcome"] == "no":
            return True
        return bool(h["outcome"] == "not_now" and now - h["time"] >= NOT_NOW_GAP)


@dataclass(frozen=True)
class SweepPlan:
    """Immutable snapshot captured under `EnclaveHost.lock` for off-lock sweep compute."""

    day: int
    now: int
    journal_ref: object
    ledger_ref: object
    state_gen: int
    parties: dict[str, Party]
    changed: frozenset[str]
    digests: dict[str, str]
    decided: dict[str, list[str]]
    may_propose: MayProposeSnapshot
    vector_snapshot: VectorIndexSnapshot

    def wipe(self) -> None:
        """Zero all copied snapshot arrays once an off-lock sweep finishes."""
        self.vector_snapshot.wipe()


@dataclass
class ComputedSweep:
    """Off-lock Stage-1 + Stage-2 results ready for fenced commit under `EnclaveHost.lock`."""

    decided_updates: list[tuple[str, str, list[str]]] = field(default_factory=list)
    rows: list[tuple[str, str, list[str], Row]] = field(default_factory=list)
    mutual: list[tuple[str, str, list[str], str, dict[str, list[str]], float, float]] = field(
        default_factory=list
    )
    retry_subjects: set[str] = field(default_factory=set)
    disagreements: int = 0
    transient_errors: int = 0
    cancelled: bool = False


def _select_diverse_top_k[T: tuple[Any, ...]](
    found: list[T],
    k: int,
    parties: dict[str, Party],
    peer_index: int,
    *,
    diverse: bool,
) -> list[T]:
    """Select up to `k` hits; when `diverse=True` (when `stage1_max_peers` is
    active), pick round-robin across peer nodes so a single Sybil node with
    `>= k` high-scoring members cannot crowd out honest institutions before
    `_cap_user_candidates()` runs."""
    if not diverse or len(found) <= k:
        return sorted(found, reverse=True)[:k]
    by_node: dict[str, list[T]] = {}
    for item in found:
        node_id = parties[str(item[peer_index])].node_id
        by_node.setdefault(node_id, []).append(item)
    for bucket in by_node.values():
        bucket.sort(reverse=True)
    ordered_nodes = sorted(by_node, key=lambda nid: (-float(by_node[nid][0][0]), nid))
    picked: list[T] = []
    round_idx = 0
    while len(picked) < k:
        added_any = False
        for node_id in ordered_nodes:
            bucket = by_node[node_id]
            if round_idx < len(bucket):
                picked.append(bucket[round_idx])
                added_any = True
                if len(picked) >= k:
                    break
        if not added_any:
            break
        round_idx += 1
    return picked


def _cap_user_candidates(
    me_subject: str,
    user_hits: Candidates,
    parties: dict[str, Party],
    max_peers: int,
) -> Candidates:
    """Cap one changed user's Stage-1 candidate peers to `max_peers` using
    per-node round-robin fairness so a single Sybil node cannot crowd out
    honest institutions."""
    peer_best: dict[str, float] = {}
    for (a, b, _kind), vals in user_hits.items():
        peer = b if a == me_subject else a
        top = max(score for score, _, _ in vals)
        prev = peer_best.get(peer)
        if prev is None or top > prev:
            peer_best[peer] = top
    if len(peer_best) <= max_peers:
        return user_hits

    by_node: dict[str, list[tuple[float, str]]] = {}
    for peer, score in peer_best.items():
        node_id = parties[peer].node_id
        by_node.setdefault(node_id, []).append((score, peer))
    for bucket in by_node.values():
        bucket.sort(key=lambda item: (-item[0], item[1]))
    ordered_nodes = sorted(by_node, key=lambda nid: (-by_node[nid][0][0], nid))

    selected: set[str] = set()
    round_idx = 0
    while len(selected) < max_peers:
        added_any = False
        for node_id in ordered_nodes:
            bucket = by_node[node_id]
            if round_idx < len(bucket):
                selected.add(bucket[round_idx][1])
                added_any = True
                if len(selected) >= max_peers:
                    break
        if not added_any:
            break
        round_idx += 1

    return {
        key: vals
        for key, vals in user_hits.items()
        if (key[1] if key[0] == me_subject else key[0]) in selected
    }


def _topic_ids(party: Party) -> frozenset[int]:
    raw = party.pack.get("topics")
    if not isinstance(raw, list):
        return frozenset()
    return frozenset(t for t in raw if isinstance(t, int) and not isinstance(t, bool))


def _topic_overlap(me_topics: frozenset[int], peer: Party) -> int:
    if not me_topics:
        return 0
    peer_topics = _topic_ids(peer)
    if not peer_topics:
        return 0
    return len(me_topics & peer_topics)


def line_digest(pack: JsonObject, archive_root: str | None = None) -> str:
    """Material change digest: the lines, readings, topics, charter, scope,
    lists that change the pair's input, and Tier-2 `archive_root` when present."""
    material: JsonObject = {
        "block": pack["block"],
        "charter": pack["charter"],
        "deny": pack["deny"],
        "lines": pack["lines"],
        "readings": pack.get("readings", []),
        "topics": pack.get("topics", []),
    }
    if archive_root is not None:
        material["archive_root"] = archive_root
    return hashlib.sha256(canonical_json(material)).hexdigest()


@dataclass(frozen=True)
class _PartyMeta:
    """Precomputed immutable filter/visibility metadata for fast Stage 1."""

    party: Party
    subject: str
    pid: str | None
    node_id: str
    domain: str | None
    ror: str | None
    refs: frozenset[str]
    blocked_people: frozenset[str]
    deny_nodes: frozenset[str]
    deny_domains: frozenset[str]
    deny_rors: frozenset[str]
    charter_rules: Mapping[str, str]
    hidden_by_ref: Mapping[str, frozenset[str]]
    hidden_from_by_line: Mapping[str, frozenset[str]]
    topics: frozenset[int]
    has_problem_or_traj: bool
    has_neg_result: bool


def _build_party_meta(party: Party) -> _PartyMeta:
    pack = party.pack
    refs = frozenset(party.refs())
    block = pack["block"]
    deny = pack["deny"]
    charter = pack["charter"]
    protocols = set(charter["protocols"])
    rules = {k: str(v) for k, v in charter["rules"].items() if k in protocols}
    by_ref: dict[str, set[str]] = {}
    by_line: dict[str, set[str]] = {}
    for h in block["hide"]:
        frm = str(h["from"])
        lid = str(h["line"])
        by_ref.setdefault(frm, set()).add(lid)
        by_line.setdefault(lid, set()).add(frm)
    readings = [
        r
        for r in (pack.get("readings") or ())
        if isinstance(r, dict) and isinstance(r.get("text"), str)
    ]
    has_prob = any(
        ln.get("class") == "problem" for side in ("wants", "offers") for ln in pack["lines"][side]
    ) or any(r.get("kind") == "trajectory" for r in readings)
    has_neg = any(r.get("kind") == "negative_result" for r in readings)
    return _PartyMeta(
        party=party,
        subject=party.subject,
        pid=party.pid,
        node_id=party.node_id,
        domain=party.node.get("domain"),
        ror=party.node.get("ror"),
        refs=refs,
        blocked_people=frozenset(block["people"]),
        deny_nodes=frozenset(deny["nodes"]),
        deny_domains=frozenset(deny["domains"]),
        deny_rors=frozenset(deny["rors"]),
        charter_rules=rules,
        hidden_by_ref={k: frozenset(v) for k, v in by_ref.items()},
        hidden_from_by_line={k: frozenset(v) for k, v in by_line.items()},
        topics=_topic_ids(party),
        has_problem_or_traj=has_prob,
        has_neg_result=has_neg,
    )


def _meta_eligible(a: _PartyMeta, b: _PartyMeta) -> bool:
    if a.subject == b.subject or (a.pid is not None and a.pid == b.pid):
        return False
    if (a.blocked_people and (a.blocked_people & b.refs)) or (
        b.blocked_people and (b.blocked_people & a.refs)
    ):
        return False
    if (
        b.node_id in a.deny_nodes
        or (b.domain is not None and b.domain in a.deny_domains)
        or (b.ror is not None and b.ror in a.deny_rors)
    ):
        return False
    if (
        a.node_id in b.deny_nodes
        or (a.domain is not None and a.domain in b.deny_domains)
        or (a.ror is not None and a.ror in b.deny_rors)
    ):
        return False
    return True


def _meta_both_allow(a: _PartyMeta, b: _PartyMeta, kind: str) -> bool:
    ra = a.charter_rules.get(kind)
    if ra is None:
        return False
    rb = b.charter_rules.get(kind)
    if rb is None:
        return False
    same = a.node_id == b.node_id
    return (ra == "any" or (ra == "inside") == same) and (rb == "any" or (rb == "inside") == same)


@dataclass(frozen=True)
class _KindSideIndex:
    """Contiguous unit `float32` matrix of all lines of one `(kind, side)`
    across all parties for single-call BLAS `SGEMM` Track-A scoring."""

    subjects: tuple[str, ...]
    line_ids: tuple[str, ...]
    scope_codes: Uint8Array
    mat: Float32Array
    slices: dict[str, tuple[int, int]]


def _build_kind_side_index(
    kind_parties: Sequence[_PartyMeta],
    side: str,
    kind: str,
    vec_snap: VectorsSnapshot,
) -> _KindSideIndex:
    subjects: list[str] = []
    line_ids: list[str] = []
    scopes: list[int] = []
    keys: list[str] = []
    slices: dict[str, tuple[int, int]] = {}
    for pm in kind_parties:
        start = len(keys)
        for ln in pm.party.pack["lines"][side]:
            if kind in ln["types"]:
                subjects.append(pm.subject)
                line_ids.append(str(ln["id"]))
                scopes.append(SCOPE_CODE.get(str(ln["scope"]), SCOPE_BOTH))
                keys.append(_line_cache_key(ln))
        if len(keys) > start:
            slices[pm.subject] = (start, len(keys))
    mat = vec_snap.unit_matrix(keys)
    return _KindSideIndex(
        subjects=tuple(subjects),
        line_ids=tuple(line_ids),
        scope_codes=np.asarray(scopes, dtype=np.uint8),
        mat=mat,
        slices=slices,
    )


class PackMatch:
    id = PROTOCOL_ID
    input_key = INPUT_KEY

    def __init__(
        self,
        engines: Engines,
        rules: Rules,
        k: int = STAGE1_K,
        min_score: float | None = None,
        vector_index: VectorIndex | None = None,
    ) -> None:
        self.engines = engines
        self.rules = rules
        self.k = k
        self.min_score = engines.min_score if min_score is None else min_score
        self.vector_index = vector_index

    # Stage 1.

    def _warm_stage1_vectors(
        self,
        metas: Mapping[str, _PartyMeta],
        *,
        vector_index: VectorIndexView | None,
        cancel: threading.Event | None,
    ) -> bool:
        """Batch-warm all Tier-1 line and needed reading vectors into `Vectors`
        via `ensure_lines()` / `ensure_texts()`. Returns False if cancelled."""
        vectors = self.engines.vectors
        any_problem = sum(1 for m in metas.values() if m.has_problem_or_traj) >= 2
        any_neg = any(m.has_neg_result for m in metas.values())
        has_archive = vector_index is not None and vector_index.card_count() > 0
        for subject in sorted(metas):
            if cancel is not None and cancel.is_set():
                return False
            p = metas[subject].party
            pack = p.pack
            lines = list(pack["lines"]["wants"]) + list(pack["lines"]["offers"])
            if lines:
                vectors.ensure_lines(lines, subject=subject)
            extra_texts: list[str] = []
            if any_problem or any_neg or has_archive:
                raw_readings = pack.get("readings") or ()
                for r in raw_readings:
                    if not isinstance(r, dict) or not isinstance(r.get("text"), str):
                        continue
                    rk = r.get("kind")
                    if (
                        (any_problem and rk in ("trajectory", "tacit_skill"))
                        or (any_neg and rk in ("negative_result", "stuck_on", "trajectory"))
                        or (has_archive and rk == "stuck_on")
                    ):
                        extra_texts.append(str(r["text"]))
                if any_problem:
                    for ln in lines:
                        if ln.get("class") in ("problem", "method", "skill"):
                            extra_texts.append(str(ln["text"]))
                    if any(
                        isinstance(r, dict) and r.get("kind") == "trajectory" for r in raw_readings
                    ):
                        extra_texts.extend(str(ln["text"]) for ln in lines)
                if any_neg:
                    extra_texts.extend(str(ln["text"]) for ln in lines)
                if has_archive and any(
                    isinstance(r, dict) and r.get("kind") == "stuck_on" for r in raw_readings
                ):
                    extra_texts.extend(str(ln["text"]) for ln in lines)
            if extra_texts:
                vectors.ensure_texts(extra_texts, subject=subject)
        return True

    def stage1(
        self,
        parties: dict[str, Party],
        changed: set[str],
        *,
        vector_index: VectorIndexView | None = None,
        cancel: threading.Event | None = None,
    ) -> Candidates:
        """Candidate (a, b, type) with a < b, each with its hits
        (score, owner of the line, line ID), best first.

        Combines vectorized Tier-1 BLAS (`SGEMM`/`SGEMV`) and asymmetric Tier-2
        archive Stage 1 retrieval tracks:
        - Track A: capability / resource bridge (wants <-> offers)
        - Track B: complementary subproblems (shared problem/trajectory + divergent approach)
        - Track C: negative-result bridge (negative_result reading <-> peer problem/want/stuck_on)
        - Track D (asymmetric Active <-> All):
          * changed active wants/blockers -> eligible peers' evergreen archive cards
          * changed evergreen archive cards -> eligible peers' active wants/blockers
          (never cross-matches dormant evergreen x evergreen pairs)
        """
        vi: VectorIndexView | None = self.vector_index if vector_index is None else vector_index
        changed_ordered = sorted(changed & set(parties))
        if not changed_ordered:
            return {}
        metas = {s: _build_party_meta(p) for s, p in parties.items()}
        if not self._warm_stage1_vectors(metas, vector_index=vi, cancel=cancel):
            return {}
        vec_snap = self.engines.vectors.snapshot()
        try:
            active_kinds = sorted(
                {k for s in changed_ordered for k in parties[s].pack["charter"]["protocols"]}
            )
            kind_parties: dict[str, list[_PartyMeta]] = {}
            kind_side_idx: dict[tuple[str, str], _KindSideIndex] = {}
            for kind in active_kinds:
                kp = [metas[s] for s in sorted(metas) if kind in metas[s].charter_rules]
                kind_parties[kind] = kp
                kind_side_idx[(kind, "wants")] = _build_kind_side_index(kp, "wants", kind, vec_snap)
                kind_side_idx[(kind, "offers")] = _build_kind_side_index(
                    kp, "offers", kind, vec_snap
                )

            max_peers = self.engines.stage1_max_peers
            hits: Candidates = {}
            for x in changed_ordered:
                if cancel is not None and cancel.is_set():
                    return {}
                me = parties[x]
                me_meta = metas[x]
                user_hits: Candidates = {}
                for kind in me.pack["charter"]["protocols"]:
                    if cancel is not None and cancel.is_set():
                        return {}
                    peers = [
                        pm
                        for pm in kind_parties[kind]
                        if _meta_eligible(me_meta, pm) and _meta_both_allow(me_meta, pm, kind)
                    ]
                    for side, other in (("wants", "offers"), ("offers", "wants")):
                        self._nearest_vec(
                            me_meta,
                            peers,
                            metas,
                            parties,
                            side,
                            kind,
                            kind_side_idx[(kind, other)],
                            vec_snap,
                            user_hits,
                        )
                    self._track_b_subproblems(
                        me,
                        parties,
                        kind,
                        user_hits,
                        me_meta=me_meta,
                        peers=peers,
                        vec_snap=vec_snap,
                    )
                    self._track_c_negative_results(
                        me,
                        parties,
                        kind,
                        user_hits,
                        me_meta=me_meta,
                        peers=peers,
                        vec_snap=vec_snap,
                    )
                    self._track_archive_from_active(
                        me, parties, kind, user_hits, vector_index=vi, vec_snap=vec_snap
                    )
                    self._track_archive_to_active(
                        me, parties, kind, user_hits, vector_index=vi, vec_snap=vec_snap
                    )
                valid_user_hits: Candidates = {}
                for key, vals in user_hits.items():
                    a, b, _ = key
                    owners = {owner for _, owner, _ in vals}
                    if a in owners and b in owners:
                        valid_user_hits[key] = vals
                if max_peers is not None:
                    valid_user_hits = _cap_user_candidates(x, valid_user_hits, parties, max_peers)
                for key, vals in valid_user_hits.items():
                    hits.setdefault(key, []).extend(vals)
            out: Candidates = {}
            for key, vals in hits.items():
                a, b, _ = key
                owners = {owner for _, owner, _ in vals}
                if a in owners and b in owners:
                    out[key] = sorted(set(vals), reverse=True)
            return out
        finally:
            vec_snap.wipe()

    def _text_sim(
        self,
        first: str,
        second: str,
        *,
        subject_a: str | None = None,
        subject_b: str | None = None,
    ) -> float:
        return self.engines.vectors.score_text(
            first, second, subject_a=subject_a, subject_b=subject_b
        )

    def _anchor_line_id(
        self,
        text: str,
        vis_lines: list[JsonObject],
        *,
        subject: str | None = None,
        vec_snap: VectorsSnapshot | None = None,
    ) -> str:
        """Pick the visible line ID closest to `text` (tie-break ascending ID)."""
        if vec_snap is not None and vec_snap.has_key(text):
            line_texts = [str(ln["text"]) for ln in vis_lines]
            if all(vec_snap.has_key(t) for t in line_texts):
                sims = vec_snap.score_one_to_many(text, line_texts)
                best_idx = max(
                    range(len(vis_lines)),
                    key=lambda i: (
                        float(sims[i]),
                        -ord(str(vis_lines[i]["id"])[0]),
                        vis_lines[i]["id"],
                    ),
                )
                return str(vis_lines[best_idx]["id"])
        best = max(
            vis_lines,
            key=lambda ln: (
                self._text_sim(text, str(ln["text"]), subject_a=subject, subject_b=subject),
                -ord(str(ln["id"])[0]),
                ln["id"],
            ),
        )
        return str(best["id"])

    def _problem_anchors(
        self, me: Party, peer: Party, vis_lines: list[JsonObject], kind: str
    ) -> list[tuple[str, str | None]]:
        anchors: list[tuple[str, str | None]] = [
            (str(ln["text"]), str(ln["id"])) for ln in vis_lines if ln.get("class") == "problem"
        ]
        for reading in visible_readings(me, peer, [kind]):
            if reading.get("kind") == "trajectory":
                anchors.append((str(reading["text"]), None))
        return anchors

    def _approach_texts(
        self, me: Party, peer: Party, vis_lines: list[JsonObject], kind: str
    ) -> list[str]:
        texts = [str(ln["text"]) for ln in vis_lines if ln.get("class") in ("method", "skill")]
        for reading in visible_readings(me, peer, [kind]):
            if reading.get("kind") == "tacit_skill":
                texts.append(str(reading["text"]))
        return texts

    def _pair_score_matrix(
        self,
        texts_a: Sequence[str],
        texts_b: Sequence[str],
        *,
        subject_a: str,
        subject_b: str,
        vec_snap: VectorsSnapshot | None,
    ) -> Float32Array:
        if (
            vec_snap is not None
            and all(vec_snap.has_key(t) for t in texts_a)
            and all(vec_snap.has_key(t) for t in texts_b)
        ):
            return vec_snap.score_matrix(texts_a, texts_b)
        self.engines.vectors.ensure_texts(texts_a, subject=subject_a)
        self.engines.vectors.ensure_texts(texts_b, subject=subject_b)
        return self.engines.vectors.score_matrix(texts_a, texts_b)

    def _track_b_subproblems(
        self,
        me: Party,
        parties: dict[str, Party],
        kind: str,
        hits: Candidates,
        *,
        me_meta: _PartyMeta | None = None,
        peers: Sequence[_PartyMeta] | None = None,
        vec_snap: VectorsSnapshot | None = None,
    ) -> None:
        """Track B: complementary subproblems on the same concrete problem
        with divergent methods/skills. Uses BLAS `SGEMM` via `VectorsSnapshot`
        and always anchors both sides on visible line IDs for `kind`."""
        if me_meta is not None and not me_meta.has_problem_or_traj:
            return
        peer_list = (
            [pm.party for pm in peers if pm.has_problem_or_traj]
            if peers is not None
            else [p for p in parties.values() if eligible(me, p) and both_allow(me, p, kind)]
        )
        if not peer_list:
            return
        problem_floor = max(self.min_score, TRACK_B_MIN_PROBLEM)
        me_topics = me_meta.topics if me_meta is not None else _topic_ids(me)
        found: list[tuple[float, int, str, str, str]] = []
        for p in peer_list:
            me_vis = visible(me, p, "wants", kind) + visible(me, p, "offers", kind)
            p_vis = visible(p, me, "wants", kind) + visible(p, me, "offers", kind)
            if not me_vis or not p_vis:
                continue
            me_probs = self._problem_anchors(me, p, me_vis, kind)
            p_probs = self._problem_anchors(p, me, p_vis, kind)
            if not me_probs or not p_probs:
                continue
            prob_sims = self._pair_score_matrix(
                [ma[0] for ma in me_probs],
                [pa[0] for pa in p_probs],
                subject_a=me.subject,
                subject_b=p.subject,
                vec_snap=vec_snap,
            )
            flat_best = int(np.argmax(prob_sims))
            best_sim = float(prob_sims.flat[flat_best])
            if best_sim < problem_floor:
                continue
            mi, pi = divmod(flat_best, len(p_probs))
            best_me = me_probs[mi]
            best_p = p_probs[pi]
            me_methods = self._approach_texts(me, p, me_vis, kind)
            p_methods = self._approach_texts(p, me, p_vis, kind)
            if me_methods and p_methods:
                method_sims = self._pair_score_matrix(
                    me_methods,
                    p_methods,
                    subject_a=me.subject,
                    subject_b=p.subject,
                    vec_snap=vec_snap,
                )
                method_sim = float(np.max(method_sims))
                if method_sim >= TRACK_B_MAX_METHOD_SIM:
                    continue
                div = max(0.0, method_sim) / TRACK_B_MAX_METHOD_SIM
                score = best_sim * (1.0 - TRACK_B_MAX_DIVERGENCE_PENALTY * (div * div))
            else:
                score = best_sim * (1.0 - TRACK_B_MAX_DIVERGENCE_PENALTY)
            me_lid = (
                best_me[1]
                if best_me[1] is not None
                else self._anchor_line_id(best_me[0], me_vis, subject=me.subject, vec_snap=vec_snap)
            )
            p_lid = (
                best_p[1]
                if best_p[1] is not None
                else self._anchor_line_id(best_p[0], p_vis, subject=p.subject, vec_snap=vec_snap)
            )
            found.append((score, _topic_overlap(me_topics, p), p.subject, me_lid, p_lid))
        for score, _overlap, peer, me_lid, p_lid in _select_diverse_top_k(
            found, self.k, parties, 2, diverse=self.engines.stage1_max_peers is not None
        ):
            a, b = sorted((me.subject, peer))
            bucket = hits.setdefault((a, b, kind), [])
            bucket.append((score, me.subject, me_lid))
            bucket.append((score, peer, p_lid))

    def _neg_bridge_best(
        self,
        neg: Party,
        tgt: Party,
        neg_vis: list[JsonObject],
        tgt_vis: list[JsonObject],
        kind: str,
        floor: float,
        *,
        vec_snap: VectorsSnapshot | None = None,
    ) -> tuple[float, str, str] | None:
        neg_readings = [
            r for r in visible_readings(neg, tgt, [kind]) if r.get("kind") == "negative_result"
        ]
        if not neg_readings:
            return None
        targets: list[tuple[str, str | None]] = [
            (str(ln["text"]), str(ln["id"])) for ln in visible(tgt, neg, "wants", kind)
        ]
        targets += [
            (str(ln["text"]), str(ln["id"]))
            for ln in visible(tgt, neg, "offers", kind)
            if ln.get("class") == "problem"
        ]
        targets += [
            (str(r["text"]), None)
            for r in visible_readings(tgt, neg, [kind])
            if r.get("kind") in ("stuck_on", "trajectory")
        ]
        if not targets:
            return None
        neg_texts = [str(r["text"]) for r in neg_readings]
        tgt_texts = [t[0] for t in targets]
        sims = self._pair_score_matrix(
            neg_texts,
            tgt_texts,
            subject_a=neg.subject,
            subject_b=tgt.subject,
            vec_snap=vec_snap,
        )
        flat_best = int(np.argmax(sims))
        best_sim = float(sims.flat[flat_best])
        if best_sim < floor:
            return None
        ni, ti = divmod(flat_best, len(targets))
        best_neg = neg_texts[ni]
        best_tgt = targets[ti]
        neg_lid = self._anchor_line_id(best_neg, neg_vis, subject=neg.subject, vec_snap=vec_snap)
        tgt_lid = (
            best_tgt[1]
            if best_tgt[1] is not None
            else self._anchor_line_id(best_tgt[0], tgt_vis, subject=tgt.subject, vec_snap=vec_snap)
        )
        return best_sim, neg_lid, tgt_lid

    def _track_c_negative_results(
        self,
        me: Party,
        parties: dict[str, Party],
        kind: str,
        hits: Candidates,
        *,
        me_meta: _PartyMeta | None = None,
        peers: Sequence[_PartyMeta] | None = None,
        vec_snap: VectorsSnapshot | None = None,
    ) -> None:
        """Track C: negative-result bridge (`negative_result` reading <-> peer
        `problem`/`wants`/`stuck_on`). Uses BLAS `SGEMM` via `VectorsSnapshot`
        and always anchors both sides on visible line IDs for `kind`."""
        me_has_neg = me_meta.has_neg_result if me_meta is not None else True
        if peers is not None:
            peer_list = [pm.party for pm in peers if me_has_neg or pm.has_neg_result]
        else:
            peer_list = [p for p in parties.values() if eligible(me, p) and both_allow(me, p, kind)]
        if not peer_list:
            return
        floor = max(self.min_score, TRACK_C_MIN_SCORE)
        me_topics = me_meta.topics if me_meta is not None else _topic_ids(me)
        found: list[tuple[float, int, str, str, str]] = []
        for p in peer_list:
            me_vis = visible(me, p, "wants", kind) + visible(me, p, "offers", kind)
            p_vis = visible(p, me, "wants", kind) + visible(p, me, "offers", kind)
            if not me_vis or not p_vis:
                continue
            overlap = _topic_overlap(me_topics, p)
            if me_has_neg:
                fwd = self._neg_bridge_best(me, p, me_vis, p_vis, kind, floor, vec_snap=vec_snap)
                if fwd is not None:
                    found.append((fwd[0], overlap, p.subject, fwd[1], fwd[2]))
            rev = self._neg_bridge_best(p, me, p_vis, me_vis, kind, floor, vec_snap=vec_snap)
            if rev is not None:
                found.append((rev[0], overlap, p.subject, rev[2], rev[1]))
        for score, _overlap, peer, me_lid, p_lid in _select_diverse_top_k(
            found, self.k, parties, 2, diverse=self.engines.stage1_max_peers is not None
        ):
            a, b = sorted((me.subject, peer))
            bucket = hits.setdefault((a, b, kind), [])
            bucket.append((score, me.subject, me_lid))
            bucket.append((score, peer, p_lid))

    @staticmethod
    def _peer_other_mask(
        me_meta: _PartyMeta,
        peers: Sequence[_PartyMeta],
        other_idx: _KindSideIndex,
    ) -> BoolArray:
        mask: BoolArray = np.zeros(other_idx.mat.shape[0], dtype=np.bool_)
        for pm in peers:
            span = other_idx.slices.get(pm.subject)
            if span is None:
                continue
            s, e = span
            disallowed = SCOPE_OUTSIDE if me_meta.node_id == pm.node_id else SCOPE_INSIDE
            mask[s:e] = other_idx.scope_codes[s:e] != disallowed
            if not pm.hidden_by_ref:
                continue
            hidden_ids: set[str] = set()
            for ref in me_meta.refs:
                hset = pm.hidden_by_ref.get(ref)
                if hset:
                    hidden_ids.update(hset)
            if hidden_ids:
                for row in range(s, e):
                    if other_idx.line_ids[row] in hidden_ids:
                        mask[row] = False
        return mask

    @staticmethod
    def _apply_me_line_mask(
        row_sims: Float32Array,
        line: JsonObject,
        me_meta: _PartyMeta,
        col_subjects: Sequence[str],
        col_same_node: BoolArray | None,
        metas: Mapping[str, _PartyMeta],
    ) -> tuple[Float32Array, BoolArray | None]:
        line_scope = str(line["scope"])
        hidden_from = me_meta.hidden_from_by_line.get(str(line["id"]))
        if line_scope == "both" and not hidden_from:
            return row_sims, col_same_node
        if col_same_node is None:
            col_same_node = np.fromiter(
                (metas[s].node_id == me_meta.node_id for s in col_subjects),
                dtype=np.bool_,
                count=len(col_subjects),
            )
        if line_scope == "inside":
            line_mask = col_same_node.copy()
        elif line_scope == "outside":
            line_mask = ~col_same_node
        else:
            line_mask = np.ones(len(col_subjects), dtype=np.bool_)
        if hidden_from:
            for j, subj in enumerate(col_subjects):
                if line_mask[j] and (hidden_from & metas[subj].refs):
                    line_mask[j] = False
        masked = row_sims.copy()
        masked[~line_mask] = -2.0
        return masked, col_same_node

    def _nearest_vec(
        self,
        me_meta: _PartyMeta,
        peers: Sequence[_PartyMeta],
        metas: Mapping[str, _PartyMeta],
        parties: dict[str, Party],
        side: str,
        kind: str,
        other_idx: _KindSideIndex,
        vec_snap: VectorsSnapshot,
        hits: Candidates,
    ) -> None:
        """Vectorized Track A (`wants <-> offers`) using one BLAS `SGEMM` per
        `(changed_user, kind, side)` against the packed peer matrix."""
        if not peers or other_idx.mat.shape[0] == 0:
            return
        me = me_meta.party
        me_lines = [ln for ln in me.pack["lines"][side] if kind in ln["types"]]
        if not me_lines:
            return
        valid_cols = np.flatnonzero(self._peer_other_mask(me_meta, peers, other_idx))
        if int(valid_cols.size) == 0:
            return

        me_mat = vec_snap.unit_matrix([_line_cache_key(ln) for ln in me_lines])
        sims: Float32Array = me_mat @ other_idx.mat[valid_cols].T
        np.clip(sims, -1.0, 1.0, out=sims)

        col_subjects = [other_idx.subjects[int(c)] for c in valid_cols]
        col_line_ids = [other_idx.line_ids[int(c)] for c in valid_cols]
        col_same_node: BoolArray | None = None
        diverse = self.engines.stage1_max_peers is not None
        me_topics = me_meta.topics

        for li, line in enumerate(me_lines):
            row_sims, col_same_node = self._apply_me_line_mask(
                sims[li], line, me_meta, col_subjects, col_same_node, metas
            )
            keep = (
                np.flatnonzero(row_sims >= self.min_score)
                if self.min_score > 0.0
                else np.flatnonzero(row_sims > -1.5)
            )
            n_keep = int(keep.size)
            if n_keep == 0:
                continue
            if not diverse and n_keep > self.k:
                sub_s = row_sims[keep]
                cutoff = float(np.partition(sub_s, n_keep - self.k)[n_keep - self.k])
                keep = keep[sub_s >= cutoff - 1e-6]

            found: list[tuple[float, int, str, str]] = []
            for j_idx in keep:
                j = int(j_idx)
                peer_subj = col_subjects[j]
                p_topics = metas[peer_subj].topics
                overlap = len(me_topics & p_topics) if (me_topics and p_topics) else 0
                found.append((float(row_sims[j]), overlap, peer_subj, col_line_ids[j]))

            line_id = str(line["id"])
            for score, _overlap, peer, peer_line in _select_diverse_top_k(
                found, self.k, parties, 2, diverse=diverse
            ):
                a, b = sorted((me.subject, peer))
                bucket = hits.setdefault((a, b, kind), [])
                bucket.append((score, me.subject, line_id))
                bucket.append((score, peer, peer_line))

    def _archive_floor(self) -> float:
        return self.min_score if self.min_score > 0.0 else 1e-6

    def _query_vec_for_line(
        self, line: JsonObject, *, subject: str, vec_snap: VectorsSnapshot | None
    ) -> QueryVec:
        if vec_snap is not None:
            row = vec_snap.unit_row(_line_cache_key(line))
            if row is not None:
                return row
        return self.engines.vectors.of_line(line, subject=subject)

    def _query_vec_for_text(
        self, text: str, *, subject: str, vec_snap: VectorsSnapshot | None
    ) -> QueryVec:
        if vec_snap is not None:
            row = vec_snap.unit_row(text)
            if row is not None:
                return row
        return self.engines.vectors.of(text, subject=subject)

    def _active_query_items(
        self,
        me: Party,
        peer: Party,
        kind: str,
        *,
        vec_snap: VectorsSnapshot | None = None,
    ) -> list[tuple[QueryVec, str]]:
        """Visible Tier-1 active wants/blockers of `me` toward `peer` for `kind`."""
        vis_wants = visible(me, peer, "wants", kind)
        vis_offers = visible(me, peer, "offers", kind)
        out: list[tuple[QueryVec, str]] = [
            (
                self._query_vec_for_line(ln, subject=me.subject, vec_snap=vec_snap),
                str(ln["id"]),
            )
            for ln in vis_wants
        ]
        out += [
            (
                self._query_vec_for_line(ln, subject=me.subject, vec_snap=vec_snap),
                str(ln["id"]),
            )
            for ln in vis_offers
            if ln.get("class") == "problem"
        ]
        me_vis = vis_wants + vis_offers
        if me_vis:
            for r in visible_readings(me, peer, [kind]):
                if r.get("kind") == "stuck_on":
                    r_text = str(r["text"])
                    out.append(
                        (
                            self._query_vec_for_text(r_text, subject=me.subject, vec_snap=vec_snap),
                            self._anchor_line_id(
                                r_text, me_vis, subject=me.subject, vec_snap=vec_snap
                            ),
                        )
                    )
        return out

    def _query_archive_for_line(
        self,
        me: Party,
        line: JsonObject,
        side: str,
        kind: str,
        archive_peers: dict[str, Party],
        same_node_peers: set[str],
        hits: Candidates,
        *,
        vector_index: VectorIndexView | None,
        vec_snap: VectorsSnapshot | None = None,
    ) -> None:
        if vector_index is None or kind not in line["types"]:
            return
        allowed = {s for s, p in archive_peers.items() if line in visible(me, p, side, kind)}
        if not allowed:
            return
        q = self._query_vec_for_line(line, subject=me.subject, vec_snap=vec_snap)
        subject_nodes = (
            {s: archive_peers[s].node_id for s in allowed}
            if self.engines.stage1_max_peers is not None
            else None
        )
        found = vector_index.query(
            q,
            top_k=self.k,
            min_score=self._archive_floor(),
            kind=kind,
            allowed_subjects=allowed,
            same_node_subjects=same_node_peers & allowed,
            subject_nodes=subject_nodes,
        )
        for score, peer_subj, card_id in found:
            a, b = sorted((me.subject, peer_subj))
            bucket = hits.setdefault((a, b, kind), [])
            bucket.append((score, me.subject, str(line["id"])))
            bucket.append((score, peer_subj, card_id))

    def _track_archive_from_active(
        self,
        me: Party,
        parties: dict[str, Party],
        kind: str,
        hits: Candidates,
        *,
        vector_index: VectorIndexView | None = None,
        vec_snap: VectorsSnapshot | None = None,
    ) -> None:
        """Asymmetric sweep (active -> archive): changed `me`'s active wants and
        blockers query `VectorIndex` across eligible peers' evergreen archive cards."""
        vi = self.vector_index if vector_index is None else vector_index
        if vi is None or vi.card_count() == 0:
            return
        archive_peers = {
            p.subject: p
            for p in parties.values()
            if eligible(me, p)
            and both_allow(me, p, kind)
            and vi.has_subject(p.subject)
            and not _has_hidden_line_for(p, me)
        }
        if not archive_peers:
            return
        same_node_peers = {s for s, p in archive_peers.items() if p.node_id == me.node_id}
        for line in me.pack["lines"]["wants"]:
            self._query_archive_for_line(
                me,
                line,
                "wants",
                kind,
                archive_peers,
                same_node_peers,
                hits,
                vector_index=vi,
                vec_snap=vec_snap,
            )
        for line in me.pack["lines"]["offers"]:
            if line.get("class") == "problem":
                self._query_archive_for_line(
                    me,
                    line,
                    "offers",
                    kind,
                    archive_peers,
                    same_node_peers,
                    hits,
                    vector_index=vi,
                    vec_snap=vec_snap,
                )
        self._query_archive_for_blockers(
            me, kind, archive_peers, same_node_peers, hits, vector_index=vi, vec_snap=vec_snap
        )

    def _query_archive_for_blockers(
        self,
        me: Party,
        kind: str,
        archive_peers: dict[str, Party],
        same_node_peers: set[str],
        hits: Candidates,
        *,
        vector_index: VectorIndexView | None,
        vec_snap: VectorsSnapshot | None = None,
    ) -> None:
        if vector_index is None:
            return
        blockers = [
            r
            for r in (me.pack.get("readings") or ())
            if isinstance(r, dict)
            and r.get("kind") == "stuck_on"
            and isinstance(r.get("text"), str)
        ]
        if not blockers:
            return
        allowed = {
            s
            for s, p in archive_peers.items()
            if not _has_hidden_line_for(me, p)
            and (visible(me, p, "wants", kind) or visible(me, p, "offers", kind))
        }
        if not allowed:
            return
        floor = self._archive_floor()
        subject_nodes = (
            {s: archive_peers[s].node_id for s in allowed}
            if self.engines.stage1_max_peers is not None
            else None
        )
        for reading in blockers:
            r_text = str(reading["text"])
            found = vector_index.query(
                self._query_vec_for_text(r_text, subject=me.subject, vec_snap=vec_snap),
                top_k=self.k,
                min_score=floor,
                kind=kind,
                allowed_subjects=allowed,
                same_node_subjects=same_node_peers & allowed,
                subject_nodes=subject_nodes,
            )
            for score, peer_subj, card_id in found:
                peer_p = archive_peers[peer_subj]
                me_vis = visible(me, peer_p, "wants", kind) + visible(me, peer_p, "offers", kind)
                me_lid = self._anchor_line_id(r_text, me_vis, subject=me.subject, vec_snap=vec_snap)
                a, b = sorted((me.subject, peer_subj))
                bucket = hits.setdefault((a, b, kind), [])
                bucket.append((score, me.subject, me_lid))
                bucket.append((score, peer_subj, card_id))

    def _track_archive_to_active(
        self,
        me: Party,
        parties: dict[str, Party],
        kind: str,
        hits: Candidates,
        *,
        vector_index: VectorIndexView | None = None,
        vec_snap: VectorsSnapshot | None = None,
    ) -> None:
        """Asymmetric sweep (archive -> active): changed `me`'s archive cards
        query eligible peers' Tier-1 active wants/blockers. Never cross-matches
        dormant `(evergreen x evergreen)` pairs."""
        vi = self.vector_index if vector_index is None else vector_index
        if vi is None or not vi.has_subject(me.subject):
            return
        peers = [
            p
            for p in parties.values()
            if eligible(me, p) and both_allow(me, p, kind) and not _has_hidden_line_for(me, p)
        ]
        if not peers:
            return
        floor = self._archive_floor()
        found: list[tuple[float, str, str, str]] = []
        for p in peers:
            active = self._active_query_items(p, me, kind, vec_snap=vec_snap)
            if not active:
                continue
            q_vecs = [qv for qv, _ in active]
            scored = vi.score_subject(
                me.subject,
                q_vecs,
                kinds=[kind],
                same_node=(me.node_id == p.node_id),
            )
            per_peer = 0
            for score, q_idx, card_id, _card in scored:
                if score < floor:
                    break
                found.append((score, p.subject, card_id, active[q_idx][1]))
                per_peer += 1
                if per_peer >= MAX_JUDGE_ARCHIVE_CARDS:
                    break
        found.sort(key=lambda item: (-item[0], item[1], item[2], item[3]))
        selected_archive = (
            _select_diverse_top_k(found, self.k, parties, 1, diverse=True)
            if self.engines.stage1_max_peers is not None
            else found[: self.k]
        )
        for score, peer_subj, card_id, peer_lid in selected_archive:
            a, b = sorted((me.subject, peer_subj))
            bucket = hits.setdefault((a, b, kind), [])
            bucket.append((score, me.subject, card_id))
            bucket.append((score, peer_subj, peer_lid))

    def _select_archive_cards(
        self,
        me: Party,
        peer: Party,
        kinds: Sequence[str],
        *,
        vector_index: VectorIndexView | None = None,
    ) -> tuple[JsonObject, ...]:
        """Deterministically select up to `MAX_JUDGE_ARCHIVE_CARDS` (`<= 5`) of
        `me`'s visible archive cards matching `peer`'s active wants/blockers.

        Depends solely on `(me, peer, sorted(kinds))`, so the selected cards are
        identical regardless of `(a, b)` vs `(b, a)` judge swap order."""
        vi = self.vector_index if vector_index is None else vector_index
        if vi is None or not vi.has_subject(me.subject) or _has_hidden_line_for(me, peer):
            return ()
        ordered_kinds = sorted(kinds)
        q_vecs: list[QueryVec] = []
        for k in ordered_kinds:
            q_vecs.extend(qv for qv, _ in self._active_query_items(peer, me, k))
        if not q_vecs:
            return ()
        floor = self._archive_floor()
        scored = vi.score_subject(
            me.subject,
            q_vecs,
            kinds=ordered_kinds,
            same_node=(me.node_id == peer.node_id),
        )
        picked: list[JsonObject] = []
        for score, _, _, card in scored:
            if score < floor:
                break
            if any(archive_card_visible(me, peer, card, k) for k in ordered_kinds):
                picked.append(card)
                if len(picked) >= MAX_JUDGE_ARCHIVE_CARDS:
                    break
        return tuple(picked)

    def _select_readings(
        self,
        me: Party,
        peer: Party,
        kinds: Sequence[str],
        *,
        peer_wants: tuple[JsonObject, ...],
        peer_offers: tuple[JsonObject, ...],
        peer_readings: tuple[JsonObject, ...],
    ) -> tuple[JsonObject, ...]:
        """Select up to `MAX_JUDGE_READINGS` (`<= 10`) visible readings of `me`,
        ranked by max cosine similarity against `peer`'s visible lines and
        readings via BLAS `SGEMM` with deterministic tie-breaking."""
        ordered_kinds = sorted(kinds)
        raw = visible_readings(me, peer, ordered_kinds)
        if len(raw) <= MAX_JUDGE_READINGS:
            return raw
        peer_lines = [*peer_wants, *peer_offers]
        peer_line_keys = self.engines.vectors.ensure_lines(peer_lines, subject=peer.subject)
        peer_reading_keys = self.engines.vectors.ensure_texts(
            [str(r["text"]) for r in peer_readings], subject=peer.subject
        )
        peer_keys = peer_line_keys + peer_reading_keys
        reading_texts = [str(r["text"]) for r in raw]
        reading_keys = self.engines.vectors.ensure_texts(reading_texts, subject=me.subject)
        if peer_keys:
            sims = self.engines.vectors.score_matrix(reading_keys, peer_keys)
            best_scores = np.max(sims, axis=1)
        else:
            best_scores = np.zeros(len(raw), dtype=np.float32)
        scored: list[tuple[float, str, str, int, JsonObject]] = []
        for idx, reading in enumerate(raw):
            r_text = reading_texts[idx]
            scored.append(
                (-float(best_scores[idx]), str(reading.get("kind", "")), r_text, idx, reading)
            )
        scored.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
        return tuple(item[4] for item in scored[:MAX_JUDGE_READINGS])

    # Judge and rules.

    def _build_sides(
        self,
        a: Party,
        b: Party,
        kinds: list[str],
        *,
        vector_index: VectorIndexView | None = None,
    ) -> tuple[Side, Side]:
        ordered_kinds = sorted(kinds)
        wants_a = _unique(tuple(w for k in ordered_kinds for w in visible(a, b, "wants", k)))
        offers_a = _unique(tuple(o for k in ordered_kinds for o in visible(a, b, "offers", k)))
        wants_b = _unique(tuple(w for k in ordered_kinds for w in visible(b, a, "wants", k)))
        offers_b = _unique(tuple(o for k in ordered_kinds for o in visible(b, a, "offers", k)))
        raw_readings_a = visible_readings(a, b, ordered_kinds)
        raw_readings_b = visible_readings(b, a, ordered_kinds)
        readings_a = self._select_readings(
            a,
            b,
            ordered_kinds,
            peer_wants=wants_b,
            peer_offers=offers_b,
            peer_readings=raw_readings_b,
        )
        readings_b = self._select_readings(
            b,
            a,
            ordered_kinds,
            peer_wants=wants_a,
            peer_offers=offers_a,
            peer_readings=raw_readings_a,
        )
        cards_a = self._select_archive_cards(a, b, ordered_kinds, vector_index=vector_index)
        cards_b = self._select_archive_cards(b, a, ordered_kinds, vector_index=vector_index)
        return (
            Side(wants_a, offers_a, readings_a, cards_a),
            Side(wants_b, offers_b, readings_b, cards_b),
        )

    def _judge_checked(
        self,
        a: Party,
        b: Party,
        kinds: list[str],
        *,
        candidates: Candidates | None = None,
        vector_index: VectorIndexView | None = None,
        cancel: threading.Event | None = None,
    ) -> tuple[JsonObject | None, str]:
        """Order-swapped joint judge with early exit on clean non-mutual call 1,
        guarded canonical tie-break for overlapping `{research_fit, method_help}`
        on mutual fits, and structured error classification (`ok`, `invalid_reply`,
        `disagreement`, `transient_error`, `cancelled`)."""
        if cancel is not None and cancel.is_set():
            return None, "cancelled"
        sa, sb = self._build_sides(a, b, kinds, vector_index=vector_index)
        first, status1 = self.engines.judge.decide_checked(sa, sb, kinds)
        if status1 != "ok":
            return None, status1
        if first["fit_a"] != "fit" or first["fit_b"] != "fit":
            out: JsonObject = {
                "fit_a": first["fit_a"],
                "fit_b": first["fit_b"],
                "type": first["type"],
            }
            s1 = _extract_verdict_score(first)
            if s1 is not None:
                out["score"] = s1
            return out, "ok"
        if cancel is not None and cancel.is_set():
            return None, "cancelled"
        second, status2 = self.engines.judge.decide_checked(sb, sa, kinds)
        if status2 != "ok":
            return None, status2
        if second["fit_b"] != "fit" or second["fit_a"] != "fit":
            return None, "disagreement"
        t1, t2 = first["type"], second["type"]
        lo, hi = sorted((a.subject, b.subject))
        if t1 == t2:
            resolved_type = t1
        elif (
            t1 in kinds
            and t2 in kinds
            and {t1, t2} == _OVERLAPPING_TYPES
            and _CANONICAL_OVERLAP_TYPE in kinds
            and (candidates is None or (lo, hi, _CANONICAL_OVERLAP_TYPE) in candidates)
        ):
            resolved_type = _CANONICAL_OVERLAP_TYPE
        else:
            return None, "disagreement"
        verdict: JsonObject = {"fit_a": "fit", "fit_b": "fit", "type": resolved_type}
        s1 = _extract_verdict_score(first)
        s2 = _extract_verdict_score(second)
        if s1 is not None or s2 is not None:
            v1 = DEFAULT_JUDGE_SCORE if s1 is None else s1
            v2 = DEFAULT_JUDGE_SCORE if s2 is None else s2
            verdict["score"] = (v1 + v2) / 2.0
        return verdict, "ok"

    def judge(self, a: Party, b: Party, kinds: list[str]) -> JsonObject | None:
        """Ask with order swap for mutual matches; None on error or disagreement."""
        verdict, _ = self._judge_checked(a, b, kinds)
        return verdict

    def anonymous_enough(self, me: Party, parties: dict[str, Party], kind: str) -> bool:
        """Check that after my filters, the eligible set for the type holds
        at least `min_people` people in at least `min_nodes` nodes (for an
        `inside` rule: `min_people` members of my node)."""
        pool = [
            p
            for p in parties.values()
            if eligible(me, p)
            and both_allow(me, p, kind)
            and any(visible(p, me, s, kind) for s in ("wants", "offers"))
        ]
        if me.pack["charter"]["rules"][kind] == "inside":
            return len(pool) >= self.rules.anonymity_min_people
        nodes = {p.node_id for p in pool}
        return (
            len(pool) >= self.rules.anonymity_min_people
            and len(nodes) >= self.rules.anonymity_min_nodes
        )

    def under_cap(self, ledger: Ledger, me: Party, now: int, taken: Taken) -> bool:
        """The person's weekly cap: the value of the pack, at most the
        release's `weekly_cap_max`."""
        cap = min(me.pack["charter"]["weekly_cap"], self.rules.weekly_cap_max)
        made = ledger.recent_proposals(me.subject, now) + taken.count[me.subject]
        return bool(made < cap)

    @staticmethod
    def node_room(
        ledger: Ledger, me: Party, peer: Party, now: int, taken: Taken, members: Counter[str]
    ) -> bool:
        """C44, C47: proposals to me from one other node in 28 days, under
        the limit for the size of that node in this sweep."""
        return ledger.node_room(
            me.subject,
            me.node_id,
            peer.node_id,
            now,
            members=members[peer.node_id],
            taken=taken.nodes[(me.subject, peer.node_id)],
        )

    def stop(
        self,
        ledger: Ledger,
        pa: Party,
        pb: Party,
        now: int,
        taken: Taken,
        members: Counter[str],
    ) -> str | None:
        """Why the pair must wait for a later sweep (the audit count), or
        None. The pair waits when a person is at the weekly cap or the node
        rule, or when a person's queue cannot deliver the copy before the
        first checkpoint (spec/enclave-messages.md 6.5). So no copy waits
        too long in a queue and leaves the peer with a one-sided proposal."""
        if not (
            self.under_cap(ledger, pa, now, taken)
            and self.under_cap(ledger, pb, now, taken)
            and self.node_room(ledger, pa, pb, now, taken, members)
            and self.node_room(ledger, pb, pa, now, taken, members)
        ):
            return "cap_stops"
        day = self.rules.answer_day
        if not all(ledger.deliverable(x.subject, day, taken.count[x.subject]) for x in (pa, pb)):
            return "queue_stops"
        return None

    # Stage 1.5 cross-encoder reranking.

    @staticmethod
    def _select_diverse_rerank_pairs(
        user_peers: list[tuple[float, float, str, tuple[str, str]]],
        parties: Mapping[str, Party],
        top_k: int,
    ) -> set[tuple[str, str]]:
        if len(user_peers) <= top_k:
            return {item[3] for item in user_peers}
        by_node: dict[str, list[tuple[float, float, str, tuple[str, str]]]] = {}
        for item in user_peers:
            by_node.setdefault(parties[item[2]].node_id, []).append(item)
        for bucket in by_node.values():
            bucket.sort(key=lambda item: (-item[0], -item[1], item[2]))
        ordered_nodes = sorted(
            by_node,
            key=lambda nid: (-by_node[nid][0][0], -by_node[nid][0][1], nid),
        )
        kept: set[tuple[str, str]] = set()
        round_idx = 0
        while len(kept) < top_k:
            added_any = False
            for node_id in ordered_nodes:
                bucket = by_node[node_id]
                if round_idx < len(bucket):
                    kept.add(bucket[round_idx][3])
                    added_any = True
                    if len(kept) >= top_k:
                        break
            if not added_any:
                break
            round_idx += 1
        return kept

    @staticmethod
    def _score_rerank_chunks(
        screen: Reranker,
        pair_texts: Sequence[tuple[str, str]],
        cancel: threading.Event | None,
    ) -> tuple[list[float] | None, bool]:
        """Score `pair_texts` in cooperative-cancel chunks of `SCREEN_BATCH_SIZE`.

        Returns `(scores, cancelled)`. When `scores is None` and `cancelled is False`,
        the reranker failed or returned malformed/non-finite scores (already logged
        privacy-safely) and the caller falls back to Stage-1 score ranking.
        """
        out: list[float] = []
        for start in range(0, len(pair_texts), SCREEN_BATCH_SIZE):
            if cancel is not None and cancel.is_set():
                return None, True
            chunk = pair_texts[start : start + SCREEN_BATCH_SIZE]
            try:
                raw = screen.score_pairs(chunk)
            except (ValueError, RuntimeError, OSError, TypeError) as exc:
                log.warning(
                    "enclave stage-1.5 reranker failed (%s); falling back to stage-1 scores",
                    type(exc).__name__,
                )
                return None, False
            if len(raw) != len(chunk):
                log.warning(
                    "enclave stage-1.5 reranker returned %d scores for %d pairs; "
                    "falling back to stage-1 scores",
                    len(raw),
                    len(chunk),
                )
                return None, False
            for sc in raw:
                if isinstance(sc, bool) or not isinstance(sc, int | float) or not math.isfinite(sc):
                    log.warning(
                        "enclave stage-1.5 reranker returned non-finite score; "
                        "falling back to stage-1 scores"
                    )
                    return None, False
                out.append(float(sc))
        return out, False

    def _stage1_5_rerank(
        self,
        candidates: Candidates,
        parties: dict[str, Party],
        changed: set[str],
        *,
        eligible_pairs: set[tuple[str, str]],
        vector_index: VectorIndexView | None = None,
        cancel: threading.Event | None = None,
    ) -> Candidates:
        """Optional Stage-1.5 CPU cross-encoder reranking (`engines.screen`).

        Scores each eligible Stage-1 candidate pair `(a, b)` in cooperative-cancel
        chunks using the best triggering snippet per side and keeps up to
        `screen_top_k` pairs per changed user with per-node round-robin Sybil
        diversity before invoking the Stage-2 LLM judge. Skips reranker calls
        when every changed user already has `<= screen_top_k` eligible pairs,
        and gracefully falls back to Stage-1 score ordering under the same
        Sybil-fair cap if the reranker raises or returns invalid scores.
        """
        screen = self.engines.screen
        if screen is None or not candidates or not eligible_pairs:
            return candidates
        if cancel is not None and cancel.is_set():
            return {}
        top_k = (
            self.engines.screen_top_k
            if self.engines.screen_top_k is not None
            else DEFAULT_SCREEN_TOP_K
        )
        vi = self.vector_index if vector_index is None else vector_index
        pair_hits: dict[tuple[str, str], list[Hit]] = {}
        for (a, b, _kind), vals in candidates.items():
            if (a, b) in eligible_pairs:
                pair_hits.setdefault((a, b), []).extend(vals)
        ordered_pairs = sorted(pair_hits)
        if not ordered_pairs:
            return candidates
        changed_ordered = sorted(changed & set(parties))
        changed_pair_counts: Counter[str] = Counter()
        for a, b in ordered_pairs:
            if a in changed:
                changed_pair_counts[a] += 1
            if b in changed:
                changed_pair_counts[b] += 1
        if all(changed_pair_counts[x] <= top_k for x in changed_ordered):
            return candidates
        stage1_best: dict[tuple[str, str], float] = {}
        pair_texts: list[tuple[str, str]] = []
        for a, b in ordered_pairs:
            combined = sorted(pair_hits[(a, b)], reverse=True)
            stage1_best[(a, b)] = combined[0][0] if combined else 0.0
            pair_texts.append(
                (
                    _best_trigger_snippet(parties[a], combined, vi),
                    _best_trigger_snippet(parties[b], combined, vi),
                )
            )
        ce_scores, cancelled = self._score_rerank_chunks(screen, pair_texts, cancel)
        if cancelled:
            return {}
        if ce_scores is None:
            score_by_pair = stage1_best
        else:
            score_by_pair = {pair: sc for pair, sc in zip(ordered_pairs, ce_scores, strict=True)}
        kept_pairs: set[tuple[str, str]] = set()
        for x in changed_ordered:
            user_peers = [
                (score_by_pair[pair], stage1_best[pair], pair[1] if pair[0] == x else pair[0], pair)
                for pair in ordered_pairs
                if pair[0] == x or pair[1] == x
            ]
            kept_pairs.update(self._select_diverse_rerank_pairs(user_peers, parties, top_k))
        return {key: vals for key, vals in candidates.items() if (key[0], key[1]) in kept_pairs}

    @staticmethod
    def _eligible_rerank_pairs(
        candidates: Candidates,
        *,
        is_decided: Callable[[str, str], bool],
        may_propose: Callable[[str, str, str], bool],
    ) -> set[tuple[str, str]]:
        by_pair: dict[tuple[str, str], list[str]] = {}
        for a, b, k in candidates:
            by_pair.setdefault((a, b), []).append(k)
        return {
            (a, b)
            for (a, b), kinds in by_pair.items()
            if not is_decided(a, b) and any(may_propose(a, b, k) for k in kinds)
        }

    # The sweep.

    def compute_sweep(
        self,
        plan: SweepPlan,
        *,
        cancel: threading.Event | None = None,
    ) -> ComputedSweep:
        """Run Stage 1 + optional Stage 1.5 reranker + Stage 2 judge strictly
        off `EnclaveHost.lock` against the immutable `SweepPlan` and
        `VectorIndexSnapshot`."""
        computed = ComputedSweep()
        if cancel is not None and cancel.is_set():
            computed.cancelled = True
            return computed
        candidates = self.stage1(
            plan.parties,
            set(plan.changed),
            vector_index=plan.vector_snapshot,
            cancel=cancel,
        )
        if cancel is not None and cancel.is_set():
            computed.cancelled = True
            return computed
        if self.engines.screen is not None and candidates:
            eligible_pairs = self._eligible_rerank_pairs(
                candidates,
                is_decided=lambda a, b: plan.decided.get(pair_key(a, b))
                == [plan.digests[a], plan.digests[b]],
                may_propose=lambda a, b, k: plan.may_propose.may_propose(a, b, k, plan.now),
            )
            candidates = self._stage1_5_rerank(
                candidates,
                plan.parties,
                set(plan.changed),
                eligible_pairs=eligible_pairs,
                vector_index=plan.vector_snapshot,
                cancel=cancel,
            )
            if cancel is not None and cancel.is_set():
                computed.cancelled = True
                return computed
        for a, b in sorted({(a, b) for a, b, _ in candidates}):
            if cancel is not None and cancel.is_set():
                computed.cancelled = True
                return computed
            digests = [plan.digests[a], plan.digests[b]]
            if plan.decided.get(pair_key(a, b)) == digests:
                continue  # one decision for each pair and material change
            candidate_kinds = sorted(k for x, y, k in candidates if (x, y) == (a, b))
            kinds = [k for k in candidate_kinds if plan.may_propose.may_propose(a, b, k, plan.now)]
            if not kinds:
                continue
            verdict, status = self._judge_checked(
                plan.parties[a],
                plan.parties[b],
                kinds,
                candidates=candidates,
                vector_index=plan.vector_snapshot,
                cancel=cancel,
            )
            if status == "cancelled":
                computed.cancelled = True
                return computed
            if status == "transient_error":
                computed.transient_errors += 1
                computed.retry_subjects.update({a, b} & plan.changed)
                continue
            computed.decided_updates.append((a, b, digests))
            if verdict is None:
                computed.disagreements += 1
                continue
            kind = verdict["type"]
            if kind not in kinds or (a, b, kind) not in candidates:
                computed.disagreements += 1
                continue
            mutual = verdict["fit_a"] == verdict["fit_b"] == "fit"
            row = Row.make(a, b, mutual, kind, kind, _evidence(plan.parties[a], plan.parties[b]))
            computed.rows.append((a, b, digests, row))
            if mutual:
                hits = candidates[(a, b, kind)]
                reasons = {s: _reasons(hits, s) for s in (a, b)}
                if all(reasons[s] for s in (a, b)):
                    computed.mutual.append(
                        (a, b, digests, kind, reasons, hits[0][0], _verdict_score(verdict))
                    )
        return computed

    def sweep(self, ledger: Ledger, parties: dict[str, Party], now: int) -> Sweep:
        changed = {s for s in parties if ledger.subjects[s].changed}
        out = Sweep()
        rows = []
        ready: list[Proposal] = []
        retry_subjects: set[str] = set()
        candidates = self.stage1(parties, changed)
        if self.engines.screen is not None and candidates:
            eligible_pairs = self._eligible_rerank_pairs(
                candidates,
                is_decided=lambda a, b: ledger.decided.get(pair_key(a, b))
                == [
                    line_digest(parties[a].pack, parties[a].archive_root),
                    line_digest(parties[b].pack, parties[b].archive_root),
                ],
                may_propose=lambda a, b, k: ledger.may_propose(a, b, k, now),
            )
            candidates = self._stage1_5_rerank(
                candidates,
                parties,
                changed,
                eligible_pairs=eligible_pairs,
            )
        for a, b in sorted({(a, b) for a, b, _ in candidates}):
            digests = [
                line_digest(parties[a].pack, parties[a].archive_root),
                line_digest(parties[b].pack, parties[b].archive_root),
            ]
            if ledger.decided.get(pair_key(a, b)) == digests:
                continue  # one decision for each pair and material change
            candidate_kinds = sorted(k for x, y, k in candidates if (x, y) == (a, b))
            kinds = [k for k in candidate_kinds if ledger.may_propose(a, b, k, now)]
            if not kinds:
                continue
            verdict, status = self._judge_checked(
                parties[a], parties[b], kinds, candidates=candidates
            )
            if status == "transient_error":
                retry_subjects.update({a, b} & changed)
                continue
            ledger.decided[pair_key(a, b)] = digests
            if verdict is None:
                out.disagreements += 1
                continue
            kind = verdict["type"]
            if kind not in kinds or (a, b, kind) not in candidates:
                out.disagreements += 1
                continue
            mutual = verdict["fit_a"] == verdict["fit_b"] == "fit"
            rows.append(Row.make(a, b, mutual, kind, kind, _evidence(parties[a], parties[b])))
            if mutual and self.may_propose_pair(ledger, parties, a, b, kind, now):
                hits = candidates[(a, b, kind)]
                reasons = {s: _reasons(hits, s) for s in (a, b)}
                if not all(reasons[s] for s in (a, b)):
                    continue
                nodes = {s: parties[s].node_id for s in (a, b)}
                ready.append(
                    Proposal(a, b, kind, reasons, nodes, hits[0][0], _verdict_score(verdict))
                )
        for s in changed - retry_subjects:
            ledger.subjects[s].changed = False
        fresh = {(p.a, p.b, p.kind) for p in ready}
        ready += self.consume_prejudged(ledger, parties, now, fresh)
        ready += self.waiting(ledger, parties, now, {(p.a, p.b, p.kind) for p in ready})
        out.proposals = self.rank(ledger, parties, ready, now)
        out.decisions = Decisions.of(rows)
        return out

    def consume_prejudged(
        self,
        ledger: Ledger,
        parties: dict[str, Party],
        now: int,
        fresh: set[tuple[str, str, str]],
    ) -> list[Proposal]:
        """Load still-valid live pre-judged mutual pairs from `ledger.prejudged`,
        re-checking live `digests`, `node`, `pid`, `eligible`, `both_allow`, and
        `may_propose_pair`. Consumed, erased, and stale entries are removed;
        pairs with a temporarily dormant credential stay until live or erased."""
        out: list[Proposal] = []
        for key, entry in sorted(ledger.prejudged.items()):
            a, b, kind = entry["a"], entry["b"], entry["kind"]
            sa = ledger.subjects.get(a)
            sb = ledger.subjects.get(b)
            if sa is None or sa.pack is None or sb is None or sb.pack is None:
                del ledger.prejudged[key]
                continue
            if (a, b, kind) in fresh:
                del ledger.prejudged[key]
                continue
            if a not in parties or b not in parties:
                continue
            pa, pb = parties[a], parties[b]
            digests = [
                line_digest(pa.pack, pa.archive_root),
                line_digest(pb.pack, pb.archive_root),
            ]
            saved_nodes = entry.get("nodes") or {}
            saved_pids = entry.get("pids") or {}
            if (
                digests != entry["digests"]
                or saved_nodes.get(a) != pa.node_id
                or saved_nodes.get(b) != pb.node_id
                or saved_pids.get(a) != pa.pid
                or saved_pids.get(b) != pb.pid
                or not eligible(pa, pb)
                or not both_allow(pa, pb, kind)
                or not self._may(ledger, parties, a, b, kind, now)
            ):
                del ledger.prejudged[key]
                continue
            del ledger.prejudged[key]
            nodes = {s: parties[s].node_id for s in (a, b)}
            raw_jscore = entry.get("judge_score")
            jscore = raw_jscore / SCORE_SCALE if type(raw_jscore) is int else DEFAULT_JUDGE_SCORE
            out.append(
                Proposal(a, b, kind, entry["reasons"], nodes, entry["score"] / SCORE_SCALE, jscore)
            )
        return out

    def may_propose_pair(
        self, ledger: Ledger, parties: dict[str, Party], a: str, b: str, kind: str, now: int
    ) -> bool:
        pa, pb = parties[a], parties[b]
        return (
            ledger.may_propose(a, b, kind, now)
            and self.anonymous_enough(pa, parties, kind)
            and self.anonymous_enough(pb, parties, kind)
        )

    def _may(
        self, ledger: Ledger, parties: dict[str, Party], a: str, b: str, kind: str, now: int
    ) -> bool:
        return self.may_propose_pair(ledger, parties, a, b, kind, now)

    def waiting(
        self, ledger: Ledger, parties: dict[str, Party], now: int, fresh: set[tuple[str, str, str]]
    ) -> list[Proposal]:
        """The pairs that `stop` held in an earlier sweep
        and that may still be proposed: both packs live and unchanged, and
        every other rule still holds. A material change ends the wait (the
        pair is judged again); a pair that another rule now stops ends."""
        out = []
        for key, w in sorted(ledger.waiting.items()):
            a, b, kind = w["a"], w["b"], w["kind"]
            if (a, b, kind) in fresh or a not in parties or b not in parties:
                continue  # judged again in this sweep, or a pack is dormant
            digests = [
                line_digest(parties[a].pack, parties[a].archive_root),
                line_digest(parties[b].pack, parties[b].archive_root),
            ]
            if digests != w["digests"] or not self._may(ledger, parties, a, b, kind, now):
                del ledger.waiting[key]
                continue
            nodes = {s: parties[s].node_id for s in (a, b)}
            raw_jscore = w.get("judge_score")
            jscore = raw_jscore / SCORE_SCALE if type(raw_jscore) is int else DEFAULT_JUDGE_SCORE
            out.append(Proposal(a, b, kind, w["reasons"], nodes, w["score"] / SCORE_SCALE, jscore))
        return out

    def rank(
        self, ledger: Ledger, parties: dict[str, Party], ready: list[Proposal], now: int
    ) -> list[Proposal]:
        """Best first by `(judge_score, stage1_score)`, then the caps and the
        queues (`stop`). A pair that `stop` holds waits for a later sweep
        (`waiting`)."""
        taken = Taken()
        members = node_members(parties)
        out = []
        for p in sorted(ready, key=lambda p: (-p.judge_score, -p.score, p.a, p.b, p.kind)):
            pa, pb = parties[p.a], parties[p.b]
            key = pair_key(p.a, p.b, p.kind)
            stop = self.stop(ledger, pa, pb, now, taken, members)
            if stop is not None:
                ledger.count(stop)
                ledger.waiting[key] = {
                    "a": p.a,
                    "b": p.b,
                    "digests": [
                        line_digest(pa.pack, pa.archive_root),
                        line_digest(pb.pack, pb.archive_root),
                    ],
                    "judge_score": round(p.judge_score * SCORE_SCALE),
                    "kind": p.kind,
                    "reasons": p.reasons,
                    "score": round(p.score * SCORE_SCALE),
                }
                continue
            ledger.waiting.pop(key, None)
            taken.count.update((p.a, p.b))
            taken.nodes.update([(p.a, pb.node_id), (p.b, pa.node_id)])
            out.append(p)
        return out


def node_members(parties: dict[str, Party]) -> Counter[str]:
    """C47a: m of each node, the parties of the sweep whose credential
    names it. A party is a live pack with a verified credential
    (`Matching.party`), so this counts members with matching on."""
    return Counter(p.node_id for p in parties.values())


def _unique(lines: tuple[JsonObject, ...]) -> tuple[JsonObject, ...]:
    seen: dict[str, JsonObject] = {}
    for line in lines:
        seen.setdefault(line["id"], line)
    return tuple(seen[k] for k in sorted(seen))


def _reasons(hits: list[Hit], subject: str) -> list[str]:
    """Up to 4 of my own line IDs that stage 1 matched for the pair and
    type, at half the pair's best score or more (or 2 * best when best <= 0,
    with fallback to the subject's best hit): best first, then sorted."""
    best = hits[0][0] if hits else 0.0
    threshold = best / 2 if best > 0 else best * 2
    mine: list[str] = []
    for score, owner, line_id in hits:
        if owner == subject and line_id not in mine and score >= threshold:
            mine.append(line_id)
    if not mine:
        for _, owner, line_id in hits:
            if owner == subject:
                mine.append(line_id)
                break
    return sorted(mine[:MAX_REASONS])


def _trigger_text(party: Party, item_id: str, vector_index: VectorIndexView | None) -> str:
    for side in ("wants", "offers"):
        for ln in party.pack["lines"][side]:
            if ln["id"] == item_id:
                cls = ln.get("class")
                text = str(ln["text"])
                return f"[{cls}] {text}" if isinstance(cls, str) and cls else text
    if vector_index is not None:
        card = vector_index.subject_cards(party.subject).get(item_id)
        if card is not None:
            cls = card.get("class")
            text = str(card["text"])
            return f"[{cls}] {text}" if isinstance(cls, str) and cls else text
    return ""


def _best_trigger_snippet(
    party: Party, hits: Sequence[Hit], vector_index: VectorIndexView | None
) -> str:
    for _score, owner, item_id in hits:
        if owner == party.subject:
            return _trigger_text(party, item_id, vector_index)
    return ""


def _extract_verdict_score(verdict: JsonObject) -> float | None:
    raw = verdict.get("score")
    if isinstance(raw, bool) or not isinstance(raw, int | float):
        return None
    val = float(raw)
    if not math.isfinite(val):
        return None
    return max(MIN_JUDGE_SCORE, min(MAX_JUDGE_SCORE, val))


def _verdict_score(verdict: JsonObject) -> float:
    score = _extract_verdict_score(verdict)
    return DEFAULT_JUDGE_SCORE if score is None else score


def _evidence(a: Party, b: Party) -> str:
    """What the decision used, by hash only (spec/matching.md 4)."""
    used = [[p.subject, p.pack["version"], line_digest(p.pack, p.archive_root)] for p in (a, b)]
    return tagged_hash(TAG_EVIDENCE, canonical_json(used)).hex()
