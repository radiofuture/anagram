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
import math
import operator
import threading
from abc import ABC, abstractmethod
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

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
    VectorIndex,
    VectorIndexSnapshot,
    VectorIndexView,
)

PROTOCOL_ID = "anagram_pack_match.v1"
# The domain tag of the evidence hash of a decision row (spec/matching.md
# 4). The name is locked; the node-run matching room used it first.
TAG_EVIDENCE = "anagram/v1/room/evidence"
INPUT_KEY = "pack"
STAGE1_K = 50  # stage-1 default; the harness can override it
MAX_REASONS = 4  # spec/enclave-messages.md 6.4
MAX_JUDGE_READINGS = 10  # constant-size Stage-2 prompt bound for visible readings
MAX_JUDGE_ARCHIVE_CARDS = 5  # constant-size Stage-2 prompt bound for Tier-2 archive cards
# Positive cosine floors for complementarity Stage 1 tracks (Tracks B and C).
TRACK_B_MIN_PROBLEM = 0.35
TRACK_B_MAX_METHOD_SIM = 0.85
TRACK_B_MAX_DIVERGENCE_PENALTY = 0.15
TRACK_C_MIN_SCORE = 0.35
# A waiting pair keeps its score in the sealed snapshot, and canonical JSON
# has no floats, so the ledger keeps it in millionths.
SCORE_SCALE = 1_000_000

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


class Vectors:
    """Thread-safe line unit vectors made inside the enclave, cached by text or
    class+text with per-subject ownership tracking so erased subjects' Tier-1
    texts and vectors are purged from RAM (`purge_subject`).
    Not state: a restart makes them again from the packs."""

    def __init__(self, embedder: Embedder) -> None:
        self.embedder = embedder
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[float, ...]] = {}
        self._by_subject: dict[str, set[str]] = {}
        self._key_owners: dict[str, set[str]] = {}

    def _track_locked(self, key: str, subject: str | None) -> None:
        if subject is None:
            return
        self._by_subject.setdefault(subject, set()).add(key)
        self._key_owners.setdefault(key, set()).add(subject)

    def of(self, text: str, *, subject: str | None = None) -> tuple[float, ...]:
        with self._lock:
            vec = self._cache.get(text)
            if vec is not None:
                self._track_locked(text, subject)
                return vec
        computed = _unit(self.embedder.embed(text))
        with self._lock:
            vec = self._cache.setdefault(text, computed)
            self._track_locked(text, subject)
            return vec

    def of_line(self, line: JsonObject, *, subject: str | None = None) -> tuple[float, ...]:
        cls = line.get("class")
        text: str = line["text"]
        key = f"[{cls}] {text}" if isinstance(cls, str) and cls else text
        with self._lock:
            vec = self._cache.get(key)
            if vec is not None:
                self._track_locked(key, subject)
                return vec
        computed = _unit(self.embedder.embed_line(line))
        with self._lock:
            vec = self._cache.setdefault(key, computed)
            self._track_locked(key, subject)
            return vec

    def score(
        self,
        a: JsonObject,
        b: JsonObject,
        *,
        subject_a: str | None = None,
        subject_b: str | None = None,
    ) -> float:
        return _unit_dot(self.of_line(a, subject=subject_a), self.of_line(b, subject=subject_b))

    def score_text(
        self,
        first: str,
        second: str,
        *,
        subject_a: str | None = None,
        subject_b: str | None = None,
    ) -> float:
        return _unit_dot(self.of(first, subject=subject_a), self.of(second, subject=subject_b))

    def tracked_subjects(self) -> set[str]:
        with self._lock:
            return set(self._by_subject)

    def purge_subject(self, subject: str) -> bool:
        """Remove all Tier-1 cache entries owned solely by `subject`."""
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
                        self._cache.pop(key, None)
            return True

    def clear(self) -> None:
        """Drop all cached Tier-1 texts and vectors from RAM."""
        with self._lock:
            self._cache.clear()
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


@dataclass
class Engines:
    """The models of a release: the embedder (as `Vectors`) and the joint
    judge. An `EngineFactory` builds them from the release's `model`
    descriptors and refuses a descriptor that names a model it does not
    run, or a digest that is not the model's. The host chooses the factory
    (the `simulated` build: `simulated_engines.simulated_engines`)."""

    vectors: Vectors
    judge: JointJudge
    min_score: float = 0.0
    stage1_max_peers: int | None = None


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
    score: float = 0.0  # the best stage-1 score: the rank of the pair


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


@dataclass
class ComputedSweep:
    """Off-lock Stage-1 + Stage-2 results ready for fenced commit under `EnclaveHost.lock`."""

    decided_updates: list[tuple[str, str, list[str]]] = field(default_factory=list)
    rows: list[tuple[str, str, list[str], Row]] = field(default_factory=list)
    mutual: list[tuple[str, str, list[str], str, dict[str, list[str]], float]] = field(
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

        Combines Tier-1 and asymmetric Tier-2 archive Stage 1 retrieval tracks:
        - Track A: capability / resource bridge (wants <-> offers)
        - Track B: complementary subproblems (shared problem/trajectory + divergent approach)
        - Track C: negative-result bridge (negative_result reading <-> peer problem/want/stuck_on)
        - Track D (asymmetric Active <-> All):
          * changed active wants/blockers -> eligible peers' evergreen archive cards
          * changed evergreen archive cards -> eligible peers' active wants/blockers
          (never cross-matches dormant evergreen x evergreen pairs)
        """
        vi: VectorIndexView | None = self.vector_index if vector_index is None else vector_index
        max_peers = self.engines.stage1_max_peers
        hits: Candidates = {}
        for x in sorted(changed & set(parties)):
            if cancel is not None and cancel.is_set():
                return {}
            me = parties[x]
            user_hits: Candidates = {}
            for kind in me.pack["charter"]["protocols"]:
                if cancel is not None and cancel.is_set():
                    return {}
                for side, other in (("wants", "offers"), ("offers", "wants")):
                    self._nearest(me, parties, side, other, kind, user_hits)
                self._track_b_subproblems(me, parties, kind, user_hits)
                self._track_c_negative_results(me, parties, kind, user_hits)
                self._track_archive_from_active(me, parties, kind, user_hits, vector_index=vi)
                self._track_archive_to_active(me, parties, kind, user_hits, vector_index=vi)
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
        self, text: str, vis_lines: list[JsonObject], *, subject: str | None = None
    ) -> str:
        """Pick the visible line ID closest to `text` (tie-break ascending ID)."""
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

    def _track_b_subproblems(
        self,
        me: Party,
        parties: dict[str, Party],
        kind: str,
        hits: Candidates,
    ) -> None:
        """Track B: complementary subproblems on the same concrete problem
        with divergent methods/skills. Always anchors both sides on visible
        line IDs for `kind`."""
        peers = [p for p in parties.values() if eligible(me, p) and both_allow(me, p, kind)]
        problem_floor = max(self.min_score, TRACK_B_MIN_PROBLEM)
        me_topics = _topic_ids(me)
        found: list[tuple[float, int, str, str, str]] = []
        for p in peers:
            me_vis = visible(me, p, "wants", kind) + visible(me, p, "offers", kind)
            p_vis = visible(p, me, "wants", kind) + visible(p, me, "offers", kind)
            if not me_vis or not p_vis:
                continue
            me_probs = self._problem_anchors(me, p, me_vis, kind)
            p_probs = self._problem_anchors(p, me, p_vis, kind)
            if not me_probs or not p_probs:
                continue
            best_sim = -1.0
            best_me: tuple[str, str | None] | None = None
            best_p: tuple[str, str | None] | None = None
            for ma in me_probs:
                for pa in p_probs:
                    sim = self._text_sim(ma[0], pa[0], subject_a=me.subject, subject_b=p.subject)
                    if sim > best_sim:
                        best_sim, best_me, best_p = sim, ma, pa
            if best_sim < problem_floor or best_me is None or best_p is None:
                continue
            me_methods = self._approach_texts(me, p, me_vis, kind)
            p_methods = self._approach_texts(p, me, p_vis, kind)
            if me_methods and p_methods:
                method_sim = max(
                    self._text_sim(a, b, subject_a=me.subject, subject_b=p.subject)
                    for a in me_methods
                    for b in p_methods
                )
                if method_sim >= TRACK_B_MAX_METHOD_SIM:
                    continue
                div = max(0.0, method_sim) / TRACK_B_MAX_METHOD_SIM
                score = best_sim * (1.0 - TRACK_B_MAX_DIVERGENCE_PENALTY * (div * div))
            else:
                score = best_sim * (1.0 - TRACK_B_MAX_DIVERGENCE_PENALTY)
            me_lid = (
                best_me[1]
                if best_me[1] is not None
                else self._anchor_line_id(best_me[0], me_vis, subject=me.subject)
            )
            p_lid = (
                best_p[1]
                if best_p[1] is not None
                else self._anchor_line_id(best_p[0], p_vis, subject=p.subject)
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
        best_sim = -1.0
        best_neg = ""
        best_tgt: tuple[str, str | None] | None = None
        for r in neg_readings:
            r_text = str(r["text"])
            for target in targets:
                sim = self._text_sim(
                    r_text, target[0], subject_a=neg.subject, subject_b=tgt.subject
                )
                if sim > best_sim:
                    best_sim, best_neg, best_tgt = sim, r_text, target
        if best_sim < floor or best_tgt is None:
            return None
        neg_lid = self._anchor_line_id(best_neg, neg_vis, subject=neg.subject)
        tgt_lid = (
            best_tgt[1]
            if best_tgt[1] is not None
            else self._anchor_line_id(best_tgt[0], tgt_vis, subject=tgt.subject)
        )
        return best_sim, neg_lid, tgt_lid

    def _track_c_negative_results(
        self,
        me: Party,
        parties: dict[str, Party],
        kind: str,
        hits: Candidates,
    ) -> None:
        """Track C: negative-result bridge (`negative_result` reading <-> peer
        `problem`/`wants`/`stuck_on`). Always anchors both sides on visible
        line IDs for `kind`."""
        peers = [p for p in parties.values() if eligible(me, p) and both_allow(me, p, kind)]
        floor = max(self.min_score, TRACK_C_MIN_SCORE)
        me_topics = _topic_ids(me)
        found: list[tuple[float, int, str, str, str]] = []
        for p in peers:
            me_vis = visible(me, p, "wants", kind) + visible(me, p, "offers", kind)
            p_vis = visible(p, me, "wants", kind) + visible(p, me, "offers", kind)
            if not me_vis or not p_vis:
                continue
            overlap = _topic_overlap(me_topics, p)
            fwd = self._neg_bridge_best(me, p, me_vis, p_vis, kind, floor)
            if fwd is not None:
                found.append((fwd[0], overlap, p.subject, fwd[1], fwd[2]))
            rev = self._neg_bridge_best(p, me, p_vis, me_vis, kind, floor)
            if rev is not None:
                found.append((rev[0], overlap, p.subject, rev[2], rev[1]))
        for score, _overlap, peer, me_lid, p_lid in _select_diverse_top_k(
            found, self.k, parties, 2, diverse=self.engines.stage1_max_peers is not None
        ):
            a, b = sorted((me.subject, peer))
            bucket = hits.setdefault((a, b, kind), [])
            bucket.append((score, me.subject, me_lid))
            bucket.append((score, peer, p_lid))

    def _nearest(
        self,
        me: Party,
        parties: dict[str, Party],
        side: str,
        other: str,
        kind: str,
        hits: Candidates,
    ) -> None:
        peers = [p for p in parties.values() if eligible(me, p) and both_allow(me, p, kind)]
        me_topics = _topic_ids(me)
        for line in me.pack["lines"][side]:
            found: list[tuple[float, int, str, str]] = []
            for p in peers:
                if line not in visible(me, p, side, kind):
                    continue
                overlap = _topic_overlap(me_topics, p)
                for o in visible(p, me, other, kind):
                    score = self.engines.vectors.score(
                        line, o, subject_a=me.subject, subject_b=p.subject
                    )
                    if self.min_score > 0.0 and score < self.min_score:
                        continue
                    found.append((score, overlap, p.subject, o["id"]))
            for score, _overlap, peer, peer_line in _select_diverse_top_k(
                found, self.k, parties, 2, diverse=self.engines.stage1_max_peers is not None
            ):
                a, b = sorted((me.subject, peer))
                bucket = hits.setdefault((a, b, kind), [])
                bucket.append((score, me.subject, line["id"]))
                bucket.append((score, peer, peer_line))

    def _archive_floor(self) -> float:
        return self.min_score if self.min_score > 0.0 else 1e-6

    def _active_query_items(
        self, me: Party, peer: Party, kind: str
    ) -> list[tuple[tuple[float, ...], str]]:
        """Visible Tier-1 active wants/blockers of `me` toward `peer` for `kind`."""
        vis_wants = visible(me, peer, "wants", kind)
        vis_offers = visible(me, peer, "offers", kind)
        out: list[tuple[tuple[float, ...], str]] = [
            (self.engines.vectors.of_line(ln, subject=me.subject), str(ln["id"]))
            for ln in vis_wants
        ]
        out += [
            (self.engines.vectors.of_line(ln, subject=me.subject), str(ln["id"]))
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
                            self.engines.vectors.of(r_text, subject=me.subject),
                            self._anchor_line_id(r_text, me_vis, subject=me.subject),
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
    ) -> None:
        if vector_index is None or kind not in line["types"]:
            return
        allowed = {s for s, p in archive_peers.items() if line in visible(me, p, side, kind)}
        if not allowed:
            return
        q = self.engines.vectors.of_line(line, subject=me.subject)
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
                me, line, "wants", kind, archive_peers, same_node_peers, hits, vector_index=vi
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
                )
        self._query_archive_for_blockers(
            me, kind, archive_peers, same_node_peers, hits, vector_index=vi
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
                self.engines.vectors.of(r_text, subject=me.subject),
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
                me_lid = self._anchor_line_id(r_text, me_vis, subject=me.subject)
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
            active = self._active_query_items(p, me, kind)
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
        q_vecs: list[tuple[float, ...]] = []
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
        readings with deterministic tie-breaking."""
        ordered_kinds = sorted(kinds)
        raw = visible_readings(me, peer, ordered_kinds)
        if len(raw) <= MAX_JUDGE_READINGS:
            return raw
        peer_vecs = [
            self.engines.vectors.of_line(ln, subject=peer.subject)
            for ln in (*peer_wants, *peer_offers)
        ]
        peer_vecs += [
            self.engines.vectors.of(str(r["text"]), subject=peer.subject) for r in peer_readings
        ]
        scored: list[tuple[float, str, str, int, JsonObject]] = []
        for idx, reading in enumerate(raw):
            r_text = str(reading["text"])
            r_vec = self.engines.vectors.of(r_text, subject=me.subject)
            best = max((_unit_dot(r_vec, pv) for pv in peer_vecs), default=0.0)
            scored.append((-best, str(reading.get("kind", "")), r_text, idx, reading))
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
        vector_index: VectorIndexView | None = None,
        cancel: threading.Event | None = None,
    ) -> tuple[JsonObject | None, str]:
        """Order-swapped joint judge with early exit on clean non-mutual call 1
        and structured error classification (`ok`, `invalid_reply`, `disagreement`,
        `transient_error`, `cancelled`)."""
        if cancel is not None and cancel.is_set():
            return None, "cancelled"
        sa, sb = self._build_sides(a, b, kinds, vector_index=vector_index)
        first, status1 = self.engines.judge.decide_checked(sa, sb, kinds)
        if status1 != "ok":
            return None, status1
        if first["fit_a"] != "fit" or first["fit_b"] != "fit":
            return first, "ok"
        if cancel is not None and cancel.is_set():
            return None, "cancelled"
        second, status2 = self.engines.judge.decide_checked(sb, sa, kinds)
        if status2 != "ok":
            return None, status2
        swapped = {"fit_a": second["fit_b"], "fit_b": second["fit_a"], "type": second["type"]}
        return (first, "ok") if first == swapped else (None, "disagreement")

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

    # The sweep.

    def compute_sweep(
        self,
        plan: SweepPlan,
        *,
        cancel: threading.Event | None = None,
    ) -> ComputedSweep:
        """Run Stage 1 + Stage 2 judge strictly off `EnclaveHost.lock` against
        the immutable `SweepPlan` and `VectorIndexSnapshot`."""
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
                    computed.mutual.append((a, b, digests, kind, reasons, hits[0][0]))
        return computed

    def sweep(self, ledger: Ledger, parties: dict[str, Party], now: int) -> Sweep:
        changed = {s for s in parties if ledger.subjects[s].changed}
        out = Sweep()
        rows = []
        ready: list[Proposal] = []
        retry_subjects: set[str] = set()
        candidates = self.stage1(parties, changed)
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
            verdict, status = self._judge_checked(parties[a], parties[b], kinds)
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
                ready.append(Proposal(a, b, kind, reasons, nodes, hits[0][0]))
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
            out.append(Proposal(a, b, kind, entry["reasons"], nodes, entry["score"] / SCORE_SCALE))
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
            out.append(Proposal(a, b, kind, w["reasons"], nodes, w["score"] / SCORE_SCALE))
        return out

    def rank(
        self, ledger: Ledger, parties: dict[str, Party], ready: list[Proposal], now: int
    ) -> list[Proposal]:
        """Best first, then the caps and the queues (`stop`). A pair that
        `stop` holds waits for a later sweep (`waiting`)."""
        taken = Taken()
        members = node_members(parties)
        out = []
        for p in sorted(ready, key=lambda p: (-p.score, p.a, p.b, p.kind)):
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


def _evidence(a: Party, b: Party) -> str:
    """What the decision used, by hash only (spec/matching.md 4)."""
    used = [[p.subject, p.pack["version"], line_digest(p.pack, p.archive_root)] for p in (a, b)]
    return tagged_hash(TAG_EVIDENCE, canonical_json(used)).hex()
