"""Person-level readings across items and over time, and the beacon draft.

    readings = combine(items, signals, embedder, today)
    offers, wants = draft(readings)

No model call here: this step joins the item signals (`signals.py`) of many
items. Sentences of one kind group (single link) when they are near in
meaning (cosine of the embedder at least `SAME`) or share a rare term of
the person (`_Terms`), so one reading can rest on fragments in many files.
Rules:

- `asks`: ask sentences of sent mail only.
- `offers`: offer sentences of any own item.
- `stuck_on`: stuck sentences of any own item, unless a sentence of the
  same or a newer date says that the problem is solved.
- `tacit_skill`: method sentences of code, notebooks and protocols, in at
  least `TACIT_ITEMS` items, and not near a method sentence of a
  publication (a method with a paper is not tacit).
- `trajectory`: the topic phrases of the model are counted in the own text
  of all items, by quarter, over the last `QUARTERS` quarters; a topic is
  rising or falling when its share of the items moves by at least `TREND`
  between the first and the second half.

Weight: each basis item adds 0.5 ** (age / half-life), so a reading of many
recent items ranks first (half-life 12 months).
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from datetime import date

from anagram.local.understanding import kind_rules
from anagram.local.understanding.extractive import occurs
from anagram.local.understanding.planted import Guard
from anagram.local.understanding.profile.personas import DEFAULT_PERSONA, PersonaPolicy, policy_for
from anagram.local.understanding.profile.schema import (
    HALF_LIFE_DAYS,
    MAX_LINES,
    OWN_ROLES,
    READING_CHARS,
    TACIT_ROLES,
    Basis,
    LensItem,
    Line,
    Reading,
    cut,
    match_types,
)
from anagram.local.understanding.profile.signals import ItemSignals, own_sentences, readable
from anagram.models.embed import Embedder

SAME = 0.80  # cosine for "the same thing" (bge-small-en-v1.5)
SUPERSEDED_COS = 0.85  # strict cosine threshold for pivot suppression (no loose term linking)
_SUPERSEDABLE_CLASSES = frozenset({"plan_or_thesis", "synthesis_draft"})
RARE = 4  # a shared content word in at most this many own sentences links two sentences
PUBLISHED = 0.85  # a work method this near a paper method is down-weighted
PUBLISHED_TACIT_FACTOR = 0.75  # down-weight tacit_skill overlapping a publication method
EVERGREEN_FLOOR = 0.35  # minimum per-item weight for durable/evergreen kinds
_EVERGREEN_KINDS = frozenset({"offers", "tacit_skill", "negative_result"})
TACIT_ITEMS = 2
QUARTERS = 8
TREND = 0.15
TOPIC_ITEMS = 3
ACTIVE_WINDOW_DAYS = 180
ACTIVE_OFFER_SLOTS = 5
EVERGREEN_OFFER_SLOTS = 5
ACTIVE_WANT_SLOTS = 5
EVERGREEN_WANT_SLOTS = 5
MMR_LAMBDA = 0.7
MAX_TERMS_ITEMS = 1000
MAX_TERMS_SENTENCES = 20_000
MAX_TRAJECTORY_ITEMS = 2000
MAX_NEGATIVE_ROWS = 500
MAX_ACTIVE_READINGS = 3
MAX_READING_CONCEPTS = 8
_MAX_U32 = 2**32 - 1
_OPENALEX_RE = re.compile(r"^openalex:t(\d+)$", re.IGNORECASE)
_STAGE_BY_CLASS = {
    "atomic_finding": "early",
    "plan_or_thesis": "early",
    "synthesis_draft": "mature",
    "working_asset": "ongoing",
}


def parse_openalex_topic_id(raw: str) -> int | None:
    """Convert `openalex:t<digits>` to an integer concept ID within u32."""
    match = _OPENALEX_RE.match(raw.strip())
    if match is None:
        return None
    value = int(match.group(1))
    return value if 0 <= value <= _MAX_U32 else None


def item_concepts(items: Iterable[LensItem], limit: int = MAX_READING_CONCEPTS) -> tuple[int, ...]:
    """Top OpenAlex integer concept IDs from `items`, sorted ascending unique."""
    counts: Counter[int] = Counter()
    for item in items:
        for raw in item.topics:
            cid = parse_openalex_topic_id(raw)
            if cid is not None:
                counts[cid] += 1
    top_ids = [cid for cid, _ in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]]
    return tuple(sorted(top_ids))


def _half_life(item: LensItem, reading_kind: str, policy: PersonaPolicy | None = None) -> float:
    """Lifecycle-aware recency half-life governed by `PersonaPolicy`."""
    pol = policy if policy is not None else policy_for(DEFAULT_PERSONA)
    if reading_kind == "tacit_skill":
        return pol.durable_half_life_days
    if reading_kind in ("stuck_on", "negative_result"):
        return pol.active_half_life_days
    if item.artifact_class in ("working_asset", "published_record"):
        return pol.durable_half_life_days
    return pol.active_half_life_days


def _day(text: str) -> date:
    try:
        return date.fromisoformat(text[:10])
    except ValueError:
        return date(1970, 1, 1)


def recency(when: str, today: date, half_life: float = HALF_LIFE_DAYS) -> float:
    age = max(0, (today - _day(when)).days)
    return 0.5 ** (age / half_life)


def _item_weight(
    item: LensItem,
    reading_kind: str,
    today: date,
    policy: PersonaPolicy | None = None,
) -> float:
    """Recency weight with persona-aware evergreen floors:
    - `tacit_skill` and `negative_result`: `policy.evergreen_durable_floor` (`0.35`).
    - `offers`: `policy.evergreen_offer_floor` (`0.35`) on all offers for
      `researcher`, or ONLY on `working_asset` / `published_record` for
      `program_director` and `field_strategist` (`0.0` floor on
      `plan_or_thesis` / `synthesis_draft` so old theses/RFPs fade naturally).
    """
    pol = policy if policy is not None else policy_for(DEFAULT_PERSONA)
    w = recency(item.date, today, _half_life(item, reading_kind, pol))
    if reading_kind in ("tacit_skill", "negative_result"):
        return max(w, pol.evergreen_durable_floor)
    if reading_kind == "offers":
        if (
            pol.evergreen_offer_classes is None
            or item.artifact_class in pol.evergreen_offer_classes
        ):
            return max(w, pol.evergreen_offer_floor)
        return w
    return w


class _Vectors:
    def __init__(self, embedder: Embedder) -> None:
        self.embedder = embedder
        self.seen: dict[str, list[float]] = {}

    def prime(self, texts: Iterable[str]) -> None:
        new = [t for t in dict.fromkeys(texts) if t not in self.seen]
        for t, v in zip(new, self.embedder.embed(new) if new else [], strict=True):
            n = math.sqrt(sum(x * x for x in v)) or 1.0
            self.seen[t] = [x / n for x in v]

    def cos(self, a: str, b: str) -> float:
        return sum(x * y for x, y in zip(self.seen[a], self.seen[b], strict=True))


_STOP = frozenset(
    "the a an of to in on for and or with by at from is are was were be been it its this"
    " that these those our we us you your their they each every before after then than"
    " when so not no yet still into over under about more most less all any some can could"
    " would will need have has had do does did one two three four five six new full good"
    " other others also only very much many there here what which who how why"
    " solved fixed resolved".split()
)
_TOKEN = re.compile(r"[a-z0-9][a-z0-9-]*")
# Words that name a kind of document or work, not a research topic.
_GENERIC = frozenset(
    "paper note background meeting group result draft protocol notebook analysi quarter"
    " time work next plan section abstract update question request lab".split()
)


def _tokens(text: str) -> list[str]:
    return [
        w[:-1] if len(w) > 4 and w.endswith("s") else w for w in _TOKEN.findall(text.casefold())
    ]


def _content(text: str) -> set[str]:
    return {w for w in _tokens(text) if len(w) >= 5 and w not in _STOP}


def _bigrams(text: str) -> set[str]:
    w = _tokens(text)
    ok = [len(x) >= 3 and x not in _STOP for x in w]
    return {f"{w[i]} {w[i + 1]}" for i in range(len(w) - 1) if ok[i] and ok[i + 1]}


class _Terms:
    """Shared terms between two sentences: a content bigram, or a content
    word that is rare in the own sentences of the person (in at most
    `RARE` of them). A person names one problem or method with the same
    term in many files; a rare shared term links the fragments."""

    def __init__(self, corpus: Iterable[str]) -> None:
        self.df: Counter[str] = Counter()
        for s in set(corpus):
            self.df.update(_content(s))

    def link(self, a: str, b: str) -> bool:
        if _bigrams(a) & _bigrams(b):
            return True
        return any(self.df[w] <= RARE for w in _content(a) & _content(b))


def _groups(
    texts: Sequence[str], vec: _Vectors, same: float, terms: _Terms | None = None
) -> list[list[int]]:
    """Single-link groups of `texts` (indexes): near in meaning, or a shared
    rare term."""
    parent = list(range(len(texts)))

    def root(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(texts)):
        for j in range(i):
            if (
                texts[i] == texts[j]
                or vec.cos(texts[i], texts[j]) >= same
                or (terms is not None and terms.link(texts[i], texts[j]))
            ):
                parent[root(i)] = root(j)
    out: dict[int, list[int]] = {}
    for i in range(len(texts)):
        out.setdefault(root(i), []).append(i)
    return list(out.values())


def _central(texts: Sequence[str], vec: _Vectors) -> str:
    """The text nearest to all others (the shortest on a tie)."""
    return max(texts, key=lambda t: (sum(vec.cos(t, u) for u in texts), -len(t)))


def _quarter(d: date) -> int:
    return d.year * 4 + (d.month - 1) // 3


def _pool_signals(
    own: dict[str, LensItem], signals: dict[str, ItemSignals]
) -> tuple[dict[str, list[tuple[Basis, str, str]]], list[str]]:
    pool: dict[str, list[tuple[Basis, str, str]]] = {
        k: [] for k in ("ask", "offer", "stuck", "method", "solved", "superseded")
    }
    paper_methods: list[str] = []
    for iid, item in own.items():
        got = signals.get(iid)
        if got is None:
            continue
        for s in got.signals:
            if s.kind not in pool:
                continue
            if s.kind == "method" and item.role == "publication":
                paper_methods.append(s.sentence)
                continue
            if s.kind in ("ask", "superseded") and item.role == "publication":
                continue
            if s.kind == "method" and item.role not in TACIT_ROLES:
                continue
            pool[s.kind].append((Basis(iid, s.sentence, item.date, item.role), s.cls, s.summary))
    return pool, paper_methods


def _negative_candidates(item: LensItem) -> list[str]:
    claims = [c.strip() for c in item.claims if c.strip() and not Guard.of(c).found]
    if claims:
        return claims[:3]
    sents = [s for s in own_sentences(item.text, item.role) if readable(s)]
    nulls = [s for s in sents if kind_rules.null_outcome(s)]
    return (nulls or sents)[:2]


def _terms_corpus(own: dict[str, LensItem], signals: dict[str, ItemSignals]) -> list[str]:
    """Bounded sentence corpus for rare-term DF calculation so 100k-item
    indexes stay fast while preserving full scanning on normal indexes."""
    if len(own) <= MAX_TERMS_ITEMS:
        chosen = list(own.values())
    else:
        prioritized = [
            item
            for iid, item in own.items()
            if (iid in signals and signals[iid].signals) or item.polarity == "negative"
        ]
        prioritized.sort(key=lambda item: (-_day(item.date).toordinal(), item.id))
        chosen = prioritized[:MAX_TERMS_ITEMS]
        if len(chosen) < MAX_TERMS_ITEMS:
            seen_ids = {item.id for item in chosen}
            rest = [item for iid, item in own.items() if iid not in seen_ids]
            rest.sort(key=lambda item: (-_day(item.date).toordinal(), item.id))
            chosen.extend(rest[: MAX_TERMS_ITEMS - len(chosen)])
    corpus: list[str] = []
    for item in chosen:
        for s in own_sentences(item.text, item.role):
            corpus.append(s)
            if len(corpus) >= MAX_TERMS_SENTENCES:
                return corpus
    return corpus


def _negative_results(
    own: dict[str, LensItem],
    vec: _Vectors,
    terms: _Terms,
    today: date,
    policy: PersonaPolicy | None = None,
) -> list[Reading]:
    """Emit `negative_result` readings from `own_work` items whose `understand`
    polarity is `negative`."""
    neg_items = [
        (iid, item)
        for iid, item in own.items()
        if item.polarity == "negative" and item.role != "publication"
    ]
    if len(neg_items) > MAX_NEGATIVE_ROWS:
        neg_items.sort(key=lambda pair: (-_day(pair[1].date).toordinal(), pair[0]))
        neg_items = neg_items[:MAX_NEGATIVE_ROWS]
    rows: list[tuple[Basis, str]] = []
    for iid, item in neg_items:
        for sent in _negative_candidates(item):
            rows.append((Basis(iid, sent, item.date, item.role), sent))
            if len(rows) >= MAX_NEGATIVE_ROWS:
                break
        if len(rows) >= MAX_NEGATIVE_ROWS:
            break
    if not rows:
        return []
    texts = [s for _, s in rows]
    vec.prime(texts)
    out: list[Reading] = []
    for group in _groups(texts, vec, SAME, terms):
        basis = [rows[i][0] for i in group]
        items_in = {b.item for b in basis}
        members = [texts[i] for i in group]
        central = _central(members, vec)
        weight = sum(_item_weight(own[i], "negative_result", today, policy) for i in items_in)
        concepts = item_concepts((own[i] for i in items_in), limit=MAX_READING_CONCEPTS)
        out.append(
            Reading(
                "negative_result",
                "problem",
                cut(central, READING_CHARS),
                basis,
                weight,
                {"polarity": "negative"},
                concepts,
            )
        )
    return out


def _representative_sentence(item: LensItem, got: ItemSignals | None) -> str:
    for claim in item.claims:
        clean = claim.strip()
        if clean and not Guard.of(clean).found:
            return clean
    if got is not None and got.signals:
        first = got.signals[0]
        return first.summary or first.sentence
    sents = [s for s in own_sentences(item.text, item.role) if readable(s)]
    return sents[0] if sents else ""


def _active_work_readings(
    own: dict[str, LensItem],
    signals: dict[str, ItemSignals],
    existing_trajectories: Sequence[Reading],
    today: date,
    policy: PersonaPolicy | None = None,
) -> list[Reading]:
    """Emit active `stage` and `trajectory` readings from recent structured
    `own_work` items (within `policy.active_window_days`)."""
    pol = policy if policy is not None else policy_for(DEFAULT_PERSONA)
    candidates: list[tuple[float, str, LensItem, ItemSignals | None]] = []
    for iid, item in own.items():
        if item.role == "publication" or not item.date:
            continue
        age = max(0, (today - _day(item.date)).days)
        if age > pol.active_window_days:
            continue
        got = signals.get(iid)
        structured = (
            item.artifact_class in ("plan_or_thesis", "synthesis_draft", "working_asset")
            or bool(item.claims)
            or bool(got and got.signals)
        )
        if not structured:
            continue
        weight = recency(item.date, today, _half_life(item, "stage", pol))
        candidates.append((weight, iid, item, got))
    candidates.sort(key=lambda row: (-row[0], row[1]))
    out: list[Reading] = []
    existing_keys = {r.text.casefold() for r in existing_trajectories}
    seen_stage: set[str] = set()
    stage_count = 0
    traj_count = 0
    for weight, iid, item, got in candidates:
        need_stage = stage_count < MAX_ACTIVE_READINGS
        need_traj = not existing_trajectories and traj_count < MAX_ACTIVE_READINGS
        if not need_stage and not need_traj:
            break
        rep = _representative_sentence(item, got)
        if not rep:
            continue
        stage_label = _STAGE_BY_CLASS.get(item.artifact_class, "ongoing")
        rep_cut = cut(rep, READING_CHARS)
        rep_key = rep_cut.casefold()
        concepts = item_concepts((item,), limit=MAX_READING_CONCEPTS)
        basis = [Basis(iid, rep, item.date, item.role)]
        if need_stage and rep_key not in seen_stage:
            seen_stage.add(rep_key)
            out.append(
                Reading(
                    "stage",
                    "problem",
                    rep_cut,
                    basis,
                    weight,
                    {"artifact_class": item.artifact_class, "stage": stage_label},
                    concepts,
                )
            )
            stage_count += 1
        if need_traj and rep_key not in existing_keys:
            existing_keys.add(rep_key)
            out.append(
                Reading(
                    "trajectory",
                    "problem",
                    rep_cut,
                    basis,
                    weight,
                    {"direction": "active"},
                    concepts,
                )
            )
            traj_count += 1
    return out


def _solved_offer_readings(
    own: dict[str, LensItem],
    solved_rows: Sequence[tuple[Basis, str, str]],
    vec: _Vectors,
    terms: _Terms,
    today: date,
    policy: PersonaPolicy,
) -> list[Reading]:
    out: list[Reading] = []
    solved_texts = [b.sentence for b, _, _ in solved_rows]
    for group in _groups(solved_texts, vec, SAME, terms):
        basis = [solved_rows[i][0] for i in group]
        items_in = {b.item for b in basis}
        if all(own[i].origin == "coauthored" for i in items_in):
            continue
        if all(own[i].role == "publication" for i in items_in):
            continue
        members = [solved_texts[i] for i in group]
        cls = Counter(solved_rows[i][1] for i in group).most_common(1)[0][0]
        weight = sum(_item_weight(own[i], "offers", today, policy) for i in items_in)
        central_sent = _central(members, vec)
        summary = next(
            (
                solved_rows[i][2]
                for i in group
                if solved_texts[i] == central_sent and solved_rows[i][2]
            ),
            "",
        )
        if not summary:
            summary = next((solved_rows[i][2] for i in group if solved_rows[i][2]), "")
        concepts = item_concepts((own[i] for i in items_in), limit=MAX_READING_CONCEPTS)
        out.append(
            Reading(
                "offers",
                cls,
                cut(summary or central_sent),
                basis,
                weight,
                {"source": "solved"},
                concepts=concepts,
            )
        )
    return out


def combine(
    items: Sequence[LensItem],
    signals: dict[str, ItemSignals],
    embedder: Embedder,
    today: date,
    *,
    persona: str = DEFAULT_PERSONA,
) -> list[Reading]:
    """The person-level readings of the own `items` (received and reading
    items give no reading)."""
    policy = policy_for(persona)
    own = {i.id: i for i in items if i.role in OWN_ROLES and i.bucket == "own_work"}
    vec = _Vectors(embedder)
    pool, paper_methods = _pool_signals(own, signals)
    vec.prime([b.sentence for rows in pool.values() for b, _, _ in rows] + paper_methods)
    terms = _Terms(_terms_corpus(own, signals))
    out: list[Reading] = []
    for kind, reading in (
        ("ask", "asks"),
        ("offer", "offers"),
        ("stuck", "stuck_on"),
        ("method", "tacit_skill"),
    ):
        rows = pool[kind]
        texts = [b.sentence for b, _, _ in rows]
        for group in _groups(texts, vec, SAME, terms):
            basis = [rows[i][0] for i in group]
            items_in = {b.item for b in basis}
            members = [texts[i] for i in group]
            published_overlap = False
            if reading == "tacit_skill":
                if len(items_in) < TACIT_ITEMS or all(
                    own[i].origin == "coauthored" for i in items_in
                ):
                    continue
                published_overlap = any(
                    vec.cos(m, p) >= PUBLISHED for m in members for p in paper_methods
                )
            if reading == "offers" and all(
                own[i].origin == "coauthored" and own[i].artifact_class == "synthesis_draft"
                for i in items_in
            ):
                continue
            if reading == "stuck_on" and _solved_later(basis, pool["solved"], vec, terms):
                continue
            if (
                policy.superseded_enabled
                and reading in ("offers", "asks", "stuck_on")
                and _superseded_later(basis, items_in, own, pool["superseded"], vec)
            ):
                continue
            cls = (
                "skill"
                if reading == "tacit_skill"
                else Counter(rows[i][1] for i in group).most_common(1)[0][0]
            )
            weight = sum(_item_weight(own[i], reading, today, policy) for i in items_in)
            if published_overlap:
                weight *= PUBLISHED_TACIT_FACTOR
            central_sent = _central(members, vec)
            summary = next(
                (rows[i][2] for i in group if texts[i] == central_sent and rows[i][2]), ""
            ) or next((rows[i][2] for i in group if rows[i][2]), "")
            concepts = item_concepts((own[i] for i in items_in), limit=MAX_READING_CONCEPTS)
            out.append(
                Reading(
                    reading, cls, cut(summary or central_sent), basis, weight, concepts=concepts
                )
            )
    out += _solved_offer_readings(own, pool["solved"], vec, terms, today, policy)
    out += _negative_results(own, vec, terms, today, policy)
    trajectories = _trajectory(own, signals, today, policy)
    out += trajectories
    out += _active_work_readings(own, signals, trajectories, today, policy)
    return out


def _solved_later(
    basis: Sequence[Basis],
    solved: Sequence[tuple[Basis, str, str]],
    vec: _Vectors,
    terms: _Terms,
) -> bool:
    """True if a newer own sentence says that this problem is solved."""
    newest = max(b.date for b in basis)
    return any(
        s.date >= newest
        and any(
            vec.cos(s.sentence, b.sentence) >= SAME or terms.link(s.sentence, b.sentence)
            for b in basis
        )
        for s, _, _ in solved
    )


def _superseded_later(
    basis: Sequence[Basis],
    items_in: set[str],
    own: dict[str, LensItem],
    superseded: Sequence[tuple[Basis, str, str]],
    vec: _Vectors,
) -> bool:
    """Strictly-guarded pivot suppression for `program_director` /
    `field_strategist`: returns True only when:
    1. Every backing item is a `plan_or_thesis` or `synthesis_draft` (never
       suppressing `working_asset`, `published_record`, or `tacit_skill`).
    2. A `superseded` signal comes from a DIFFERENT item (`s.item not in items_in`)
       with a STRICTLY newer date (`_day(s.date) > newest`, never same-day).
    3. Embedding cosine is high (`>= 0.85`), with NO loose bigram/term linking.
    """
    if not superseded or not basis or not items_in:
        return False
    if not all(own[i].artifact_class in _SUPERSEDABLE_CLASSES for i in items_in):
        return False
    newest = max((_day(b.date) for b in basis if b.date), default=None)
    if newest is None or newest <= date(1970, 1, 1):
        return False
    return any(
        s.item not in items_in
        and bool(s.date)
        and _day(s.date) > newest
        and any(vec.cos(s.sentence, b.sentence) >= SUPERSEDED_COS for b in basis)
        for s, _, _ in superseded
    )


def _topic_words(phrase: str) -> set[str]:
    return {w for w in _tokens(phrase) if len(w) >= 4 and w not in _STOP and w not in _GENERIC}


def _sample_trajectory_window(
    own: dict[str, LensItem], signals: dict[str, ItemSignals], first: int, last: int
) -> tuple[dict[str, str], list[str]]:
    """Collect candidate topic names and bounded item IDs across `[first, last]`."""
    by_quarter: dict[int, list[str]] = {}
    names: dict[str, str] = {}
    for iid, item in own.items():
        q = _quarter(_day(item.date))
        if first <= q <= last:
            by_quarter.setdefault(q, []).append(iid)
            for t in signals[iid].topics if iid in signals else []:
                if _topic_words(t):
                    names.setdefault(t.casefold(), t)
    if not names:
        return {}, []
    total_window = sum(len(ids) for ids in by_quarter.values())
    if total_window <= MAX_TRAJECTORY_ITEMS:
        return names, [iid for q in sorted(by_quarter) for iid in by_quarter[q]]
    per_q_cap = max(1, MAX_TRAJECTORY_ITEMS // max(1, len(by_quarter)))
    sampled: list[str] = []
    for q in sorted(by_quarter):
        ids = sorted(
            by_quarter[q],
            key=lambda iid: (
                0 if (iid in signals and signals[iid].topics) else 1,
                -_day(own[iid].date).toordinal(),
                iid,
            ),
        )
        sampled.extend(ids[:per_q_cap])
    return names, sampled


def _trajectory(
    own: dict[str, LensItem],
    signals: dict[str, ItemSignals],
    today: date,
    policy: PersonaPolicy | None = None,
) -> list[Reading]:
    """Topic phrases of the model are candidates. Each candidate is counted
    in the own text of all items (not only where the model named it), so a
    topic is read across documents. A rising or falling topic is a reading."""
    pol = policy if policy is not None else policy_for(DEFAULT_PERSONA)
    quarters = pol.trajectory_quarters
    last = _quarter(today) if pol.trajectory_include_current else _quarter(today) - 1
    first = last - quarters + 1
    names, sampled_ids = _sample_trajectory_window(own, signals, first, last)
    if not names:
        return []
    texts: dict[str, list[str]] = {}  # item -> own sentences in the window
    per_q: Counter[int] = Counter()
    for iid in sampled_ids:
        item = own[iid]
        per_q[_quarter(_day(item.date))] += 1
        texts[iid] = own_sentences(item.text, item.role)
    found: list[tuple[str, dict[str, str]]] = []  # (phrase, item -> sentence)
    for key in names:
        hits = {}
        for iid, sents in texts.items():
            s = next((s for s in sents if occurs(key, s)), None)
            if s is not None:
                hits[iid] = s
        if len(hits) >= TOPIC_ITEMS:
            found.append((key, hits))
    # One reading for one topic: a phrase that shares a word and most items
    # with a phrase already kept is the same topic.
    found.sort(key=lambda f: (-len(f[1]), -len(f[0]), f[0]))
    kept: list[tuple[str, dict[str, str]]] = []
    for key, hits in found:
        same = any(
            _topic_words(key) & _topic_words(k)
            and len(set(hits) & set(h)) >= 0.5 * min(len(hits), len(h))
            for k, h in kept
        )
        if not same:
            kept.append((key, hits))
    half = quarters // 2
    out = []
    for key, hits in kept:
        by_q: Counter[int] = Counter(_quarter(_day(own[i].date)) for i in hits)
        share = [by_q[q] / per_q[q] if per_q[q] else 0.0 for q in range(first, last + 1)]
        early, late = sum(share[:half]) / half, sum(share[half:]) / half
        if late - early >= TREND:
            direction = "rising"
        elif early - late >= TREND:
            direction = "falling"
        else:
            continue
        basis = [Basis(i, s, own[i].date, own[i].role) for i, s in hits.items()]
        weight = sum(recency(own[i].date, today) for i in hits)
        value = {
            "direction": direction,
            "early": round(early, 3),
            "late": round(late, 3),
            "by_quarter": [by_q[q] for q in range(first, last + 1)],
        }
        concepts = item_concepts((own[i] for i in hits), limit=MAX_READING_CONCEPTS)
        out.append(Reading("trajectory", "", names[key], basis, weight, value, concepts))
    return out


def _line_terms(ln: Line) -> set[str]:
    words = {w for w in _tokens(ln.text) if len(w) >= 4 and w not in _STOP}
    return words | _bigrams(ln.text)


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _line_newest_day(ln: Line) -> date | None:
    days = [_day(b.date) for b in ln.basis if b.date]
    valid = [d for d in days if d > date(1970, 1, 1)]
    return max(valid) if valid else None


def _mmr_select(pool: Sequence[Line], limit: int, *, already: Sequence[Line] = ()) -> list[Line]:
    """Deterministic Maximal Marginal Relevance selection over `Line`s."""
    if limit <= 0 or not pool:
        return []
    remaining = sorted(pool, key=lambda ln: (-ln.weight, ln.text))
    max_w = max((ln.weight for ln in remaining), default=0.0) or 1.0
    terms = {id(ln): _line_terms(ln) for ln in (*already, *remaining)}
    selected: list[Line] = []
    chosen_terms = [terms[id(ln)] for ln in already]
    while remaining and len(selected) < limit:
        best_idx = 0
        best_key: tuple[float, float, str] | None = None
        for idx, ln in enumerate(remaining):
            rel = ln.weight / max_w
            t = terms[id(ln)]
            max_sim = max((_jaccard(t, ct) for ct in chosen_terms), default=0.0)
            mmr = MMR_LAMBDA * rel - (1.0 - MMR_LAMBDA) * max_sim
            key = (-mmr, -ln.weight, ln.text)
            if best_key is None or key < best_key:
                best_key = key
                best_idx = idx
        pick = remaining.pop(best_idx)
        selected.append(pick)
        chosen_terms.append(terms[id(pick)])
    return selected


def _select_tiered(
    pool: Sequence[Line],
    ref_day: date | None,
    active_slots: int,
    evergreen_slots: int,
    *,
    active_window_days: int = ACTIVE_WINDOW_DAYS,
) -> list[Line]:
    """Select up to `active_slots` active/recent lines and `evergreen_slots`
    older/evergreen lines using MMR, backfilling unused slots up to `MAX_LINES`."""
    active: list[Line] = []
    evergreen: list[Line] = []
    for ln in pool:
        newest = _line_newest_day(ln)
        if ref_day is None or (
            newest is not None and (ref_day - newest).days <= active_window_days
        ):
            active.append(ln)
        else:
            evergreen.append(ln)
    picked_active = _mmr_select(active, active_slots)
    picked_evergreen = _mmr_select(evergreen, evergreen_slots, already=picked_active)
    selected = picked_active + picked_evergreen
    if len(selected) < MAX_LINES:
        chosen = {id(ln) for ln in selected}
        rem = [ln for ln in pool if id(ln) not in chosen]
        selected.extend(_mmr_select(rem, MAX_LINES - len(selected), already=selected))
    return selected


VALID_DEFAULT_SCOPES = frozenset({"inside", "both"})


def draft(
    readings: Sequence[Reading],
    published: set[str] | None = None,
    *,
    today: date | None = None,
    default_scope: str = "inside",
    persona: str = DEFAULT_PERSONA,
) -> tuple[list[Line], list[Line]]:
    """The beacon draft: (offers, wants), each at most `MAX_LINES` lines.
    `published`: IDs of published items; when `default_scope == "inside"`, a
    line with any non-published basis item defaults to scope `inside`. When
    `default_scope == "both"`, drafted lines default to scope `both`. Active vs.
    evergreen slot splits and recency window come from `PersonaPolicy`."""
    if default_scope not in VALID_DEFAULT_SCOPES:
        raise ValueError(f"default_scope must be one of {sorted(VALID_DEFAULT_SCOPES)}")
    policy = policy_for(persona)
    published = published or set()
    side_of = {"asks": "want", "stuck_on": "want", "offers": "offer", "tacit_skill": "offer"}
    lines: dict[str, list[Line]] = {"offer": [], "want": []}
    seen_text: set[str] = set()
    ranked_readings = sorted(readings, key=lambda r: (-r.weight, r.kind, r.text))
    for r in ranked_readings:
        side = side_of.get(r.kind)
        if side is None:
            continue
        cls = "problem" if r.kind == "stuck_on" else r.cls
        scope = (
            "both"
            if default_scope == "both" or (bool(r.items) and set(r.items) <= published)
            else "inside"
        )
        text = cut(r.text)
        key = text.casefold()
        if key in seen_text:
            continue
        seen_text.add(key)
        lines[side].append(
            Line(side, cls, match_types(side, cls), text, scope, r.weight, r.kind, r.basis)
        )
    for r in ranked_readings:
        if r.kind not in ("negative_result", "stage", "trajectory"):
            continue
        if r.kind == "trajectory" and r.value.get("direction") not in ("rising", "active"):
            continue
        text = cut(r.text)
        if len(text) < 15 or text.casefold() in seen_text:
            continue
        seen_text.add(text.casefold())
        scope = (
            "both"
            if default_scope == "both" or (bool(r.items) and set(r.items) <= published)
            else "inside"
        )
        lines["want"].append(
            Line(
                "want",
                "problem",
                match_types("want", "problem"),
                text,
                scope,
                r.weight * 0.6,
                r.kind,
                r.basis,
            )
        )

    ref_day = today
    if ref_day is None:
        all_days = [
            d for ln in (*lines["offer"], *lines["want"]) if (d := _line_newest_day(ln)) is not None
        ]
        ref_day = max(all_days) if all_days else None

    offers = _select_tiered(
        lines["offer"],
        ref_day,
        policy.active_offer_slots,
        policy.evergreen_offer_slots,
        active_window_days=policy.active_window_days,
    )
    wants = _select_tiered(
        lines["want"],
        ref_day,
        policy.active_want_slots,
        policy.evergreen_want_slots,
        active_window_days=policy.active_window_days,
    )
    return offers, wants
