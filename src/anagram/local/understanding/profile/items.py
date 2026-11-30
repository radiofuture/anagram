"""Lens items from the local index.

    items = from_index(index, policy)   # own items only, with role and tier
    first = fast_subset(items, today)   # the fast pass

Only own items (`LocalIndex.items(own_only=True)`): no received mail, no
attachment of a received mail, no file of another owner, no item of a
source of other people's work. The text is `Document.markdown`, never
`Document.quoted` (primitive `third-party-text`).
"""

from __future__ import annotations

import email.utils
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date
from pathlib import PurePosixPath
from typing import TYPE_CHECKING

from anagram.local.index.store import placeholders
from anagram.local.trust.policy import OWN_DEFAULT
from anagram.local.understanding import buckets, kinds
from anagram.local.understanding.profile.personas import DEFAULT_PERSONA, policy_for
from anagram.local.understanding.profile.schema import LensItem

if TYPE_CHECKING:
    from anagram.local.index.local import ItemView, LocalIndex
    from anagram.local.trust.policy import TrustPolicy

CODE = (
    ".py",
    ".r",
    ".jl",
    ".m",
    ".c",
    ".cpp",
    ".cc",
    ".cxx",
    ".h",
    ".hpp",
    ".hh",
    ".rs",
    ".go",
    ".js",
    ".ts",
    ".sh",
    ".do",
    ".stan",
    ".nf",
    ".smk",
    ".f90",
    ".java",
    ".rb",
    ".pl",
)
PUBLICATION_KINDS = frozenset({"orcid_work"})
CODE_KINDS = frozenset({"git_commit", "github_commit"})
_ISO_PREFIX = re.compile(r"^\d{4}-\d{2}-\d{2}")
_VERSION_SUFFIX_RE = re.compile(
    r"[\s._-]+(?:(?P<v>v(?:er)?|rev)(?P<vnum>\d+)"
    r"|(?P<draft>draft|wip)(?P<dnum>\d*)"
    r"|(?P<final>final|revised)(?P<fnum>\d*))$",
    re.IGNORECASE,
)


def _parse_date(value: str | None) -> str:
    """Extract YYYY-MM-DD from an ISO date/timestamp or RFC 2822 email Date."""
    if not value:
        return ""
    text = value.strip()
    if _ISO_PREFIX.match(text):
        try:
            return date.fromisoformat(text[:10]).isoformat()
        except ValueError:
            pass
    try:
        dt = email.utils.parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return ""
    if dt.tzinfo is not None:
        dt = dt.astimezone(UTC)
    return dt.date().isoformat()


def role_of(view: ItemView) -> str:
    """The role of an item for the lens, from its kind and its name."""
    name = (view.name or view.path or "").lower()
    if view.kind == "email":
        return "sent"  # own_only: a received mail is never here
    if view.kind in PUBLICATION_KINDS:
        return "publication"
    if view.kind in CODE_KINDS or name.endswith(CODE):
        return "code"
    if name.endswith(".ipynb"):
        return "notebook"
    if "protocol" in name or "sop" in name.split("/")[-1].split("."):
        return "protocol"
    return "doc"


_OPENALEX_TOPIC = re.compile(r"^openalex:t(\d+)$", re.IGNORECASE)


def _load_item_facts(
    index: LocalIndex, vids: list[int]
) -> tuple[dict[int, list[str]], dict[int, list[str]]]:
    """Batch-load OpenAlex topic IDs (`chips`) and claim texts (`understand`)
    for `vids`."""
    topics: dict[int, list[str]] = {}
    claims: dict[int, list[str]] = {}
    if not vids:
        return topics, claims
    for start in range(0, len(vids), 500):
        part = vids[start : start + 500]
        marks = placeholders(len(part))
        rows = index.store.q(
            "SELECT version_id, kind, value FROM fact"  # noqa: S608
            f" WHERE kind IN ('topic', 'claim') AND version_id IN ({marks})"
            " ORDER BY version_id, score DESC, id ASC",
            part,
        )
        for r in rows:
            vid = int(r["version_id"])
            val = r["value"]
            if not isinstance(val, str) or not val.strip():
                continue
            if r["kind"] == "topic":
                if _OPENALEX_TOPIC.match(val):
                    bucket_list = topics.setdefault(vid, [])
                    if val not in bucket_list:
                        bucket_list.append(val)
            elif r["kind"] == "claim":
                clean = val.strip()
                claim_list = claims.setdefault(vid, [])
                if clean not in claim_list:
                    claim_list.append(clean)
    return topics, claims


def _item_date(doc_meta: dict | None, view_time: str | None) -> str:
    meta_date = doc_meta.get("date") if isinstance((doc_meta or {}).get("date"), str) else None
    return _parse_date(meta_date) or _parse_date(view_time)


@dataclass(frozen=True)
class _OwnCandidate:
    item_id: int
    digest_hex: str
    source_id: str
    key: str
    kind: str
    day: str
    time: str
    lens_item: LensItem


def _day_ordinal(day: str) -> int:
    parsed = _parse_day(day)
    return parsed.toordinal() if parsed is not None else 0


def _duplicate_root_map(index: LocalIndex) -> dict[int, int]:
    """Return union-find component root for every item ID participating in a
    `duplicate_of` relation."""
    parent: dict[int, int] = {}

    def find(x: int) -> int:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for _, src, dst in index.relations("duplicate_of"):
        if not (src.startswith("item:") and dst.startswith("item:")):
            continue
        try:
            a, b = int(src[5:]), int(dst[5:])
        except ValueError:
            continue
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb
    return {iid: find(iid) for iid in parent}


def _dedup_exact_duplicates(
    index: LocalIndex, candidates: list[_OwnCandidate]
) -> list[_OwnCandidate]:
    """Deduplicate exact duplicates using `duplicate_of` connected components
    evaluated ONLY over surviving candidate `own_work` items (so an item is
    never dropped if its duplicate target was deleted or classified as
    `confidential`/`clutter`, and stale relations after edits are ignored).
    Retains one canonical item per component (preferring newest, then shortest
    path)."""
    if len(candidates) <= 1:
        return candidates
    comp_root = _duplicate_root_map(index)
    if not comp_root:
        return candidates

    grouped: dict[tuple[int, str], list[_OwnCandidate]] = {}
    keep_ids: set[int] = set()
    for cand in candidates:
        root_id = comp_root.get(cand.item_id)
        if root_id is None:
            keep_ids.add(cand.item_id)
        else:
            grouped.setdefault((root_id, cand.digest_hex), []).append(cand)

    for members in grouped.values():
        if len(members) == 1:
            keep_ids.add(members[0].item_id)
            continue
        max_date = max((_day_ordinal(c.day), c.time) for c in members)
        newest = [c for c in members if (_day_ordinal(c.day), c.time) == max_date]
        best = min(newest, key=lambda c: (len(c.key), c.key, c.item_id))
        keep_ids.add(best.item_id)
    return [c for c in candidates if c.item_id in keep_ids]


def _parse_version_stem(stem: str) -> tuple[str, bool, int, int]:
    """Strip trailing `_vN`/`_draft`/`_final` markers from a filename stem.

    Returns `(base_stem, has_marker, tier, version_num)` where:
    - `tier`: draft=0 < plain=1 < v/ver/rev=2 < final/revised=3
    - `version_num`: highest numeric revision found (0 if none)
    """
    cur = stem
    saw_draft = False
    saw_final = False
    saw_v = False
    vnum = 0
    while True:
        m = _VERSION_SUFFIX_RE.search(cur)
        if m is None:
            break
        prefix = cur[: m.start()].rstrip(" ._-")
        if not prefix:
            break
        if m.group("v"):
            saw_v = True
            vnum = max(vnum, int(m.group("vnum")))
        elif m.group("draft"):
            saw_draft = True
            if m.group("dnum"):
                vnum = max(vnum, int(m.group("dnum")))
        elif m.group("final"):
            saw_final = True
            if m.group("fnum"):
                vnum = max(vnum, int(m.group("fnum")))
        cur = prefix
    has_marker = saw_draft or saw_final or saw_v
    if saw_final:
        tier = 3
    elif saw_draft:
        tier = 0
    elif saw_v:
        tier = 2
    else:
        tier = 1
    return cur, has_marker, tier, vnum


def _dedup_version_families(candidates: list[_OwnCandidate]) -> list[_OwnCandidate]:
    """Group sibling versioned draft files in the same parent folder (same
    source, parent directory, extension, and base stem where at least one file
    carries a `_vN`/`_draft`/`_final` marker) and keep only the latest revision."""
    if len(candidates) <= 1:
        return candidates
    families: dict[tuple[str, str, str, str], list[tuple[_OwnCandidate, bool, int, int]]] = {}
    for cand in candidates:
        if cand.kind != "file":
            continue
        p = PurePosixPath(cand.key.replace("\\", "/"))
        parent = "" if str(p.parent) == "." else str(p.parent)
        ext = p.suffix.casefold()
        base_stem, has_marker, tier, vnum = _parse_version_stem(p.stem)
        fam_key = (cand.source_id, parent, base_stem.casefold(), ext)
        families.setdefault(fam_key, []).append((cand, has_marker, tier, vnum))

    dropped: set[int] = set()
    for members in families.values():
        if len(members) < 2 or not any(has_marker for _, has_marker, _, _ in members):
            continue
        winner = max(
            members,
            key=lambda row: (
                _day_ordinal(row[0].day),
                row[2],  # version tier (draft < plain < vN < final)
                row[3],  # version number (v2 > v1, v10 > v2)
                row[0].time,
                row[0].key,
            ),
        )[0]
        for cand, _, _, _ in members:
            if cand.item_id != winner.item_id:
                dropped.add(cand.item_id)
    if not dropped:
        return candidates
    return [c for c in candidates if c.item_id not in dropped]


def from_index(index: LocalIndex, policy: TrustPolicy | None = None) -> list[LensItem]:
    """Build `LensItem`s from the local index:
    - `own_work` items enter fully with bucket metadata, `understand` polarity
      and claims, and `chips` OpenAlex topics (skipping non-prose tables/data
      where `doc.prose` is False, deduplicating surviving exact duplicates, and
      keeping only the latest revision of sibling versioned draft families).
    - `reading` items with OpenAlex topic facts enter ONLY as topic-context
      items (`role='reading'`, empty prose) so they enrich weighted topics
      without ever contributing offers, wants, tacit skills, or readings.
    - `confidential` and `clutter` items never enter the lens.
    """
    views = index.items(own_only=True)
    versions = []
    for view in views:
        version = index.current_version(view.source_id, view.key)
        if version is not None:
            versions.append((view, version))
    vids = [v["id"] for _, v in versions]
    bm = buckets.buckets_of(index, vids)
    km = kinds.kinds_of(index, vids)
    topics_by_vid, claims_by_vid = _load_item_facts(index, vids)
    reading_items: list[LensItem] = []
    own_candidates: list[_OwnCandidate] = []
    for view, version in versions:
        vid = version["id"]
        ib = bm[vid]
        if ib.bucket not in ("own_work", "reading"):
            continue
        item_topics = tuple(topics_by_vid.get(vid, ()))
        tier = (
            policy.item_tier(view.source_id, view.key, third_party=False)
            if policy is not None
            else OWN_DEFAULT
        )
        doc = index.document(vid)
        day = _item_date(doc.meta if doc is not None else None, view.time)
        if ib.bucket == "reading":
            if not item_topics:
                continue
            reading_items.append(
                LensItem(
                    id=f"{view.source_id}:{view.key}",
                    role="reading",
                    date=day,
                    text="",
                    tier=tier,
                    published=False,
                    bucket="reading",
                    origin=ib.origin,
                    artifact_class=ib.artifact_class,
                    polarity=None,
                    topics=item_topics,
                    claims=(),
                )
            )
            continue
        role = role_of(view)
        if doc is None or not doc.markdown.strip():
            continue
        if not doc.prose and role not in ("code", "publication"):
            continue
        ik = km.get(vid)
        lens_item = LensItem(
            id=f"{view.source_id}:{view.key}",
            role=role,
            date=day,
            text=doc.markdown,
            tier=tier,
            published=view.kind in PUBLICATION_KINDS,
            bucket="own_work",
            origin=ib.origin,
            artifact_class=ib.artifact_class,
            polarity=ik.polarity if ik is not None else None,
            topics=item_topics,
            claims=tuple(claims_by_vid.get(vid, ())),
            item_kind=view.kind,
        )
        own_candidates.append(
            _OwnCandidate(
                item_id=int(version["item_id"]),
                digest_hex=str(version["digest_hex"] or ""),
                source_id=view.source_id,
                key=view.key,
                kind=view.kind,
                day=day,
                time=view.time or "",
                lens_item=lens_item,
            )
        )
    own_candidates = _dedup_exact_duplicates(index, own_candidates)
    own_candidates = _dedup_version_families(own_candidates)
    return [c.lens_item for c in own_candidates] + reading_items


FAST_LIMIT = 400  # items of the fast pass (first profile in ~15 min)
_FAST_ORDER = {
    "sent": 0,
    "doc": 1,
    "protocol": 1,
    "notebook": 2,
    "code": 2,
    "publication": 3,
    "reading": 4,
}


def _fast_rank(item: LensItem) -> int:
    if item.role == "reading" or item.bucket == "reading":
        return 4
    if item.role == "publication" or item.artifact_class == "published_record":
        return 3
    return _FAST_ORDER.get(item.role, 9)


def fast_subset(items: list[LensItem], today: str, limit: int = FAST_LIMIT) -> list[LensItem]:
    """The items of the fast pass: active work of the last 12 months first
    (sent mail, notes/protocols, notebooks/code), then published records, then
    reading topic-context items, newest first within each group."""
    year_ago = f"{int(today[:4]) - 1}{today[4:10]}"
    pick = [i for i in items if i.role == "publication" or i.date >= year_ago]
    pick.sort(key=lambda i: i.date, reverse=True)
    pick.sort(key=_fast_rank)
    return pick[:limit]


DEFAULT_MAX_LLM_ITEMS = 500
RECENT_TRIAGE_DAYS = 180
_TRIAGE_TEXT_PREFIX = 4000

_ARTIFACT_PRIORITY: dict[str, float] = {
    "working_asset": 2.5,
    "plan_or_thesis": 2.75,
    "synthesis_draft": 2.5,
    "atomic_finding": 1.75,
    "published_record": 2.0,
}
_ROLE_PRIORITY: dict[str, float] = {
    "protocol": 1.0,
    "notebook": 1.0,
    "doc": 1.0,
    "publication": 1.0,
    "code": 0.75,
    "sent": 0.5,
}
_COMMIT_ID_RE = re.compile(
    r"(?:^|:)(?:git_commit|github_commit|commit:[0-9a-f]{7,40})(?:$|:)", re.I
)
_COMMIT_PENALTY = 2.5
_ACTION_CUE = re.compile(
    r"\b(?:could you|need help|looking for|we can|can share|happy to share"
    r"|can offer|we offer|send us|lend us)\b",
    re.IGNORECASE,
)
_SOLVED_CUE = re.compile(
    r"\b(?:solved|fixed|resolved|worked around|workaround|overcame"
    r"|now works|finally worked)\b",
    re.IGNORECASE,
)
_METHOD_CUE = re.compile(
    r"\b(?:protocol|workflow|pipeline|calibration|procedure|step \d"
    r"|script|algorithm|recipe|assay)\b",
    re.IGNORECASE,
)
_BLOCKER_CUE = re.compile(
    r"\b(?:still missing|still failing|blocked on|stuck on|fails? to"
    r"|does not work|doesn't work|unsolved|bottleneck|broken)\b",
    re.IGNORECASE,
)


def _is_git_commit(item: LensItem) -> bool:
    if item.item_kind in CODE_KINDS:
        return True
    if item.role == "code" and _COMMIT_ID_RE.search(item.id):
        return True
    return False


def _parse_day(value: str) -> date | None:
    if not value or len(value) < 10:
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def _triage_score(item: LensItem) -> float:
    score = _ARTIFACT_PRIORITY.get(item.artifact_class, 1.0)
    score += _ROLE_PRIORITY.get(item.role, 0.25)
    if _is_git_commit(item):
        score -= _COMMIT_PENALTY
    if item.polarity == "negative":
        score += 2.5
    elif item.polarity == "positive":
        score += 0.5
    score += min(3, len(item.claims)) * 1.0
    head = item.text[:_TRIAGE_TEXT_PREFIX]
    if head:
        if _ACTION_CUE.search(head):
            score += 1.5
        if _SOLVED_CUE.search(head):
            score += 2.0
        if _METHOD_CUE.search(head):
            score += 1.5
        if _BLOCKER_CUE.search(head):
            score += 1.5
    return score


def select_llm_items(
    own_items: Sequence[LensItem],
    *,
    today: date | str,
    limit: int = DEFAULT_MAX_LLM_ITEMS,
    persona: str = DEFAULT_PERSONA,
) -> list[LensItem]:
    """Deterministic time-stratified pre-triage for `ProfileLens` LLM calls.

    When `len(own_items) <= limit`, returns all items unchanged. Otherwise,
    scores items using cheap metadata and bounded text cues, then allocates
    stratified quota across recent (within `policy.active_window_days`) and
    multi-year historical buckets using `policy.recent_triage_fraction`
    (`50%` for `researcher`, `75%` for `program_director`, `80%` for
    `field_strategist`).
    """
    if limit <= 0:
        return []
    if len(own_items) <= limit:
        return list(own_items)
    policy = policy_for(persona)
    recent_days = policy.active_window_days
    today_date = date.fromisoformat(today[:10]) if isinstance(today, str) else today
    recent: list[tuple[float, int, LensItem]] = []
    historical_by_year: dict[int, list[tuple[float, int, LensItem]]] = {}
    for item in own_items:
        score = _triage_score(item)
        day = _parse_day(item.date)
        ord_day = day.toordinal() if day is not None else 0
        if day is not None and (today_date - day).days <= recent_days:
            recent.append((score, ord_day, item))
        else:
            year = day.year if day is not None else 0
            historical_by_year.setdefault(year, []).append((score, ord_day, item))

    def _sort_key(row: tuple[float, int, LensItem]) -> tuple[float, int, str]:
        return (-row[0], -row[1], row[2].id)

    recent.sort(key=_sort_key)
    for rows in historical_by_year.values():
        rows.sort(key=_sort_key)

    historical: list[tuple[float, int, LensItem]] = []
    years = sorted(historical_by_year, reverse=True)
    idx = 0
    while True:
        added = False
        for y in years:
            bucket = historical_by_year[y]
            if idx < len(bucket):
                historical.append(bucket[idx])
                added = True
        if not added:
            break
        idx += 1

    if policy.recent_triage_fraction == 0.5:
        recent_target = limit - (limit // 2)
    else:
        recent_target = max(1, min(limit, round(limit * policy.recent_triage_fraction)))
    hist_target = limit - recent_target
    recent_take = min(len(recent), recent_target)
    hist_take = min(len(historical), hist_target)
    rem = limit - (recent_take + hist_take)
    if rem > 0:
        extra_r = min(rem, len(recent) - recent_take)
        recent_take += extra_r
        rem -= extra_r
        extra_h = min(rem, len(historical) - hist_take)
        hist_take += extra_h

    return [row[2] for row in recent[:recent_take]] + [row[2] for row in historical[:hist_take]]
