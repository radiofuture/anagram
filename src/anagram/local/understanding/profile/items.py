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
from datetime import UTC, date
from typing import TYPE_CHECKING

from anagram.local.index.store import placeholders
from anagram.local.trust.policy import OWN_DEFAULT
from anagram.local.understanding import buckets, kinds
from anagram.local.understanding.profile.schema import LensItem

if TYPE_CHECKING:
    from anagram.local.index.local import ItemView, LocalIndex
    from anagram.local.trust.policy import TrustPolicy

CODE = (".py", ".r", ".jl", ".m", ".c", ".cpp", ".rs", ".go", ".js", ".ts", ".sh", ".do")
PUBLICATION_KINDS = frozenset({"orcid_work"})
CODE_KINDS = frozenset({"git_commit", "github_commit"})
_ISO_PREFIX = re.compile(r"^\d{4}-\d{2}-\d{2}")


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


def from_index(index: LocalIndex, policy: TrustPolicy | None = None) -> list[LensItem]:
    """Build `LensItem`s from the local index:
    - `own_work` items enter fully with bucket metadata, `understand` polarity
      and claims, and `chips` OpenAlex topics.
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
    out = []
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
            out.append(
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
        if doc is None or not doc.markdown.strip():
            continue
        ik = km.get(vid)
        out.append(
            LensItem(
                id=f"{view.source_id}:{view.key}",
                role=role_of(view),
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
            )
        )
    return out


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
