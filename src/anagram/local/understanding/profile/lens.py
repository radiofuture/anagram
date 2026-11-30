"""The `profile` lens (primitive `purpose-lens`).

    lens = ProfileLens(model, embedder)
    view = lens.view(items, today=date.today(), grant={"discoverable", "shared"})
    view.offers, view.wants      # beacon draft lines
    view.readings                # person-level readings with a basis
    lens.view(items + [new], ...)  # reads only the new item again

Contract fields: `name`, `version`, `purpose`, `inputs`, `output_schema`,
`cost`, `recipient`, `tiers`. The 03a registry (`LENSES`, entry points) is
not built yet; this lens has the fields that the registry will read.

Rules:

- Tiers: the lens reads `discoverable` and `shared`
  items, never `private` ones (received mail and other third-party text are
  private). A caller whose grant does not hold all lens tiers gets
  `TierRefused`. An item of a tier outside the grant is not read.
- Received items (role `received`) give no signal and no reading.
- Cache: item signals by (item ID, digest of text, role, date); the view by
  (lens version, digest of inputs, policy version). One new item makes one
  item read and one combine (no model call in combine).
- Indexing is product-defined: the person removes or edits a line
  in the beacon draft, but cannot change how the lens reads.
"""

from __future__ import annotations

import hashlib
import time
import unicodedata
from collections.abc import Callable, Iterable, Iterator, MutableMapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import TYPE_CHECKING

from anagram.core.canonical import canonical_json
from anagram.core.timefmt import format_time
from anagram.local.understanding import understand_schema
from anagram.local.understanding.profile.combine import (
    VALID_DEFAULT_SCOPES,
    combine,
    draft,
    parse_openalex_topic_id,
    recency,
)
from anagram.local.understanding.profile.items import DEFAULT_MAX_LLM_ITEMS, select_llm_items
from anagram.local.understanding.profile.schema import (
    CLASSES,
    MATCH,
    MAX_LINES,
    READING_CHARS,
    READINGS,
    LensItem,
    Line,
    Reading,
    cut,
)
from anagram.local.understanding.profile.signals import PROMPT_VERSION, ItemSignals, read_item
from anagram.models import TextModel
from anagram.models.embed import Embedder

if TYPE_CHECKING:
    from anagram.local.index.store import IndexStore

POLICY_VERSION = "n5.c20.v2"
PACK_MAX_READINGS = 40
PACK_READINGS_BYTES = 11_264
PACK_MAX_TOPICS = 64
PACK_TOPICS_BYTES = 1_024
PACK_MAX_FACTS = 150
PACK_FACTS_BYTES = 9_216
_VALID_STAGES = frozenset({"early", "idea", "mature", "ongoing"})
_LINE = {
    "type": "object",
    "properties": {
        "class": {"type": "string", "enum": list(CLASSES)},
        "match_types": {"type": "array", "items": {"type": "string", "enum": list(MATCH)}},
        "scope": {"type": "string", "enum": ["inside", "outside", "both"]},
        "side": {"type": "string", "enum": ["offer", "want"]},
        "text": {"type": "string", "maxLength": 140},
    },
    "required": ["class", "match_types", "scope", "side", "text"],
}
OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "offers": {"type": "array", "items": _LINE, "maxItems": MAX_LINES},
        "wants": {"type": "array", "items": _LINE, "maxItems": MAX_LINES},
        "readings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"kind": {"type": "string", "enum": list(READINGS)}},
            },
        },
    },
    "required": ["offers", "wants"],
}


class TierRefused(PermissionError):
    """The lens needs a tier that its caller may not read."""


class SqliteLensCache(MutableMapping[str, str]):
    """Persistent answer cache for `ProfileLens`, stored in `lens_cache` of the
    encrypted `IndexStore` so answers survive requests and restarts."""

    def __init__(self, store: IndexStore, clock: Callable[[], float] = time.time) -> None:
        understand_schema.ensure(store)
        self._store = store
        self._clock = clock

    def __getitem__(self, key: str) -> str:
        row = self._store.one("SELECT value FROM lens_cache WHERE key = ?", (key,))
        if row is None:
            raise KeyError(key)
        return str(row[0])

    def __setitem__(self, key: str, value: str) -> None:
        now = format_time(datetime.fromtimestamp(self._clock(), UTC))
        self._store.x(
            "INSERT OR REPLACE INTO lens_cache (key, value, updated_at) VALUES (?, ?, ?)",
            (key, value, now),
        )

    def __delitem__(self, key: str) -> None:
        cur = self._store.x("DELETE FROM lens_cache WHERE key = ?", (key,))
        if cur.rowcount == 0:
            raise KeyError(key)

    def __iter__(self) -> Iterator[str]:
        rows = self._store.q("SELECT key FROM lens_cache ORDER BY key")
        return iter(str(r[0]) for r in rows)

    def __len__(self) -> int:
        row = self._store.one("SELECT count(*) FROM lens_cache")
        return int(row[0]) if row is not None else 0

    def __contains__(self, key: object) -> bool:
        if not isinstance(key, str):
            return False
        return self._store.one("SELECT 1 FROM lens_cache WHERE key = ?", (key,)) is not None


def _clean_pack_text(raw: str, limit: int) -> str:
    """Sanitize text to satisfy `spec/pack.md` section 2 (NFC, no Cc/Cs,
    trimmed, 1..limit code points)."""
    nfc = unicodedata.normalize("NFC", raw)
    no_ctrl = "".join(" " if unicodedata.category(ch) in ("Cc", "Cs") else ch for ch in nfc)
    return cut(" ".join(no_ctrl.split()), limit)


def _reading_confidence(reading: Reading) -> str:
    if len(reading.items) >= 2 or reading.weight >= 1.2:
        return "high"
    if reading.weight >= 0.5:
        return "med"
    return "low"


def extract_openalex_topics(
    items: Iterable[LensItem],
    today: date | None = None,
    *,
    limit: int = PACK_MAX_TOPICS,
    max_bytes: int = PACK_TOPICS_BYTES,
) -> list[int]:
    """Weighted OpenAlex integer concept IDs from `own_work` and `reading` items.
    `own_work` carries higher weight than `reading`; `confidential`, `clutter`,
    `private`, and `received` items are ignored. Returns sorted unique ints
    within `pack.v1` count and byte budgets."""
    scores: dict[int, float] = {}
    for item in items:
        if item.tier not in ("discoverable", "shared") or item.role == "received":
            continue
        if item.bucket not in ("own_work", "reading"):
            continue
        base_w = 2.0 if item.bucket == "own_work" else 1.0
        w = base_w * (recency(item.date, today) if today is not None and item.date else 1.0)
        for raw in item.topics:
            cid = parse_openalex_topic_id(raw)
            if cid is not None:
                scores[cid] = scores.get(cid, 0.0) + w
    ranked = [cid for cid, _ in sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]]
    while ranked:
        candidate = sorted(ranked)
        if len(canonical_json(candidate)) <= max_bytes:
            return candidate
        ranked.pop()
    return []


_READING_KIND_ORDER = (
    "stuck_on",
    "asks",
    "offers",
    "tacit_skill",
    "negative_result",
    "stage",
    "trajectory",
)


def _format_pack_readings(
    readings: Sequence[Reading],
    *,
    limit: int = PACK_MAX_READINGS,
    max_bytes: int = PACK_READINGS_BYTES,
) -> list[dict]:
    """Serialize `Reading`s into `pack.v1` reading dicts (<= 40, <= 11,264B),
    interleaving across `READINGS` kinds so recent items in one kind do not
    starve durable readings in other kinds."""
    ranked = sorted(readings, key=lambda r: (-r.weight, r.kind, r.text))
    by_kind: dict[str, list[dict]] = {kind: [] for kind in _READING_KIND_ORDER}
    seen: set[tuple[str, str]] = set()
    for r in ranked:
        if r.kind not in READINGS:
            continue
        text = _clean_pack_text(r.text, READING_CHARS)
        if not text:
            continue
        key = (r.kind, text)
        if key in seen:
            continue
        seen.add(key)
        entry = {
            "concepts": sorted({c for c in r.concepts if isinstance(c, int) and 0 <= c < 2**32})[
                :8
            ],
            "confidence": _reading_confidence(r),
            "kind": r.kind,
            "text": text,
        }
        by_kind.setdefault(r.kind, []).append(entry)

    out: list[dict] = []
    idx = 0
    while len(out) < limit:
        advanced = False
        for kind in _READING_KIND_ORDER:
            bucket = by_kind.get(kind) or ()
            if idx >= len(bucket):
                continue
            advanced = True
            candidate = [*out, bucket[idx]]
            if len(candidate) > limit or len(canonical_json(candidate)) > max_bytes:
                continue
            out = candidate
            if len(out) >= limit:
                break
        if not advanced:
            break
        idx += 1
    return out


def _fact_sort_key(fact: dict) -> tuple[str, int, int, str]:
    arg = fact["arg"]
    return (
        str(fact["kind"]),
        -1 if arg is None else 0,
        arg if isinstance(arg, int) else 0,
        str(arg),
    )


def _format_pack_facts(
    readings: Sequence[Reading],
    *,
    limit: int = PACK_MAX_FACTS,
    max_bytes: int = PACK_FACTS_BYTES,
) -> list[dict]:
    """Derive typed `pack.v1` facts (stage, has_method, uses_method) within
    count and byte budgets (spec/pack.md 3.6)."""
    by_key: dict[tuple[str, int | str | None], tuple[float, dict]] = {}
    for r in sorted(readings, key=lambda x: -x.weight):
        if r.kind == "stage":
            stage = r.value.get("stage")
            if isinstance(stage, str) and stage in _VALID_STAGES:
                by_key.setdefault(
                    ("stage", None), (r.weight, {"arg": None, "kind": "stage", "value": stage})
                )
        elif r.kind in ("tacit_skill", "offers") and r.cls in ("method", "skill"):
            fact_kind = "has_method" if r.kind == "offers" else "uses_method"
            for cid in r.concepts:
                if isinstance(cid, int) and 0 <= cid < 2**32:
                    by_key.setdefault(
                        (fact_kind, cid),
                        (r.weight, {"arg": cid, "kind": fact_kind, "value": "yes"}),
                    )
    ranked = [f for _, f in sorted(by_key.values(), key=lambda pair: -pair[0])[:limit]]
    while ranked:
        candidate = sorted(ranked, key=_fact_sort_key)
        if len(canonical_json(candidate)) <= max_bytes:
            return candidate
        ranked.pop()
    return []


@dataclass
class ProfileView:
    readings: list[Reading]
    offers: list[Line]
    wants: list[Line]
    read: int = 0  # items read by the model for this view
    calls: int = 0
    errors: int = 0
    signals: dict[str, ItemSignals] = field(default_factory=dict, repr=False)
    topics: list[int] = field(default_factory=list)
    facts: list[dict] = field(default_factory=list)

    def draft_json(self) -> dict:
        """The beacon draft as the app shows it (no basis, no item ID)."""
        return {
            "offers": [ln.public() for ln in self.offers],
            "wants": [ln.public() for ln in self.wants],
        }

    def pack_payload(self) -> dict:
        """Bounded `pack.v1`-ready payload for `EnclaveMatching` (no item IDs,
        no basis spans, all fields within `spec/pack.md` count/byte budgets)."""
        return {
            "facts": list(self.facts),
            "offers": [ln.public() for ln in self.offers[:MAX_LINES]],
            "readings": _format_pack_readings(self.readings),
            "topics": list(self.topics),
            "wants": [ln.public() for ln in self.wants[:MAX_LINES]],
        }

    def line_basis(self) -> dict[str, list[str]]:
        """Local-only map from normalized line text to basis item IDs for
        app-side scope/hide scrubbing (never serialized into a pack)."""
        out: dict[str, set[str]] = {}
        for ln in (*self.offers, *self.wants):
            key = " ".join(ln.text.split())
            out.setdefault(key, set()).update(b.item for b in ln.basis)
        return {k: sorted(v) for k, v in out.items()}

    def reading_basis(self) -> dict[str, list[str]]:
        """Local-only map from `kind\\x1ftext` to basis item IDs for app-side
        scope/hide scrubbing (never serialized into a pack)."""
        out: dict[str, set[str]] = {}
        for r in self.readings:
            if r.kind not in READINGS:
                continue
            text = _clean_pack_text(r.text, READING_CHARS)
            if not text:
                continue
            out.setdefault(f"{r.kind}\x1f{text}", set()).update(b.item for b in r.basis)
        return {k: sorted(v) for k, v in out.items()}


def _digest(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()


def _item_key(item: LensItem) -> str:
    return _digest(
        item.id,
        item.role,
        item.date,
        item.text,
        item.bucket,
        item.origin,
        item.artifact_class,
        item.polarity or "",
        ",".join(item.topics),
        "\x1e".join(item.claims),
    )


class ProfileLens:
    name = "profile"
    version = "1"
    purpose = "What you work on, where you are stuck, what you ask for, and what you can offer."
    inputs = ("item text", "item role", "item date")
    output_schema = OUTPUT_SCHEMA
    cost = "local_model"
    recipient = ""
    tiers = frozenset({"discoverable", "shared"})

    def __init__(
        self,
        model: TextModel,
        embedder: Embedder,
        *,
        answers: MutableMapping[str, str] | None = None,
        max_llm_items: int = DEFAULT_MAX_LLM_ITEMS,
    ) -> None:
        if model.external:
            raise TierRefused("the profile lens runs on a local model only")
        self.model = model
        self.embedder = embedder
        self.answers = answers if answers is not None else {}  # model answer cache
        self.max_llm_items = max(0, int(max_llm_items))
        self._signals: dict[str, ItemSignals] = {}  # by _item_key
        self._views: dict[str, ProfileView] = {}

    def cache_key(
        self,
        items: Sequence[LensItem],
        today: date,
        published: Iterable[str] | None = None,
        *,
        default_scope: str = "inside",
    ) -> str:
        inputs = _digest(*sorted(_item_key(i) + i.tier for i in items))
        pub = _digest(*sorted(published or ()))
        return _digest(
            self.name,
            self.version,
            PROMPT_VERSION,
            inputs,
            POLICY_VERSION,
            str(today),
            pub,
            str(self.max_llm_items),
            default_scope,
        )

    def view(
        self,
        items: Iterable[LensItem],
        *,
        today: date,
        grant: Iterable[str] = ("discoverable", "shared"),
        published: set[str] | None = None,
        default_scope: str = "inside",
    ) -> ProfileView:
        if default_scope not in VALID_DEFAULT_SCOPES:
            raise ValueError(f"default_scope must be one of {sorted(VALID_DEFAULT_SCOPES)}")
        grant = frozenset(grant)
        if not self.tiers <= grant:
            raise TierRefused(f"the {self.name} lens reads {sorted(self.tiers)}")
        usable = [
            i
            for i in items
            if i.tier in self.tiers and i.role != "received" and i.bucket in ("own_work", "reading")
        ]
        key = self.cache_key(usable, today, published, default_scope=default_scope)
        if key in self._views:
            return self._views[key]
        own_work = [i for i in usable if i.bucket == "own_work" and i.role != "reading"]
        llm_ids: set[str] | None = None
        if len(own_work) > self.max_llm_items:
            llm_ids = {
                i.id for i in select_llm_items(own_work, today=today, limit=self.max_llm_items)
            }
        got: dict[str, ItemSignals] = {}
        read = calls = errors = 0
        for item in usable:
            if item.bucket != "own_work" or item.role == "reading":
                got[item.id] = ItemSignals(item.id)
                continue
            if llm_ids is not None and item.id not in llm_ids:
                got[item.id] = ItemSignals(item.id)
                continue
            k = _item_key(item)
            if k not in self._signals:
                s = read_item(self.model, item, self.answers)
                read, calls, errors = read + 1, calls + s.calls, errors + s.errors
                if s.errors == 0:
                    self._signals[k] = s
            else:
                s = self._signals[k]
            got[item.id] = s
        readings = combine(usable, got, self.embedder, today)
        offers, wants = draft(readings, published, today=today, default_scope=default_scope)
        topics = extract_openalex_topics(usable, today=today)
        facts = _format_pack_facts(readings)
        out = ProfileView(readings, offers, wants, read, calls, errors, got, topics, facts)
        if errors == 0:
            self._views[key] = out
        return out
