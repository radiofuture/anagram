"""App version and stage-epoch tracking for automatic local re-indexing.

`index.sqlite` stores `app_version` (`anagram.core.version.VERSION`) and three
monotonic integer epochs in `meta`:

- `convert_epoch`: bump when converters change (e.g. new PPTX OCR or extractor).
- `enrich_epoch`: bump when local rules/enrichers change (e.g. `kind_rules`, chips).
- `understand_epoch`: bump when model prompts or taxonomy change.

On `LocalIndex.__init__`:
1. Fast read-only check: if `meta` already holds the current epochs and
   `app_version`, return immediately with zero writes.
2. Otherwise take a single `BEGIN IMMEDIATE` transaction and re-check `meta`
   inside the lock (so concurrent processes never double-queue).
3. Brand-new empty DB (no stored epochs and empty `version` table): stamp the
   current `app_version` and epochs with zero queued jobs and no `reindex`
   status row.
4. Non-empty DB upgrade: enqueue only the affected stages for current versions
   of present items of non-removing sources, advance the epochs, and write
   `status['reindex']` atomically.

Re-indexing never touches evidence openings/salts (`version`), checkpoints,
`finding_ref`, `bucket_override`, or `kind_override`.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING

from anagram.core.version import VERSION
from anagram.local.index import jobs
from anagram.local.index.store import dumps, placeholders
from anagram.local.sources import source_state
from anagram.local.understanding import kind_rules, understand

if TYPE_CHECKING:
    from anagram.local.index.local import LocalIndex

META_APP_VERSION = "app_version"
META_CONVERT_EPOCH = "convert_epoch"
META_ENRICH_EPOCH = "enrich_epoch"
META_UNDERSTAND_EPOCH = "understand_epoch"
STATUS_KEY = "reindex"

CONVERT_EPOCH = 1
ENRICH_EPOCH = 1
UNDERSTAND_EPOCH = 1

# Optional per-epoch media-type filter for targeted automatic `convert` upgrades.
# Keyed by target epoch integer: a `frozenset[str]` restricts re-queuing to those
# media types; `None` or an omitted key means all media types.
CONVERT_EPOCH_MEDIA_TYPES: dict[int, frozenset[str] | None] = {}

VALID_STAGES = ("all", jobs.CONVERT, jobs.ENRICH, jobs.UNDERSTAND)


def current_epochs() -> dict[str, int]:
    return {
        "convert": CONVERT_EPOCH,
        "enrich": ENRICH_EPOCH,
        "understand": UNDERSTAND_EPOCH,
    }


def _stored_state(index: LocalIndex) -> tuple[str | None, int | None, int | None, int | None]:
    store = index.store
    return (
        store.get_meta(META_APP_VERSION),
        store.get_meta(META_CONVERT_EPOCH),
        store.get_meta(META_ENRICH_EPOCH),
        store.get_meta(META_UNDERSTAND_EPOCH),
    )


def _stamp_meta(index: LocalIndex) -> None:
    store = index.store
    store.set_meta(META_APP_VERSION, VERSION)
    store.set_meta(META_CONVERT_EPOCH, CONVERT_EPOCH)
    store.set_meta(META_ENRICH_EPOCH, ENRICH_EPOCH)
    store.set_meta(META_UNDERSTAND_EPOCH, UNDERSTAND_EPOCH)


def _convert_media_filter(stored: int, target: int) -> frozenset[str] | None:
    """Union of media types across `(stored, target]`, or None if any epoch needs all."""
    merged: set[str] = set()
    for epoch in range(stored + 1, target + 1):
        mt = CONVERT_EPOCH_MEDIA_TYPES.get(epoch)
        if mt is None:
            return None
        merged.update(mt)
    return frozenset(merged) if merged else None


def _current_rows(
    index: LocalIndex,
    *,
    source_id: str | None = None,
    media_types: frozenset[str] | None = None,
    require_document: bool = False,
    skip_missing_bytes: bool = False,
) -> list[tuple[int, str]]:
    """`(version_id, source_id)` for current versions of present items of
    non-removing sources."""
    sql = (
        "SELECT v.id, v.source_id FROM version v"
        " JOIN item i ON i.id = v.item_id"
        " LEFT JOIN source_state ss ON ss.source_id = i.source_id"
    )
    if require_document:
        sql += " JOIN document d ON d.version_id = v.id"
    sql += (
        " WHERE i.present = 1"
        " AND v.n = (SELECT max(n) FROM version WHERE item_id = i.id)"
        " AND coalesce(ss.status, '') != ?"
    )
    args: list = [source_state.REMOVING]
    if source_id is not None:
        sql += " AND i.source_id = ?"
        args.append(source_id)
    if skip_missing_bytes:
        sql += " AND (v.blob IS NOT NULL OR i.path IS NOT NULL)"
    if media_types is not None:
        mts = sorted(media_types)
        if not mts:
            return []
        sql += f" AND v.media_type IN ({placeholders(len(mts))})"  # noqa: S608
        args.extend(mts)
    sql += " ORDER BY v.id"
    return [(r[0], r[1]) for r in index.store.q(sql, args)]


def _enqueue_stages(
    index: LocalIndex,
    *,
    do_convert: bool,
    do_enrich: bool,
    do_understand: bool,
    source_id: str | None = None,
    convert_media_types: frozenset[str] | None = None,
    skip_missing_bytes: bool = False,
) -> dict[str, int]:
    """Enqueue requested stages inside an open transaction. Return counts per stage."""
    now = index.clock()
    counts = {jobs.CONVERT: 0, jobs.ENRICH: 0, jobs.UNDERSTAND: 0}
    converted_vids: set[int] = set()

    if do_convert:
        for vid, sid in _current_rows(
            index,
            source_id=source_id,
            media_types=convert_media_types,
            skip_missing_bytes=skip_missing_bytes,
        ):
            jobs.enqueue(index.store, jobs.CONVERT, vid, sid, now, reset=True)
            converted_vids.add(vid)
            counts[jobs.CONVERT] += 1

    if do_enrich:
        for vid, sid in _current_rows(index, source_id=source_id, require_document=True):
            if vid in converted_vids:
                continue
            jobs.enqueue(index.store, jobs.ENRICH, vid, sid, now, reset=True)
            counts[jobs.ENRICH] += 1

    if do_understand:
        for vid, sid in _current_rows(index, source_id=source_id, require_document=True):
            info = kind_rules.item_info(index, vid)
            if not understand.wants_job(index, vid, index.document(vid), info):
                continue
            jobs.enqueue(index.store, jobs.UNDERSTAND, vid, sid, now, reset=True)
            counts[jobs.UNDERSTAND] += 1

    return counts


def _write_reindex_status(index: LocalIndex, payload: dict) -> None:
    index.store.x(
        "INSERT OR REPLACE INTO status (key, value, updated_at) VALUES (?, ?, ?)",
        (STATUS_KEY, dumps(payload), index.clock()),
    )


def check_and_upgrade(index: LocalIndex) -> dict | None:
    """Fast check on `LocalIndex` open; atomically upgrade stale epochs if needed.

    Return the recorded status payload when an upgrade queued/advanced a
    non-empty DB, else None."""
    app_ver, c_ep, e_ep, u_ep = _stored_state(index)
    if (
        app_ver == VERSION
        and c_ep is not None
        and e_ep is not None
        and u_ep is not None
        and c_ep >= CONVERT_EPOCH
        and e_ep >= ENRICH_EPOCH
        and u_ep >= UNDERSTAND_EPOCH
    ):
        return None

    with index.store.transaction():
        # Re-check inside BEGIN IMMEDIATE so concurrent openers cannot double-queue.
        app_ver, c_ep, e_ep, u_ep = _stored_state(index)
        if (
            app_ver == VERSION
            and c_ep is not None
            and e_ep is not None
            and u_ep is not None
            and c_ep >= CONVERT_EPOCH
            and e_ep >= ENRICH_EPOCH
            and u_ep >= UNDERSTAND_EPOCH
        ):
            return None

        has_versions = index.store.one("SELECT 1 FROM version LIMIT 1") is not None
        if c_ep is None and e_ep is None and u_ep is None and not has_versions:
            _stamp_meta(index)
            return None

        sc = int(c_ep) if c_ep is not None else 0
        se = int(e_ep) if e_ep is not None else 0
        su = int(u_ep) if u_ep is not None else 0

        need_convert = sc < CONVERT_EPOCH
        need_enrich = se < ENRICH_EPOCH
        need_understand = su < UNDERSTAND_EPOCH

        if not (need_convert or need_enrich or need_understand):
            _stamp_meta(index)
            return None

        mt_filter = _convert_media_filter(sc, CONVERT_EPOCH) if need_convert else None
        queued = _enqueue_stages(
            index,
            do_convert=need_convert,
            do_enrich=need_enrich,
            do_understand=need_understand,
            convert_media_types=mt_filter,
            skip_missing_bytes=True,
        )
        _stamp_meta(index)
        payload = {
            "at": index.now(),
            "epochs": current_epochs(),
            "from_epochs": {"convert": sc, "enrich": se, "understand": su},
            "from_version": app_ver,
            "queued": queued,
            "reason": "upgrade",
            "to_version": VERSION,
        }
        _write_reindex_status(index, payload)
        return payload


def reindex(
    index: LocalIndex,
    *,
    stage: str = "all",
    source_id: str | None = None,
    media_types: Iterable[str] | None = None,
) -> dict:
    """Manually re-queue pipeline jobs for `stage` (`all`, `convert`, `enrich`,
    or `understand`), optionally scoped to one `source_id` or `media_types`."""
    if stage not in VALID_STAGES:
        raise ValueError(f"unknown stage {stage!r}; expected one of {', '.join(VALID_STAGES)}")
    if source_id is not None:
        index.source(source_id)  # KeyError for unknown source
    mt_filter = frozenset(media_types) if media_types is not None else None
    do_convert = stage in ("all", jobs.CONVERT)
    do_enrich = stage in ("all", jobs.ENRICH)
    do_understand = stage in ("all", jobs.UNDERSTAND)
    with index.store.transaction():
        queued = _enqueue_stages(
            index,
            do_convert=do_convert,
            do_enrich=do_enrich,
            do_understand=do_understand,
            source_id=source_id,
            convert_media_types=mt_filter,
            skip_missing_bytes=False,
        )
        _stamp_meta(index)
        payload = {
            "at": index.now(),
            "epochs": current_epochs(),
            "queued": queued,
            "reason": "manual",
            "source_id": source_id,
            "stage": stage,
            "to_version": VERSION,
        }
        _write_reindex_status(index, payload)
    return {
        "queued": queued,
        "source_id": source_id,
        "stage": stage,
        "total": sum(queued.values()),
    }


def status(index: LocalIndex) -> dict:
    """Current version/epoch state, pending job counts, and last reindex event."""
    app_ver, c_ep, e_ep, u_ep = _stored_state(index)
    counts = jobs.counts(index.store)

    def _pending(stage: str) -> int:
        s = counts.get(stage, {})
        return s.get(jobs.QUEUED, 0) + s.get(jobs.RUNNING, 0)

    pending = {
        jobs.CONVERT: _pending(jobs.CONVERT),
        jobs.ENRICH: _pending(jobs.ENRICH),
        jobs.EMBED: _pending(jobs.EMBED),
        jobs.UNDERSTAND: _pending(jobs.UNDERSTAND),
    }
    return {
        "active": any(v > 0 for v in pending.values()),
        "app_version": app_ver,
        "current_epochs": current_epochs(),
        "current_version": VERSION,
        "epochs": {"convert": c_ep, "enrich": e_ep, "understand": u_ep},
        "last": index.get_status(STATUS_KEY),
        "pending": pending,
    }
