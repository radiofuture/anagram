"""Microsoft Outlook Mail source (`outlook`, contract v2). Read-only, private
space only.

Security & privacy parity with `gmail.py`:
- Strict fail-closed ownership: a message is `own = True` ONLY when its
  `parentFolderId` equals the mailbox's `SentItems` folder ID (never inferred
  from `From:` headers, eliminating sender-spoofing attacks).
- Drafts, Deleted Items, and Junk Email are always excluded.
- Received messages, their attachments, forwarded attachments, nested
  `message/rfc822` attachments, and thread-duplicate attachments are quarantined
  as `third_party = True` with neutral anonymized names.
- Slash-safe hashed keys (`sha256(conversationId)[:16]/sha256(messageId)[:16]`),
  storing the raw Graph ID only in `extra["fetch"]["id"]`.
- Raw MIME bytes are fetched directly from `graph.microsoft.com` via
  `/me/messages/{id}/$value` (zero cross-host redirects).
"""

from __future__ import annotations

import email
import email.policy
import email.utils
import hashlib
import re
import time
import urllib.parse
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import ClassVar

from anagram.core.crypto.chunked import hash_bytes
from anagram.core.timefmt import iso_seconds
from anagram.local.index import extract
from anagram.local.index.media import sniff_bytes
from anagram.local.sources.base import (
    Connector,
    ConnectorError,
    EvidenceItem,
    KnownItem,
    SourceContext,
)
from anagram.local.sources.gmail import (
    ATTACHMENT_MAX,
    ATTACHMENT_TYPES,
    MAX_ITEMS,
    NO_REPLY,
    _delete_message,
    _sender_match,
    default_after,
    is_bulk,
    quarantine_thread_duplicates,
)
from anagram.local.sources.http import RateLimiter, SourceFault
from anagram.local.sources.microsoft import GRAPH, MicrosoftApi, check_graph_link
from anagram.local.sources.sync import (
    BATCH_MAX,
    Cursor,
    Delete,
    Note,
    SyncContext,
    Upsert,
    copy_cursor_state,
)
from anagram.local.understanding import third_party

MODES = ("mine", "labels", "folders", "all")
BATCH_BYTES = 64 * 1024 * 1024
RATE_PER_S = 10.0
_SENDER = re.compile(r"^[A-Za-z0-9._%+@-]{1,254}$")
_FOLDER_NAME = re.compile(r"^[^\"{}()]{1,225}$")
_MSG_SELECT = "id,conversationId,parentFolderId,isDraft,receivedDateTime,sentDateTime,subject,from"
_MAX_TP_THREAD_CACHE = 2000


def _hash_id(raw_id: str) -> str:
    return hashlib.sha256(raw_id.encode("utf-8")).hexdigest()[:16]


def _iso_to_ms(value: str | None) -> int | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return int(dt.timestamp() * 1000)


def _rfc3339(ms: int | None) -> str | None:
    return iso_seconds(ms / 1000) if ms is not None else None


def _odata_quote(value: str) -> str:
    return value.replace("'", "''")


@dataclass(frozen=True)
class OutlookFilter:
    mode: str = "mine"
    labels: tuple[str, ...] = ()  # folder names (kept as `labels` for MailChoice parity)
    senders: tuple[str, ...] = ()
    exclude_senders: tuple[str, ...] = ()
    skip_bulk: bool = True
    after: str = field(default_factory=default_after)
    max_mb: int = 25
    attachments: bool = True

    @classmethod
    def from_config(cls, cfg: Mapping) -> OutlookFilter:
        if not isinstance(cfg, Mapping):
            raise ConnectorError("filter must be an object")
        raw_mode = cfg.get("mode", "mine")
        if raw_mode not in MODES:
            raise ConnectorError(f"unknown mode: {raw_mode}")
        mode = "labels" if raw_mode == "folders" else raw_mode

        def _texts(
            values: object, rule: re.Pattern, name: str, lower: bool = False
        ) -> tuple[str, ...]:
            vals = values or []
            if not isinstance(vals, list) or not all(
                isinstance(v, str) and rule.match(v.strip()) for v in vals
            ):
                raise ConnectorError(f"filter.{name} is not valid")
            return tuple(sorted({v.strip().lower() if lower else v.strip() for v in vals}))

        raw_labels = cfg.get("labels") if cfg.get("labels") is not None else cfg.get("folders")
        labels = _texts(raw_labels, _FOLDER_NAME, "labels")
        if mode == "labels" and not labels:
            raise ConnectorError("choose one folder")
        after = cfg.get("after") or default_after()
        try:
            date.fromisoformat(str(after))
        except ValueError:
            raise ConnectorError("filter.after must be a date (YYYY-MM-DD)") from None
        max_mb = cfg.get("max_mb", 25)
        if not isinstance(max_mb, int) or not 1 <= max_mb <= 25:
            raise ConnectorError("filter.max_mb must be 1 to 25")
        return cls(
            mode=mode,
            labels=labels,
            senders=_texts(cfg.get("senders"), _SENDER, "senders", lower=True),
            exclude_senders=_texts(
                cfg.get("exclude_senders"), _SENDER, "exclude_senders", lower=True
            ),
            skip_bulk=bool(cfg.get("skip_bulk", True)),
            after=str(after),
            max_mb=max_mb,
            attachments=bool(cfg.get("attachments", True)),
        )

    def config(self) -> dict:
        return {
            "after": self.after,
            "attachments": self.attachments,
            "exclude_senders": list(self.exclude_senders),
            "labels": list(self.labels),
            "max_mb": self.max_mb,
            "mode": self.mode,
            "senders": list(self.senders),
            "skip_bulk": self.skip_bulk,
        }

    def after_ms(self) -> float:
        return datetime.fromisoformat(self.after).replace(tzinfo=UTC).timestamp() * 1000

    def matches(self, headers: Mapping[str, str], size: int, ms: int | None) -> bool:
        if size > self.max_mb * 1024 * 1024:
            return False
        if ms is not None and ms < self.after_ms():
            return False
        sender = email.utils.parseaddr(headers.get("from", ""))[1].lower()
        if any(sender.startswith(p) or sender == p for p in NO_REPLY):
            return False
        if self.senders and not any(_sender_match(sender, s) for s in self.senders):
            return False
        if any(_sender_match(sender, s) for s in self.exclude_senders):
            return False
        return not (self.skip_bulk and is_bulk(headers))


class OutlookConnector(Connector):
    kind = "outlook"
    label = "Outlook"
    auth: ClassVar[str] = "oauth"
    provider: ClassVar[str] = "microsoft"
    refetchable: ClassVar[bool] = True
    rate: ClassVar[float] = RATE_PER_S

    def __init__(
        self,
        account: str,
        filter: dict | None = None,
        *,
        max_items: int = MAX_ITEMS,
        ctx: SourceContext | None = None,
    ) -> None:
        if not isinstance(max_items, int) or not 1 <= max_items <= 1_000_000:
            raise ConnectorError("max_items must be 1 to 1 000 000")
        self.account = account
        self.filter = OutlookFilter.from_config(filter or {})
        self.max_items = max_items
        self._ctx = ctx
        self._api: MicrosoftApi | None = None
        self._thread_tp_digests: dict[str, set[str]] = {}
        self._fetched_convs: set[str] = set()
        self._ingested_keys: set[str] = set()

    @classmethod
    def from_config(cls, cfg: dict, ctx: SourceContext) -> OutlookConnector:
        return cls(
            cfg["account"],
            cfg.get("filter"),
            max_items=cfg.get("max_items", MAX_ITEMS),
            ctx=ctx,
        )

    def config(self) -> dict:
        return {
            "account": self.account,
            "filter": self.filter.config(),
            "kind": self.kind,
            "max_items": self.max_items,
        }

    def describe(self) -> str:
        return "Outlook"

    def scan(self, known: Mapping[str, KnownItem]) -> Iterator[EvidenceItem]:
        raise ConnectorError("use sync")

    @property
    def api(self) -> MicrosoftApi:
        if self._api is None:
            self._api = MicrosoftApi.open(
                self._ctx, self.account, RateLimiter(self.rate, self.rate)
            )
        return self._api

    # ---------------------------------------------------------------- sync

    def _well_known_folder_id(self, name: str) -> str | None:
        try:
            body = self.api.json(f"{GRAPH}/me/mailFolders/{name}", {"$select": "id,displayName"})
        except SourceFault as exc:
            if exc.code == "not_found":
                return None
            raise
        fid = body.get("id")
        return str(fid) if isinstance(fid, str) and fid else None

    def _start_state(self, *, reconcile: bool = False) -> dict:
        sent_id = self._well_known_folder_id("SentItems")
        inbox_id = self._well_known_folder_id("Inbox")
        deleted_id = self._well_known_folder_id("DeletedItems")
        junk_id = self._well_known_folder_id("JunkEmail")
        drafts_id = self._well_known_folder_id("Drafts")
        folder_ids = self._target_folder_ids(sent_id, inbox_id)
        excluded = sorted(x for x in (deleted_id, junk_id, drafts_id) if x)
        state: dict = {
            "backfill": {"done": False, "n": 0, **({"reconcile": True} if reconcile else {})},
            "deltas": {},
            "excluded_folders": excluded,
            "folder_ids": folder_ids,
            "inbox_id": inbox_id,
            "sent_id": sent_id,
            "v": 1,
        }
        if reconcile:
            state["seen"] = []
            state["sent_convs"] = []
        return state

    def _target_folder_ids(self, sent_id: str | None, inbox_id: str | None) -> list[str]:
        if self.filter.mode == "mine":
            return [x for x in (sent_id, inbox_id) if x]
        folders = _list_mail_folders(self.api)
        if self.filter.mode == "labels":
            wanted = {n.lower() for n in self.filter.labels}
            return [
                str(f["id"])
                for f in folders
                if str(f.get("displayName", "")).strip().lower() in wanted
            ]
        return [str(f["id"]) for f in folders]

    def sync(self, ctx: SyncContext) -> Iterator:
        self._thread_tp_digests.clear()
        self._fetched_convs.clear()
        self._ingested_keys.clear()
        state = dict(ctx.state) if ctx.state.get("v") == 1 else {}
        if ctx.state.get("reset"):
            state = self._start_state(reconcile=True)
            yield Note(phase="reconcile")
            yield Cursor(copy_cursor_state(state, ("backfill", "deltas")))
        elif not state:
            state = self._start_state(reconcile=False)
            yield Note(phase="first_sync")
            yield Cursor(copy_cursor_state(state, ("backfill", "deltas")))
        try:
            yield from self._sync_folders(ctx, state)
        except SourceFault as exc:
            if exc.code != "cursor_expired":
                raise
            state.clear()
            state.update(self._start_state(reconcile=True))
            yield Note(phase="reconcile")
            yield Cursor(copy_cursor_state(state, ("backfill", "deltas")))
            yield from self._sync_folders(ctx, state)

    def _sync_folders(self, ctx: SyncContext, state: dict) -> Iterator:
        bf = state["backfill"]
        reconcile = bool(bf.get("reconcile"))
        phase = "reconcile" if reconcile else ("live" if bf.get("done") else "first_sync")
        excluded = set(state.get("excluded_folders") or ())
        sent_id = state.get("sent_id")
        deltas: dict[str, str] = state.setdefault("deltas", {})
        for fid in list(state.get("folder_ids") or ()):
            if fid in excluded:
                continue
            url = deltas.get(fid) or (
                f"{GRAPH}/me/mailFolders/{urllib.parse.quote(fid, safe='')}/messages/delta"
                f"?$select={urllib.parse.quote(_MSG_SELECT, safe=',')}"
            )
            yield from self._delta_folder(ctx, state, fid, url, sent_id, excluded, phase, reconcile)
            if ctx.stop() or time.monotonic() > ctx.deadline:
                return
        if not bf.get("done"):
            bf["done"] = True
            if reconcile:
                yield from _end_reconcile(ctx, state, self.filter)
            yield Note(phase="live", done=bf.get("n", 0))
            yield Cursor(copy_cursor_state(state, ("backfill", "deltas")))

    def _delta_folder(
        self,
        ctx: SyncContext,
        state: dict,
        fid: str,
        url: str,
        sent_id: str | None,
        excluded: set[str],
        phase: str,
        reconcile: bool,
    ) -> Iterator:
        bf = state["backfill"]
        deltas = state["deltas"]
        is_sent_folder = bool(sent_id and fid == sent_id)
        is_live = bool(bf.get("done"))
        while url:
            try:
                body = self.api.json(url)
            except SourceFault as exc:
                if exc.status in (404, 410):
                    raise SourceFault("cursor_expired", "the delta link expired") from None
                raise
            n, size = 0, 0
            hit_cap = False
            removed_mids: set[str] = set()
            for entry in body.get("value") or []:
                if not is_live and bf.get("n", 0) >= self.max_items:
                    hit_cap = True
                    break
                for change in self._handle_entry(
                    ctx, state, entry, sent_id, excluded, is_sent_folder, reconcile, removed_mids
                ):
                    yield change
                    if isinstance(change, Upsert):
                        n += 1
                        size += len(change.item.data or b"")
                if n >= BATCH_MAX or size >= BATCH_BYTES:
                    yield Note(phase=phase, done=bf.get("n", 0))
                    yield Cursor(copy_cursor_state(state, ("backfill", "deltas")))
                    n, size = 0, 0
            if removed_mids:
                yield from _delete_by_mid_hashes(ctx, removed_mids)
            if hit_cap:
                yield Note(phase=phase, done=bf.get("n", 0))
                yield Cursor(copy_cursor_state(state, ("backfill", "deltas")))
                return
            next_link = body.get("@odata.nextLink")
            delta_link = body.get("@odata.deltaLink")
            if isinstance(next_link, str) and next_link:
                url = check_graph_link(next_link)
                deltas[fid] = url
            elif isinstance(delta_link, str) and delta_link:
                deltas[fid] = check_graph_link(delta_link)
                url = ""
            else:
                url = ""
            yield Note(phase=phase, done=bf.get("n", 0))
            yield Cursor(copy_cursor_state(state, ("backfill", "deltas")))
            if ctx.stop() or time.monotonic() > ctx.deadline:
                return

    def _handle_entry(
        self,
        ctx: SyncContext,
        state: dict,
        entry: dict,
        sent_id: str | None,
        excluded: set[str],
        is_sent_folder: bool,
        reconcile: bool,
        removed_mids: set[str],
    ) -> Iterator:
        mid = str(entry.get("id") or "")
        if not mid:
            return
        if "@removed" in entry:
            removed_mids.add(_hash_id(mid))
            return
        conv_raw = entry.get("conversationId")
        parent_fid = str(entry.get("parentFolderId") or "")
        if entry.get("isDraft") or parent_fid in excluded:
            if isinstance(conv_raw, str) and conv_raw:
                yield from _delete_message(f"{_hash_id(conv_raw)}/{_hash_id(mid)}")
            else:
                removed_mids.add(_hash_id(mid))
            return
        conv_id = str(conv_raw or mid)
        conv_hash = _hash_id(conv_id)
        if self.filter.mode == "mine" and not is_sent_folder:
            if reconcile:
                if conv_hash not in set(state.get("sent_convs") or ()):
                    return
            elif conv_hash not in self._fetched_convs and (
                next(iter(ctx.known_keys(f"{conv_hash}/")), None) is None
            ):
                return
        if self.filter.mode == "mine" and is_sent_folder and reconcile:
            sent_convs = state.setdefault("sent_convs", [])
            if conv_hash not in sent_convs:
                sent_convs.append(conv_hash)
        yield from self._ingest_message(ctx, state, entry, sent_id, reconcile)
        if self.filter.mode == "mine" and is_sent_folder and conv_hash not in self._fetched_convs:
            yield from self._fetch_conversation(
                ctx, state, conv_id, conv_hash, mid, sent_id, excluded, reconcile
            )

    def _fetch_conversation(
        self,
        ctx: SyncContext,
        state: dict,
        conv_id: str,
        conv_hash: str,
        skip_mid: str,
        sent_id: str | None,
        excluded: set[str],
        reconcile: bool,
    ) -> Iterator:
        self._fetched_convs.add(conv_hash)
        flt = f"conversationId eq '{_odata_quote(conv_id)}'"
        url: str | None = f"{GRAPH}/me/messages?" + urllib.parse.urlencode(
            {"$filter": flt, "$select": _MSG_SELECT, "$top": "50"}
        )
        pages = 0
        while url and pages < 20:
            body = self.api.json(url)
            pages += 1
            for peer in body.get("value") or []:
                pid = str(peer.get("id") or "")
                if (
                    not pid
                    or pid == skip_mid
                    or peer.get("isDraft")
                    or str(peer.get("parentFolderId") or "") in excluded
                ):
                    continue
                yield from self._ingest_message(ctx, state, peer, sent_id, reconcile)
            nxt = body.get("@odata.nextLink")
            url = check_graph_link(nxt) if isinstance(nxt, str) and nxt else None

    def _ingest_message(
        self,
        ctx: SyncContext,
        state: dict,
        entry: dict,
        sent_id: str | None,
        reconcile: bool,
    ) -> Iterator:
        mid = str(entry.get("id") or "")
        conv_id = str(entry.get("conversationId") or mid)
        conv_hash = _hash_id(conv_id)
        msg_hash = _hash_id(mid)
        key = f"{conv_hash}/{msg_hash}"
        if key in self._ingested_keys:
            return
        self._ingested_keys.add(key)
        ms = _iso_to_ms(entry.get("sentDateTime") or entry.get("receivedDateTime"))
        after_ms = self.filter.after_ms()
        if ms is not None and after_ms is not None and ms < after_ms:
            return
        known = ctx.known(key)
        if known is not None:
            if reconcile and known.size <= self.filter.max_mb * 1024 * 1024:
                state["seen"].append(key)
            return
        try:
            raw = self.api.get(
                f"{GRAPH}/me/messages/{urllib.parse.quote(mid, safe='')}/$value"
            ).body
        except SourceFault as exc:
            if exc.code == "not_found":
                return
            raise
        parsed = email.message_from_bytes(raw, policy=email.policy.default)
        headers = extract.safe_header_dict(parsed)
        if not self.filter.matches(headers, len(raw), ms):
            return
        # Strict fail-closed own rule: ONLY messages inside SentItems are own.
        own = bool(sent_id and str(entry.get("parentFolderId") or "") == sent_id)
        yield from self._items(ctx, key, conv_hash, mid, raw, parsed, headers, ms, own)
        state["backfill"]["n"] = state["backfill"].get("n", 0) + 1
        if reconcile:
            state["seen"].append(key)

    def _record_tp_digest(self, conv_hash: str, digest_hex: str) -> None:
        if (
            len(self._thread_tp_digests) >= _MAX_TP_THREAD_CACHE
            and conv_hash not in self._thread_tp_digests
        ):
            self._thread_tp_digests.clear()
        self._thread_tp_digests.setdefault(conv_hash, set()).add(digest_hex)

    def _items(
        self, ctx, key, conv_hash, mid, raw, parsed, headers, ms, own: bool
    ) -> Iterator[Upsert]:
        extra: dict = {
            "fetch": {"id": mid},
            "relations": [["same_thread", f"thread:outlook:{conv_hash}"]],
            "thread": conv_hash,
        }
        if own:
            subject = headers.get("subject", "").strip()
            name = (subject[:200] or "(no subject)") + ".eml"
            extra["own"] = True
        else:
            name = third_party.mail_name(ms)
            extra[third_party.MARK] = True
        item = EvidenceItem(
            key=key,
            kind="email",
            name=name,
            media_type="message/rfc822",
            digest=hash_bytes(raw),
            ref=f"outlook:{mid}",
            mtime_ns=ms * 1_000_000 if ms is not None else None,
            time=_rfc3339(ms),
            data=raw,
            extra=extra,
        )
        yield Upsert(item)
        if not self.filter.attachments:
            return
        forwarded = own and extract.is_forwarded_email(parsed)
        for n, (att_name, data, from_nested) in enumerate(
            extract.mime_attachments(raw, msg=parsed), start=1
        ):
            mt = sniff_bytes(data, att_name)
            if mt not in ATTACHMENT_TYPES or len(data) > ATTACHMENT_MAX:
                continue
            digest = hash_bytes(data)
            digest_hex = digest.digest.hex()
            a_extra: dict = {
                "fetch": {"attachment": n, "id": mid},
                "relations": [
                    ["attached_to", f"key:{key}"],
                    ["same_thread", f"thread:outlook:{conv_hash}"],
                ],
                "thread": conv_hash,
            }
            if not own:
                self._record_tp_digest(conv_hash, digest_hex)
                att_tp = True
            else:
                att_tp = (
                    from_nested
                    or forwarded
                    or digest_hex in self._thread_tp_digests.get(conv_hash, ())
                    or ctx.has_third_party_digest(f"{conv_hash}/", digest_hex)
                )
            if att_tp:
                a_extra[third_party.MARK] = True
                att_name = third_party.attachment_name(n, att_name, ms)
            yield Upsert(
                EvidenceItem(
                    key=f"{key}/a{n}",
                    kind="email_attachment",
                    name=att_name,
                    media_type=mt,
                    digest=digest,
                    ref=f"outlook:{mid}/a{n}",
                    mtime_ns=item.mtime_ns,
                    time=item.time,
                    data=data,
                    extra=a_extra,
                )
            )

    def after_sync(self, index, sid: str) -> None:
        quarantine_thread_duplicates(index, sid)

    def fetch(self, key: str, extra: dict) -> bytes:
        fetch = extra.get("fetch") or {}
        mid = fetch["id"]
        raw = self.api.get(f"{GRAPH}/me/messages/{urllib.parse.quote(mid, safe='')}/$value").body
        n = fetch.get("attachment")
        if not n:
            return raw
        found = extract.mime_attachments(raw)
        if not 1 <= n <= len(found):
            raise SourceFault("not_found", "the attachment is not there")
        return found[n - 1][1]

    # ------------------------------------------------------- setup screen

    @classmethod
    def choices(cls, ctx: SourceContext, account, parent: str | None = None) -> dict:
        api = MicrosoftApi.open(ctx, account.id, RateLimiter(cls.rate, cls.rate))
        excluded_ids: set[str] = set()
        for wk in ("DeletedItems", "JunkEmail", "Drafts"):
            try:
                info = api.json(f"{GRAPH}/me/mailFolders/{wk}", {"$select": "id"})
                if isinstance(info.get("id"), str) and info["id"]:
                    excluded_ids.add(info["id"])
            except SourceFault as exc:
                if exc.code != "not_found":
                    raise
        out = []
        total = 0
        for f in _list_mail_folders(api):
            fid = str(f["id"])
            if fid in excluded_ids:
                continue
            count = f.get("totalItemCount")
            if isinstance(count, int):
                total += count
            out.append(
                {
                    "count": count,
                    "id": fid,
                    "name": str(f.get("displayName") or ""),
                }
            )
        return {
            "email": api.email,
            "labels": sorted(out, key=lambda x: x["name"].lower()),
            "total": total,
        }

    @classmethod
    def preview(cls, ctx: SourceContext, cfg: dict) -> dict:
        return {"estimate": None, "of": None}


def _list_mail_folders(api: MicrosoftApi) -> list[dict]:
    url: str | None = f"{GRAPH}/me/mailFolders?$top=100"
    folders: list[dict] = []
    pages = 0
    while url and pages < 20:
        body = api.json(url)
        pages += 1
        for f in body.get("value") or []:
            if isinstance(f, dict) and f.get("id"):
                folders.append(f)
        nxt = body.get("@odata.nextLink")
        url = check_graph_link(nxt) if isinstance(nxt, str) and nxt else None
    return folders


def _delete_by_mid_hashes(ctx: SyncContext, mid_hashes: set[str]) -> Iterator[Delete]:
    suffixes = {f"/{h}" for h in mid_hashes}
    for k in list(ctx.known_keys("")):
        if k.count("/") == 1 and any(k.endswith(sfx) for sfx in suffixes):
            yield from _delete_message(k)


def _end_reconcile(ctx: SyncContext, state: dict, flt: OutlookFilter) -> Iterator[Delete]:
    seen = set(state.pop("seen", []))
    state.pop("sent_convs", None)
    for key in list(ctx.known_keys("")):
        parts = key.split("/")
        if len(parts) == 2 and key not in seen:
            yield from _delete_message(key)
        elif len(parts) == 3 and not flt.attachments:
            yield Delete(key)
    state["backfill"].pop("reconcile", None)
