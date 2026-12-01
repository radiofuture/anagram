"""Microsoft OneDrive source (`onedrive`, contract v2). Read-only.

Security & privacy parity with `gdrive.py`:
- Incremental delta sync via `/v1.0/me/drive/root/delta` with `@odata.deltaLink`
  validated to `graph.microsoft.com`.
- Fail-closed ownership across OneDrive for Business AND OneDrive Personal
  (where `createdBy.user` may carry `id` without `email`), checking `remoteItem`,
  `parentReference.driveId`, `shared.owner.user`, and `createdBy.user`.
- Preserves URL-unquoted folder path segments in `extra["folder_path"]` on
  non-`third_party` items only so path-based privacy/reading rules apply.
- Downloads file bytes via `MicrosoftApi.download_presigned()` (zero
  Authorization header, strict Microsoft storage host allowlist, never persists
  `@microsoft.graph.downloadUrl`).
"""

from __future__ import annotations

import re
import time
import urllib.parse
from collections.abc import Iterator, Mapping
from datetime import datetime
from pathlib import Path
from typing import ClassVar

from anagram.core.crypto.chunked import hash_bytes
from anagram.local.index.media import OCTET, sniff_bytes
from anagram.local.sources.base import (
    Connector,
    ConnectorError,
    EvidenceItem,
    KnownItem,
    SourceContext,
)
from anagram.local.sources.gdrive import DOCUMENT_TYPES, MAX_DEPTH, MY_DRIVE, TYPES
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

BATCH_BYTES = 64 * 1024 * 1024
RATE_PER_S = 10.0
_ITEM_ID = re.compile(r"^[A-Za-z0-9!._-]{1,200}$")
_FOLDER_NAME_MAX = 120


def _rfc3339_ns(value: str | None) -> int | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return int(dt.timestamp() * 1_000_000_000)


def check_include(include: object) -> dict:
    if not isinstance(include, Mapping):
        raise ConnectorError("include must be an object")
    out: dict = {
        "folders": [],
        "my_drive": bool(include.get("my_drive", False)),
        "shared_drives": [],
    }
    folders = include.get("folders") or []
    if not isinstance(folders, list) or not all(
        isinstance(v, str) and _ITEM_ID.match(v) for v in folders
    ):
        raise ConnectorError("include.folders must be a list of IDs")
    out["folders"] = sorted(set(folders))
    if not (out["folders"] or out["my_drive"]):
        raise ConnectorError("select one folder or drive")
    return out


def _unquoted_folder_path(parent_ref: Mapping | None) -> str:
    """Strip `/drive/root:` prefix from `parentReference.path`, URL-unquote,
    and sanitize each segment."""
    if not isinstance(parent_ref, Mapping):
        return ""
    raw = parent_ref.get("path")
    if not isinstance(raw, str) or not raw:
        return ""
    idx = raw.find("/root:")
    tail = raw[idx + len("/root:") :] if idx != -1 else raw
    segs = []
    for part in tail.split("/"):
        if not part:
            continue
        cleaned = urllib.parse.unquote(part).replace("/", "_").replace("\\", "_").strip()
        if cleaned and cleaned not in (".", ".."):
            segs.append(cleaned[:_FOLDER_NAME_MAX])
    return "/".join(segs)


def _user_identity(obj: object) -> tuple[str, str]:
    """Return `(lowercase_email, user_id)` from a Graph `identitySet`."""
    if not isinstance(obj, Mapping):
        return "", ""
    user = obj.get("user")
    if not isinstance(user, Mapping):
        return "", ""
    email = str(user.get("email") or "").strip().lower()
    uid = str(user.get("id") or "").strip()
    return email, uid


def _is_other_owner(f: Mapping, state: Mapping) -> bool:
    """Fail-closed ownership check across OneDrive Business & Personal."""
    me_email = str(state.get("owner_email") or "").strip().lower()
    me_id = str(state.get("owner_id") or "").strip()
    drive_id = str(state.get("drive_id") or "").strip()
    if not me_email and not me_id:
        return True  # fail closed when authenticated owner is unknown

    def _matches_me(email: str, uid: str) -> bool:
        if email and me_email and email == me_email:
            return True
        return bool(uid and me_id and uid == me_id)

    parent_drive = str((f.get("parentReference") or {}).get("driveId") or "").strip()
    if f.get("remoteItem") is not None or (drive_id and parent_drive and parent_drive != drive_id):
        return True  # fail closed on mounted remote/other-drive items
    shared = f.get("shared")
    if isinstance(shared, Mapping) and shared.get("owner") is not None:
        s_email, s_id = _user_identity(shared.get("owner"))
        if not _matches_me(s_email, s_id):
            return True
    c_email, c_id = _user_identity(f.get("createdBy"))
    if not _matches_me(c_email, c_id):
        return True  # fail closed when creator is missing or does not match authenticated owner
    return False


class OneDriveConnector(Connector):
    kind = "onedrive"
    label = "OneDrive"
    auth: ClassVar[str] = "oauth"
    provider: ClassVar[str] = "microsoft"
    refetchable: ClassVar[bool] = True
    rate: ClassVar[float] = RATE_PER_S

    def __init__(
        self,
        account: str,
        include: dict,
        *,
        types: str = "documents",
        max_mb: int = 50,
        ctx: SourceContext | None = None,
    ) -> None:
        if types not in TYPES:
            raise ConnectorError(f"unknown types value: {types}")
        if not isinstance(max_mb, int) or not 1 <= max_mb <= 50:
            raise ConnectorError("max_mb must be 1 to 50")
        self.account = account
        self.include = check_include(include)
        self.types = types
        self.max_mb = max_mb
        self._ctx = ctx
        self._api: MicrosoftApi | None = None

    @classmethod
    def from_config(cls, cfg: dict, ctx: SourceContext) -> OneDriveConnector:
        return cls(
            cfg["account"],
            cfg.get("include") or {},
            types=cfg.get("types", "documents"),
            max_mb=cfg.get("max_mb", 50),
            ctx=ctx,
        )

    def config(self) -> dict:
        return {
            "account": self.account,
            "include": self.include,
            "kind": self.kind,
            "max_mb": self.max_mb,
            "types": self.types,
        }

    def describe(self) -> str:
        return "OneDrive"

    def scan(self, known: Mapping[str, KnownItem]) -> Iterator[EvidenceItem]:
        raise ConnectorError("use sync")

    @property
    def api(self) -> MicrosoftApi:
        if self._api is None:
            self._api = MicrosoftApi.open(
                self._ctx, self.account, RateLimiter(self.rate, self.rate)
            )
        return self._api

    # ----------------------------------------------------------- selection

    def _selected(self, f: Mapping, folders: Mapping[str, str | None]) -> str | None:
        chosen = set(self.include["folders"])
        parent_id = str((f.get("parentReference") or {}).get("id") or "")
        node: str | None = parent_id or None
        top = None
        visited: set[str] = set()
        while node is not None and len(visited) < MAX_DEPTH and node not in visited:
            visited.add(node)
            if node in chosen:
                top = node
            node = folders.get(node)
        if top is not None:
            return top
        return MY_DRIVE if self.include["my_drive"] else None

    def _wanted_type(self, mime: str) -> bool:
        if self.types == "all":
            return True
        return mime in DOCUMENT_TYPES

    # ---------------------------------------------------------------- sync

    def _start_state(self, *, reconcile: bool = False) -> dict:
        drive = self.api.json(f"{GRAPH}/me/drive")
        o_email, o_id = _user_identity(drive.get("owner"))
        state: dict = {
            "backfill": {"done": False, "n": 0, **({"reconcile": True} if reconcile else {})},
            "delta_link": None,
            "drive_id": str(drive.get("id") or ""),
            "folders": {},
            "owner_email": o_email or (self.api.email or "").lower(),
            "owner_id": o_id,
            "v": 1,
        }
        if reconcile:
            state["seen"] = []
        return state

    def sync(self, ctx: SyncContext) -> Iterator:
        state = dict(ctx.state) if ctx.state.get("v") == 1 else {}
        if ctx.state.get("reset"):
            state = self._start_state(reconcile=True)
            yield Note(phase="reconcile")
            yield Cursor(copy_cursor_state(state, ("backfill", "folders")))
        elif not state:
            state = self._start_state(reconcile=False)
            yield Note(phase="first_sync")
            yield Cursor(copy_cursor_state(state, ("backfill", "folders")))
        try:
            yield from self._delta(ctx, state)
        except SourceFault as exc:
            if exc.code != "cursor_expired":
                raise
            state.clear()
            state.update(self._start_state(reconcile=True))
            yield Note(phase="reconcile")
            yield Cursor(copy_cursor_state(state, ("backfill", "folders")))
            yield from self._delta(ctx, state)

    def _record_folders(self, entries: list, folders: dict) -> None:
        for f in entries:
            if isinstance(f, dict) and f.get("folder") is not None and f.get("id"):
                if f.get("deleted") is not None:
                    folders.pop(str(f["id"]), None)
                elif len(folders) < 50_000 or str(f["id"]) in folders:
                    pid = (f.get("parentReference") or {}).get("id")
                    folders[str(f["id"])] = str(pid) if pid else None

    def _next_delta_url(self, body: Mapping, state: dict) -> str:
        next_link = body.get("@odata.nextLink")
        if isinstance(next_link, str) and next_link:
            url = check_graph_link(next_link)
            state["delta_link"] = url
            return url
        delta_link = body.get("@odata.deltaLink")
        if isinstance(delta_link, str) and delta_link:
            state["delta_link"] = check_graph_link(delta_link)
        return ""

    def _delta_page(
        self, ctx: SyncContext, state: dict, entries: list, *, phase: str, reconcile: bool
    ) -> Iterator:
        bf = state["backfill"]
        folders = state.setdefault("folders", {})
        self._record_folders(entries, folders)
        n, size = 0, 0
        for f in entries:
            if not isinstance(f, dict) or not f.get("id") or f.get("folder") is not None:
                continue
            if f.get("deleted") is not None:
                yield Delete(str(f["id"]))
                continue
            project = self._selected(f, folders)
            if project is None:
                yield Delete(str(f["id"]))
                continue
            change, skip, keep = self._upsert(ctx, f, project, state)
            if reconcile and keep:
                state["seen"].append(str(f["id"]))
            bf["skipped"] = bf.get("skipped", 0) + skip
            bf["n"] = bf.get("n", 0) + 1
            if change is not None:
                yield change
                n += 1
                size += len(change.item.data or b"")
            if n >= BATCH_MAX or size >= BATCH_BYTES:
                yield Note(phase=phase, done=bf["n"], skipped=bf["skipped"])
                yield Cursor(copy_cursor_state(state, ("backfill", "folders")))
                n, size = 0, 0

    def _delta(self, ctx: SyncContext, state: dict) -> Iterator:
        bf = state["backfill"]
        reconcile = bool(bf.get("reconcile"))
        phase = "reconcile" if reconcile else ("live" if bf.get("done") else "first_sync")
        url = state.get("delta_link") or f"{GRAPH}/me/drive/root/delta"
        while url:
            try:
                body = self.api.json(url)
            except SourceFault as exc:
                if exc.status in (404, 410):
                    raise SourceFault("cursor_expired", "the delta link expired") from None
                raise
            yield from self._delta_page(
                ctx, state, body.get("value") or [], phase=phase, reconcile=reconcile
            )
            url = self._next_delta_url(body, state)
            if not url:
                bf["done"] = True
                if reconcile:
                    seen = set(state.pop("seen", []))
                    for key in list(ctx.known_keys("")):
                        if key not in seen:
                            yield Delete(key)
                    bf.pop("reconcile", None)
            yield Note(
                phase="live" if not url else phase, done=bf["n"], skipped=bf.get("skipped", 0)
            )
            yield Cursor(copy_cursor_state(state, ("backfill", "folders")))
            if ctx.stop() or time.monotonic() > ctx.deadline:
                return

    # ------------------------------------------------------------- content

    def _download_url(self, f: Mapping) -> str | None:
        url = f.get("@microsoft.graph.downloadUrl")
        if isinstance(url, str) and url:
            return url
        fid = str(f.get("id") or "")
        if not fid:
            return None
        meta = self.api.json(
            f"{GRAPH}/me/drive/items/{urllib.parse.quote(fid, safe='')}",
            {"$select": "id,@microsoft.graph.downloadUrl"},
        )
        fresh = meta.get("@microsoft.graph.downloadUrl")
        return fresh if isinstance(fresh, str) and fresh else None

    def _download_with_retry(self, f: Mapping, max_bytes: int) -> bytes | None:
        from_delta = isinstance(f.get("@microsoft.graph.downloadUrl"), str) and bool(
            f.get("@microsoft.graph.downloadUrl")
        )
        dl_url = self._download_url(f)
        if not dl_url:
            return None
        try:
            return self.api.download_presigned(dl_url, max_bytes=max_bytes)
        except SourceFault as exc:
            if exc.status == 401 and from_delta and f.get("id"):
                # Expired pre-signed storage link: fetch a fresh link once instead
                # of marking the OAuth account auth_expired.
                fresh = self._download_url({"id": f["id"]})
                if not fresh:
                    return None
                try:
                    return self.api.download_presigned(fresh, max_bytes=max_bytes)
                except SourceFault as retry_exc:
                    if retry_exc.status in (401, 403) or retry_exc.code in (
                        "auth_expired",
                        "permission_lost",
                        "not_found",
                        "too_large",
                    ):
                        return None
                    raise
            if exc.status in (401, 403) or exc.code in (
                "auth_expired",
                "permission_lost",
                "not_found",
                "too_large",
            ):
                return None
            raise

    def _upsert(
        self, ctx: SyncContext, f: dict, project: str, state: Mapping
    ) -> tuple[Upsert | None, int, bool]:
        name = str(f.get("name") or f["id"])
        file_obj = f.get("file") if isinstance(f.get("file"), Mapping) else {}
        mime = str(file_obj.get("mimeType") or "") or sniff_bytes(b"", name)
        if not self._wanted_type(mime):
            return None, 0, False
        mtime = _rfc3339_ns(f.get("lastModifiedDateTime"))
        size = int(f["size"]) if isinstance(f.get("size"), int) else None
        max_bytes = self.max_mb * 1024 * 1024
        if size is not None and size > max_bytes:
            return None, 1, False
        known = ctx.known(str(f["id"]))
        if known is not None and known.mtime_ns == mtime and (size is None or known.size == size):
            return None, 0, True
        data = self._download_with_retry(f, max_bytes)
        if data is None:
            return None, 1, False
        media_type = sniff_bytes(data, name) if data else (mime or OCTET)
        extra: dict = {
            "fetch": {"id": str(f["id"])},
            "project": f"onedrive:{project}",
            "url": f.get("webUrl"),
        }
        other = _is_other_owner(f, state)
        if other:
            extra[third_party.MARK] = True
            name = third_party.shared_file_name(f.get("lastModifiedDateTime"), Path(name).suffix)
        else:
            fp = _unquoted_folder_path(f.get("parentReference"))
            if fp:
                extra["folder_path"] = fp
            lm_email, _ = _user_identity(f.get("lastModifiedBy"))
            me_email = str(state.get("owner_email") or "").lower()
            if lm_email and (not me_email or lm_email != me_email):
                extra["origin"] = "coauthored"
                extra["last_modifying_user"] = lm_email
            else:
                extra["origin"] = "self"
        item = EvidenceItem(
            key=str(f["id"]),
            kind="onedrive_file",
            name=name,
            media_type=media_type,
            digest=hash_bytes(data),
            ref=f"onedrive:{f['id']}",
            mtime_ns=mtime,
            time=f.get("lastModifiedDateTime"),
            data=data,
            extra=extra,
        )
        return Upsert(item), 0, True

    def fetch(self, key: str, extra: dict) -> bytes:
        fid = str((extra.get("fetch") or {}).get("id") or key)
        dl_url = self._download_url({"id": fid})
        if not dl_url:
            raise SourceFault("not_found", "the file has no download link")
        return self.api.download_presigned(dl_url, max_bytes=self.max_mb * 1024 * 1024)

    # ------------------------------------------------------- setup screen

    @classmethod
    def choices(cls, ctx: SourceContext, account, parent: str | None = None) -> dict:
        api = MicrosoftApi.open(ctx, account.id, RateLimiter(cls.rate, cls.rate))
        if parent is None:
            return {
                "items": [
                    {
                        "has_children": True,
                        "id": MY_DRIVE,
                        "name": "OneDrive",
                        "type": "my_drive",
                    }
                ]
            }
        url: str | None = (
            f"{GRAPH}/me/drive/root/children?$top=200"
            if parent == MY_DRIVE
            else f"{GRAPH}/me/drive/items/{urllib.parse.quote(parent, safe='')}/children?$top=200"
        )
        items: list[dict] = []
        pages = 0
        while url and pages < 20:
            body = api.json(url)
            pages += 1
            for f in body.get("value") or []:
                if isinstance(f, dict) and f.get("folder") is not None and f.get("id"):
                    items.append(
                        {
                            "has_children": True,
                            "id": str(f["id"]),
                            "name": str(f.get("name") or ""),
                            "type": "folder",
                        }
                    )
            nxt = body.get("@odata.nextLink")
            url = check_graph_link(nxt) if isinstance(nxt, str) and nxt else None
        return {"items": sorted(items, key=lambda x: x["name"].lower())}

    @classmethod
    def preview(cls, ctx: SourceContext, cfg: dict) -> dict:
        return {"estimate": None, "of": None}
