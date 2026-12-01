"""Deterministic zero-network Microsoft Entra ID + Graph API fake (`FakeMicrosoft`)
for OAuth PKCE, Outlook Mail, and OneDrive tests."""

from __future__ import annotations

import base64
import email.message
import email.utils
import itertools
import json
import urllib.parse
from dataclasses import dataclass, field
from datetime import UTC, datetime

from anagram.local.sources.http import HttpResponse
from anagram.local.sources.microsoft import GRAPH

MS_EPOCH = 1_767_225_600  # 2026-01-01 UTC
DOWNLOAD_HOST = "files.1drv.com"


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _jwt(claims: dict) -> str:
    return f"{_b64u(b'{"alg":"none"}')}.{_b64u(json.dumps(claims).encode())}."


def _json_resp(status: int, body: object, headers: dict[str, str] | None = None) -> HttpResponse:
    h = {"content-type": "application/json", **(headers or {})}
    return HttpResponse(status, h, json.dumps(body).encode())


@dataclass
class FakeMicrosoft:
    """Deterministic `HttpTransport` modeling Entra ID OAuth2 PKCE + Microsoft
    Graph Mail & OneDrive + token-free pre-signed `files.1drv.com` downloads."""

    client_id: str = "11111111-2222-3333-4444-555555555555"
    client_secret: str | None = None
    sub: str = "ms-user-0001"
    email: str = "mira@uni.edu"
    drive_id: str = "drv-ms-0001"
    root_id: str = "root-ms-0001"
    calls: list[tuple[str, str, dict[str, str]]] = field(default_factory=list)
    mail_folders: dict[str, dict] = field(default_factory=dict)
    messages: dict[str, dict] = field(default_factory=dict)
    drive_items: dict[str, dict] = field(default_factory=dict)
    _codes: dict[str, dict] = field(default_factory=dict)
    _tokens: dict[str, set[str]] = field(default_factory=dict)
    _refresh: dict[str, set[str]] = field(default_factory=dict)
    _fail: list[HttpResponse] = field(default_factory=list)
    _fail_dl: list[HttpResponse] = field(default_factory=list)
    _n: itertools.count = field(default_factory=lambda: itertools.count(1))
    _mail_epoch: int = 1
    _drive_epoch: int = 1
    _minute: int = 0

    def __post_init__(self) -> None:
        for wk, fid, name in (
            ("SentItems", "fld-sent", "Sent Items"),
            ("Inbox", "fld-inbox", "Inbox"),
            ("DeletedItems", "fld-deleted", "Deleted Items"),
            ("JunkEmail", "fld-junk", "Junk Email"),
            ("Drafts", "fld-drafts", "Drafts"),
        ):
            self.mail_folders[wk] = {"id": fid, "displayName": name, "wellKnown": wk}
        self.drive_items[self.root_id] = {
            "folder": {"childCount": 0},
            "id": self.root_id,
            "name": "root",
            "parentReference": {"driveId": self.drive_id},
        }

    def _tick(self) -> str:
        self._minute += 1
        return datetime.fromtimestamp(MS_EPOCH + 60 * self._minute, UTC).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )

    # ------------------------------------------------------------ OAuth scripting

    def grant(self, *scopes: str) -> str:
        tok = f"ms-tok-{next(self._n):06d}"
        self._tokens[tok] = set(scopes)
        return tok

    def authorize(self, url: str, *, deny: bool = False, drop_scopes: tuple[str, ...] = ()) -> str:
        parts = urllib.parse.urlsplit(url)
        q = dict(urllib.parse.parse_qsl(parts.query))
        if parts.hostname != "login.microsoftonline.com" or q.get("client_id") != self.client_id:
            raise ValueError("FakeMicrosoft: invalid authorize URL")
        if deny:
            return (
                q["redirect_uri"]
                + "?"
                + urllib.parse.urlencode({"error": "access_denied", "state": q["state"]})
            )
        code = f"ms-code-{next(self._n):06d}"
        req_scopes = set((q.get("scope") or "").split()) - set(drop_scopes)
        self._codes[code] = {
            "challenge": q.get("code_challenge"),
            "redirect_uri": q["redirect_uri"],
            "scopes": req_scopes,
        }
        return q["redirect_uri"] + "?" + urllib.parse.urlencode({"code": code, "state": q["state"]})

    # ------------------------------------------------------------- Mail scripting

    def add_mail_folder(self, name: str) -> str:
        fid = f"fld-{next(self._n):04d}"
        self.mail_folders[fid] = {"id": fid, "displayName": name}
        return fid

    def add_message(
        self,
        subject: str = "Hello",
        body: str = "Body.",
        *,
        folder: str = "Inbox",
        sender: str | None = None,
        to: str | None = None,
        conversation: str | None = None,
        is_draft: bool = False,
        raw: bytes | None = None,
        mid: str | None = None,
        attachments: tuple[tuple[str, str, bytes], ...] = (),
    ) -> tuple[str, str]:
        n = next(self._n)
        mid = mid or f"AAMk/{n:06d}/msg"  # intentionally includes '/' to test slash-safe keys
        conv = conversation or f"AAQk/{n:06d}/conv"
        fid = self.mail_folders[folder]["id"] if folder in self.mail_folders else folder
        sent = folder == "SentItems" or fid == self.mail_folders["SentItems"]["id"]
        frm = self.email if (sent and sender is None) else (sender or "peer@uni.edu")
        ts = self._tick()
        if raw is None:
            msg = email.message.EmailMessage()
            msg["From"] = frm
            msg["To"] = to or (self.email if not sent else "peer@uni.edu")
            msg["Subject"] = subject
            msg["Date"] = email.utils.format_datetime(
                datetime.fromisoformat(ts.replace("Z", "+00:00"))
            )
            msg.set_content(body)
            for fname, mt, data in attachments:
                main, sub = mt.split("/", 1)
                msg.add_attachment(data, maintype=main, subtype=sub, filename=fname)
            raw = msg.as_bytes()
        self.messages[mid] = {
            "conversationId": conv,
            "id": mid,
            "isDraft": is_draft,
            "parentFolderId": fid,
            "raw": raw,
            "receivedDateTime": ts,
            "sentDateTime": ts,
            "subject": subject,
        }
        return mid, conv

    def delete_message(self, mid: str) -> None:
        if mid in self.messages:
            self.messages[mid]["@removed"] = {"reason": "deleted"}

    def expire_mail_delta(self) -> None:
        self._mail_epoch += 1

    # --------------------------------------------------------- OneDrive scripting

    def add_folder(self, name: str, parent: str | None = None) -> str:
        fid = f"od-fld-{next(self._n):05d}"
        par = parent or self.root_id
        par_path = self._item_path(par)
        self.drive_items[fid] = {
            "folder": {"childCount": 0},
            "id": fid,
            "name": name,
            "parentReference": {"driveId": self.drive_id, "id": par, "path": par_path},
        }
        return fid

    def _item_path(self, item_id: str) -> str:
        if item_id == self.root_id:
            return "/drive/root:"
        item = self.drive_items.get(item_id)
        if item is None:
            return "/drive/root:"
        base = str((item.get("parentReference") or {}).get("path") or "/drive/root:")
        quoted = urllib.parse.quote(str(item.get("name") or ""))
        return f"{base}/{quoted}"

    def add_file(
        self,
        name: str,
        content: bytes,
        *,
        parent: str | None = None,
        mime: str = "text/markdown",
        creator_email: str | None = None,
        creator_id: str | None = None,
        last_modifier_email: str | None = None,
        shared_owner_email: str | None = None,
        remote: bool = False,
        omit_delta_download_url: bool = False,
    ) -> str:
        fid = f"od-file-{next(self._n):05d}"
        par = parent or self.root_id
        par_path = self._item_path(par)
        ts = self._tick()
        c_user: dict = {}
        if creator_email is not None:
            c_user["email"] = creator_email
        elif creator_id is None:
            c_user["email"] = self.email
        if creator_id is not None:
            c_user["id"] = creator_id
        elif creator_email is None:
            c_user["id"] = self.sub
        item: dict = {
            "_content": content,
            "_omit_delta_dl": omit_delta_download_url,
            "@microsoft.graph.downloadUrl": f"https://{DOWNLOAD_HOST}/dl/{fid}",
            "createdBy": {"user": c_user},
            "file": {"mimeType": mime},
            "id": fid,
            "lastModifiedDateTime": ts,
            "name": name,
            "parentReference": {
                "driveId": "other-drive" if remote else self.drive_id,
                "id": par,
                "path": par_path,
            },
            "size": len(content),
            "webUrl": f"https://onedrive.live.com/?id={fid}",
        }
        if last_modifier_email:
            item["lastModifiedBy"] = {"user": {"email": last_modifier_email}}
        if shared_owner_email:
            item["shared"] = {"owner": {"user": {"email": shared_owner_email}}}
        if remote:
            item["remoteItem"] = {"id": fid}
        self.drive_items[fid] = item
        return fid

    def delete_file(self, fid: str) -> None:
        if fid in self.drive_items:
            self.drive_items[fid]["deleted"] = {"state": "deleted"}

    def expire_drive_delta(self) -> None:
        self._drive_epoch += 1

    def fail_next(self, status: int, headers: dict[str, str] | None = None) -> None:
        self._fail.append(_json_resp(status, {"error": {"code": "err"}}, headers))

    def fail_next_download(self, status: int, headers: dict[str, str] | None = None) -> None:
        self._fail_dl.append(_json_resp(status, {"error": {"code": "err"}}, headers))

    # ---------------------------------------------------------------- transport

    def __call__(
        self, method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> HttpResponse:
        h = {k.lower(): v for k, v in headers.items()}
        self.calls.append((method, url, h))
        parts = urllib.parse.urlsplit(url)
        if parts.hostname == "login.microsoftonline.com":
            return self._oauth_token(body)
        if parts.hostname == DOWNLOAD_HOST:
            if "authorization" in h:
                raise AssertionError("Bearer token must NEVER be sent to pre-signed download host")
            if self._fail_dl:
                return self._fail_dl.pop(0)
            fid = parts.path.rsplit("/", 1)[-1]
            item = self.drive_items.get(fid)
            if item is None or "_content" not in item:
                return _json_resp(404, {"error": {"code": "itemNotFound"}})
            return HttpResponse(200, {"content-type": "application/octet-stream"}, item["_content"])
        if parts.hostname != "graph.microsoft.com":
            raise AssertionError(f"FakeMicrosoft: unexpected host {parts.hostname}")
        if self._fail:
            return self._fail.pop(0)
        tok = h.get("authorization", "").removeprefix("Bearer ")
        if tok not in self._tokens:
            return _json_resp(401, {"error": {"code": "InvalidAuthenticationToken"}})
        return self._graph(parts.path, dict(urllib.parse.parse_qsl(parts.query)))

    def _oauth_token(self, body: bytes | None) -> HttpResponse:
        form = dict(urllib.parse.parse_qsl((body or b"").decode()))
        if self.client_secret is None and "client_secret" in form:
            return _json_resp(400, {"error": "invalid_client", "error_description": "AADSTS700025"})
        grant = form.get("grant_type")
        if grant == "authorization_code":
            rec = self._codes.pop(form.get("code", ""), None)
            if rec is None:
                return _json_resp(400, {"error": "invalid_grant"})
            scopes = rec["scopes"]
        elif grant == "refresh_token":
            scopes = self._refresh.get(form.get("refresh_token", ""))
            if scopes is None:
                return _json_resp(400, {"error": "invalid_grant"})
        else:
            return _json_resp(400, {"error": "unsupported_grant_type"})
        tok = f"ms-tok-{next(self._n):06d}"
        ref = f"ms-ref-{next(self._n):06d}"
        self._tokens[tok] = set(scopes)
        self._refresh[ref] = set(scopes)
        # Return full Graph URI form for one scope to exercise normalization!
        returned_scopes = [
            f"https://graph.microsoft.com/{s}" if s in ("Mail.Read", "Files.Read") else s
            for s in sorted(scopes)
        ]
        return _json_resp(
            200,
            {
                "access_token": tok,
                "expires_in": 3600,
                "id_token": _jwt({"sub": self.sub, "preferred_username": self.email}),
                "refresh_token": ref,
                "scope": " ".join(returned_scopes),
                "token_type": "Bearer",
            },
        )

    def _graph(self, path: str, q: dict[str, str]) -> HttpResponse:
        if path.startswith("/v1.0/me/drive"):
            return self._graph_drive(path, q)
        if path.startswith("/v1.0/me/mailFolders") or path.startswith("/v1.0/me/messages"):
            return self._graph_mail(path, q)
        return _json_resp(404, {"error": {"code": "ResourceNotFound"}})

    def _graph_drive(self, path: str, q: dict[str, str]) -> HttpResponse:
        if path == "/v1.0/me/drive":
            return _json_resp(
                200,
                {
                    "id": self.drive_id,
                    "owner": {"user": {"email": self.email, "id": self.sub}},
                },
            )
        if path == "/v1.0/me/drive/root/delta":
            return self._drive_delta(q)
        if path == "/v1.0/me/drive/root/children":
            return self._drive_children(self.root_id)
        if path.startswith("/v1.0/me/drive/items/"):
            rest = path[len("/v1.0/me/drive/items/") :]
            if rest.endswith("/children"):
                return self._drive_children(urllib.parse.unquote(rest[: -len("/children")]))
            fid = urllib.parse.unquote(rest)
            item = self.drive_items.get(fid)
            if item is None:
                return _json_resp(404, {"error": {"code": "itemNotFound"}})
            return _json_resp(200, {k: v for k, v in item.items() if not k.startswith("_")})
        return _json_resp(404, {"error": {"code": "ResourceNotFound"}})

    def _graph_mail(self, path: str, q: dict[str, str]) -> HttpResponse:
        if path == "/v1.0/me/mailFolders":
            vals = [
                {
                    "displayName": f["displayName"],
                    "id": f["id"],
                    "totalItemCount": sum(
                        1 for m in self.messages.values() if m["parentFolderId"] == f["id"]
                    ),
                }
                for f in self.mail_folders.values()
            ]
            return _json_resp(200, {"value": vals})
        if path.startswith("/v1.0/me/mailFolders/"):
            return self._mail_folder(path[len("/v1.0/me/mailFolders/") :], q)
        if path == "/v1.0/me/messages":
            return self._mail_query(q)
        if path.startswith("/v1.0/me/messages/") and path.endswith("/$value"):
            mid = urllib.parse.unquote(path[len("/v1.0/me/messages/") : -len("/$value")])
            m = self.messages.get(mid)
            if m is None or "@removed" in m:
                return _json_resp(404, {"error": {"code": "ErrorItemNotFound"}})
            return HttpResponse(200, {"content-type": "message/rfc822"}, m["raw"])
        return _json_resp(404, {"error": {"code": "ResourceNotFound"}})

    def _mail_folder(self, rest: str, q: dict[str, str]) -> HttpResponse:
        if rest.endswith("/messages/delta"):
            token = q.get("token")
            if token and not token.startswith(f"m{self._mail_epoch}-"):
                return _json_resp(410, {"error": {"code": "SyncStateNotFound"}})
            raw_fid = urllib.parse.unquote(rest[: -len("/messages/delta")])
            fid = self.mail_folders[raw_fid]["id"] if raw_fid in self.mail_folders else raw_fid
            vals = [
                {k: v for k, v in m.items() if k != "raw"}
                for m in self.messages.values()
                if m["parentFolderId"] == fid
            ]
            return _json_resp(
                200,
                {
                    "@odata.deltaLink": f"{GRAPH}/me/mailFolders/{urllib.parse.quote(fid, safe='')}/messages/delta?token=m{self._mail_epoch}-done",
                    "value": vals,
                },
            )
        key = urllib.parse.unquote(rest)
        if key in self.mail_folders:
            return _json_resp(200, self.mail_folders[key])
        for f in self.mail_folders.values():
            if f["id"] == key:
                return _json_resp(200, f)
        return _json_resp(404, {"error": {"code": "ErrorFolderNotFound"}})

    def _mail_query(self, q: dict[str, str]) -> HttpResponse:
        flt = q.get("$filter") or ""
        vals = []
        for m in self.messages.values():
            if "@removed" in m:
                continue
            if flt.startswith("conversationId eq '") and flt.endswith("'"):
                want = flt[len("conversationId eq '") : -1].replace("''", "'")
                if m["conversationId"] != want:
                    continue
            vals.append({k: v for k, v in m.items() if k != "raw"})
        return _json_resp(200, {"value": vals})

    def _drive_delta(self, q: dict[str, str]) -> HttpResponse:
        token = q.get("token")
        if token and not token.startswith(f"d{self._drive_epoch}-"):
            return _json_resp(410, {"error": {"code": "resyncRequired"}})
        vals = []
        for item in self.drive_items.values():
            clean = {k: v for k, v in item.items() if not k.startswith("_")}
            if item.get("_omit_delta_dl"):
                clean.pop("@microsoft.graph.downloadUrl", None)
            vals.append(clean)
        return _json_resp(
            200,
            {
                "@odata.deltaLink": f"{GRAPH}/me/drive/root/delta?token=d{self._drive_epoch}-done",
                "value": vals,
            },
        )

    def _drive_children(self, parent_id: str) -> HttpResponse:
        vals = [
            {k: v for k, v in item.items() if not k.startswith("_")}
            for item in self.drive_items.values()
            if (item.get("parentReference") or {}).get("id") == parent_id
            and item.get("deleted") is None
        ]
        return _json_resp(200, {"value": vals})
