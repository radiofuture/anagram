"""Zotero connectors.

- `ZoteroFileConnector`: a CSL-JSON export file (Zotero: File > Export Library >
  CSL JSON). No network.
- `ZoteroWebConnector`: the Zotero Web API v3 with a user API key
  (`https://api.zotero.org/users/<id>/items?format=csljson`). The key stays in
  the client keystore. Tests use `FakeZotero`.

Each library item is one evidence item (a record): the CSL-JSON item. Its text
(title, venue, abstract, notes, tags) is a strong topic signal. Bibliography
text gives topics only, never needs or offers.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from anagram.local.index.extract import csl_item_text, html_to_split_text, is_csl_json
from anagram.local.sources.base import (
    Connector,
    ConnectorError,
    EvidenceItem,
    KnownItem,
    SourceContext,
    Suggestion,
    Transport,
    record_item,
    urllib_transport,
    with_query,
)
from anagram.local.understanding import third_party

ITEM_KIND = "zotero_item"
NOTE_KIND = "zotero_note"
ANNOTATION_KIND = "zotero_annotation"
MAX_NOTES = 20_000
API = "https://api.zotero.org"


def _item_key(item: dict) -> str:
    for k in ("id", "DOI", "URL", "title"):
        if item.get(k):
            return str(item[k])
    raise ConnectorError("CSL item has no id, DOI, URL, or title")


def _year(item: dict) -> str | None:
    try:
        return f"{int(item['issued']['date-parts'][0][0]):04d}-01-01T00:00:00Z"
    except (KeyError, IndexError, TypeError, ValueError):
        return None


def csl_items(items: list[dict], prefix: str) -> Iterator[EvidenceItem]:
    for item in items:
        key = _item_key(item)
        yield record_item(
            key=key,
            kind=ITEM_KIND,
            name=item.get("title"),
            ref=f"{prefix}:{key}",
            record=item,
            text=csl_item_text(item),
            title=item.get("title"),
            prose=False,
            time=_year(item),
            extra={"origin": "literature"},
        )


ZOTERO_EXPORT_NAMES = ("zotero-export.json", "*.csl.json")


class ZoteroFileConnector(Connector):
    kind = "zotero_file"
    label = "Zotero library"

    @classmethod
    def from_config(cls, cfg: dict, ctx: SourceContext) -> ZoteroFileConnector:
        return cls(cfg["path"])

    @classmethod
    def discover(cls, path: Path) -> list[Suggestion]:
        """Zotero CSL-JSON exports: `zotero-export.json` or `*.csl.json`."""
        p = Path(path).expanduser()
        if p.is_file():
            found = [p] if p.suffix.lower() == ".json" else []
        elif p.is_dir():
            found = sorted({f for pat in ZOTERO_EXPORT_NAMES for f in p.rglob(pat)})
        else:
            return []
        out = []
        for f in found:
            z = cls(f)
            out.append(Suggestion(cls.kind, z.describe(), z.config()))
        return out

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).resolve()

    def config(self) -> dict:
        return {"kind": self.kind, "path": str(self.path)}

    def describe(self) -> str:
        return f"zotero export {self.path}"

    def scan(self, known: Mapping[str, KnownItem]) -> Iterator[EvidenceItem]:
        items = json.loads(self.path.read_bytes())
        if not is_csl_json(items):
            raise ConnectorError("not a CSL-JSON list")
        yield from csl_items(items, "zotero")


KEY_URL = f"{API}/keys/current"
_KEY = re.compile(r"^[A-Za-z0-9]{8,64}$")
_USER_ID = re.compile(r"^[0-9]{1,20}$")


def _check_user_id(user_id: object) -> str:
    if not isinstance(user_id, str) or not _USER_ID.match(user_id):
        raise ConnectorError("invalid Zotero user ID")
    return user_id


def check_key(key: str, transport: Transport) -> dict:
    """`{"user_id", "username"}` of a pasted API key (`GET /keys/current`).
    A key that does not work raises `ConnectorError("bad_key")`."""
    if not isinstance(key, str) or not _KEY.match(key):
        raise ConnectorError("bad_key")
    status, body = transport(
        "GET", KEY_URL, {"Zotero-API-Key": key, "Zotero-API-Version": "3"}, None
    )
    if status in (401, 403, 404):
        raise ConnectorError("bad_key")
    if status != 200 or not isinstance(body, dict) or not body.get("userID"):
        raise ConnectorError(f"Zotero API status {status}")
    return {"user_id": str(body["userID"]), "username": str(body.get("username") or "")}


def _first_line(text: str, fallback: str) -> str:
    for ln in text.splitlines():
        s = " ".join(ln.split())
        if s:
            return s[:120]
    return fallback


def _parent_relation(parent_id: object, parent_keys: Mapping[str, str]) -> list[list[str]]:
    if not isinstance(parent_id, str) or not parent_id.strip():
        return []
    target = parent_keys.get(parent_id.strip())
    return [["annotates", f"key:{target}"]] if target else []


def _note_or_annotation_item(
    raw: dict, prefix: str, parent_keys: Mapping[str, str]
) -> EvidenceItem | None:
    data = raw.get("data") if isinstance(raw.get("data"), dict) else raw
    if not isinstance(data, dict):
        return None
    itype = str(data.get("itemType") or "").strip().lower()
    zkey = str(raw.get("key") or data.get("key") or "").strip()
    if not zkey or itype not in ("note", "annotation"):
        return None
    mtime = data.get("dateModified") or data.get("dateAdded")
    time_str = str(mtime) if isinstance(mtime, str) and mtime.strip() else None
    rels = _parent_relation(data.get("parentItem"), parent_keys)
    if itype == "note":
        html_body = str(data.get("note") or "")
        text, _ = html_to_split_text(html_body, split_quotes=False)
        if not text.strip():
            return None
        title = _first_line(text, "Zotero note")
        extra: dict = {"origin": "self"}
        if rels:
            extra["relations"] = rels
        return record_item(
            key=f"note:{zkey}",
            kind=NOTE_KIND,
            name=title,
            ref=f"{prefix}:note/{zkey}",
            record={"itemType": "note", "key": zkey, "parentItem": data.get("parentItem")},
            text=text,
            title=title,
            prose=True,
            time=time_str,
            extra=extra,
        )
    comment = str(data.get("annotationComment") or "").strip()
    quote = str(data.get("annotationText") or "").strip()
    if not comment and not quote:
        return None
    if comment:
        title = _first_line(comment, "Zotero annotation")
        extra = {"origin": "self"}
        if rels:
            extra["relations"] = rels
        return record_item(
            key=f"annotation:{zkey}",
            kind=ANNOTATION_KIND,
            name=title,
            ref=f"{prefix}:annotation/{zkey}",
            record={
                "annotationType": data.get("annotationType"),
                "itemType": "annotation",
                "key": zkey,
                "parentItem": data.get("parentItem"),
            },
            text=comment,
            quoted=quote,
            title=title,
            prose=True,
            time=time_str,
            extra=extra,
        )
    day = (time_str or "")[:10] or "no date"
    return record_item(
        key=f"annotation:{zkey}",
        kind=ANNOTATION_KIND,
        name=f"Highlight, {day}",
        ref=f"{prefix}:annotation/{zkey}",
        record={
            "annotationType": data.get("annotationType"),
            "itemType": "annotation",
            "key": zkey,
        },
        text="",
        quoted=quote,
        title=None,
        prose=True,
        time=time_str,
        extra={third_party.MARK: True},
    )


class ZoteroWebConnector(Connector):
    kind = "zotero_web"
    label = "Zotero library"

    @classmethod
    def from_config(cls, cfg: dict, ctx: SourceContext) -> ZoteroWebConnector:
        """The key of the account in `cfg["account"]`, else the
        old keystore entry `zotero-api-key`. The key is read at the first
        call, not here."""
        include_notes = bool(cfg.get("include_notes", True))
        account = cfg.get("account")
        if account:
            creds = ctx.credentials

            def key() -> str:
                tokens = creds.tokens(account) if creds is not None else None
                if tokens is None:
                    raise ConnectorError("the Zotero key is not there")
                return tokens.access_token

            return cls(
                cfg["user_id"],
                key,
                ctx.transport,
                account=account,
                include_notes=include_notes,
            )
        if ctx.secret is None:
            raise ConnectorError(f"{cls.kind} needs a token from the keystore")
        return cls(
            cfg["user_id"],
            ctx.secret("zotero-api-key"),
            ctx.transport,
            include_notes=include_notes,
        )

    def __init__(
        self,
        user_id: str,
        api_key: str | Callable[[], str],
        transport: Transport | None = None,
        limit: int = 100,
        *,
        account: str | None = None,
        include_notes: bool = True,
    ) -> None:
        self.user_id = _check_user_id(user_id)
        self._key = api_key
        self.transport = transport or urllib_transport()
        self.limit = min(100, max(1, int(limit)))
        self.account = account
        self.include_notes = bool(include_notes)

    def config(self) -> dict:
        cfg: dict = {"kind": self.kind, "user_id": self.user_id}
        if self.account:
            cfg["account"] = self.account
        if not self.include_notes:
            cfg["include_notes"] = False
        return cfg

    def describe(self) -> str:
        return f"zotero web library {self.user_id}"

    def _headers(self) -> dict[str, str]:
        key = self._key() if callable(self._key) else self._key
        return {"Zotero-API-Key": key, "Zotero-API-Version": "3"}

    def fetch(self) -> list[dict]:
        out: list[dict] = []
        start = 0
        headers = self._headers()
        uid = urllib.parse.quote(_check_user_id(self.user_id), safe="")
        while True:
            url = with_query(
                f"{API}/users/{uid}/items",
                {"format": "csljson", "limit": self.limit, "start": start},
            )
            status, body = self.transport("GET", url, headers, None)
            if status != 200 or not isinstance(body, dict):
                raise ConnectorError(f"Zotero API status {status}")
            batch = body.get("items", [])
            out.extend(batch)
            if len(batch) < self.limit:
                return out
            start += self.limit

    def fetch_notes(self) -> list[dict]:
        """Fetch standalone/child notes, PDF annotations, and attachment parent
        links (`format=json`, which returns a top-level JSON list in Zotero API v3)."""
        out: list[dict] = []
        start = 0
        headers = self._headers()
        uid = urllib.parse.quote(_check_user_id(self.user_id), safe="")
        while len(out) < MAX_NOTES and start < MAX_NOTES:
            url = with_query(
                f"{API}/users/{uid}/items",
                {
                    "format": "json",
                    "itemType": "note || annotation || attachment",
                    "limit": self.limit,
                    "start": start,
                },
            )
            status, body = self.transport("GET", url, headers, None)
            if status != 200 or not isinstance(body, list):
                raise ConnectorError(f"Zotero API status {status}")
            batch = [x for x in body if isinstance(x, dict)]
            out.extend(batch[: MAX_NOTES - len(out)])
            if not body or len(body) < self.limit:
                return out
            start += self.limit
        return out

    def scan(self, known: Mapping[str, KnownItem]) -> Iterator[EvidenceItem]:
        prefix = f"zotero-web:{self.user_id}"
        parent_keys: dict[str, str] = {}
        for item in csl_items(self.fetch(), prefix):
            parent_keys[item.key] = item.key
            if "/" in item.key:
                parent_keys[item.key.rsplit("/", 1)[-1]] = item.key
            yield item
        if not self.include_notes:
            return
        rows = self.fetch_notes()
        # In Zotero API v3, PDF/EPUB annotations set parentItem to the child
        # attachment key whose own parentItem is the bibliographic item key.
        for raw in rows:
            data = raw.get("data") if isinstance(raw.get("data"), dict) else raw
            if not isinstance(data, dict):
                continue
            if str(data.get("itemType") or "").strip().lower() != "attachment":
                continue
            akey = str(raw.get("key") or data.get("key") or "").strip()
            aparent = data.get("parentItem")
            if akey and isinstance(aparent, str) and aparent.strip() in parent_keys:
                parent_keys[akey] = parent_keys[aparent.strip()]
        for raw in rows:
            ev = _note_or_annotation_item(raw, prefix, parent_keys)
            if ev is not None:
                yield ev


@dataclass
class FakeZotero:
    """A deterministic Zotero Web API for tests. Call it as a `Transport`."""

    user_id: str = "1"
    api_key: str = "fake-zotero-key"
    items: list[dict] = field(default_factory=list)
    notes: list[dict] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)

    def add_note(
        self,
        key: str,
        note_html: str,
        *,
        parent: str | None = None,
        modified: str = "2026-11-15T10:00:00Z",
    ) -> None:
        self.notes.append(
            {
                "key": key,
                "data": {
                    "dateModified": modified,
                    "itemType": "note",
                    "key": key,
                    "note": note_html,
                    **({"parentItem": parent} if parent else {}),
                },
            }
        )

    def add_attachment(
        self,
        key: str,
        *,
        parent: str,
        title: str = "paper.pdf",
    ) -> None:
        self.notes.append(
            {
                "key": key,
                "data": {
                    "itemType": "attachment",
                    "key": key,
                    "parentItem": parent,
                    "title": title,
                },
            }
        )

    def add_annotation(
        self,
        key: str,
        *,
        comment: str = "",
        text: str = "",
        annotation_type: str = "highlight",
        parent: str | None = None,
        modified: str = "2026-11-15T10:00:00Z",
    ) -> None:
        self.notes.append(
            {
                "key": key,
                "data": {
                    "annotationComment": comment,
                    "annotationText": text,
                    "annotationType": annotation_type,
                    "dateModified": modified,
                    "itemType": "annotation",
                    "key": key,
                    **({"parentItem": parent} if parent else {}),
                },
            }
        )

    def __call__(self, method: str, url: str, headers: dict[str, str], body: bytes | None):
        import urllib.parse

        self.calls.append(url)
        if headers.get("Zotero-API-Key") != self.api_key:
            return 403, None
        parsed = urllib.parse.urlparse(url)
        if parsed.path == "/keys/current":
            access = {"user": {"library": True}}
            return 200, {
                "access": access,
                "key": self.api_key,
                "userID": int(self.user_id),
                "username": "member",
            }
        if parsed.path != f"/users/{self.user_id}/items":
            return 404, None
        q = dict(urllib.parse.parse_qsl(parsed.query))
        start, limit = int(q.get("start", 0)), int(q.get("limit", 25))
        if q.get("format") == "json":
            wanted = {t.strip().lower() for t in (q.get("itemType") or "").split("||") if t.strip()}
            pool = [
                n
                for n in self.notes
                if not wanted or str((n.get("data") or {}).get("itemType", "")).lower() in wanted
            ]
            return 200, pool[start : start + limit]
        return 200, {"items": self.items[start : start + limit]}
