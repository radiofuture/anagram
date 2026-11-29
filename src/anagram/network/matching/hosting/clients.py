"""HTTP clients of the log and of the control feed.

`HttpLog` is the enclave log as a remote party uses it:

- the read API of spec/enclave-trust.md 2.1 (`checkpoint`, `read`,
  `covering`), with each read checked against a cosigned checkpoint under
  the pinned roots (`view`);
- the write API (`append`, `append_instance_key`): only the log service
  takes entries (2.1). A refusal comes back as `Refused` with its code.

It is the `LogPort` of an enclave instance, the `IssueLog` of a node's
credential issuer, and the `LogReader` of an app. Inclusion proofs and
roots come from the checked entries, not from the log.

`HttpFeed` is the control feed of spec/network.md 8.7 (`FeedPort` of an
instance): roster events from the roster service, node events from each
node at its record URL. Events are signed, so a mirror URL is as good as
the record URL (`rewrite`, for a private network).
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx

from anagram.core.canonical import JsonObject, canonical_json
from anagram.core.crypto import merkle
from anagram.network.formats.roster import ROSTER
from anagram.network.formats.strict import Refused
from anagram.network.matching.trust.follow import LogFollower, checkpoint_size
from anagram.network.matching.trust.log_routes import MAX_ENTRIES
from anagram.network.matching.trust.logview import LogView
from anagram.network.matching.trust.roots import Roots

log = logging.getLogger(__name__)
WRITE = "/log/write"
IDENTITY_HEADERS = {"Accept-Encoding": "identity"}
MAX_LOG_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_FEED_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_CONTROL_ERROR_BYTES = 64 * 1024
MAX_HANDOFF_RESPONSE_BYTES = 256 * 1024


def _check_identity_encoding(response: httpx.Response, label: str) -> None:
    for header_val in response.headers.get_list("content-encoding"):
        for part in header_val.split(","):
            if part.strip().lower() not in ("", "identity"):
                raise ValueError(f"{label} returned unsupported Content-Encoding")


def read_bounded_response(response: httpx.Response, *, max_bytes: int, label: str) -> bytes:
    """Read an HTTP response stream via `iter_raw()` with strict identity
    encoding and size caps so compressed or oversized payloads fail closed."""
    _check_identity_encoding(response, label)
    for raw_len in response.headers.get_list("content-length"):
        stripped = raw_len.strip()
        if stripped.isascii() and stripped.isdigit() and int(stripped) > max_bytes:
            raise ValueError(f"{label} response exceeds maximum size ({max_bytes} bytes)")
    if response.is_stream_consumed:
        raw = response.content
        if len(raw) > max_bytes:
            raise ValueError(f"{label} response exceeds maximum size ({max_bytes} bytes)")
        return raw
    total = 0
    chunks: list[bytes] = []
    for chunk in response.iter_raw(chunk_size=4096):
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"{label} response exceeds maximum size ({max_bytes} bytes)")
        chunks.append(chunk)
    return b"".join(chunks)


def _refusal(status_code: int, raw: bytes) -> Refused:
    try:
        body = json.loads(raw)
    except ValueError:
        body = {}
    detail = body.get("detail") if isinstance(body, dict) else None
    if isinstance(detail, dict):
        return Refused(str(detail.get("code", "unavailable")), str(detail.get("detail", "")))
    return Refused("unavailable", f"log answered {status_code}")


@dataclass
class HttpLog:
    origin: str
    roots: Roots
    http: httpx.Client  # base URL of the log service
    follower: LogFollower = field(init=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def __post_init__(self) -> None:
        self.follower = LogFollower(self, self.roots)

    def _get_bytes(self, path: str, **params: int) -> bytes:
        try:
            with self.http.stream(
                "GET", path, params=params or None, headers=IDENTITY_HEADERS
            ) as r:
                if r.status_code != 200:
                    err = read_bounded_response(r, max_bytes=MAX_CONTROL_ERROR_BYTES, label="log")
                    raise _refusal(r.status_code, err)
                return read_bounded_response(r, max_bytes=MAX_LOG_RESPONSE_BYTES, label="log")
        except Refused:
            raise
        except (httpx.HTTPError, ValueError) as exc:
            raise Refused("unavailable", f"log: {exc}") from exc

    # ---- read API ------------------------------------------------------------

    def checkpoint(self) -> str:
        return self._get_bytes("/log/checkpoint").decode("utf-8")

    def covering(self, index: int) -> str:
        return self._get_bytes(f"/log/checkpoint/covering/{index}").decode("utf-8")

    def read(self, start: int, end: int) -> list[JsonObject]:
        out: list[JsonObject] = []
        while start < end:
            stop = min(end, start + MAX_ENTRIES)
            raw = self._get_bytes("/log/entries", start=start, end=stop)
            try:
                entries = json.loads(raw)["entries"]
            except (ValueError, KeyError, TypeError) as exc:
                raise Refused("unavailable", f"log: bad entries JSON ({exc})") from exc
            out += entries
            start = stop
        return out

    def view(self) -> LogView:
        """The entries under the latest cosigned checkpoint, each checked."""
        note = self.checkpoint()
        with self._lock:
            return self.follower.follow(note)

    # ---- what a party computes from the checked entries -----------------------

    def _leaves(self, size: int) -> list[bytes]:
        view = self.view()
        if size > len(view.entries):
            raise Refused("unavailable", "no cosigned checkpoint of that size yet")
        return [merkle.leaf_hash(canonical_json(e)) for e in view.entries[:size]]

    def root_at(self, size: int) -> bytes:
        return merkle.root(self._leaves(size))

    def inclusion(self, index: int, size: int) -> list[str]:
        tree = merkle.list_subtree(self._leaves(size))
        return [h.hex() for h in merkle.inclusion_path(tree, index, size)]

    # ---- write API ------------------------------------------------------------

    def _post(self, path: str, body: JsonObject) -> int:
        try:
            with self.http.stream(
                "POST", f"{WRITE}/{path}", json=body, headers=IDENTITY_HEADERS
            ) as r:
                raw = read_bounded_response(r, max_bytes=MAX_CONTROL_ERROR_BYTES, label="log")
                if r.status_code != 200:
                    raise _refusal(r.status_code, raw)
                return int(json.loads(raw)["index"])
        except Refused:
            raise
        except (httpx.HTTPError, KeyError, TypeError, ValueError) as exc:
            raise Refused("unavailable", f"log: {exc}") from exc

    def append(self, entry: JsonObject) -> int:
        return self._post("entries", {"entry": entry})

    def append_instance_key(self, entry: JsonObject, document: JsonObject) -> int:
        return self._post("instance-keys", {"document": document, "entry": entry})

    def wait_cosigned(self, index: int, timeout: float = 30.0, every: float = 0.5) -> str:
        """The first cosigned checkpoint that holds entry `index`."""
        end = time.monotonic() + timeout
        while True:
            note = self.checkpoint()
            if checkpoint_size(note) > index:
                return note
            if time.monotonic() > end:
                raise Refused("unavailable", "no cosigned checkpoint holds the entry")
            time.sleep(every)


def _default_feed_client(url: str) -> httpx.Client:
    return httpx.Client(
        base_url=url,
        timeout=10.0,
        trust_env=False,
        follow_redirects=False,
        headers=IDENTITY_HEADERS,
    )


@dataclass
class HttpFeed:
    """Control events (spec/network.md 8.7), fetched at most every
    `every` seconds for each chain. A failed fetch gives no new events; the
    enclave then refuses the credentials of that chain as stale."""

    roster: httpx.Client  # base URL of the roster service
    rewrite: dict[str, str] = field(default_factory=dict)  # record URL prefix -> mirror
    every: float = 5.0
    clock: Callable[[], float] = time.monotonic
    connect: Callable[[str], httpx.Client] = _default_feed_client
    chains: dict[str, list[JsonObject]] = field(default_factory=dict)
    fetched: dict[str, float] = field(default_factory=dict)
    urls: dict[str, str] = field(default_factory=dict)  # node ID -> record URL
    _nodes: dict[str, httpx.Client] = field(default_factory=dict)

    def events(self, chain: str, after: int) -> list[JsonObject]:
        if self.clock() - self.fetched.get(chain, -self.every) >= self.every:
            self.fetched[chain] = self.clock()
            self._fetch(chain)
        return self.chains.get(chain, [])[after:]

    def _fetch(self, chain: str) -> None:
        have = self.chains.setdefault(chain, [])
        try:
            client = self.roster if chain == ROSTER else self._node(chain)
            path = "/net/roster/events" if chain == ROSTER else "/net/control"
            with client.stream(
                "GET", path, params={"after": len(have)}, headers=IDENTITY_HEADERS
            ) as r:
                r.raise_for_status()
                raw = read_bounded_response(
                    r, max_bytes=MAX_FEED_RESPONSE_BYTES, label="control feed"
                )
            new = json.loads(raw)["events"]
        except (httpx.HTTPError, KeyError, TypeError, ValueError) as exc:
            log.warning(
                "control feed %s: %s", "roster" if chain == ROSTER else "node", type(exc).__name__
            )
            return
        have += new
        if chain == ROSTER:
            for e in new:
                if e.get("kind") in ("node_admitted", "node_updated"):
                    node = e["body"]["node"]
                    self.urls[node["id"]] = node["url"]

    def _node(self, node: str) -> httpx.Client:
        url = self.urls.get(node)
        if url is None:
            raise httpx.HTTPError("node not in the roster")
        for prefix, mirror in self.rewrite.items():
            if url.startswith(prefix):
                url = mirror + url[len(prefix) :]
                break
        if node not in self._nodes:
            self._nodes[node] = self.connect(url)
        return self._nodes[node]

    def close(self) -> None:
        """Close the client of the roster and the client of each node."""
        self.roster.close()
        for client in self._nodes.values():
            client.close()
        self._nodes.clear()
