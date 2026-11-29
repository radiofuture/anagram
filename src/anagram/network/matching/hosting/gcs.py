"""Google Cloud Storage snapshot and Tier-2 archive blob stores (`gs://bucket[/prefix]`).

Allows writer and standby GCP Confidential Space VMs to share sealed Tier-1
snapshots (`{prefix}snapshots/{counter:012d}.snapshot`) and sealed Tier-2
archive blobs (`{prefix}blobs/{archive_id}.{seq:012d}.blob`) in a GCS bucket
using only `httpx` and the Python standard library.

Security properties:
- All traffic runs over `httpx.Client(..., trust_env=False, follow_redirects=False)`
  with explicit timeouts and `Accept-Encoding: identity` so untrusted
  environment proxy variables, HTTP redirects, or compression bombs cannot
  hijack metadata tokens, exhaust enclave RAM, or corrupt GCS requests.
- Responses are streamed via `httpx.Client.stream(...)` with `iter_raw()` and
  strict per-endpoint byte caps; non-2xx responses close the stream without
  reading the body, and non-identity `Content-Encoding` is rejected fail-closed.
- OAuth2 bearer tokens are fetched from the GCE Metadata Server under a lock,
  validated as printable US-ASCII (`<= 8192` bytes) with bounded `expires_in`,
  cached with a 60-second refresh margin, and never included in `repr()`, logs,
  or exceptions.
- GCS buckets are untrusted storage: `__iter__` passes `delimiter="/"` and
  strictly filters object names against `r"\\A([0-9]{12})\\.snapshot\\Z"`
  (snapshots) and `BLOB_KEY` (blobs), ignoring any stray or nested objects.
- `__contains__` uses metadata-only `GET ...?fields=name` rather than
  `alt=media`, avoiding multi-megabyte downloads just to check existence.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
import threading
import time
import urllib.parse
from collections.abc import Callable, Iterator, Mapping, MutableMapping
from pathlib import Path
from typing import Protocol, Self

import httpx

from anagram.core.crypto import aead
from anagram.network.matching.enclave.archive import AEAD_TAG_LEN, ARCHIVE_BUCKETS, BLOB_KEY
from anagram.network.matching.enclave.state import SNAPSHOT_SIZES

GCS_API_BASE_URL = "https://storage.googleapis.com"
METADATA_TOKEN_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"  # noqa: S105
)
DEFAULT_REFRESH_MARGIN_SECONDS = 60.0
DEFAULT_METADATA_TIMEOUT_SECONDS = 5.0
DEFAULT_GCS_TIMEOUT = httpx.Timeout(connect=10.0, read=60.0, write=60.0, pool=10.0)
DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_BACKOFF_BASE_SECONDS = 0.25
DEFAULT_MAX_LIST_PAGES = 1_000

MAX_METADATA_TOKEN_BYTES = 16 * 1024
MAX_CONTROL_RESPONSE_BYTES = 256 * 1024
MAX_LIST_PAGE_BYTES = 4 * 1024 * 1024
MAX_SNAPSHOT_BYTES = max(SNAPSHOT_SIZES) + 4096
MAX_BLOB_BYTES = max(ARCHIVE_BUCKETS) + aead.NONCE_LEN + AEAD_TAG_LEN
MAX_BEARER_TOKEN_LEN = 8192
MAX_OBJECT_NAME_UTF8_BYTES = 1024
MAX_PAGE_TOKEN_LEN = 4096
MAX_TOKEN_EXPIRES_IN_SECONDS = 86_400.0
_BOOL_PROBE_MAX_RESULTS = 100

_BUCKET_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]\Z")
_SNAPSHOT_SUFFIX_RE = re.compile(r"\A([0-9]{12})\.snapshot\Z")
_MAX_SNAPSHOT_COUNTER = 999_999_999_999
_RETRYABLE_STATUS_CODES = frozenset({408, 429, 500, 502, 503, 504})
_MAX_BACKOFF_SECONDS = 4.0

log = logging.getLogger("anagram.services.gcs")


class GcsError(RuntimeError):
    """Raised when a GCS or GCE metadata server operation fails.

    Messages intentionally omit bearer tokens, response bodies, and object
    contents to prevent secret or PII leakage.
    """


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _validate_bucket(bucket: str) -> str:
    if not _BUCKET_RE.match(bucket) or ".." in bucket:
        raise ValueError("invalid GCS bucket name")
    return bucket


def _validate_url(
    url: str,
    *,
    allowed_schemes: frozenset[str],
    allow_query: bool,
    label: str,
) -> str:
    if not url or _has_control_chars(url):
        raise ValueError(f"{label} contains forbidden characters")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in allowed_schemes:
        raise ValueError(f"{label} must use an allowed scheme")
    if not parsed.hostname:
        raise ValueError(f"{label} must include a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{label} must not include userinfo")
    if parsed.fragment:
        raise ValueError(f"{label} must not include a fragment")
    if not allow_query and parsed.query:
        raise ValueError(f"{label} must not include a query string")
    return url


def _normalize_prefix(prefix: str) -> str:
    if _has_control_chars(prefix) or "?" in prefix or "#" in prefix:
        raise ValueError("GCS prefix contains forbidden characters")
    if prefix == "":
        return ""
    if prefix.startswith("/") or "//" in prefix:
        raise ValueError("GCS prefix must not contain leading or repeated slashes")
    trimmed = prefix[:-1] if prefix.endswith("/") else prefix
    if ".." in trimmed:
        raise ValueError("GCS prefix must not contain '..'")
    if any(segment in ("", ".", "..") for segment in trimmed.split("/")):
        raise ValueError("GCS prefix contains invalid path segment")
    return f"{trimmed}/"


def _validate_object_name(object_name: str) -> str:
    if (
        not object_name
        or object_name in (".", "..")
        or _has_control_chars(object_name)
        or len(object_name.encode("utf-8")) > MAX_OBJECT_NAME_UTF8_BYTES
    ):
        raise ValueError("invalid GCS object name")
    return object_name


def _validate_bearer_token(value: object) -> str:
    if (
        not isinstance(value, str)
        or not (1 <= len(value) <= MAX_BEARER_TOKEN_LEN)
        or not all(0x21 <= ord(ch) <= 0x7E for ch in value)
    ):
        raise GcsError("invalid OAuth2 access token")
    return value


def _validate_expires_in(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise GcsError("metadata token 'expires_in' must be a positive number")
    try:
        expires_in = float(value)
    except OverflowError:
        raise GcsError("metadata token 'expires_in' overflow") from None
    if not math.isfinite(expires_in) or expires_in <= 0.0:
        raise GcsError("metadata token 'expires_in' must be a positive finite number")
    return min(expires_in, MAX_TOKEN_EXPIRES_IN_SECONDS)


def _check_identity_encoding(response: httpx.Response, label: str) -> None:
    for header_val in response.headers.get_list("content-encoding"):
        for part in header_val.split(","):
            if part.strip().lower() not in ("", "identity"):
                raise GcsError(f"{label} returned unsupported Content-Encoding")


def _read_bounded_body(
    response: httpx.Response,
    *,
    max_bytes: int,
    label: str,
    discard: bool = False,
) -> bytes:
    """Read an HTTP response stream via `iter_raw()` with strict encoding & size caps."""
    _check_identity_encoding(response, label)
    for raw_len in response.headers.get_list("content-length"):
        stripped = raw_len.strip()
        if stripped.isdigit() and int(stripped) > max_bytes:
            raise GcsError(f"{label} response exceeds maximum size")
    if response.is_stream_consumed:
        # In-memory responses (e.g. httpx.MockTransport with content=/json=) pre-populate content.
        raw = response.content
        if len(raw) > max_bytes:
            raise GcsError(f"{label} response exceeds maximum size")
        return b"" if discard else raw
    total = 0
    chunks: list[bytes] = []
    for chunk in response.iter_raw():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise GcsError(f"{label} response exceeds maximum size")
        if not discard:
            chunks.append(chunk)
    return b"" if discard else b"".join(chunks)


def parse_gcs_uri(uri: str) -> tuple[str, str]:
    """Strictly parse `gs://<bucket>` or `gs://<bucket>/<prefix>`.

    Returns `(bucket, normalized_prefix)` where `normalized_prefix` is `""` or
    `"<trimmed>/"`.
    """
    if not uri.startswith("gs://"):
        raise ValueError("GCS URI must start with 'gs://'")
    if _has_control_chars(uri) or "?" in uri or "#" in uri:
        raise ValueError("GCS URI contains forbidden characters")
    rest = uri[len("gs://") :]
    if not rest or rest.startswith("/"):
        raise ValueError("GCS URI is missing a bucket name")
    bucket, sep, raw_prefix = rest.partition("/")
    _validate_bucket(bucket)
    if not sep or raw_prefix == "":
        return bucket, ""
    return bucket, _normalize_prefix(raw_prefix)


class TokenProvider(Protocol):
    """Bearer token supplier for `GcsClient`."""

    def token(self) -> str: ...

    def force_refresh(self, stale_token: str | None = None) -> str: ...

    def close(self) -> None: ...


class StaticTokenProvider:
    """Fixed bearer token provider for tests."""

    def __init__(self, access_token: str) -> None:
        self._token = _validate_bearer_token(access_token)

    def token(self) -> str:
        return self._token

    def force_refresh(self, stale_token: str | None = None) -> str:
        _ = stale_token
        return self._token

    def close(self) -> None:
        return None


class MetadataTokenProvider:
    """Thread-safe OAuth2 access token fetcher for the GCE Metadata Server."""

    def __init__(
        self,
        *,
        url: str = METADATA_TOKEN_URL,
        timeout: float | httpx.Timeout = DEFAULT_METADATA_TIMEOUT_SECONDS,
        refresh_margin: float = DEFAULT_REFRESH_MARGIN_SECONDS,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if refresh_margin < 0.0 or not math.isfinite(refresh_margin):
            raise ValueError("refresh_margin must be a non-negative finite number")
        self._url = _validate_url(
            url,
            allowed_schemes=frozenset({"http", "https"}),
            allow_query=True,
            label="metadata URL",
        )
        self._refresh_margin = refresh_margin
        self._clock = clock
        self._lock = threading.Lock()
        self._token: str | None = None
        self._expires_at: float = 0.0
        self._http = httpx.Client(
            transport=transport,
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
        )

    def token(self) -> str:
        with self._lock:
            now = self._clock()
            if self._token is not None and now < self._expires_at - self._refresh_margin:
                return self._token
            return self._fetch_locked(now)

    def force_refresh(self, stale_token: str | None = None) -> str:
        """Refresh the cached token, deduplicating concurrent 401 refreshes.

        If `stale_token` is supplied and another thread has already refreshed the
        cache to a different still-fresh token, returns the new cached token
        without making a duplicate metadata request.
        """
        with self._lock:
            now = self._clock()
            if (
                stale_token is not None
                and self._token is not None
                and self._token != stale_token
                and now < self._expires_at - self._refresh_margin
            ):
                return self._token
            self._token = None
            self._expires_at = 0.0
            return self._fetch_locked(now)

    def _fetch_locked(self, now: float) -> str:
        try:
            with self._http.stream(
                "GET",
                self._url,
                headers={"Metadata-Flavor": "Google", "Accept-Encoding": "identity"},
            ) as response:
                if response.status_code != 200:
                    raise GcsError(f"metadata token endpoint returned HTTP {response.status_code}")
                raw = _read_bounded_body(
                    response,
                    max_bytes=MAX_METADATA_TOKEN_BYTES,
                    label="metadata token",
                )
        except httpx.HTTPError as exc:
            raise GcsError(f"metadata token request failed: {type(exc).__name__}") from None
        try:
            payload: object = json.loads(raw)
        except (ValueError, RecursionError):
            raise GcsError("metadata token response is not valid JSON") from None
        if not isinstance(payload, dict):
            raise GcsError("metadata token response must be a JSON object")
        access_token = _validate_bearer_token(payload.get("access_token"))
        expires_in = _validate_expires_in(payload.get("expires_in"))
        self._token = access_token
        self._expires_at = now + expires_in
        return access_token

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _parse_list_page(payload: object) -> tuple[list[str], str | None]:
    if not isinstance(payload, dict):
        raise GcsError("GCS list response must be a JSON object")
    names: list[str] = []
    raw_items = payload.get("items")
    if raw_items is not None:
        if not isinstance(raw_items, list):
            raise GcsError("GCS list response 'items' must be a list")
        for item in raw_items:
            if not isinstance(item, dict):
                raise GcsError("GCS list response item must be a JSON object")
            name = item.get("name")
            if not isinstance(name, str):
                raise GcsError("GCS list response item missing string 'name'")
            names.append(name)
    next_token = payload.get("nextPageToken")
    if next_token is None or next_token == "":
        return names, None
    if (
        not isinstance(next_token, str)
        or len(next_token) > MAX_PAGE_TOKEN_LEN
        or _has_control_chars(next_token)
    ):
        raise GcsError("GCS list response 'nextPageToken' is invalid")
    return names, next_token


class GcsClient:
    """Minimal GCS JSON API client built on `httpx.Client`."""

    def __init__(  # noqa: PLR0913 - injectable client dependencies for testing
        self,
        bucket: str,
        *,
        token_provider: TokenProvider | None = None,
        base_url: str = GCS_API_BASE_URL,
        timeout: float | httpx.Timeout = DEFAULT_GCS_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        backoff_base: float = DEFAULT_BACKOFF_BASE_SECONDS,
        sleep: Callable[[float], None] = time.sleep,
        max_list_pages: int = DEFAULT_MAX_LIST_PAGES,
    ) -> None:
        validated_base_url = _validate_url(
            base_url,
            allowed_schemes=frozenset({"https"}),
            allow_query=False,
            label="GCS base_url",
        )
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        if backoff_base < 0.0 or not math.isfinite(backoff_base):
            raise ValueError("backoff_base must be a non-negative finite number")
        if max_list_pages < 1:
            raise ValueError("max_list_pages must be at least 1")
        self._bucket = _validate_bucket(bucket)
        self._owns_token_provider = token_provider is None
        self._token_provider: TokenProvider = (
            token_provider if token_provider is not None else MetadataTokenProvider()
        )
        self._max_attempts = max_attempts
        self._backoff_base = backoff_base
        self._sleep = sleep
        self._max_list_pages = max_list_pages
        try:
            self._http = httpx.Client(
                base_url=validated_base_url.rstrip("/"),
                transport=transport,
                timeout=timeout,
                follow_redirects=False,
                trust_env=False,
            )
        except BaseException:
            if self._owns_token_provider:
                self._token_provider.close()
            raise

    @property
    def bucket(self) -> str:
        return self._bucket

    def _object_path(self, object_name: str) -> str:
        validated = _validate_object_name(object_name)
        encoded = urllib.parse.quote(validated, safe="")
        return f"/storage/v1/b/{self._bucket}/o/{encoded}"

    def _backoff_delay(self, attempt: int) -> float:
        return min(self._backoff_base * float(2 ** (attempt - 1)), _MAX_BACKOFF_SECONDS)

    def _request(
        self,
        method: str,
        path: str,
        *,
        max_bytes: int,
        discard_body: bool = False,
        params: Mapping[str, str] | None = None,
        content: bytes | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, bytes, bool]:
        token = self._token_provider.token()
        refreshed_on_401 = False
        attempt = 0
        while True:
            req_headers = {
                "Authorization": f"Bearer {token}",
                "Accept-Encoding": "identity",
            }
            if headers:
                req_headers.update(headers)
            try:
                with self._http.stream(
                    method,
                    path,
                    params=params,
                    content=content,
                    headers=req_headers,
                ) as response:
                    status = response.status_code
                    if 200 <= status < 300:
                        body = _read_bounded_body(
                            response,
                            max_bytes=max_bytes,
                            label=f"GCS {method}",
                            discard=discard_body,
                        )
                        return status, body, attempt > 0
            except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError) as exc:
                attempt += 1
                if attempt >= self._max_attempts:
                    raise GcsError(
                        f"GCS {method} failed after {attempt} attempts: {type(exc).__name__}"
                    ) from None
                log.warning(
                    "GCS %s transient error (%s), retry %d/%d",
                    method,
                    type(exc).__name__,
                    attempt,
                    self._max_attempts,
                )
                self._sleep(self._backoff_delay(attempt))
                continue
            except httpx.HTTPError as exc:
                raise GcsError(f"GCS {method} transport error: {type(exc).__name__}") from None

            if status == 401 and not refreshed_on_401:
                refreshed_on_401 = True
                token = self._token_provider.force_refresh(stale_token=token)
                continue

            if status in _RETRYABLE_STATUS_CODES:
                attempt += 1
                if attempt >= self._max_attempts:
                    raise GcsError(
                        f"GCS {method} failed with HTTP {status} after {attempt} attempts"
                    )
                log.warning(
                    "GCS %s HTTP %d, retry %d/%d",
                    method,
                    status,
                    attempt,
                    self._max_attempts,
                )
                self._sleep(self._backoff_delay(attempt))
                continue

            return status, b"", attempt > 0

    def exists(self, object_name: str) -> bool:
        """Metadata-only existence check (`GET .../o/{encoded}?fields=name`)."""
        status, _, _ = self._request(
            "GET",
            self._object_path(object_name),
            max_bytes=MAX_CONTROL_RESPONSE_BYTES,
            discard_body=True,
            params={"fields": "name"},
        )
        if status == 404:
            return False
        if status != 200:
            raise GcsError(f"GCS exists failed with HTTP {status}")
        return True

    def get(self, object_name: str, *, max_bytes: int = MAX_SNAPSHOT_BYTES) -> bytes:
        """Download object bytes (`GET .../o/{encoded}?alt=media`) with a hard size cap."""
        if max_bytes < 1:
            raise ValueError("max_bytes must be at least 1")
        status, body, _ = self._request(
            "GET",
            self._object_path(object_name),
            max_bytes=max_bytes,
            params={"alt": "media"},
        )
        if status == 404:
            raise KeyError(object_name)
        if status != 200:
            raise GcsError(f"GCS get failed with HTTP {status}")
        return body

    def put(self, object_name: str, data: bytes) -> None:
        """Atomically upload object bytes via media upload."""
        validated = _validate_object_name(object_name)
        status, _, _ = self._request(
            "POST",
            f"/upload/storage/v1/b/{self._bucket}/o",
            max_bytes=MAX_CONTROL_RESPONSE_BYTES,
            discard_body=True,
            params={"uploadType": "media", "name": validated},
            content=data,
            headers={"Content-Type": "application/octet-stream"},
        )
        if status not in (200, 201):
            raise GcsError(f"GCS put failed with HTTP {status}")

    def delete(self, object_name: str) -> None:
        """Delete an object (`DELETE .../o/{encoded}`).

        A `404` returned on a transient retry is treated as idempotent success;
        a first-attempt `404` raises `KeyError`.
        """
        status, _, retried = self._request(
            "DELETE",
            self._object_path(object_name),
            max_bytes=MAX_CONTROL_RESPONSE_BYTES,
            discard_body=True,
        )
        if status == 404:
            if retried:
                return
            raise KeyError(object_name)
        if status not in (200, 204):
            raise GcsError(f"GCS delete failed with HTTP {status}")

    def iter_name_pages(
        self,
        prefix: str,
        *,
        delimiter: str | None = None,
        max_pages: int | None = None,
        max_results: int | None = None,
    ) -> Iterator[list[str]]:
        """Yield pages of object names matching `prefix`, guarding pagination safely."""
        if _has_control_chars(prefix):
            raise ValueError("GCS list prefix contains control characters")
        if delimiter is not None and _has_control_chars(delimiter):
            raise ValueError("GCS list delimiter contains control characters")
        page_limit = self._max_list_pages if max_pages is None else max_pages
        if page_limit < 1:
            raise ValueError("max_pages must be at least 1")
        if max_results is not None and max_results < 1:
            raise ValueError("max_results must be at least 1")

        path = f"/storage/v1/b/{self._bucket}/o"
        seen_tokens: set[bytes] = set()
        page_token: str | None = None
        for _ in range(page_limit):
            params: dict[str, str] = {
                "prefix": prefix,
                "fields": "items(name),nextPageToken",
            }
            if delimiter is not None:
                params["delimiter"] = delimiter
            if max_results is not None:
                params["maxResults"] = str(max_results)
            if page_token is not None:
                params["pageToken"] = page_token
            status, body, _ = self._request(
                "GET",
                path,
                max_bytes=MAX_LIST_PAGE_BYTES,
                params=params,
            )
            if status != 200:
                raise GcsError(f"GCS list failed with HTTP {status}")
            try:
                payload: object = json.loads(body)
            except (ValueError, RecursionError):
                raise GcsError("GCS list response is not valid JSON") from None
            page_names, next_token = _parse_list_page(payload)
            yield page_names
            if next_token is None:
                return
            digest = hashlib.sha256(next_token.encode("utf-8")).digest()
            if digest in seen_tokens:
                raise GcsError("GCS list response repeated nextPageToken")
            seen_tokens.add(digest)
            page_token = next_token
        raise GcsError("GCS list exceeded maximum page limit")

    def list_names(
        self,
        prefix: str,
        *,
        delimiter: str | None = None,
        max_pages: int | None = None,
        max_results: int | None = None,
    ) -> list[str]:
        """List all object names matching `prefix`, following pagination safely."""
        names: list[str] = []
        for page in self.iter_name_pages(
            prefix,
            delimiter=delimiter,
            max_pages=max_pages,
            max_results=max_results,
        ):
            names.extend(page)
        return names

    def close(self) -> None:
        try:
            self._http.close()
        finally:
            if self._owns_token_provider:
                self._token_provider.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class GcsSnapshots(MutableMapping[int, bytes]):
    """Sealed Tier-1 snapshots in GCS: `{prefix}snapshots/{counter:012d}.snapshot`."""

    def __init__(self, client: GcsClient, prefix: str = "") -> None:
        self._client = client
        self._prefix = f"{_normalize_prefix(prefix)}snapshots/"

    @property
    def prefix(self) -> str:
        return self._prefix

    def _object_name(self, counter: object) -> str:
        if (
            isinstance(counter, bool)
            or not isinstance(counter, int)
            or counter < 0
            or counter > _MAX_SNAPSHOT_COUNTER
        ):
            raise KeyError(counter)
        return f"{self._prefix}{counter:012d}.snapshot"

    def _match_name(self, name: str) -> int | None:
        if not name.startswith(self._prefix):
            return None
        match = _SNAPSHOT_SUFFIX_RE.match(name[len(self._prefix) :])
        return int(match.group(1)) if match is not None else None

    def __getitem__(self, counter: int) -> bytes:
        obj = self._object_name(counter)
        try:
            return self._client.get(obj, max_bytes=MAX_SNAPSHOT_BYTES)
        except KeyError:
            raise KeyError(counter) from None

    def __setitem__(self, counter: int, data: bytes) -> None:
        self._client.put(self._object_name(counter), data)

    def __delitem__(self, counter: int) -> None:
        obj = self._object_name(counter)
        try:
            self._client.delete(obj)
        except KeyError:
            raise KeyError(counter) from None

    def __contains__(self, counter: object) -> bool:
        try:
            obj = self._object_name(counter)
        except KeyError:
            return False
        return self._client.exists(obj)

    def __bool__(self) -> bool:
        for page in self._client.iter_name_pages(
            self._prefix,
            delimiter="/",
            max_results=_BOOL_PROBE_MAX_RESULTS,
        ):
            if any(self._match_name(name) is not None for name in page):
                return True
        return False

    def _counters(self) -> list[int]:
        found: set[int] = set()
        for name in self._client.list_names(self._prefix, delimiter="/"):
            counter = self._match_name(name)
            if counter is not None:
                found.add(counter)
        return sorted(found)

    def __iter__(self) -> Iterator[int]:
        return iter(self._counters())

    def __len__(self) -> int:
        return len(self._counters())


class GcsBlobs(MutableMapping[str, bytes]):
    """Sealed Tier-2 archive blobs in GCS: `{prefix}blobs/{archive_id}.{seq:012d}.blob`."""

    def __init__(self, client: GcsClient, prefix: str = "") -> None:
        self._client = client
        self._prefix = f"{_normalize_prefix(prefix)}blobs/"

    @property
    def prefix(self) -> str:
        return self._prefix

    def _object_name(self, key: object) -> str:
        if not isinstance(key, str) or "\n" in key or BLOB_KEY.fullmatch(key) is None:
            raise KeyError(key)
        return f"{self._prefix}{key}.blob"

    def _match_name(self, name: str) -> str | None:
        if not name.startswith(self._prefix):
            return None
        suffix = name[len(self._prefix) :]
        if not suffix.endswith(".blob"):
            return None
        stem = suffix[: -len(".blob")]
        if "\n" not in stem and BLOB_KEY.fullmatch(stem) is not None:
            return stem
        return None

    def __getitem__(self, key: str) -> bytes:
        obj = self._object_name(key)
        try:
            return self._client.get(obj, max_bytes=MAX_BLOB_BYTES)
        except KeyError:
            raise KeyError(key) from None

    def __setitem__(self, key: str, data: bytes) -> None:
        self._client.put(self._object_name(key), data)

    def __delitem__(self, key: str) -> None:
        obj = self._object_name(key)
        try:
            self._client.delete(obj)
        except KeyError:
            raise KeyError(key) from None

    def __contains__(self, key: object) -> bool:
        try:
            obj = self._object_name(key)
        except KeyError:
            return False
        return self._client.exists(obj)

    def __bool__(self) -> bool:
        for page in self._client.iter_name_pages(
            self._prefix,
            delimiter="/",
            max_results=_BOOL_PROBE_MAX_RESULTS,
        ):
            if any(self._match_name(name) is not None for name in page):
                return True
        return False

    def _keys(self) -> list[str]:
        found: set[str] = set()
        for name in self._client.list_names(self._prefix, delimiter="/"):
            key = self._match_name(name)
            if key is not None:
                found.add(key)
        return sorted(found)

    def __iter__(self) -> Iterator[str]:
        return iter(self._keys())

    def __len__(self) -> int:
        return len(self._keys())


def _noop() -> None:
    return None


def open_snapshot_stores(
    location: str | Path,
    *,
    client: GcsClient | None = None,
) -> tuple[MutableMapping[int, bytes], MutableMapping[str, bytes], Callable[[], None]]:
    """Open `(snapshots, blobs, close_fn)` for either `gs://bucket[/prefix]` or a local path.

    When `location` starts with `gs://` and `client` is omitted, a new
    `GcsClient` is created and closed by `close_fn`. When an external `client`
    is supplied, ownership stays with the caller and `close_fn` is a no-op.
    """
    loc = str(location)
    if loc.startswith("gs://"):
        bucket, prefix = parse_gcs_uri(loc)
        if client is None:
            gcs_client = GcsClient(bucket)
            closer: Callable[[], None] = gcs_client.close
        else:
            if client.bucket != bucket:
                raise ValueError("GcsClient bucket does not match GCS URI bucket")
            gcs_client = client
            closer = _noop
        return GcsSnapshots(gcs_client, prefix), GcsBlobs(gcs_client, prefix), closer

    if loc.lower().startswith("gs:"):
        raise ValueError("malformed GCS URI: pass 'gs://bucket[/prefix]' as str, not Path")

    if client is not None:
        raise ValueError("client parameter is only valid for gs:// locations")
    # Lazy import avoids circular dependency if hosting.enclave imports this module.
    from anagram.network.matching.hosting.enclave import DiskBlobs, DiskSnapshots

    directory = Path(location)
    return DiskSnapshots(directory), DiskBlobs(directory / "blobs"), _noop
