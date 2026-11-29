"""Google Cloud Storage snapshot and Tier-2 archive blob stores (`gs://bucket[/prefix]`).

Allows writer and standby GCP Confidential Space VMs to share sealed Tier-1
snapshots (`{prefix}snapshots/{counter:012d}.snapshot`) and sealed Tier-2
archive blobs (`{prefix}blobs/{archive_id}.{seq:012d}.blob`) in a GCS bucket
using only `httpx` and the Python standard library.

Security properties:
- All traffic runs over `httpx.Client(..., trust_env=False, follow_redirects=False)`
  with explicit timeouts so untrusted environment proxy variables or HTTP
  redirects cannot hijack metadata tokens or GCS requests.
- OAuth2 bearer tokens are fetched from the GCE Metadata Server under a lock,
  validated strictly, cached with a 60-second refresh margin, and never included
  in `repr()`, logs, or exceptions.
- GCS buckets are untrusted storage: `__iter__` strictly filters object names
  against `r"\\A([0-9]{12})\\.snapshot\\Z"` (snapshots) and `BLOB_KEY` (blobs),
  silently ignoring any stray objects or nested paths.
- `__contains__` uses metadata-only `GET ...?fields=name` rather than
  `alt=media`, avoiding multi-megabyte downloads just to check existence.
"""

from __future__ import annotations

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

from anagram.network.matching.enclave.archive import BLOB_KEY

GCS_API_BASE_URL = "https://storage.googleapis.com"
METADATA_TOKEN_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"  # noqa: S105
)
DEFAULT_REFRESH_MARGIN_SECONDS = 60.0
DEFAULT_METADATA_TIMEOUT_SECONDS = 5.0
DEFAULT_GCS_TIMEOUT = httpx.Timeout(connect=10.0, read=60.0, write=60.0, pool=10.0)
DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_BACKOFF_BASE_SECONDS = 0.25
DEFAULT_MAX_LIST_PAGES = 10_000

_BUCKET_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]\Z")
_SNAPSHOT_SUFFIX_RE = re.compile(r"\A([0-9]{12})\.snapshot\Z")
_MAX_SNAPSHOT_COUNTER = 999_999_999_999
_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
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
    if not object_name or _has_control_chars(object_name):
        raise ValueError("invalid GCS object name")
    return object_name


def _validate_bearer_token(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        raise GcsError("invalid OAuth2 access token")
    return value


def _validate_expires_in(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise GcsError("metadata token 'expires_in' must be a positive number")
    expires_in = float(value)
    if not math.isfinite(expires_in) or expires_in <= 0.0:
        raise GcsError("metadata token 'expires_in' must be a positive finite number")
    return expires_in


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
        self._url = url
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
            response = self._http.get(self._url, headers={"Metadata-Flavor": "Google"})
        except httpx.HTTPError as exc:
            raise GcsError(f"metadata token request failed: {type(exc).__name__}") from None
        if response.status_code != 200:
            raise GcsError(f"metadata token endpoint returned HTTP {response.status_code}")
        try:
            payload: object = response.json()
        except ValueError:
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
    if not isinstance(next_token, str):
        raise GcsError("GCS list response 'nextPageToken' must be a string")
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
        if not base_url.startswith("https://"):
            raise ValueError("GCS base_url must use https://")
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
        self._http = httpx.Client(
            base_url=base_url.rstrip("/"),
            transport=transport,
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
        )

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
        params: Mapping[str, str] | None = None,
        content: bytes | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> httpx.Response:
        token = self._token_provider.token()
        refreshed_on_401 = False
        attempt = 0
        while True:
            req_headers = {"Authorization": f"Bearer {token}"}
            if headers:
                req_headers.update(headers)
            try:
                response = self._http.request(
                    method,
                    path,
                    params=params,
                    content=content,
                    headers=req_headers,
                )
            except (httpx.TimeoutException, httpx.ConnectError, httpx.RemoteProtocolError) as exc:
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

            if response.status_code == 401 and not refreshed_on_401:
                refreshed_on_401 = True
                token = self._token_provider.force_refresh(stale_token=token)
                continue

            if response.status_code in _RETRYABLE_STATUS_CODES:
                attempt += 1
                if attempt >= self._max_attempts:
                    raise GcsError(
                        f"GCS {method} failed with HTTP {response.status_code} "
                        f"after {attempt} attempts"
                    )
                log.warning(
                    "GCS %s HTTP %d, retry %d/%d",
                    method,
                    response.status_code,
                    attempt,
                    self._max_attempts,
                )
                self._sleep(self._backoff_delay(attempt))
                continue

            return response

    def exists(self, object_name: str) -> bool:
        """Metadata-only existence check (`GET .../o/{encoded}?fields=name`)."""
        response = self._request("GET", self._object_path(object_name), params={"fields": "name"})
        if response.status_code == 404:
            return False
        if response.status_code != 200:
            raise GcsError(f"GCS exists failed with HTTP {response.status_code}")
        return True

    def get(self, object_name: str) -> bytes:
        """Download object bytes (`GET .../o/{encoded}?alt=media`)."""
        response = self._request("GET", self._object_path(object_name), params={"alt": "media"})
        if response.status_code == 404:
            raise KeyError(object_name)
        if response.status_code != 200:
            raise GcsError(f"GCS get failed with HTTP {response.status_code}")
        return response.content

    def put(self, object_name: str, data: bytes) -> None:
        """Atomically upload object bytes via media upload."""
        validated = _validate_object_name(object_name)
        response = self._request(
            "POST",
            f"/upload/storage/v1/b/{self._bucket}/o",
            params={"uploadType": "media", "name": validated},
            content=data,
            headers={"Content-Type": "application/octet-stream"},
        )
        if response.status_code not in (200, 201):
            raise GcsError(f"GCS put failed with HTTP {response.status_code}")

    def delete(self, object_name: str) -> None:
        """Delete an object (`DELETE .../o/{encoded}`)."""
        response = self._request("DELETE", self._object_path(object_name))
        if response.status_code == 404:
            raise KeyError(object_name)
        if response.status_code not in (200, 204):
            raise GcsError(f"GCS delete failed with HTTP {response.status_code}")

    def list_names(self, prefix: str) -> list[str]:
        """List all object names matching `prefix`, following pagination safely."""
        if _has_control_chars(prefix):
            raise ValueError("GCS list prefix contains control characters")
        path = f"/storage/v1/b/{self._bucket}/o"
        names: list[str] = []
        seen_tokens: set[str] = set()
        page_token: str | None = None
        for _ in range(self._max_list_pages):
            params: dict[str, str] = {
                "prefix": prefix,
                "fields": "items(name),nextPageToken",
            }
            if page_token is not None:
                params["pageToken"] = page_token
            response = self._request("GET", path, params=params)
            if response.status_code != 200:
                raise GcsError(f"GCS list failed with HTTP {response.status_code}")
            try:
                payload: object = response.json()
            except ValueError:
                raise GcsError("GCS list response is not valid JSON") from None
            page_names, next_token = _parse_list_page(payload)
            names.extend(page_names)
            if next_token is None:
                return names
            if next_token in seen_tokens:
                raise GcsError("GCS list response repeated nextPageToken")
            seen_tokens.add(next_token)
            page_token = next_token
        raise GcsError("GCS list exceeded maximum page limit")

    def close(self) -> None:
        self._http.close()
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

    def __getitem__(self, counter: int) -> bytes:
        obj = self._object_name(counter)
        try:
            return self._client.get(obj)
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

    def _counters(self) -> list[int]:
        found: set[int] = set()
        for name in self._client.list_names(self._prefix):
            if not name.startswith(self._prefix):
                continue
            suffix = name[len(self._prefix) :]
            match = _SNAPSHOT_SUFFIX_RE.match(suffix)
            if match is not None:
                found.add(int(match.group(1)))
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

    def __getitem__(self, key: str) -> bytes:
        obj = self._object_name(key)
        try:
            return self._client.get(obj)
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

    def _keys(self) -> list[str]:
        found: set[str] = set()
        for name in self._client.list_names(self._prefix):
            if not name.startswith(self._prefix):
                continue
            suffix = name[len(self._prefix) :]
            if not suffix.endswith(".blob"):
                continue
            stem = suffix[: -len(".blob")]
            if "\n" not in stem and BLOB_KEY.fullmatch(stem) is not None:
                found.add(stem)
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

    if client is not None:
        raise ValueError("client parameter is only valid for gs:// locations")
    # Lazy import avoids circular dependency if hosting.enclave imports this module.
    from anagram.network.matching.hosting.enclave import DiskBlobs, DiskSnapshots

    directory = Path(location)
    return DiskSnapshots(directory), DiskBlobs(directory / "blobs"), _noop
