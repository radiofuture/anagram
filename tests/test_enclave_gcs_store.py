"""Tests for GCS snapshot and Tier-2 archive blob stores (`hosting/gcs.py`)."""

from __future__ import annotations

import gzip
import json
import threading
import urllib.parse
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import numpy as np
import pytest

from anagram.core.canonical import JsonObject
from anagram.core.crypto import aead
from anagram.network.formats import pack_v2
from anagram.network.matching.enclave.archive import ArchiveStore, blob_key
from anagram.network.matching.enclave.journal import Journal
from anagram.network.matching.enclave.simulated_engines import FakeEmbedder
from anagram.network.matching.enclave.state import SNAPSHOT_SIZES
from anagram.network.matching.enclave.vector_index import VectorIndex
from anagram.network.matching.hosting import gcs as gcs_mod
from anagram.network.matching.hosting.enclave import DiskBlobs, DiskSnapshots
from anagram.network.matching.hosting.gcs import (
    GCS_API_BASE_URL,
    MAX_BLOB_BYTES,
    MAX_LIST_PAGE_BYTES,
    MAX_METADATA_TOKEN_BYTES,
    MAX_SNAPSHOT_BYTES,
    MAX_TOKEN_EXPIRES_IN_SECONDS,
    METADATA_TOKEN_URL,
    GcsBlobs,
    GcsClient,
    GcsError,
    GcsSnapshots,
    MetadataTokenProvider,
    StaticTokenProvider,
    open_snapshot_stores,
    parse_gcs_uri,
)
from anagram.network.matching.trust import snapshot as snap

BUCKET = "anagram-enclave-state-01"
PREFIX = "prod/line-1/"
VALID_AID = "a1b2c3d4" * 4
VALID_BLOB_KEY = f"{VALID_AID}.000000000001"


@dataclass
class FakeGcsServer:
    """In-memory mock of the official GCS JSON API v1 with strict URL checking."""

    bucket: str = BUCKET
    expected_auth: str = "valid-bearer-value"
    page_size: int = 100
    ignore_delimiter: bool = False
    objects: dict[str, bytes] = field(default_factory=dict)
    requests: list[tuple[str, str, dict[str, str]]] = field(default_factory=list)

    def handle(self, request: httpx.Request) -> httpx.Response:
        assert request.headers.get("Accept-Encoding") == "identity"
        raw_path, _, raw_query = request.url.raw_path.decode("ascii").partition("?")
        params = dict(urllib.parse.parse_qsl(raw_query, keep_blank_values=True))
        self.requests.append((request.method, raw_path, params))

        auth = request.headers.get("Authorization")
        if auth != f"Bearer {self.expected_auth}":
            return httpx.Response(
                401,
                json={"error": {"code": 401, "message": "secret-backend-auth-error"}},
            )

        upload_prefix = f"/upload/storage/v1/b/{self.bucket}/o"
        api_prefix = f"/storage/v1/b/{self.bucket}/o"

        if request.method == "POST" and raw_path == upload_prefix:
            assert params.get("uploadType") == "media"
            name = params["name"]
            assert request.headers.get("Content-Type") == "application/octet-stream"
            self.objects[name] = request.content
            return httpx.Response(200, json={"name": name, "size": str(len(request.content))})

        if request.method == "GET" and raw_path == api_prefix:
            prefix = params.get("prefix", "")
            assert params.get("fields") == "items(name),nextPageToken"
            delimiter = params.get("delimiter")
            matched = sorted(
                name
                for name in self.objects
                if name.startswith(prefix)
                and (self.ignore_delimiter or not delimiter or delimiter not in name[len(prefix) :])
            )
            eff_page_size = self.page_size
            if "maxResults" in params:
                eff_page_size = min(eff_page_size, int(params["maxResults"]))
            start = int(params.get("pageToken", "0"))
            chunk = matched[start : start + eff_page_size]
            body: dict[str, object] = {}
            if chunk:
                body["items"] = [{"name": n} for n in chunk]
            next_start = start + eff_page_size
            if next_start < len(matched):
                body["nextPageToken"] = str(next_start)
            return httpx.Response(200, json=body)

        obj_prefix = f"{api_prefix}/"
        if raw_path.startswith(obj_prefix):
            encoded = raw_path[len(obj_prefix) :]
            # Enforce real GCS JSON API requirement: `/` inside object names must be `%2F`.
            assert "/" not in encoded, f"unencoded slash in object path: {raw_path}"
            name = urllib.parse.unquote(encoded)
            if request.method == "GET":
                if name not in self.objects:
                    return httpx.Response(404, json={"error": {"code": 404}})
                if params.get("alt") == "media":
                    return httpx.Response(200, content=self.objects[name])
                assert params.get("fields") == "name"
                return httpx.Response(200, json={"name": name})
            if request.method == "DELETE":
                if name not in self.objects:
                    return httpx.Response(404, json={"error": {"code": 404}})
                del self.objects[name]
                return httpx.Response(204)

        return httpx.Response(400, json={"error": {"code": 400}})

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def client(self, *, token: str | None = None) -> GcsClient:
        return GcsClient(
            self.bucket,
            token_provider=StaticTokenProvider(token or self.expected_auth),
            transport=self.transport(),
            sleep=lambda _: None,
        )


# ---------------------------------------------------------------------------
# 1. parse_gcs_uri
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("uri", "expected"),
    [
        ("gs://abc", ("abc", "")),
        ("gs://my-bucket", ("my-bucket", "")),
        ("gs://my-bucket/", ("my-bucket", "")),
        ("gs://a.b_c-1", ("a.b_c-1", "")),
        ("gs://" + "a" * 63, ("a" * 63, "")),
        ("gs://my-bucket/prod", ("my-bucket", "prod/")),
        ("gs://my-bucket/prod/", ("my-bucket", "prod/")),
        ("gs://my-bucket/prod/line-1", ("my-bucket", "prod/line-1/")),
        ("gs://my-bucket/prod/line-1/", ("my-bucket", "prod/line-1/")),
        ("gs://my-bucket/a/b/c/d", ("my-bucket", "a/b/c/d/")),
    ],
)
def test_parse_gcs_uri_valid(uri: str, expected: tuple[str, str]) -> None:
    assert parse_gcs_uri(uri) == expected


@pytest.mark.parametrize(
    "uri",
    [
        "",
        "/var/lib/anagram/snapshots",
        "https://storage.googleapis.com/my-bucket",
        "s3://my-bucket/prefix",
        "gs://",
        "gs:///",
        "gs:///prefix",
        "gs://ab",  # too short (< 3)
        "gs://" + "a" * 64,  # too long (> 63)
        "gs://My-Bucket",  # uppercase
        "gs://BUCKET/prefix",
        "gs://-my-bucket",  # leading hyphen
        "gs://my-bucket-",  # trailing hyphen
        "gs://.my-bucket",  # leading dot
        "gs://my-bucket.",  # trailing dot
        "gs://my..bucket",  # double dot in bucket
        "gs://my-bucket/..",
        "gs://my-bucket/a/../b",
        "gs://my-bucket/a/..",
        "gs://my-bucket/.",
        "gs://my-bucket/a/./b",
        "gs://my-bucket//",
        "gs://my-bucket//prod",
        "gs://my-bucket/prod//line-1",
        "gs://my-bucket/prod/line-1//",
        "gs://my-bucket?foo=1",
        "gs://my-bucket/prod?foo=1",
        "gs://my-bucket/prod#frag",
        "gs://my-bucket/prod\nline",
        "gs://my-bucket/prod\rline",
        "gs://my-bucket/prod\x00line",
        "gs://my-bucket/prod\tline",
        "gs://my-bucket/prod\x7fline",
    ],
)
def test_parse_gcs_uri_invalid(uri: str) -> None:
    with pytest.raises(ValueError):
        parse_gcs_uri(uri)


# ---------------------------------------------------------------------------
# 2. MetadataTokenProvider & 401 refresh
# ---------------------------------------------------------------------------


def test_metadata_token_provider_caching_and_expiry_refresh() -> None:
    now = 1_000.0
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        assert str(request.url) == METADATA_TOKEN_URL
        assert request.headers.get("Metadata-Flavor") == "Google"
        return httpx.Response(200, json={"access_token": f"tok-{calls}", "expires_in": 300})

    with MetadataTokenProvider(
        transport=httpx.MockTransport(handler),
        clock=lambda: now,
    ) as provider:
        assert provider.token() == "tok-1"
        assert calls == 1
        # Still inside validity window (< 1000 + 300 - 60 = 1240).
        now = 1_239.5
        assert provider.token() == "tok-1"
        assert calls == 1
        # At refresh margin boundary (1240.0), fetches fresh token.
        now = 1_240.0
        assert provider.token() == "tok-2"
        assert calls == 2
        # Token must never leak in repr().
        assert "tok-2" not in repr(provider)


@pytest.mark.parametrize(
    "payload",
    [
        {"access_token": "tok-bool-true", "expires_in": True},
        {"access_token": "tok-bool-false", "expires_in": False},
        {"access_token": "tok-zero", "expires_in": 0},
        {"access_token": "tok-neg", "expires_in": -10},
        {"access_token": "tok-str", "expires_in": "300"},
        {"access_token": "", "expires_in": 300},
        {"access_token": "bad token\n", "expires_in": 300},
        {"access_token": 12345, "expires_in": 300},
        {"expires_in": 300},
        {"access_token": "tok-missing-exp"},
        ["not-a-dict"],
    ],
)
def test_metadata_token_provider_rejects_invalid_payloads(payload: object) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    with MetadataTokenProvider(transport=httpx.MockTransport(handler)) as provider:
        with pytest.raises(GcsError) as exc_info:
            provider.token()
        assert "tok-" not in str(exc_info.value)


def test_metadata_token_provider_rejects_non_finite_and_redirects_without_leaking_body() -> None:
    canary_body = "CANARY_METADATA_BODY_XYZ"

    # Non-200 response never leaks response body.
    with MetadataTokenProvider(
        transport=httpx.MockTransport(lambda _: httpx.Response(500, text=canary_body))
    ) as provider:
        with pytest.raises(GcsError) as exc_info:
            provider.token()
        assert canary_body not in str(exc_info.value)
        assert "500" in str(exc_info.value)

    # 302 redirect is NOT followed (follow_redirects=False).
    with MetadataTokenProvider(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                302, headers={"Location": "http://evil.example/steal"}, text=canary_body
            )
        )
    ) as provider:
        with pytest.raises(GcsError) as exc_info:
            provider.token()
        assert "302" in str(exc_info.value)
        assert canary_body not in str(exc_info.value)

    # Non-JSON response fails cleanly.
    with MetadataTokenProvider(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, text=canary_body))
    ) as provider:
        with pytest.raises(GcsError) as exc_info:
            provider.token()
        assert canary_body not in str(exc_info.value)

    # Non-finite float (Infinity) fails cleanly.
    with MetadataTokenProvider(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200,
                content=b'{"access_token": "tok-inf", "expires_in": Infinity}',
                headers={"Content-Type": "application/json"},
            )
        )
    ) as provider:
        with pytest.raises(GcsError):
            provider.token()


def test_metadata_token_provider_force_refresh_dedup_concurrent() -> None:
    """Concurrent 401 threads calling force_refresh(stale_token) trigger only one refresh."""
    calls = 0
    fetch_started = threading.Event()
    release_fetch = threading.Event()

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 2:
            fetch_started.set()
            release_fetch.wait(timeout=5.0)
        return httpx.Response(200, json={"access_token": f"tok-{calls}", "expires_in": 3600})

    with MetadataTokenProvider(
        transport=httpx.MockTransport(handler),
        clock=lambda: 100.0,
    ) as provider:
        stale = provider.token()
        assert stale == "tok-1"
        assert calls == 1

        results: list[str] = []
        errors: list[BaseException] = []

        def worker() -> None:
            try:
                results.append(provider.force_refresh(stale_token=stale))
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        assert fetch_started.wait(timeout=5.0)
        t2.start()
        # Let t2 block on the lock while t1 completes the refresh.
        release_fetch.set()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)

        assert errors == []
        assert results == ["tok-2", "tok-2"]
        assert calls == 2

        # Unconditional force_refresh(None) always fetches a new token.
        assert provider.force_refresh() == "tok-3"
        assert calls == 3


def test_gcs_client_refreshes_token_once_on_401() -> None:
    meta_calls = 0

    def meta_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal meta_calls
        meta_calls += 1
        return httpx.Response(200, json={"access_token": f"tok-{meta_calls}", "expires_in": 3600})

    gcs_tokens_seen: list[str | None] = []

    def gcs_handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization")
        gcs_tokens_seen.append(auth)
        if auth == "Bearer tok-1":
            return httpx.Response(401, text="SECRET_401_BODY")
        return httpx.Response(200, content=b"payload-bytes")

    provider = MetadataTokenProvider(transport=httpx.MockTransport(meta_handler))
    with GcsClient(
        BUCKET,
        token_provider=provider,
        transport=httpx.MockTransport(gcs_handler),
        sleep=lambda _: None,
    ) as client:
        assert client.get("snapshots/000000000000.snapshot") == b"payload-bytes"
        assert gcs_tokens_seen == ["Bearer tok-1", "Bearer tok-2"]
        assert meta_calls == 2
    provider.close()


def test_gcs_client_persistent_401_fails_without_leaking_token_or_body() -> None:
    canary_bearer = "ya29.CANARY_BEARER_VALUE"
    canary_body = "CANARY_UPSTREAM_ERROR_BODY"
    gcs_calls = 0

    def gcs_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal gcs_calls
        gcs_calls += 1
        return httpx.Response(401, text=canary_body)

    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider(canary_bearer),
        transport=httpx.MockTransport(gcs_handler),
        sleep=lambda _: None,
    ) as client:
        with pytest.raises(GcsError) as exc_info:
            client.get("snapshots/000000000000.snapshot")
        msg = str(exc_info.value)
        assert "401" in msg
        assert canary_bearer not in msg
        assert canary_body not in msg
        # Initial attempt + single 401 refresh retry = 2 calls total.
        assert gcs_calls == 2


def test_trust_env_disabled_ignores_proxy_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    with MetadataTokenProvider(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, json={"access_token": "tok", "expires_in": 600})
        )
    ) as provider:
        assert provider._http._trust_env is False
        assert provider.token() == "tok"

    server = FakeGcsServer()
    with server.client() as client:
        assert client._http._trust_env is False
        assert client.exists("snapshots/000000000000.snapshot") is False


# ---------------------------------------------------------------------------
# 3. GcsSnapshots & GcsBlobs CRUD, encoding, metadata __contains__, pagination, retries
# ---------------------------------------------------------------------------


def test_gcs_snapshots_crud_percent_encoding_and_metadata_contains() -> None:
    server = FakeGcsServer()
    with server.client() as client:
        snaps = GcsSnapshots(client, PREFIX)
        assert snaps.prefix == "prod/line-1/snapshots/"
        assert list(snaps) == []
        assert len(snaps) == 0
        assert 0 not in snaps

        # Put & verify nested prefix object name is stored properly.
        snaps[0] = b"snap-zero"
        snaps[42] = b"snap-forty-two"
        assert "prod/line-1/snapshots/000000000000.snapshot" in server.objects
        assert "prod/line-1/snapshots/000000000042.snapshot" in server.objects

        # Metadata-only `__contains__`: MUST use `?fields=name`, NEVER `alt=media`!
        server.requests.clear()
        assert 42 in snaps
        assert 99 not in snaps
        assert server.requests == [
            (
                "GET",
                f"/storage/v1/b/{BUCKET}/o/prod%2Fline-1%2Fsnapshots%2F000000000042.snapshot",
                {"fields": "name"},
            ),
            (
                "GET",
                f"/storage/v1/b/{BUCKET}/o/prod%2Fline-1%2Fsnapshots%2F000000000099.snapshot",
                {"fields": "name"},
            ),
        ]

        # Download uses `alt=media` and `%2F`-encoded path.
        server.requests.clear()
        assert snaps[42] == b"snap-forty-two"
        assert server.requests == [
            (
                "GET",
                f"/storage/v1/b/{BUCKET}/o/prod%2Fline-1%2Fsnapshots%2F000000000042.snapshot",
                {"alt": "media"},
            ),
        ]

        # Stray untrusted objects in the bucket are strictly ignored by __iter__ / __len__.
        server.objects["prod/line-1/snapshots/readme.txt"] = b"junk"
        server.objects["prod/line-1/snapshots/1.snapshot"] = b"wrong-width"
        server.objects["prod/line-1/snapshots/000000000007.snapshot.bak"] = b"bak"
        server.objects["prod/line-1/snapshots/000000000008.snapshot\n"] = b"newline"
        server.objects["prod/line-1/snapshots/nested/000000000009.snapshot"] = b"nested"
        server.objects["prod/line-1/snapshots/-00000000001.snapshot"] = b"neg"
        server.objects["other/snapshots/000000000005.snapshot"] = b"other-prefix"

        assert list(snaps) == [0, 42]
        assert len(snaps) == 2

        # Delete & 404 -> KeyError.
        del snaps[0]
        assert 0 not in snaps
        with pytest.raises(KeyError):
            _ = snaps[0]
        with pytest.raises(KeyError):
            del snaps[0]

        # Reject bool, negative, > 12-digit, and non-int keys without making HTTP calls.
        server.requests.clear()
        for bad in (True, False, -1, 10**12, "0", None):
            assert bad not in snaps
            with pytest.raises(KeyError):
                _ = snaps[bad]  # type: ignore[index]
            with pytest.raises(KeyError):
                snaps[bad] = b"x"  # type: ignore[index]
            with pytest.raises(KeyError):
                del snaps[bad]  # type: ignore[attr-defined]
        assert server.requests == []


def test_gcs_blobs_crud_validation_and_stray_filtering() -> None:
    server = FakeGcsServer()
    with server.client() as client:
        blobs = GcsBlobs(client, PREFIX)
        assert blobs.prefix == "prod/line-1/blobs/"
        assert list(blobs) == []
        assert len(blobs) == 0

        k1 = blob_key(VALID_AID, 1)
        k2 = blob_key(VALID_AID, 2)
        blobs[k1] = b"blob-1"
        blobs[k2] = b"blob-2"
        assert f"prod/line-1/blobs/{k1}.blob" in server.objects

        # Metadata-only `__contains__` with `%2F` encoding.
        server.requests.clear()
        assert k1 in blobs
        assert server.requests == [
            (
                "GET",
                f"/storage/v1/b/{BUCKET}/o/prod%2Fline-1%2Fblobs%2F{k1}.blob",
                {"fields": "name"},
            ),
        ]
        assert blobs[k1] == b"blob-1"

        # Stray untrusted objects ignored in `__iter__` and `__len__`.
        server.objects["prod/line-1/blobs/readme.txt"] = b"junk"
        server.objects[f"prod/line-1/blobs/nested/{k1}.blob"] = b"nested"
        server.objects[f"prod/line-1/blobs/{k1}.blob.tmp"] = b"tmp"
        server.objects[f"prod/line-1/blobs/{k1}\n.blob"] = b"newline"
        server.objects[f"prod/line-1/blobs/{VALID_AID.upper()}.000000000003.blob"] = b"upper"
        server.objects[f"other/blobs/{VALID_AID}.000000000004.blob"] = b"other-prefix"

        assert list(blobs) == [k1, k2]
        assert len(blobs) == 2

        del blobs[k1]
        assert k1 not in blobs
        with pytest.raises(KeyError):
            _ = blobs[k1]
        with pytest.raises(KeyError):
            del blobs[k1]

        # Invalid BLOB_KEY values rejected locally with ZERO HTTP requests.
        server.requests.clear()
        for bad in (
            "../escape",
            "subject-hex",
            "zz" * 16 + ".000000000001",
            "a" * 32 + ".1",
            VALID_BLOB_KEY + "\n",
            VALID_AID.upper() + ".000000000001",
            123,
            None,
        ):
            assert bad not in blobs
            with pytest.raises(KeyError):
                _ = blobs[bad]  # type: ignore[index]
            with pytest.raises(KeyError):
                blobs[bad] = b"x"  # type: ignore[index]
            with pytest.raises(KeyError):
                del blobs[bad]  # type: ignore[attr-defined]
        assert server.requests == []


def test_gcs_list_pagination_and_empty_prefix() -> None:
    server = FakeGcsServer(page_size=2)
    with server.client() as client:
        snaps = GcsSnapshots(client, "empty-prefix")
        # Empty bucket returns `{}` without `"items"`.
        assert list(snaps) == []

        snaps = GcsSnapshots(client, PREFIX)
        for counter in (10, 2, 7, 1, 5):
            snaps[counter] = f"snap-{counter}".encode()

        server.requests.clear()
        assert [c for c in snaps] == [1, 2, 5, 7, 10]
        # 5 items with page_size=2 -> 3 list pages fetched in one iteration pass.
        assert len(server.requests) == 3
        assert "pageToken" not in server.requests[0][2]
        assert server.requests[1][2]["pageToken"] == "2"
        assert server.requests[2][2]["pageToken"] == "4"


def test_gcs_list_guards_against_repeated_and_infinite_page_tokens() -> None:
    # Repeated nextPageToken loop guard.
    def repeating_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "items": [{"name": "snapshots/000000000001.snapshot"}],
                "nextPageToken": "loop-token",
            },
        )

    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(repeating_handler),
        sleep=lambda _: None,
    ) as client:
        with pytest.raises(GcsError, match="repeated nextPageToken"):
            client.list_names("snapshots/")

    # Unique tokens forever -> max_list_pages guard.
    page_num = 0

    def infinite_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal page_num
        page_num += 1
        return httpx.Response(
            200,
            json={
                "items": [{"name": f"snapshots/{page_num:012d}.snapshot"}],
                "nextPageToken": f"page-{page_num}",
            },
        )

    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(infinite_handler),
        sleep=lambda _: None,
        max_list_pages=3,
    ) as client:
        with pytest.raises(GcsError, match="maximum page limit"):
            client.list_names("snapshots/")
        assert page_num == 3


def test_gcs_transient_503_and_connect_error_retries() -> None:
    sleeps: list[float] = []
    attempts = 0

    def flaky_503(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            return httpx.Response(503, text="SECRET_503_BODY")
        return httpx.Response(200, content=b"recovered")

    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(flaky_503),
        sleep=sleeps.append,
    ) as client:
        assert client.get("snapshots/000000000001.snapshot") == b"recovered"
        assert attempts == 3
        assert sleeps == [0.25, 0.5]

    # Exhausting all 3 attempts on 503 raises GcsError without leaking body.
    sleeps.clear()
    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(lambda _: httpx.Response(503, text="SECRET_503_BODY")),
        sleep=sleeps.append,
    ) as client:
        with pytest.raises(GcsError) as exc_info:
            client.get("snapshots/000000000001.snapshot")
        assert "503" in str(exc_info.value)
        assert "SECRET_503_BODY" not in str(exc_info.value)
        assert len(sleeps) == 2

    # Transient ConnectError recovers on retry.
    net_attempts = 0
    sleeps.clear()

    def flaky_connect(request: httpx.Request) -> httpx.Response:
        nonlocal net_attempts
        net_attempts += 1
        if net_attempts == 1:
            raise httpx.ConnectError("connection reset", request=request)
        if net_attempts == 2:
            raise httpx.TimeoutException("read timeout", request=request)
        return httpx.Response(200, content=b"ok-after-net-retry")

    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(flaky_connect),
        sleep=sleeps.append,
    ) as client:
        assert client.get("snapshots/000000000001.snapshot") == b"ok-after-net-retry"
        assert net_attempts == 3
        assert sleeps == [0.25, 0.5]

    # Redirects are never followed (follow_redirects=False).
    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(
            lambda _: httpx.Response(302, headers={"Location": "https://evil.example/steal"})
        ),
        sleep=lambda _: None,
    ) as client:
        with pytest.raises(GcsError, match="302"):
            client.get("snapshots/000000000001.snapshot")


def test_gcs_client_constructor_validation() -> None:
    for bad_base in (
        "http://storage.googleapis.com",
        "https:///no-host",
        "https://user:pass@storage.googleapis.com",
        "https://storage.googleapis.com?foo=1",
        "https://storage.googleapis.com#frag",
        "https://storage.googleapis.com\n",
    ):
        with pytest.raises(ValueError):
            GcsClient(BUCKET, base_url=bad_base)
    for bad_meta_url in (
        "file:///etc/passwd",
        "http:///no-host/token",
        "http://user:pass@metadata.google.internal/token",
        "http://metadata.google.internal/token#frag",
        "http://metadata.google.internal/token\n",
    ):
        with pytest.raises(ValueError):
            MetadataTokenProvider(url=bad_meta_url)
    with pytest.raises(ValueError, match="bucket"):
        GcsClient("INVALID_BUCKET")
    with pytest.raises(ValueError, match="max_attempts"):
        GcsClient(BUCKET, max_attempts=0)
    with pytest.raises(ValueError, match="max_list_pages"):
        GcsClient(BUCKET, max_list_pages=0)
    assert GCS_API_BASE_URL == "https://storage.googleapis.com"


def test_open_snapshot_stores_local_and_gcs(tmp_path: Path) -> None:
    # Local directory uses lazy DiskSnapshots / DiskBlobs import.
    local_snaps, local_blobs, local_close = open_snapshot_stores(tmp_path / "snaps")
    assert isinstance(local_snaps, DiskSnapshots)
    assert isinstance(local_blobs, DiskBlobs)
    local_snaps[0] = b"local-snap"
    local_blobs[VALID_BLOB_KEY] = b"local-blob"
    assert local_snaps[0] == b"local-snap"
    assert local_blobs[VALID_BLOB_KEY] == b"local-blob"
    local_close()

    # Local path rejects external GcsClient.
    server = FakeGcsServer()
    with server.client() as client:
        with pytest.raises(ValueError, match="gs://"):
            open_snapshot_stores(tmp_path / "snaps", client=client)

        # Mismatched bucket URI rejects external GcsClient.
        with pytest.raises(ValueError, match="bucket"):
            open_snapshot_stores("gs://different-bucket/prefix", client=client)

        # Matching GCS URI returns GcsSnapshots & GcsBlobs sharing the injected client.
        gcs_snaps, gcs_blobs, gcs_close = open_snapshot_stores(
            f"gs://{BUCKET}/prod/line-1", client=client
        )
        assert isinstance(gcs_snaps, GcsSnapshots)
        assert isinstance(gcs_blobs, GcsBlobs)
        assert gcs_snaps.prefix == "prod/line-1/snapshots/"
        assert gcs_blobs.prefix == "prod/line-1/blobs/"
        gcs_snaps[1] = b"gcs-snap"
        gcs_blobs[VALID_BLOB_KEY] = b"gcs-blob"
        assert gcs_snaps[1] == b"gcs-snap"
        assert gcs_blobs[VALID_BLOB_KEY] == b"gcs-blob"
        gcs_close()

    # Without injected client, open_snapshot_stores creates & closes its own GcsClient.
    snaps_auto, blobs_auto, close_auto = open_snapshot_stores(f"gs://{BUCKET}/auto")
    assert isinstance(snaps_auto, GcsSnapshots)
    assert isinstance(blobs_auto, GcsBlobs)
    close_auto()


# ---------------------------------------------------------------------------
# 4. End-to-end Journal + ArchiveStore + VectorIndex round-trip over GCS
# ---------------------------------------------------------------------------


class _CountingEmbedder:
    def __init__(self) -> None:
        self._inner = FakeEmbedder(dim=64)
        self.calls = 0

    def embed_line(self, line: JsonObject) -> list[int]:
        self.calls += 1
        return self._inner.embed(str(line["text"]))

    def embed_lines(self, lines: Sequence[JsonObject]) -> list[list[int]]:
        return [self.embed_line(line) for line in lines]


def _make_card(idx: int, text: str) -> JsonObject:
    return {
        "class": "method",
        "concepts": [101, 200 + idx],
        "id": pack_v2.make_card_id(f"gcs-e2e-card-{idx}"),
        "kind": "solved_problem",
        "scope": "both",
        "text": text,
        "types": ["research_fit"],
        "year": 2025,
    }


def test_end_to_end_journal_archive_and_standby_vector_reload_over_gcs() -> None:
    """Writer seals Tier-1 epochs + Tier-2 vector-cached blobs to GCS, cosigns & GCs
    superseded epochs/blobs, and a separate standby reloads full ledger state + vector
    index directly from the same GCS bucket without re-embedding."""
    server = FakeGcsServer(page_size=2)
    line_id = "11" * 16
    state_key = aead.new_key()
    embed_digest = "sha256:" + "ab" * 32
    subject = "cc" * 32

    def seal(counter: int, body: bytes) -> bytes:
        size = next(s for s in SNAPSHOT_SIZES if s >= len(body) + 4)
        return snap.seal(state_key, line_id, counter, size, body)

    def unseal(counter: int, sealed: bytes) -> bytes:
        head, body = snap.open_snapshot(state_key, sealed)
        assert head["counter"] == counter and head["line_id"] == line_id
        return body

    c1 = _make_card(1, "Cryo-EM single particle reconstruction pipeline for membrane proteins")
    c2 = _make_card(2, "Molecular dynamics free energy perturbation for kinase inhibitors")
    c3 = _make_card(3, "Spatial transcriptomics alignment and cell type deconvolution")

    with server.client() as writer_client, server.client() as standby_client:
        writer_snaps, writer_blobs, _ = open_snapshot_stores(
            f"gs://{BUCKET}/{PREFIX}", client=writer_client
        )
        writer_embedder = _CountingEmbedder()
        writer_archive = ArchiveStore(
            writer_blobs, embedder=writer_embedder, embed_digest=embed_digest
        )
        writer_journal = Journal(
            snapshots=writer_snaps,
            blobs=writer_blobs,
            seal=seal,
            unseal=unseal,
        )

        # Epoch 0: seq=1 with 2 cards.
        d1: JsonObject = {
            "archive_root": pack_v2.compute_archive_root([c1, c2]),
            "base_seq": 0,
            "deletes": [],
            "seq": 1,
            "upserts": sorted([c1, c2], key=lambda c: c["id"]),
        }
        aid1, seq1, root1, subkey1, cards1, vecs1 = writer_archive.apply_delta_with_vectors(
            None, d1, "person"
        )
        assert writer_embedder.calls == 2
        writer_journal.ledger.keep_pack(
            subject,
            {"reply_key": "dd" * 32, "version": 1},
            {},
            True,
            "node-a",
            1_795_608_000,
            archive_id=aid1,
            archive_seq=seq1,
            archive_root=root1,
            archive_subkey=subkey1,
            archive_embed_digest=embed_digest,
        )
        ep0, _ = writer_journal.epoch()
        assert ep0 == 0
        writer_journal.cosign(ep0)

        # Epoch 1: seq=2 adds c3 (reuses cached vectors for c1 & c2!).
        d2: JsonObject = {
            "archive_root": pack_v2.compute_archive_root([c1, c2, c3]),
            "base_seq": 1,
            "deletes": [],
            "seq": 2,
            "upserts": [c3],
        }
        aid2, seq2, root2, subkey2, cards2, vecs2 = writer_archive.apply_delta_with_vectors(
            writer_journal.ledger.subjects[subject], d2, "person"
        )
        assert aid2 == aid1 and seq2 == 2
        assert writer_embedder.calls == 3  # only c3 newly embedded
        writer_journal.ledger.keep_pack(
            subject,
            {"reply_key": "dd" * 32, "version": 2},
            {},
            True,
            "node-a",
            1_795_608_600,
            archive_id=aid2,
            archive_seq=seq2,
            archive_root=root2,
            archive_subkey=subkey2,
            archive_embed_digest=embed_digest,
        )
        ep1, _ = writer_journal.epoch()
        assert ep1 == 1
        writer_journal.cosign(ep1)

        # After cosign(1): epoch 0 snapshot and superseded seq=1 blob were GC'd from GCS!
        assert list(writer_snaps) == [1]
        assert list(writer_blobs) == [blob_key(aid1, 2)]
        assert set(server.objects) == {
            f"{PREFIX}snapshots/000000000001.snapshot",
            f"{PREFIX}blobs/{blob_key(aid1, 2)}.blob",
        }
        # Verify zero plaintext card text or subject key leaks into GCS object names or ciphertexts.
        for obj_name, raw_bytes in server.objects.items():
            assert subject not in obj_name
            assert b"Cryo-EM" not in raw_bytes
            assert b"transcriptomics" not in raw_bytes

        # Standby opens fresh GCS stores against the exact same bucket/prefix and reloads state.
        standby_snaps, standby_blobs, _ = open_snapshot_stores(
            f"gs://{BUCKET}/{PREFIX}", client=standby_client
        )
        assert 1 in standby_snaps
        standby_journal = Journal(
            cosigned=1,
            snapshots=standby_snaps,
            blobs=standby_blobs,
            seal=seal,
            unseal=unseal,
        )
        standby_journal.restart()

        restored_subj = standby_journal.ledger.subjects[subject]
        assert restored_subj.archive_id == aid1
        assert restored_subj.archive_seq == 2
        assert restored_subj.archive_root == root2
        assert restored_subj.archive_embed_digest == embed_digest

        # Standby loads Tier-2 cards + cached vectors from GCS with ZERO re-embedding!
        standby_embedder = _CountingEmbedder()
        standby_archive = ArchiveStore(
            standby_blobs, embedder=standby_embedder, embed_digest=embed_digest
        )
        reloaded_cards, reloaded_vecs = standby_archive.load_with_vectors(restored_subj)
        assert standby_embedder.calls == 0
        assert reloaded_cards == cards2
        assert np.array_equal(reloaded_vecs, vecs2)

        # Rebuild standby VectorIndex and verify query matches the restored archive cards.
        standby_index = VectorIndex()
        standby_index.upsert_subject(subject, reloaded_cards, reloaded_vecs)
        assert standby_index.subject_count() == 1
        assert standby_index.card_count() == 3
        query_vec = FakeEmbedder(dim=64).embed("Spatial transcriptomics deconvolution")
        hits = standby_index.query(query_vec, top_k=3)
        assert hits
        top_score, top_subject, top_card_id = hits[0]
        assert top_score > 0.0
        assert top_subject == subject
        assert top_card_id == c3["id"]
        assert json.dumps(reloaded_cards[c3["id"]], sort_keys=True) == json.dumps(
            c3, sort_keys=True
        )


# ---------------------------------------------------------------------------
# 5. TEE security audit regression tests (HIGH-1..3, MEDIUM-1..3, LOW-1..3)
# ---------------------------------------------------------------------------


class _UnreadGuardStream(httpx.SyncByteStream):
    """Stream that fails if iterated and records whether close() was called."""

    def __init__(self) -> None:
        self.closed = False

    def __iter__(self) -> Iterator[bytes]:
        raise AssertionError("non-2xx response body must not be read")

    def close(self) -> None:
        self.closed = True


class _ChunkStream(httpx.SyncByteStream):
    """Chunked stream without Content-Length for testing streaming size caps."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks
        self.chunks_read = 0
        self.closed = False

    def __iter__(self) -> Iterator[bytes]:
        for chunk in self._chunks:
            self.chunks_read += 1
            yield chunk

    def close(self) -> None:
        self.closed = True


def test_accept_encoding_identity_and_non_2xx_stream_closed_unread() -> None:
    """HIGH-1: Accept-Encoding: identity on all calls; non-2xx closes stream without reading."""
    meta_stream = _UnreadGuardStream()

    def meta_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("Accept-Encoding") == "identity"
        return httpx.Response(500, stream=meta_stream)

    with MetadataTokenProvider(transport=httpx.MockTransport(meta_handler)) as provider:
        with pytest.raises(GcsError, match="500"):
            provider.token()
    assert meta_stream.closed is True

    gcs_stream = _UnreadGuardStream()

    def gcs_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("Accept-Encoding") == "identity"
        return httpx.Response(404, stream=gcs_stream)

    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(gcs_handler),
        sleep=lambda _: None,
    ) as client:
        with pytest.raises(KeyError):
            client.get("snapshots/000000000000.snapshot")
    assert gcs_stream.closed is True


@pytest.mark.parametrize("encoding", ["gzip", "br", "deflate", "identity, gzip"])
def test_compressed_content_encoding_rejected_everywhere(encoding: str) -> None:
    """HIGH-1: Reject any Content-Encoding other than absent or 'identity' before reading."""
    gz_meta = gzip.compress(b'{"access_token":"tok","expires_in":300}')
    meta_stream = _ChunkStream([gz_meta])
    with MetadataTokenProvider(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200,
                stream=meta_stream,
                headers={"Content-Encoding": encoding},
            )
        )
    ) as provider:
        with pytest.raises(GcsError, match="Content-Encoding"):
            provider.token()
    assert meta_stream.chunks_read == 0
    assert meta_stream.closed is True

    gz_list = gzip.compress(b'{"items":[]}')

    def gcs_compressed(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            stream=_ChunkStream([gz_list]),
            headers={"Content-Encoding": encoding},
        )

    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(gcs_compressed),
        sleep=lambda _: None,
    ) as client:
        with pytest.raises(GcsError, match="Content-Encoding"):
            client.get("snapshots/000000000000.snapshot")
        with pytest.raises(GcsError, match="Content-Encoding"):
            client.exists("snapshots/000000000000.snapshot")
        with pytest.raises(GcsError, match="Content-Encoding"):
            client.list_names("snapshots/")


def test_bounded_streaming_size_caps_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    """HIGH-1: Enforce strict byte caps on metadata, snapshots, blobs, and list pages."""
    # 1. Oversized metadata response via streaming chunks stops early.
    meta_chunks = _ChunkStream([b"x" * 8192, b"x" * 8192, b"x" * 8192, b"x" * 8192])
    with MetadataTokenProvider(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=meta_chunks))
    ) as provider:
        with pytest.raises(GcsError, match="maximum size"):
            provider.token()
    assert meta_chunks.closed is True
    assert meta_chunks.chunks_read == 3  # stopped immediately once > 16 KiB

    # 2. Oversized metadata response rejected upfront via Content-Length.
    guard = _UnreadGuardStream()
    with MetadataTokenProvider(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200,
                headers={"Content-Length": str(MAX_METADATA_TOKEN_BYTES + 1)},
                stream=guard,
            )
        )
    ) as provider:
        with pytest.raises(GcsError, match="maximum size"):
            provider.token()
    assert guard.closed is True

    # 3. Oversized snapshot (> MAX_SNAPSHOT_BYTES) rejected upfront via Content-Length.
    snap_guard = _UnreadGuardStream()
    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200,
                headers={"Content-Length": str(MAX_SNAPSHOT_BYTES + 1)},
                stream=snap_guard,
            )
        ),
        sleep=lambda _: None,
    ) as client:
        snaps = GcsSnapshots(client, PREFIX)
        with pytest.raises(GcsError, match="maximum size"):
            _ = snaps[0]
    assert snap_guard.closed is True

    # 4. Oversized blob (> MAX_BLOB_BYTES) rejected upfront via Content-Length AND streaming.
    blob_guard = _UnreadGuardStream()
    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200,
                headers={"Content-Length": str(MAX_BLOB_BYTES + 1)},
                stream=blob_guard,
            )
        ),
        sleep=lambda _: None,
    ) as client:
        blobs = GcsBlobs(client, PREFIX)
        with pytest.raises(GcsError, match="maximum size"):
            _ = blobs[VALID_BLOB_KEY]
    assert blob_guard.closed is True

    monkeypatch.setattr(gcs_mod, "MAX_BLOB_BYTES", 32)
    blob_chunks = _ChunkStream([b"a" * 20, b"b" * 20, b"c" * 20])
    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=blob_chunks)),
        sleep=lambda _: None,
    ) as client:
        blobs = GcsBlobs(client, PREFIX)
        with pytest.raises(GcsError, match="maximum size"):
            _ = blobs[VALID_BLOB_KEY]
    assert blob_chunks.closed is True
    assert blob_chunks.chunks_read == 2

    # 5. Oversized list page (> MAX_LIST_PAGE_BYTES) rejected upfront.
    list_guard = _UnreadGuardStream()
    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200,
                headers={"Content-Length": str(MAX_LIST_PAGE_BYTES + 1)},
                stream=list_guard,
            )
        ),
        sleep=lambda _: None,
    ) as client:
        with pytest.raises(GcsError, match="maximum size"):
            client.list_names("snapshots/")
    assert list_guard.closed is True


def test_list_delimiter_and_next_page_token_validation() -> None:
    """HIGH-1: GcsSnapshots/GcsBlobs send delimiter='/' and reject bad nextPageToken."""
    # Even if an untrusted server ignores delimiter='/', client regex still filters nested names.
    server = FakeGcsServer(ignore_delimiter=True)
    server.objects[f"{PREFIX}snapshots/000000000001.snapshot"] = b"ok"
    server.objects[f"{PREFIX}snapshots/nested/000000000002.snapshot"] = b"nested"
    server.objects[f"{PREFIX}blobs/{VALID_BLOB_KEY}.blob"] = b"ok-blob"
    server.objects[f"{PREFIX}blobs/nested/{VALID_BLOB_KEY}.blob"] = b"nested-blob"

    with server.client() as client:
        snaps = GcsSnapshots(client, PREFIX)
        blobs = GcsBlobs(client, PREFIX)
        server.requests.clear()
        assert [c for c in snaps] == [1]
        assert server.requests[-1][2]["delimiter"] == "/"
        server.requests.clear()
        assert [k for k in blobs] == [VALID_BLOB_KEY]
        assert server.requests[-1][2]["delimiter"] == "/"

    # Oversized and control-char nextPageToken rejected fail-closed.
    for bad_token in ("x" * 4097, "bad\ntoken", "bad\x00token"):
        with GcsClient(
            BUCKET,
            token_provider=StaticTokenProvider("tok"),
            transport=httpx.MockTransport(
                lambda _, tok=bad_token: httpx.Response(
                    200, json={"items": [], "nextPageToken": tok}
                )
            ),
            sleep=lambda _: None,
        ) as client:
            with pytest.raises(GcsError, match="nextPageToken"):
                client.list_names("snapshots/")


@pytest.mark.parametrize(
    "bad_bearer",
    [
        "tok-\u00e9",
        "tok-\u2603",
        "tok with space",
        "a" * 8193,
    ],
)
def test_bearer_token_rejects_non_ascii_and_oversized_without_leaking(bad_bearer: str) -> None:
    """HIGH-2: Printable US-ASCII <= 8192 chars only; never leaks token value."""
    with pytest.raises(GcsError) as exc_static:
        StaticTokenProvider(bad_bearer)
    assert bad_bearer not in str(exc_static.value)

    with MetadataTokenProvider(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, json={"access_token": bad_bearer, "expires_in": 300})
        )
    ) as provider:
        with pytest.raises(GcsError) as exc_meta:
            provider.token()
        assert bad_bearer not in str(exc_meta.value)


def test_object_name_rejects_dot_segments_and_oversized_names() -> None:
    """HIGH-3: Reject '.', '..', and >1024 UTF-8 byte object names before HTTP calls."""
    server = FakeGcsServer()
    with server.client() as client:
        for bad_name in ("", ".", "..", "a" * 1025, "\u00e9" * 513, "bad\nname"):
            with pytest.raises(ValueError, match="object name"):
                client.get(bad_name)
            with pytest.raises(ValueError, match="object name"):
                client.exists(bad_name)
            with pytest.raises(ValueError, match="object name"):
                client.delete(bad_name)
            with pytest.raises(ValueError, match="object name"):
                client.put(bad_name, b"x")
    assert server.requests == []


def test_metadata_expires_in_overflow_clamping_and_json_recursion_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """MEDIUM-1: Handle OverflowError on huge int, clamp expires_in, catch RecursionError."""
    # 1. OverflowError on 10**400 -> GcsError.
    raw_overflow = b'{"access_token": "tok-overflow", "expires_in": ' + b"1" + b"0" * 400 + b"}"
    with MetadataTokenProvider(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, content=raw_overflow))
    ) as provider:
        with pytest.raises(GcsError, match="overflow"):
            provider.token()

    # 2. Huge finite expires_in is clamped to MAX_TOKEN_EXPIRES_IN_SECONDS (86400s).
    now = 1_000.0
    calls = 0

    def huge_exp_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json={"access_token": f"tok-{calls}", "expires_in": 10_000_000})

    with MetadataTokenProvider(
        transport=httpx.MockTransport(huge_exp_handler),
        clock=lambda: now,
    ) as provider:
        assert provider.token() == "tok-1"
        now = 1_000.0 + MAX_TOKEN_EXPIRES_IN_SECONDS - 61.0
        assert provider.token() == "tok-1"
        assert calls == 1
        now = 1_000.0 + MAX_TOKEN_EXPIRES_IN_SECONDS - 60.0
        assert provider.token() == "tok-2"
        assert calls == 2

    # 3. Real deeply nested JSON triggers RecursionError -> caught as GcsError in list_names.
    deep_json = (b"[" * 100_000) + (b"]" * 100_000)
    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(lambda _: httpx.Response(200, content=deep_json)),
        sleep=lambda _: None,
    ) as client:
        with pytest.raises(GcsError, match="valid JSON"):
            client.list_names("snapshots/")

    # And RecursionError during metadata JSON parsing is also caught cleanly as GcsError.
    def _boom_recursion(_raw: object) -> object:
        raise RecursionError("deeply nested")

    monkeypatch.setattr(gcs_mod.json, "loads", _boom_recursion)
    with MetadataTokenProvider(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, content=b"{}"))
    ) as provider:
        with pytest.raises(GcsError, match="valid JSON"):
            provider.token()


def test_delete_idempotent_on_transient_retry_but_raises_on_first_404() -> None:
    """MEDIUM-2: 404 after transient retry succeeds; first-attempt or post-401 404 -> KeyError."""
    # Case A: 503 then 404 -> idempotent success!
    seq_a = [httpx.Response(503), httpx.Response(404)]
    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(lambda _: seq_a.pop(0)),
        sleep=lambda _: None,
    ) as client:
        client.delete("snapshots/000000000001.snapshot")
    assert seq_a == []

    # Case B: ReadError then 404 -> idempotent success!
    attempts_b = 0

    def read_err_then_404(request: httpx.Request) -> httpx.Response:
        nonlocal attempts_b
        attempts_b += 1
        if attempts_b == 1:
            raise httpx.ReadError("reset after commit", request=request)
        return httpx.Response(404)

    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(read_err_then_404),
        sleep=lambda _: None,
    ) as client:
        client.delete("snapshots/000000000001.snapshot")
    assert attempts_b == 2

    # Case C: First-attempt 404 -> KeyError.
    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(lambda _: httpx.Response(404)),
        sleep=lambda _: None,
    ) as client:
        with pytest.raises(KeyError):
            client.delete("snapshots/000000000001.snapshot")

    # Case D: 401 token refresh followed by 404 (not a transient retry) -> KeyError!
    seq_d = [httpx.Response(401), httpx.Response(404)]
    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(lambda _: seq_d.pop(0)),
        sleep=lambda _: None,
    ) as client:
        with pytest.raises(KeyError):
            client.delete("snapshots/000000000001.snapshot")


def test_retries_read_error_write_error_and_http_408() -> None:
    """MEDIUM-3: NetworkError subclasses (ReadError/WriteError) and HTTP 408 are retried."""
    sleeps: list[float] = []
    step = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal step
        step += 1
        if step == 1:
            raise httpx.ReadError("mid-read reset", request=request)
        if step == 2:
            return httpx.Response(408)
        return httpx.Response(200, content=b"recovered-408")

    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(handler),
        sleep=sleeps.append,
    ) as client:
        assert client.get("snapshots/000000000001.snapshot") == b"recovered-408"
        assert step == 3
        assert sleeps == [0.25, 0.5]

    write_step = 0

    def write_handler(request: httpx.Request) -> httpx.Response:
        nonlocal write_step
        write_step += 1
        if write_step == 1:
            raise httpx.WriteError("broken pipe", request=request)
        return httpx.Response(200, json={"name": "snapshots/000000000001.snapshot"})

    with GcsClient(
        BUCKET,
        token_provider=StaticTokenProvider("tok"),
        transport=httpx.MockTransport(write_handler),
        sleep=lambda _: None,
    ) as client:
        client.put("snapshots/000000000001.snapshot", b"data")
        assert write_step == 2


def test_gcs_client_cleanup_guards_and_malformed_gs_path_rejected(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """LOW-2 & LOW-3: Cleanup guards on init/close; Path('gs://...') rejected cleanly."""
    # 1. If httpx.Client init fails inside GcsClient.__init__, owned MetadataTokenProvider closes.
    closed_providers: list[bool] = []
    orig_close = MetadataTokenProvider.close

    def tracked_close(self: MetadataTokenProvider) -> None:
        closed_providers.append(True)
        orig_close(self)

    monkeypatch.setattr(MetadataTokenProvider, "close", tracked_close)
    orig_httpx_client = httpx.Client

    def failing_client(*args: object, **kwargs: object) -> httpx.Client:
        if "base_url" in kwargs:
            raise RuntimeError("boom during client init")
        return orig_httpx_client(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(gcs_mod.httpx, "Client", failing_client)
    with pytest.raises(RuntimeError, match="boom during client init"):
        GcsClient(BUCKET)
    assert closed_providers == [True]
    monkeypatch.setattr(gcs_mod.httpx, "Client", orig_httpx_client)

    # 2. GcsClient.close() closes owned token provider even if _http.close() raises.
    closed_providers.clear()
    client = GcsClient(BUCKET)

    def failing_http_close() -> None:
        raise RuntimeError("http close failed")

    monkeypatch.setattr(client._http, "close", failing_http_close)
    with pytest.raises(RuntimeError, match="http close failed"):
        client.close()
    assert closed_providers == [True]

    # 3. Path("gs://bucket/prefix") and "gs:/..." raise ValueError and never create local dir.
    monkeypatch.chdir(tmp_path)
    for bad_loc in (Path(f"gs://{BUCKET}/prefix"), f"gs:/{BUCKET}/prefix", f"GS://{BUCKET}"):
        with pytest.raises(ValueError, match="malformed GCS URI"):
            open_snapshot_stores(bad_loc)
    assert list(tmp_path.iterdir()) == []


def test_fast_bool_avoids_full_bucket_scan_and_handles_stray_pages() -> None:
    """LOW-3: __bool__ stops at the first valid match without scanning all pages."""
    server = FakeGcsServer(page_size=2)
    with server.client() as client:
        snaps = GcsSnapshots(client, PREFIX)
        blobs = GcsBlobs(client, PREFIX)

        # Empty stores return False in 1 request.
        server.requests.clear()
        assert bool(snaps) is False
        assert len(server.requests) == 1
        server.requests.clear()
        assert bool(blobs) is False
        assert len(server.requests) == 1

        # Multi-page populated stores return True on page 1 without scanning pages 2+.
        for counter in range(6):
            snaps[counter] = b"s"
        for seq in range(1, 7):
            blobs[blob_key(VALID_AID, seq)] = b"b"

        server.requests.clear()
        assert bool(snaps) is True
        assert len(server.requests) == 1

        server.requests.clear()
        assert bool(blobs) is True
        assert len(server.requests) == 1

    # Page 1 has only stray objects (ASCII '-' < '0'), page 2 has a valid object -> still True!
    stray_server = FakeGcsServer(page_size=2)
    stray_server.objects[f"{PREFIX}snapshots/---stray_a.txt"] = b"x"
    stray_server.objects[f"{PREFIX}snapshots/---stray_b.txt"] = b"x"
    stray_server.objects[f"{PREFIX}snapshots/000000000005.snapshot"] = b"valid"
    stray_server.objects[f"{PREFIX}blobs/---stray_a.txt"] = b"x"
    stray_server.objects[f"{PREFIX}blobs/---stray_b.txt"] = b"x"
    stray_server.objects[f"{PREFIX}blobs/{VALID_BLOB_KEY}.blob"] = b"valid"

    with stray_server.client() as client:
        snaps = GcsSnapshots(client, PREFIX)
        blobs = GcsBlobs(client, PREFIX)
        stray_server.requests.clear()
        assert bool(snaps) is True
        assert len(stray_server.requests) == 2
        stray_server.requests.clear()
        assert bool(blobs) is True
        assert len(stray_server.requests) == 2
