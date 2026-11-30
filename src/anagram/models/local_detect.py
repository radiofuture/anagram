"""Loopback-only local LLM auto-detection and live connection testing (layer XM).

Security / privacy contract:
- Accepts ONLY `http`/`https` URLs whose host is strictly in
  `{"127.0.0.1", "localhost", "::1"}`, with a valid port (if specified),
  NO userinfo (`user@`), NO query string (`?`), and NO fragment (`#`).
- All HTTP probes and live tests use `follow_redirects=False`, `trust_env=False`
  (ignoring system proxy environment variables), bounded response reads
  (`<= 256 KiB`), and short timeouts (`400 ms` for auto-detection).
- Never logs or returns API keys or raw server responses.
"""

from __future__ import annotations

import json
import re
import time
import urllib.parse
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

import httpx

from anagram.models.base import ModelError, TextRequest
from anagram.models.ollama_client import OllamaClient, OllamaError
from anagram.models.providers.ollama import OllamaModel
from anagram.models.providers.openai_compat import OpenAICompatModel

ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
LOCAL_PROVIDERS = frozenset({"ollama", "openai_compatible"})
PROBE_TIMEOUT_S = 0.4
TEST_TIMEOUT_S = 10.0
MAX_RESPONSE_BYTES = 256 * 1024
_MODEL_RE = re.compile(r"^[\w.:/@+-]{1,200}$")

PING_SCHEMA: dict[str, Any] = {
    "additionalProperties": False,
    "properties": {"ok": {"type": "boolean"}},
    "required": ["ok"],
    "type": "object",
}


@dataclass(frozen=True)
class LocalServerSpec:
    kind: str
    label: str
    provider: str
    base_url: str
    probe_path: str


LOCAL_SERVER_SPECS: tuple[LocalServerSpec, ...] = (
    LocalServerSpec(
        kind="ollama",
        label="Ollama",
        provider="ollama",
        base_url="http://127.0.0.1:11434",
        probe_path="/api/tags",
    ),
    LocalServerSpec(
        kind="lm_studio",
        label="LM Studio",
        provider="openai_compatible",
        base_url="http://127.0.0.1:1234/v1",
        probe_path="/models",
    ),
    LocalServerSpec(
        kind="llama_server",
        label="llama.cpp (llama-server)",
        provider="openai_compatible",
        base_url="http://127.0.0.1:8080/v1",
        probe_path="/models",
    ),
    LocalServerSpec(
        kind="mlx_vllm",
        label="mlx_lm / vLLM",
        provider="openai_compatible",
        base_url="http://127.0.0.1:8000/v1",
        probe_path="/models",
    ),
)


def check_loopback_url(url: object, *, provider: str) -> str:
    """Validate and normalize a strictly loopback URL for a local LLM server.

    - Rejects non-loopback hosts, non-http(s) schemes, invalid ports,
      userinfo, query strings, fragments, whitespace, and backslashes.
    - For `openai_compatible`, normalizes bare host/port URLs (empty path or `/`)
      to `/v1` so e.g. `http://127.0.0.1:1234` works on the first try.
    """
    if provider not in LOCAL_PROVIDERS:
        raise ModelError("invalid_profile")
    if not isinstance(url, str):
        raise ModelError("invalid_url")
    raw = url.strip(" ")
    if (
        not raw
        or any(not ch.isascii() or ord(ch) <= 32 or ord(ch) == 127 for ch in raw)
        or "\\" in raw
    ):
        raise ModelError("invalid_url")
    if "?" in raw or "#" in raw:
        raise ModelError("invalid_url")
    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ModelError("invalid_url")
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or parsed.query
        or parsed.fragment
    ):
        raise ModelError("invalid_url")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ModelError("invalid_url")
    if host not in ALLOWED_LOOPBACK_HOSTS:
        raise ModelError("not_loopback")
    try:
        port = parsed.port
    except ValueError:
        raise ModelError("invalid_url") from None
    if port is not None and not (1 <= port <= 65535):
        raise ModelError("invalid_url")
    host_part = f"[{host}]" if ":" in host else host
    expected_netloc = f"{host_part}:{port}" if port is not None else host_part
    if parsed.netloc.lower() != expected_netloc:
        raise ModelError("invalid_url")
    path = parsed.path.rstrip("/")
    if provider == "openai_compatible" and path == "":
        path = "/v1"
    return f"{scheme}://{expected_netloc}{path}"


def _read_bounded_httpx(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    content: bytes | None = None,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> tuple[int, dict[str, str], bytes]:
    with client.stream(method, url, headers=headers, content=content) as resp:
        buf = bytearray()
        for chunk in resp.iter_bytes():
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise OSError("response exceeds maximum size")
        return resp.status_code, dict(resp.headers), bytes(buf)


class _LoopbackHttpxTransport:
    """`anagram.models.http.Transport` backed by `httpx.Client` with strict
    loopback re-validation, `follow_redirects=False`, `trust_env=False`, and
    bounded response reads (`<= MAX_RESPONSE_BYTES`)."""

    def __init__(
        self,
        *,
        provider: str,
        httpx_transport: httpx.BaseTransport | None = None,
        max_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        self._provider = provider
        self._httpx_transport = httpx_transport
        self._max_bytes = max_bytes

    def request(
        self, method: str, url: str, headers: dict, body: bytes | None, timeout: float
    ) -> tuple[int, dict, bytes]:
        checked = check_loopback_url(url, provider=self._provider)
        try:
            with httpx.Client(
                transport=self._httpx_transport,
                follow_redirects=False,
                trust_env=False,
                timeout=timeout,
            ) as client:
                return _read_bounded_httpx(
                    client,
                    method,
                    checked,
                    headers=headers,
                    content=body,
                    max_bytes=self._max_bytes,
                )
        except httpx.HTTPError as exc:
            raise OSError(type(exc).__name__) from None

    def lines(
        self, method: str, url: str, headers: dict, body: bytes | None, timeout: float
    ) -> Iterator[str]:
        _status, _headers, raw = self.request(method, url, headers, body, timeout)
        yield from raw.decode("utf-8", errors="replace").splitlines()


def _probe_json(
    url: str,
    *,
    provider: str,
    transport: object | None = None,
    timeout: float = PROBE_TIMEOUT_S,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> dict[str, Any] | None:
    checked = check_loopback_url(url, provider=provider)
    try:
        if transport is None or isinstance(transport, httpx.BaseTransport):
            with httpx.Client(
                transport=transport,
                follow_redirects=False,
                trust_env=False,
                timeout=timeout,
            ) as client:
                status, _headers, raw = _read_bounded_httpx(
                    client, "GET", checked, max_bytes=max_bytes
                )
        else:
            status, _headers, raw = transport.request("GET", checked, {}, None, timeout)  # type: ignore[attr-defined]
            if len(raw) > max_bytes:
                return None
    except (httpx.HTTPError, OSError, ModelError):
        return None
    if status != 200:
        return None
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _parse_models(provider: str, payload: dict[str, Any]) -> list[str] | None:
    if provider == "ollama":
        rows = payload.get("models")
        if not isinstance(rows, list):
            return None
        return sorted(
            {m["name"] for m in rows if isinstance(m, dict) and isinstance(m.get("name"), str)}
        )
    rows = payload.get("data")
    if not isinstance(rows, list):
        return None
    return sorted({r["id"] for r in rows if isinstance(r, dict) and isinstance(r.get("id"), str)})


def _probe_spec(
    spec: LocalServerSpec,
    *,
    transport: object | None,
    ollama_client: OllamaClient | None,
    timeout: float,
    max_bytes: int,
) -> dict[str, Any]:
    if spec.provider == "ollama" and ollama_client is not None:
        base_url = ollama_client.url
        try:
            models = ollama_client.models(timeout=timeout)
            available = True
        except OllamaError:
            models = []
            available = False
        return {
            "available": available,
            "base_url": base_url,
            "kind": spec.kind,
            "label": spec.label,
            "models": models,
            "provider": spec.provider,
        }
    probe_url = f"{spec.base_url}{spec.probe_path}"
    payload = _probe_json(
        probe_url,
        provider=spec.provider,
        transport=transport,
        timeout=timeout,
        max_bytes=max_bytes,
    )
    models = _parse_models(spec.provider, payload) if payload is not None else None
    return {
        "available": models is not None,
        "base_url": spec.base_url,
        "kind": spec.kind,
        "label": spec.label,
        "models": models or [],
        "provider": spec.provider,
    }


def detect_local_servers(
    *,
    transport: object | None = None,
    ollama_client: OllamaClient | None = None,
    timeout: float = PROBE_TIMEOUT_S,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> list[dict[str, Any]]:
    """Probe common loopback LLM servers (Ollama, LM Studio, llama-server,
    mlx_lm/vLLM) with strict 400 ms timeouts, no redirects, no proxy env,
    and bounded <= 256 KiB reads."""
    if transport is not None:
        return [
            _probe_spec(
                spec,
                transport=transport,
                ollama_client=ollama_client,
                timeout=timeout,
                max_bytes=max_bytes,
            )
            for spec in LOCAL_SERVER_SPECS
        ]
    with ThreadPoolExecutor(max_workers=len(LOCAL_SERVER_SPECS)) as pool:
        futures = [
            pool.submit(
                _probe_spec,
                spec,
                transport=None,
                ollama_client=ollama_client,
                timeout=timeout,
                max_bytes=max_bytes,
            )
            for spec in LOCAL_SERVER_SPECS
        ]
        return [fut.result() for fut in futures]


def _make_ollama_transport(transport: object | None, *, max_bytes: int = MAX_RESPONSE_BYTES) -> Any:
    http = (
        transport
        if transport is not None and not isinstance(transport, httpx.BaseTransport)
        else _LoopbackHttpxTransport(
            provider="ollama",
            httpx_transport=transport if isinstance(transport, httpx.BaseTransport) else None,
            max_bytes=max_bytes,
        )
    )

    def send(method: str, url: str, body: dict | None, timeout: float) -> Any:
        checked = check_loopback_url(url, provider="ollama")
        raw_body = None if body is None else json.dumps(body).encode("utf-8")
        try:
            status, _headers, raw = http.request(
                method, checked, {"Content-Type": "application/json"}, raw_body, timeout
            )
        except (OSError, ModelError) as exc:
            raise OllamaError(type(exc).__name__) from None
        if status != 200 or len(raw) > max_bytes:
            raise OllamaError(f"HTTP {status}")
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise OllamaError("bad JSON") from exc

    return send


def _clean_api_key(api_key: object) -> str | None:
    if api_key is None:
        return None
    if not isinstance(api_key, str):
        raise ModelError("invalid_key")
    cleaned = api_key.strip()
    if not cleaned:
        return None
    if len(cleaned) > 500 or not cleaned.isascii() or not cleaned.isprintable() or " " in cleaned:
        raise ModelError("invalid_key")
    return cleaned


def test_local_model(
    provider: str,
    base_url: str,
    model: str,
    *,
    api_key: str | None = None,
    transport: object | None = None,
    ollama_client: OllamaClient | None = None,
    timeout: float = TEST_TIMEOUT_S,
) -> dict[str, Any]:
    """Send a tiny structured JSON ping through Anagram's real `OllamaModel`
    or `OpenAICompatModel` against a strictly validated loopback server.

    Returns `{"ok": bool, "latency_ms": int, "detail": str}`.
    Raises `ModelError` on invalid provider, non-loopback URL, or bad model/key.
    """
    normalized_url = check_loopback_url(base_url, provider=provider)
    if not isinstance(model, str) or not _MODEL_RE.match(model.strip()):
        raise ModelError("invalid_profile")
    model_name = model.strip()
    clean_key = _clean_api_key(api_key)

    if provider == "ollama":
        if ollama_client is not None and transport is None and ollama_client.url == normalized_url:
            client = ollama_client
        else:
            client = OllamaClient(
                normalized_url, transport=_make_ollama_transport(transport), timeout=timeout
            )
        adapter: OllamaModel | OpenAICompatModel = OllamaModel(model_name, client=client)
    else:
        http_transport: Any = (
            transport
            if transport is not None and not isinstance(transport, httpx.BaseTransport)
            else _LoopbackHttpxTransport(
                provider="openai_compatible",
                httpx_transport=transport if isinstance(transport, httpx.BaseTransport) else None,
            )
        )
        adapter = OpenAICompatModel(
            model_name,
            normalized_url,
            api_key=clean_key,
            transport=http_transport,
        )
    if adapter.external:
        raise ModelError("not_loopback")

    req = TextRequest(
        system="Answer with one JSON object.",
        user='Answer with the JSON object {"ok": true}.',
        schema=PING_SCHEMA,
        max_output_tokens=24,
        purpose="local_model.test",
        timeout_s=timeout,
    )
    t0 = time.perf_counter()
    try:
        reply = adapter.generate(req)
    except ModelError as exc:
        latency_ms = max(0, int(round((time.perf_counter() - t0) * 1000)))
        return {"detail": exc.code, "latency_ms": latency_ms, "ok": False}
    latency_ms = max(0, int(round((time.perf_counter() - t0) * 1000)))
    ok = bool(not reply.refusal and isinstance(reply.data, dict) and reply.data.get("ok") is True)
    return {
        "detail": "ok" if ok else "bad_output",
        "latency_ms": latency_ms,
        "ok": ok,
    }
