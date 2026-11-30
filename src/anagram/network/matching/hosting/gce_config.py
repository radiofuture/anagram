"""Confidential Space runtime configuration loader and OCI image config parser.

Because `spec/enclave-trust.md` Rule 3 refuses any `tee-cmd` / `tee-env-*`
launch overrides (`launch_override`) and Rule 1 hashes `args` and `env`
identically across writer and standby VMs, the enclave container runs one fixed
command with trust pins baked into the measured image (`/app/pins.json`).

Per-VM untrusted wiring (snapshot bucket, log/roster URLs, writer vs. standby
role, feed rewrites, and `release.json` location) is delivered via non-`tee-*`
GCE instance metadata attributes (`anagram-*`). Security boundary:

- Trust roots (`pins.json`) are NEVER read from GCE metadata.
- Every fetched or inline `release.json` is cryptographically verified against
  the baked `roots` (`check_entry`, `signer == roots.release_key`,
  `dsc.check_set`, `line_id` hex16, and profile presence) before startup.
- All HTTP traffic disables proxy environment variables (`trust_env=False`),
  disables redirects (`follow_redirects=False`), requests `Accept-Encoding:
  identity`, and enforces strict byte limits over raw streamed responses.
"""

from __future__ import annotations

import ipaddress
import json
import math
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

import httpx

from anagram.network.formats.strict import HEX16, Refused
from anagram.network.matching.hosting.clients import read_bounded_response
from anagram.network.matching.hosting.gcs import parse_gcs_uri
from anagram.network.matching.hosting.tools.operator import RELEASE_SCHEMA, ReleaseFile
from anagram.network.matching.trust import descriptor as dsc
from anagram.network.matching.trust.entries import check_entry
from anagram.network.matching.trust.profiles.gcp import PROFILE as GCP_PROFILE
from anagram.network.matching.trust.roots import Roots

METADATA_ATTRIBUTES_BASE_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/attributes"
)
DEFAULT_TIMEOUT = 10.0
MAX_ATTR_BYTES = 16 * 1024
MAX_RELEASE_BYTES = 256 * 1024

ATTR_SNAPSHOTS = "anagram-snapshots"
ATTR_LOG_URL = "anagram-log-url"
ATTR_ROSTER_URL = "anagram-roster-url"
ATTR_FIRST_LINE = "anagram-first-line"
ATTR_STANDBY_OF = "anagram-standby-of"
ATTR_UPGRADE_FROM = "anagram-upgrade-from"
ATTR_FEED_REWRITES = "anagram-feed-rewrites"
ATTR_RELEASE_URL = "anagram-release-url"
ATTR_RELEASE_JSON = "anagram-release-json"

_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSE_VALUES = frozenset({"", "0", "false", "no", "off"})
_RELEASE_FILE_KEYS = frozenset({"descriptors", "line_id", "release", "schema"})
_FORBIDDEN_HOSTS = frozenset({"localhost", "metadata", "metadata.google.internal"})


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _check_safe_remote_host(hostname: str, label: str) -> None:
    """Reject loopback, link-local, metadata, unspecified, and multicast hosts
    to prevent untrusted GCE metadata URLs from SSRFing local daemons or the
    GCE metadata server. RFC1918 VPC IPs (e.g. 10.x.x.x) remain allowed."""
    host = hostname.rstrip(".").lower()
    if host in _FORBIDDEN_HOSTS or host.endswith((".localhost", ".google.internal")):
        raise ValueError(f"{label} targets forbidden loopback or metadata host {hostname!r}")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        raise ValueError(f"{label} targets forbidden loopback/link-local/metadata IP {hostname!r}")


def _validate_http_url(url: str, label: str, *, allow_internal_metadata: bool = False) -> str:
    cleaned = url.strip()
    if not cleaned or _has_control_chars(cleaned):
        raise ValueError(f"{label} must be a valid http(s) URL without control characters")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"{label} must use http:// or https://")
    if not parsed.hostname:
        raise ValueError(f"{label} must include a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{label} must not include userinfo")
    if parsed.fragment:
        raise ValueError(f"{label} must not include a fragment")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"{label} has an invalid port") from exc
    if not allow_internal_metadata:
        _check_safe_remote_host(parsed.hostname, label)
    return cleaned


def _validate_snapshots_location(value: str) -> str:
    """Untrusted GCE metadata MUST name a `gs://bucket[/prefix]` URI (never a
    local filesystem path inside the Confidential Space VM)."""
    cleaned = value.strip()
    if not cleaned or _has_control_chars(cleaned) or not cleaned.startswith("gs://"):
        raise ValueError("anagram-snapshots must be a gs://bucket[/prefix] URI")
    parse_gcs_uri(cleaned)
    return cleaned


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("JSON object contains duplicate keys")
    return out


def _no_json_constant(name: str) -> None:
    raise ValueError(f"JSON contains forbidden constant {name!r}")


def parse_strict_json(raw: bytes | str, label: str) -> object:
    """Strictly parse JSON, refusing duplicate keys and NaN/Infinity constants."""
    try:
        return json.loads(
            raw,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_no_json_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"{label} is not valid JSON: {exc}") from exc


def parse_image_config(doc: object) -> tuple[list[str], dict[str, str]]:
    """Extract `(args, env)` from `docker image inspect` or OCI image config JSON.

    Captures exact `Entrypoint + Cmd` as `args` and the full inherited `Env`
    key-value map as `env` so `gcp-cs` releases match Confidential Space's
    `submods.container.args` and `submods.container.env` claims without drift.
    """
    unwrapped = doc
    if isinstance(unwrapped, list):
        if len(unwrapped) != 1 or not isinstance(unwrapped[0], dict):
            raise ValueError("image config list must contain exactly one image object")
        unwrapped = unwrapped[0]
    if not isinstance(unwrapped, dict):
        raise ValueError("image config must be a JSON object or single-element array")
    cfg = unwrapped.get("Config")
    if cfg is None:
        cfg = unwrapped.get("config")
    if cfg is None and any(k in unwrapped for k in ("Entrypoint", "Cmd", "Env")):
        cfg = unwrapped
    if not isinstance(cfg, dict):
        raise ValueError("image config is missing 'Config'/'config' object")

    entrypoint = cfg.get("Entrypoint")
    cmd = cfg.get("Cmd")
    args: list[str] = []
    for field_name, value in (("Entrypoint", entrypoint), ("Cmd", cmd)):
        if value is None:
            continue
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ValueError(f"image config {field_name!r} must be a list of strings")
        args.extend(value)
    if not args:
        raise ValueError("image config must define non-empty Entrypoint or Cmd")

    env = _parse_image_env(cfg.get("Env"))
    return args, env


def _parse_image_env(raw_env: object) -> dict[str, str]:
    if raw_env is None:
        return {}
    if isinstance(raw_env, dict):
        env_out: dict[str, str] = {}
        for k, v in raw_env.items():
            if not isinstance(k, str) or not k or not isinstance(v, str):
                raise ValueError("image config 'Env' map keys and values must be strings")
            env_out[k] = v
        return env_out
    if isinstance(raw_env, list):
        env_out = {}
        for item in raw_env:
            if not isinstance(item, str) or "=" not in item:
                raise ValueError("image config 'Env' entries must be 'KEY=VALUE' strings")
            key, _, val = item.partition("=")
            if not key:
                raise ValueError("image config 'Env' entry has empty key")
            env_out[key] = val
        return env_out
    raise ValueError("image config 'Env' must be a list of 'KEY=VALUE' strings or object")


def verify_release_file(
    doc: object,
    roots: Roots,
    *,
    profile: str = GCP_PROFILE,
) -> ReleaseFile:
    """Strictly validate an untrusted `release.json` against baked `roots`."""
    if profile != "simulated" and roots.dev_root is not None:
        raise Refused("untrusted_root", "non-simulated profile forbids roots.dev_root")
    if not isinstance(doc, dict) or set(doc) != _RELEASE_FILE_KEYS:
        raise Refused("bad_entry", "release file fields")
    if doc.get("schema") != RELEASE_SCHEMA:
        raise Refused("bad_entry", "release file schema")
    line_id = doc.get("line_id")
    if not isinstance(line_id, str) or not HEX16.match(line_id):
        raise Refused("bad_entry", "release file line_id")
    release = check_entry(doc["release"])
    if release["kind"] != "enclave_release":
        raise Refused("bad_entry", "release file entry is not enclave_release")
    if release["signer"] != roots.release_key:
        raise Refused("bad_entry_signature", "release signer does not match pinned release_key")
    if profile not in release["profiles"]:
        raise Refused("unknown_profile", f"release does not include profile {profile!r}")
    descriptors = doc.get("descriptors")
    if not isinstance(descriptors, list) or not all(isinstance(d, dict) for d in descriptors):
        raise Refused("bad_descriptor", "release file descriptors form")
    by_kind = dsc.check_set(descriptors, release["descriptor_hashes"])
    if roots.roster_key is not None:
        matching = by_kind["matching"][0]
        if matching["body"]["roster_key"] != roots.roster_key:
            raise Refused(
                "bad_descriptor",
                "matching descriptor roster_key does not match pinned roster_key",
            )
    return ReleaseFile(release, descriptors, line_id)


def _parse_bool_attr(raw: str | None, name: str) -> bool:
    if raw is None:
        return False
    norm = raw.strip().lower()
    if norm in _TRUE_VALUES:
        return True
    if norm in _FALSE_VALUES:
        return False
    raise ValueError(f"GCE metadata attribute {name!r} must be a boolean, got {raw!r}")


def _parse_feed_rewrites(raw: str | None) -> dict[str, str]:
    if raw is None or not raw.strip():
        return {}
    text = raw.strip()
    if text.startswith("{"):
        parsed = parse_strict_json(text, ATTR_FEED_REWRITES)
        if not isinstance(parsed, dict):
            raise ValueError(f"{ATTR_FEED_REWRITES} JSON must be an object")
        out: dict[str, str] = {}
        for prefix, url in parsed.items():
            if not isinstance(prefix, str) or not prefix.strip() or not isinstance(url, str):
                raise ValueError(f"{ATTR_FEED_REWRITES} entries must map non-empty prefix to URL")
            out[prefix.strip()] = _validate_http_url(url, f"{ATTR_FEED_REWRITES}[{prefix!r}]")
        return out
    out = {}
    for line in text.replace(",", "\n").splitlines():
        item = line.strip()
        if not item:
            continue
        prefix, sep, url = item.partition("=")
        if not sep or not prefix.strip() or not url.strip():
            raise ValueError(f"{ATTR_FEED_REWRITES} entry must be PREFIX=URL, not {item!r}")
        out[prefix.strip()] = _validate_http_url(url, f"{ATTR_FEED_REWRITES}[{prefix.strip()!r}]")
    return out


def _fetch_metadata_attr(
    client: httpx.Client,
    base_url: str,
    name: str,
    *,
    max_bytes: int,
    required: bool,
) -> str | None:
    url = f"{base_url.rstrip('/')}/{name}"
    headers = {"Metadata-Flavor": "Google", "Accept-Encoding": "identity"}
    try:
        with client.stream("GET", url, headers=headers) as response:
            if response.status_code == 404:
                if required:
                    raise ValueError(f"missing required GCE metadata attribute {name!r}")
                return None
            if response.status_code != 200:
                raise ValueError(
                    f"GCE metadata attribute {name!r} returned HTTP {response.status_code}"
                )
            raw = read_bounded_response(response, max_bytes=max_bytes, label=f"metadata {name}")
    except httpx.HTTPError as exc:
        raise ValueError(f"GCE metadata request failed for {name!r}") from exc
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"GCE metadata attribute {name!r} is not valid UTF-8") from exc


def _fetch_release_bytes(
    url: str,
    *,
    timeout: float,
    transport: httpx.BaseTransport | None,
) -> bytes:
    validated = _validate_http_url(url, ATTR_RELEASE_URL)
    headers = {"Accept-Encoding": "identity"}
    try:
        if transport is None:
            with httpx.Client(
                trust_env=False,
                follow_redirects=False,
                timeout=timeout,
            ) as client:
                with client.stream("GET", validated, headers=headers) as response:
                    if response.status_code != 200:
                        raise ValueError(f"release URL returned HTTP {response.status_code}")
                    return read_bounded_response(
                        response, max_bytes=MAX_RELEASE_BYTES, label="release.json"
                    )
        client = httpx.Client(
            transport=transport,
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        )
        with client.stream("GET", validated, headers=headers) as response:
            if response.status_code != 200:
                raise ValueError(f"release URL returned HTTP {response.status_code}")
            return read_bounded_response(
                response, max_bytes=MAX_RELEASE_BYTES, label="release.json"
            )
    except httpx.HTTPError as exc:
        raise ValueError("fetching release.json from anagram-release-url failed") from exc


@dataclass(frozen=True)
class GceRuntimeConfig:
    """Per-VM untrusted wiring read from non-`tee-*` GCE instance metadata,
    paired with a `release.json` verified against baked trust roots."""

    snapshots: str
    log_url: str
    roster_url: str
    release: ReleaseFile
    first_line: bool = False
    standby_of: str | None = None
    upgrade_from: str | None = None
    feed_rewrites: dict[str, str] = field(default_factory=dict)


def _read_metadata_bundle(client: httpx.Client, base_url: str) -> dict[str, str | None]:
    return {
        ATTR_SNAPSHOTS: _fetch_metadata_attr(
            client, base_url, ATTR_SNAPSHOTS, max_bytes=MAX_ATTR_BYTES, required=True
        ),
        ATTR_LOG_URL: _fetch_metadata_attr(
            client, base_url, ATTR_LOG_URL, max_bytes=MAX_ATTR_BYTES, required=True
        ),
        ATTR_ROSTER_URL: _fetch_metadata_attr(
            client, base_url, ATTR_ROSTER_URL, max_bytes=MAX_ATTR_BYTES, required=True
        ),
        ATTR_FIRST_LINE: _fetch_metadata_attr(
            client, base_url, ATTR_FIRST_LINE, max_bytes=MAX_ATTR_BYTES, required=False
        ),
        ATTR_STANDBY_OF: _fetch_metadata_attr(
            client, base_url, ATTR_STANDBY_OF, max_bytes=MAX_ATTR_BYTES, required=False
        ),
        ATTR_UPGRADE_FROM: _fetch_metadata_attr(
            client, base_url, ATTR_UPGRADE_FROM, max_bytes=MAX_ATTR_BYTES, required=False
        ),
        ATTR_FEED_REWRITES: _fetch_metadata_attr(
            client, base_url, ATTR_FEED_REWRITES, max_bytes=MAX_ATTR_BYTES, required=False
        ),
        ATTR_RELEASE_URL: _fetch_metadata_attr(
            client, base_url, ATTR_RELEASE_URL, max_bytes=MAX_ATTR_BYTES, required=False
        ),
        ATTR_RELEASE_JSON: _fetch_metadata_attr(
            client, base_url, ATTR_RELEASE_JSON, max_bytes=MAX_RELEASE_BYTES, required=False
        ),
    }


def load_gce_runtime_config(
    roots: Roots,
    *,
    profile: str = GCP_PROFILE,
    metadata_base_url: str = METADATA_ATTRIBUTES_BASE_URL,
    timeout: float = DEFAULT_TIMEOUT,
    metadata_transport: httpx.BaseTransport | None = None,
    release_transport: httpx.BaseTransport | None = None,
) -> GceRuntimeConfig:
    """Load non-`tee-*` GCE instance attributes and verify `release.json`
    against the baked `roots` (never reading trust pins from metadata)."""
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite positive number")
    base_url = _validate_http_url(
        metadata_base_url, "metadata_base_url", allow_internal_metadata=True
    )
    if metadata_transport is None:
        with httpx.Client(
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ) as client:
            attrs = _read_metadata_bundle(client, base_url)
    else:
        client = httpx.Client(
            transport=metadata_transport,
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        )
        attrs = _read_metadata_bundle(client, base_url)

    snapshots = _validate_snapshots_location(attrs[ATTR_SNAPSHOTS] or "")
    log_url = _validate_http_url(attrs[ATTR_LOG_URL] or "", ATTR_LOG_URL)
    roster_url = _validate_http_url(attrs[ATTR_ROSTER_URL] or "", ATTR_ROSTER_URL)
    first_line = _parse_bool_attr(attrs[ATTR_FIRST_LINE], ATTR_FIRST_LINE)
    standby_raw = (attrs[ATTR_STANDBY_OF] or "").strip()
    standby_of = _validate_http_url(standby_raw, ATTR_STANDBY_OF) if standby_raw else None
    upgrade_raw = (attrs[ATTR_UPGRADE_FROM] or "").strip()
    upgrade_from = _validate_http_url(upgrade_raw, ATTR_UPGRADE_FROM) if upgrade_raw else None
    active_modes = [
        name
        for name, active in (
            (ATTR_FIRST_LINE, first_line),
            (ATTR_STANDBY_OF, standby_of is not None),
            (ATTR_UPGRADE_FROM, upgrade_from is not None),
        )
        if active
    ]
    if len(active_modes) > 1:
        raise ValueError(f"{' and '.join(active_modes)} are mutually exclusive")
    feed_rewrites = _parse_feed_rewrites(attrs[ATTR_FEED_REWRITES])

    release_url = (attrs[ATTR_RELEASE_URL] or "").strip()
    release_json = (attrs[ATTR_RELEASE_JSON] or "").strip()
    if bool(release_url) == bool(release_json):
        raise ValueError(
            "set exactly one of GCE metadata attributes 'anagram-release-url' or "
            "'anagram-release-json'"
        )
    if release_url:
        raw_release: bytes | str = _fetch_release_bytes(
            release_url, timeout=timeout, transport=release_transport
        )
    else:
        raw_release = release_json
    release_doc = parse_strict_json(raw_release, "release.json")
    release = verify_release_file(release_doc, roots, profile=profile)
    return GceRuntimeConfig(
        snapshots=snapshots,
        log_url=log_url,
        roster_url=roster_url,
        release=release,
        first_line=first_line,
        standby_of=standby_of,
        upgrade_from=upgrade_from,
        feed_rewrites=feed_rewrites,
    )
