"""The public pins of a network: what a node and an app pin
(spec/enclave-trust.md 2.6; spec/network.md 1).

    {"schema": "anagram.enclave.network.v1", "profile", "network",
     "roster_key", "origin", "log_key", "witnesses": [{"name", "cosign",
     "entry_key", "independent", "reads_entries"}], "release_key",
     "rebuilders", "dev_root"}

The pins name their profile; a profile whose evidence this build does not
verify is refused (`trust/platform.py`). `dev_root` is the development root
of the `simulated` profile, or null.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from anagram.core.canonical import JsonObject, canonical_json
from anagram.core.crypto.hashing import tagged_hash
from anagram.network.formats.strict import HEX32
from anagram.network.matching.trust.platform import available_profiles
from anagram.network.matching.trust.roots import Roots, Witness
from anagram.proofs.log.note import ALG_COSIGNATURE_V1, ALG_ED25519, NoteError, NoteVerifier

SCHEMA = "anagram.enclave.network.v1"
FINGERPRINT_TAG = "anagram/v1/enclave/network-pins"

_NETWORK = re.compile(r"\A[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?\Z")
_DNS_LABEL = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_DNS_TLD = re.compile(r"\A(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})\Z")
_PINS_FIELDS = frozenset(
    {
        "dev_root",
        "log_key",
        "network",
        "origin",
        "profile",
        "rebuilders",
        "release_key",
        "roster_key",
        "schema",
        "witnesses",
    }
)
_WITNESS_FIELDS = frozenset({"cosign", "entry_key", "independent", "name", "reads_entries"})
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_FORBIDDEN_PUBLIC_HOSTS = frozenset({"localhost", "metadata", "metadata.google.internal"})
_MIN_REBUILDERS = 2
_MAX_REBUILDERS = 16
_MIN_WITNESSES = 2
_MAX_WITNESSES = 16


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _check_note_name(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 255
        or not value.isascii()
        or _has_control_chars(value)
        or any(ch.isspace() for ch in value)
        or "+" in value
    ):
        raise ValueError(f"invalid {label}")
    return value


def _check_hex32(value: object, label: str) -> str:
    if not isinstance(value, str) or not HEX32.match(value):
        raise ValueError(f"{label} must be a 32-byte lowercase hex string")
    return value


def is_loopback_host(host: str | None) -> bool:
    """True for localhost, *.localhost, or any loopback IP (including IPv4-mapped IPv6)."""
    if not host or not host.isascii():
        return False
    cleaned = host.rstrip(".").lower()
    if cleaned == "localhost" or (
        cleaned.endswith(".localhost")
        and len(cleaned) > len(".localhost")
        and not cleaned.startswith(".")
        and ".." not in cleaned
    ):
        return True
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def _check_public_host(hostname: str, host: str, origin: str | None) -> None:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        labels = host.split(".")
        if (
            len(host) > 253
            or len(labels) < 2
            or not all(_DNS_LABEL.match(label) for label in labels)
            or not _DNS_TLD.match(labels[-1])
            or host in _FORBIDDEN_PUBLIC_HOSTS
            or host.endswith((".localhost", ".internal", ".local"))
        ):
            raise ValueError(f"log URL hostname {hostname!r} is not a public DNS host") from None
    else:
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if (
            ip.is_loopback
            or ip.is_private
            or ip.is_link_local
            or ip.is_unspecified
            or ip.is_multicast
            or ip.is_reserved
            or (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT)
            or not ip.is_global
        ):
            raise ValueError(f"log URL IP {hostname!r} is not a public routable address")
    if origin is not None:
        origin_host = origin.split("/", 1)[0].rstrip(".").lower()
        if host != origin_host:
            raise ValueError(
                f"log URL host {host!r} does not match pinned log origin host {origin_host!r}"
            )


def _parse_base_url(url: str) -> tuple[str, str, str]:
    if not isinstance(url, str):
        raise ValueError("log URL must be a string")
    if not url.isascii():
        raise ValueError("log URL must contain ASCII characters only")
    if _has_control_chars(url):
        raise ValueError("log URL must not contain control characters")
    cleaned = url.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError("log URL must not be empty or contain whitespace")
    if "?" in cleaned or "#" in cleaned:
        raise ValueError("log URL must not include a query or fragment")
    parsed = urlsplit(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("log URL must use http:// or https://")
    if not parsed.hostname:
        raise ValueError("log URL must include a hostname")
    if parsed.netloc.endswith(":"):
        raise ValueError("log URL must not end with an empty port colon")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("log URL must not include userinfo")
    if parsed.path not in ("", "/"):
        raise ValueError("log URL must not include a path")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("log URL has an invalid port") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("log URL has an invalid port")
    return cleaned, parsed.scheme, parsed.hostname


def validate_public_log_url(url: str, *, profile: str, origin: str | None = None) -> str:
    """Validate a public enclave log base URL for node advertisement and app setup.

    On non-`simulated` profiles (such as `gcp-cs`), requires `https://`, rejects
    non-ASCII characters, single-label/local/internal/metadata/non-RFC1123 hosts
    and non-global IPs (including IPv4-mapped IPv6 and CGNAT `100.64.0.0/10`),
    and enforces hostname parity with `origin.split("/", 1)[0]` when `origin` is
    provided.
    """
    cleaned, scheme, hostname = _parse_base_url(url)
    host = hostname.rstrip(".").lower()
    if "%" in host:
        raise ValueError("log URL hostname must not include a zone identifier")
    if profile != "simulated":
        if scheme != "https":
            raise ValueError(f"log URL for profile {profile!r} must use https://")
        _check_public_host(hostname, host, origin)
    return cleaned.rstrip("/")


def _parse_log_key(raw_log_key: object, origin: str) -> str:
    if not isinstance(raw_log_key, str) or raw_log_key != raw_log_key.strip():
        raise ValueError("invalid log_key")
    try:
        log_verifier = NoteVerifier.parse(raw_log_key)
    except NoteError as exc:
        raise ValueError(f"invalid log_key: {exc}") from exc
    if log_verifier.alg != ALG_ED25519:
        raise ValueError("log_key must be an Ed25519 verifier key")
    if log_verifier.name != origin:
        raise ValueError("the log key name is not the origin")
    return raw_log_key


def _parse_dev_root(dev_root: object, profile: str) -> str | None:
    if profile != "simulated":
        if dev_root is not None:
            raise ValueError("non-simulated pins must not include dev_root")
        return None
    if dev_root is None:
        raise ValueError("simulated pins require dev_root")
    return _check_hex32(dev_root, "dev_root")


def _parse_rebuilders(raw_rebuilders: object) -> tuple[str, ...]:
    if not isinstance(raw_rebuilders, list) or not (
        _MIN_REBUILDERS <= len(raw_rebuilders) <= _MAX_REBUILDERS
    ):
        raise ValueError(
            f"rebuilders must list {_MIN_REBUILDERS} to {_MAX_REBUILDERS} distinct keys"
        )
    rebuilders = tuple(_check_hex32(k, "rebuilder key") for k in raw_rebuilders)
    if len(set(rebuilders)) != len(rebuilders):
        raise ValueError("rebuilder keys must be distinct")
    return rebuilders


def _parse_one_witness(raw_w: object) -> tuple[WitnessPin, bytes]:
    if not isinstance(raw_w, dict) or set(raw_w) != _WITNESS_FIELDS:
        raise ValueError("invalid witness pin fields")
    w_name = _check_note_name(raw_w["name"], "witness name")
    w_cosign = raw_w["cosign"]
    if not isinstance(w_cosign, str) or w_cosign != w_cosign.strip():
        raise ValueError("invalid witness cosign key")
    try:
        cv = NoteVerifier.parse(w_cosign)
    except NoteError as exc:
        raise ValueError(f"invalid witness cosign key: {exc}") from exc
    if cv.alg != ALG_COSIGNATURE_V1:
        raise ValueError("witness cosign key must use cosignature/v1")
    if cv.name != w_name:
        raise ValueError("witness cosign key name does not match witness name")
    w_entry_key = _check_hex32(raw_w["entry_key"], "witness entry_key")
    w_independent = raw_w["independent"]
    w_reads_entries = raw_w["reads_entries"]
    if type(w_independent) is not bool or type(w_reads_entries) is not bool:
        raise ValueError("witness independent and reads_entries flags must be booleans")
    return WitnessPin(w_name, w_cosign, w_entry_key, w_independent, w_reads_entries), cv.public


def _parse_witnesses(raw_witnesses: object) -> tuple[WitnessPin, ...]:
    if not isinstance(raw_witnesses, list) or not (
        _MIN_WITNESSES <= len(raw_witnesses) <= _MAX_WITNESSES
    ):
        raise ValueError(f"witnesses must list {_MIN_WITNESSES} to {_MAX_WITNESSES} witnesses")
    witnesses: list[WitnessPin] = []
    seen_names: set[str] = set()
    seen_cosign_vkeys: set[str] = set()
    seen_cosign_pubs: set[bytes] = set()
    seen_entry_keys: set[str] = set()
    for raw_w in raw_witnesses:
        pin, pub = _parse_one_witness(raw_w)
        if (
            pin.name in seen_names
            or pin.cosign in seen_cosign_vkeys
            or pub in seen_cosign_pubs
            or pin.entry_key in seen_entry_keys
        ):
            raise ValueError("witness names and keys must be distinct")
        seen_names.add(pin.name)
        seen_cosign_vkeys.add(pin.cosign)
        seen_cosign_pubs.add(pub)
        seen_entry_keys.add(pin.entry_key)
        witnesses.append(pin)
    if sum(1 for w in witnesses if w.independent) < 2:
        raise ValueError("pins require at least 2 independent witnesses")
    if sum(1 for w in witnesses if w.reads_entries) < 1:
        raise ValueError("pins require at least 1 witness that reads entries")
    return tuple(witnesses)


@dataclass(frozen=True)
class WitnessPin:
    name: str
    cosign: str  # vkey of the cosignature/v1 key
    entry_key: str  # hex Ed25519 key of enclave_entry_cosign entries
    independent: bool
    reads_entries: bool


@dataclass(frozen=True)
class Pins:
    """The pins of one network."""

    profile: str
    network: str
    roster_key: str
    origin: str
    log_key: str  # vkey
    witnesses: tuple[WitnessPin, ...]
    release_key: str
    rebuilders: tuple[str, ...]
    dev_root: str | None

    @property
    def roots(self) -> Roots:
        return Roots(
            log_key=NoteVerifier.parse(self.log_key),
            witnesses=tuple(
                Witness(NoteVerifier.parse(w.cosign), w.entry_key, w.independent)
                for w in self.witnesses
            ),
            release_key=self.release_key,
            rebuilders=self.rebuilders,
            dev_root=self.dev_root,
            roster_key=self.roster_key,
        )

    def to_json(self) -> JsonObject:
        return {
            "dev_root": self.dev_root,
            "log_key": self.log_key,
            "network": self.network,
            "origin": self.origin,
            "profile": self.profile,
            "rebuilders": list(self.rebuilders),
            "release_key": self.release_key,
            "roster_key": self.roster_key,
            "schema": SCHEMA,
            "witnesses": [
                {
                    "cosign": w.cosign,
                    "entry_key": w.entry_key,
                    "independent": w.independent,
                    "name": w.name,
                    "reads_entries": w.reads_entries,
                }
                for w in self.witnesses
            ],
        }

    def fingerprint(self) -> str:
        """256-bit domain-separated hex fingerprint of the canonical pins."""
        return tagged_hash(FINGERPRINT_TAG, canonical_json(self.to_json())).hex()

    def short_fingerprint(self) -> str:
        """128-bit human-verifiable fingerprint (`XXXX-XXXX-...`, 32 hex chars)."""
        head = self.fingerprint()[:32].upper()
        return "-".join(head[i : i + 4] for i in range(0, 32, 4))

    @classmethod
    def from_json(cls, doc: JsonObject) -> Pins:
        if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
            raise ValueError("not the pins of a network")
        profile = doc.get("profile")
        if not isinstance(profile, str) or profile not in available_profiles():
            raise ValueError(f"this build verifies only the profiles {available_profiles()}")
        if set(doc) != _PINS_FIELDS:
            raise ValueError("not the pins of a network: unexpected fields")

        network = doc["network"]
        if not isinstance(network, str) or not _NETWORK.match(network) or ".." in network:
            raise ValueError("invalid network ID")
        origin = _check_note_name(doc["origin"], "origin")
        return cls(
            profile=profile,
            network=network,
            roster_key=_check_hex32(doc["roster_key"], "roster_key"),
            origin=origin,
            log_key=_parse_log_key(doc["log_key"], origin),
            witnesses=_parse_witnesses(doc["witnesses"]),
            release_key=_check_hex32(doc["release_key"], "release_key"),
            rebuilders=_parse_rebuilders(doc["rebuilders"]),
            dev_root=_parse_dev_root(doc["dev_root"], profile),
        )

    @classmethod
    def read(cls, path: str | Path) -> Pins:
        return cls.from_json(json.loads(Path(path).read_text(encoding="utf-8")))
