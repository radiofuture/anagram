"""Security and functional tests for hardened `Pins`, `validate_public_log_url`,
node network advertisement (`GET /enclave/network`), client `discover_network`,
`set_settings` guards, and `/api/enclave/discover`."""

from __future__ import annotations

import copy
import gzip
import json
import re
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from conftest import make_net
from fastapi.testclient import TestClient

from anagram.core.crypto.signing import SigningKey
from anagram.core.errors import ClientError
from anagram.network.matching.app.enclave_matching import (
    MAX_DISCOVER_BYTES,
    EnclaveMatching,
    default_connect,
)
from anagram.network.matching.hosting.tools.network import init_network
from anagram.network.matching.hosting.tools.operator import RELEASE_SCHEMA
from anagram.network.matching.node.enclave_node import enclave_config
from anagram.network.matching.trust.pins import (
    SCHEMA as PINS_SCHEMA,
)
from anagram.network.matching.trust.pins import (
    Pins,
    is_loopback_host,
    validate_public_log_url,
)
from anagram.proofs.log.note import ALG_COSIGNATURE_V1, ALG_ED25519, NoteSigner
from anagram.shell.cli.main import main
from anagram.shell.node.setup import enclave_from_env
from anagram.shell.ui.server import create_ui_app
from anagram.shell.ui.service import UIService


class _DictKV:
    def __init__(self) -> None:
        self.data: dict[str, str] = {}

    def kv_get(self, key: str) -> str | None:
        return self.data.get(key)

    def kv_set(self, key: str, value: str) -> None:
        self.data[key] = value

    def kv_delete(self, key: str) -> None:
        self.data.pop(key, None)

    def kv_items(self, prefix: str) -> list[tuple[str, str]]:
        return sorted((k, v) for k, v in self.data.items() if k.startswith(prefix))


def _make_em(base_url: str, connect, token: str | None = None) -> EnclaveMatching:
    device = SimpleNamespace(http=SimpleNamespace(base_url=base_url, token=token))
    return EnclaveMatching(device, _DictKV(), lambda: 1_000, connect=connect)  # type: ignore[arg-type]


# ---- 1. Schema isolation & Pins.from_json() hardening ------------------------


def test_schema_names_do_not_collide() -> None:
    assert PINS_SCHEMA == "anagram.enclave.network.v1"
    assert RELEASE_SCHEMA == "anagram.enclave.release_file.v1"
    assert RELEASE_SCHEMA != "anagram.enclave.release.v1"


def test_pins_fingerprint_is_deterministic_128_bit_grouped(tmp_path: Path) -> None:
    net = init_network(tmp_path / "net", "net.example.org", "log.example.org/enclave")
    pins = net.pins()
    full = pins.fingerprint()
    short = pins.short_fingerprint()
    assert re.fullmatch(r"[0-9a-f]{64}", full)
    assert re.fullmatch(r"([0-9A-F]{4}-){7}[0-9A-F]{4}", short)
    assert short.replace("-", "").lower() == full[:32]
    # Re-parsing produces identical fingerprints; any mutation changes it.
    reparsed = Pins.from_json(pins.to_json())
    assert reparsed.fingerprint() == full and reparsed.short_fingerprint() == short
    doc = pins.to_json()
    doc["network"] = "other.example.org"
    assert Pins.from_json(doc).fingerprint() != full


def test_pins_from_json_rejects_malformed_and_weak_inputs(tmp_path: Path) -> None:
    net = init_network(tmp_path / "net", "net.example.org", "log.example.org/enclave")
    good = net.pins().to_json()

    # Extra / missing top-level fields.
    with pytest.raises(ValueError, match="unexpected fields"):
        Pins.from_json({**good, "extra": 1})
    missing = {k: v for k, v in good.items() if k != "rebuilders"}
    with pytest.raises(ValueError, match="unexpected fields"):
        Pins.from_json(missing)

    # Bad network IDs (including L-1 trailing newline, consecutive dots, trailing punctuation).
    for bad_net in (
        "",
        "-bad",
        "bad-",
        "bad.",
        "a..b",
        "net.example.org\n",
        "UPPER.org",
        "has space",
        "a" * 64,
        "bad/slash",
    ):
        with pytest.raises(ValueError, match="network ID"):
            Pins.from_json({**good, "network": bad_net})

    # H-1: non-ASCII (homograph / bidi) and >255-char note names rejected for origin & witnesses.
    for bad_origin in (
        "l\u043eg.example.org/enclave",
        "log.example.org\u202e/enclave",
        "a" * 256,
    ):
        with pytest.raises(ValueError, match="origin"):
            Pins.from_json({**good, "origin": bad_origin})
    for bad_wname in ("witness-\u0430.example.org", "w" * 256):
        bad_wn_doc = copy.deepcopy(good)
        bad_wn_doc["witnesses"][0]["name"] = bad_wname
        with pytest.raises(ValueError, match="witness name"):
            Pins.from_json(bad_wn_doc)

    # Bad HEX32 fields.
    for field in ("roster_key", "release_key"):
        with pytest.raises(ValueError, match=field):
            Pins.from_json({**good, field: "not-hex"})

    # Rebuilders: empty, single, duplicate, bad hex, too many.
    with pytest.raises(ValueError, match="rebuilders"):
        Pins.from_json({**good, "rebuilders": []})
    with pytest.raises(ValueError, match="rebuilders"):
        Pins.from_json({**good, "rebuilders": [good["rebuilders"][0]]})
    with pytest.raises(ValueError, match="distinct"):
        Pins.from_json({**good, "rebuilders": [good["rebuilders"][0], good["rebuilders"][0]]})
    with pytest.raises(ValueError, match="rebuilder"):
        Pins.from_json({**good, "rebuilders": ["00" * 32, "ZZ" * 32]})

    # Log key: wrong alg (cosignature/v1 instead of Ed25519) or wrong origin.
    bad_alg_log = NoteSigner(good["origin"], SigningKey.generate(), ALG_COSIGNATURE_V1).vkey()
    with pytest.raises(ValueError, match="Ed25519"):
        Pins.from_json({**good, "log_key": bad_alg_log})
    wrong_origin_log = NoteSigner("other.example.org/enclave", SigningKey.generate()).vkey()
    with pytest.raises(ValueError, match="origin"):
        Pins.from_json({**good, "log_key": wrong_origin_log})

    # Witnesses: too few, too many, extra field, non-bool flags, <2 independent, <1 reads_entries.
    with pytest.raises(ValueError, match="witnesses"):
        Pins.from_json({**good, "witnesses": good["witnesses"][:1]})
    with pytest.raises(ValueError, match="witnesses"):
        Pins.from_json({**good, "witnesses": good["witnesses"] * 6})

    bad_extra_w = copy.deepcopy(good)
    bad_extra_w["witnesses"][0]["extra"] = True
    with pytest.raises(ValueError, match="witness pin fields"):
        Pins.from_json(bad_extra_w)

    bad_bool_w = copy.deepcopy(good)
    bad_bool_w["witnesses"][0]["independent"] = 1
    with pytest.raises(ValueError, match="booleans"):
        Pins.from_json(bad_bool_w)

    bad_indep = copy.deepcopy(good)
    for w in bad_indep["witnesses"]:
        w["independent"] = False
    bad_indep["witnesses"][0]["independent"] = True
    with pytest.raises(ValueError, match="2 independent"):
        Pins.from_json(bad_indep)

    bad_reads = copy.deepcopy(good)
    for w in bad_reads["witnesses"]:
        w["reads_entries"] = False
    with pytest.raises(ValueError, match="reads entries"):
        Pins.from_json(bad_reads)

    # Witness cosign key: wrong alg (Ed25519) or name mismatch or duplicate.
    bad_w_alg = copy.deepcopy(good)
    bad_w_alg["witnesses"][0]["cosign"] = NoteSigner(
        bad_w_alg["witnesses"][0]["name"], SigningKey.generate(), ALG_ED25519
    ).vkey()
    with pytest.raises(ValueError, match="cosignature/v1"):
        Pins.from_json(bad_w_alg)

    bad_w_name = copy.deepcopy(good)
    bad_w_name["witnesses"][0]["cosign"] = NoteSigner(
        "wrong.name", SigningKey.generate(), ALG_COSIGNATURE_V1
    ).vkey()
    with pytest.raises(ValueError, match="does not match witness name"):
        Pins.from_json(bad_w_name)

    dup_w_entry = copy.deepcopy(good)
    dup_w_entry["witnesses"][1]["entry_key"] = dup_w_entry["witnesses"][0]["entry_key"]
    with pytest.raises(ValueError, match="distinct"):
        Pins.from_json(dup_w_entry)

    # Simulated profile requires valid HEX32 dev_root.
    sim = init_network(
        tmp_path / "sim", "net.sim.test", "log.sim.test/enclave", profile="simulated"
    )
    with pytest.raises(ValueError, match="dev_root"):
        Pins.from_json({**sim.pins().to_json(), "dev_root": "not-32-bytes"})


# ---- 2. validate_public_log_url() SSRF & origin-parity hardening -------------


def test_validate_public_log_url_allows_valid_public_https() -> None:
    assert (
        validate_public_log_url(
            "https://log.example.org/",
            profile="gcp-cs",
            origin="log.example.org/enclave",
        )
        == "https://log.example.org"
    )
    assert (
        validate_public_log_url(
            "https://log.example.org:8443",
            profile="gcp-cs",
            origin="log.example.org/enclave",
        )
        == "https://log.example.org:8443"
    )
    assert (
        validate_public_log_url(
            "https://xn--bcher-kva.example",
            profile="gcp-cs",
            origin="xn--bcher-kva.example/enclave",
        )
        == "https://xn--bcher-kva.example"
    )
    assert validate_public_log_url("http://127.0.0.1:8780/", profile="simulated") == (
        "http://127.0.0.1:8780"
    )


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://log.example.org",
        "ftp://log.example.org",
        "https://log",
        "https://localhost",
        "https://log.localhost",
        "https://log.internal",
        "https://log.local",
        "https://metadata.google.internal",
        "https://127.0.0.1",
        "https://127.1",
        "https://0x7f.0.0.1",
        "https://0177.0.0.1",
        "https://169.254.43518",
        "https://10.1",
        "https://127.0.0\uff0e1",
        "https://l\u043eg.example.org",
        "https://log.example.org\u202e",
        "https://log.example.org:",
        "https://10.128.0.2:8780",
        "https://172.16.0.1",
        "https://192.168.1.1",
        "https://169.254.169.254",
        "https://100.64.0.1",
        "https://0.0.0.0",
        "https://224.0.0.1",
        "https://[::1]",
        "https://[fc00::1]",
        "https://[fe80::1]",
        "https://[::ffff:127.0.0.1]",
        "https://[::ffff:169.254.169.254]",
        "https://[::ffff:10.0.0.1]",
        "https://[::ffff:100.64.0.1]",
        "https://user:pass@log.example.org",
        "https://log.example.org?q=1",
        "https://log.example.org#frag",
        "https://log.example.org/path",
        "https://log.example.org\r\n",
        "https://other.example.org",
    ],
)
def test_validate_public_log_url_blocks_unsafe_and_mismatched_urls(bad_url: str) -> None:
    with pytest.raises(ValueError):
        validate_public_log_url(bad_url, profile="gcp-cs", origin="log.example.org/enclave")


def test_is_loopback_host_handles_ipv4_mapped_ipv6() -> None:
    assert is_loopback_host("localhost")
    assert is_loopback_host("anagram.localhost")
    assert is_loopback_host("127.0.0.1")
    assert is_loopback_host("::1")
    assert is_loopback_host("::ffff:127.0.0.1")
    assert not is_loopback_host(".localhost")
    assert not is_loopback_host("..localhost")
    assert not is_loopback_host("a..localhost")
    assert not is_loopback_host("l\u043ecalhost")
    assert not is_loopback_host("node.example.org")
    assert not is_loopback_host("localhost.example.org")
    assert not is_loopback_host("::ffff:10.0.0.1")


# ---- 3. Node /enclave/network endpoint & ANAGRAM_ENCLAVE_PUBLIC_LOG_URL ------


def test_node_enclave_network_requires_auth_and_never_leaks_internal_url(tmp_path: Path) -> None:
    gcp_net = init_network(tmp_path / "gcp", "net.example.org", "log.example.org/enclave")
    pins_doc = gcp_net.pins().to_json()

    # Without public_log_url and with internal VPC log_url -> 404 (no leak).
    def _parts_no_pub(nh, clock):
        nh.set_enclave(
            {
                "enabled": True,
                "log_url": "http://10.128.0.2:8780",
                "pins": pins_doc,
                "profile": "gcp-cs",
                "record": {"admin": "admin@example.org", "affiliation": "Lab"},
                "urls": ["http://10.128.0.10:8790"],
            }
        )
        return nh.enclave(clock)

    net_private = make_net(tmp_path / "n1", enclave_parts=_parts_no_pub)
    # Unauthenticated -> 401.
    assert net_private.tc.get("/enclave/network").status_code == 401
    # Authenticated member -> 404 because no valid public log URL is configured.
    alice = net_private.join(tmp_path / "alice1", "fake-alice", "Alice")
    r_priv = net_private.tc.get(
        "/enclave/network", headers={"Authorization": f"Bearer {alice.client.device.http.token}"}
    )
    assert r_priv.status_code == 404

    # With valid public_log_url -> 200 to authenticated member, 401 unauthenticated.
    def _parts_with_pub(nh, clock):
        nh.set_enclave(
            {
                "enabled": True,
                "log_url": "http://10.128.0.2:8780",
                "public_log_url": "https://log.example.org",
                "pins": pins_doc,
                "profile": "gcp-cs",
                "record": {"admin": "admin@example.org", "affiliation": "Lab"},
                "urls": ["http://10.128.0.10:8790"],
            }
        )
        return nh.enclave(clock)

    net_pub = make_net(tmp_path / "n2", enclave_parts=_parts_with_pub)
    assert net_pub.tc.get("/enclave/network").status_code == 401
    bob = net_pub.join(tmp_path / "bob", "fake-bob", "Bob")
    r_pub = net_pub.tc.get(
        "/enclave/network", headers={"Authorization": f"Bearer {bob.client.device.http.token}"}
    )
    assert r_pub.status_code == 200
    assert r_pub.json() == {"log_url": "https://log.example.org", "pins": pins_doc}


def test_enclave_config_and_cli_validate_public_log_url(tmp_path: Path) -> None:
    gcp_net = init_network(tmp_path / "gcp", "net.example.org", "log.example.org/enclave")
    pins_doc = gcp_net.pins().to_json()
    base_cfg = {
        "enabled": True,
        "log_url": "http://10.128.0.2:8780",
        "pins": pins_doc,
        "profile": "gcp-cs",
        "record": {"admin": "admin@example.org", "affiliation": "Lab"},
        "urls": ["http://10.128.0.10:8790"],
    }
    # Invalid public_log_url fails fast at config time.
    with pytest.raises(ValueError, match="https://"):
        enclave_config({**base_cfg, "public_log_url": "http://log.example.org"})
    with pytest.raises(ValueError, match="origin host"):
        enclave_config({**base_cfg, "public_log_url": "https://evil.example.org"})

    # Env var ANAGRAM_ENCLAVE_PUBLIC_LOG_URL and CLI --public-log-url propagate cleanly.
    env_cfg = enclave_from_env(
        {
            "ANAGRAM_ENCLAVE_URLS": "http://10.128.0.10:8790",
            "ANAGRAM_ENCLAVE_LOG_URL": "http://10.128.0.2:8780",
            "ANAGRAM_ENCLAVE_PUBLIC_LOG_URL": "https://log.example.org/",
            "ANAGRAM_ENCLAVE_PINS": str(gcp_net.pins_path),
            "ANAGRAM_ENCLAVE_AFFILIATION": "Lab",
            "ANAGRAM_ENCLAVE_ADMIN": "admin@example.org",
        }
    )
    assert env_cfg is not None
    assert enclave_config(env_cfg)["public_log_url"] == "https://log.example.org"

    node_cli = make_net(tmp_path / "cli")
    rc = main(
        [
            "node",
            "--node-dir",
            str(node_cli.home.dir),
            "enclave",
            "setup",
            "--url",
            "http://10.128.0.10:8790",
            "--log-url",
            "http://10.128.0.2:8780",
            "--public-log-url",
            "https://log.example.org",
            "--pins",
            str(gcp_net.pins_path),
            "--affiliation",
            "Lab",
            "--admin",
            "admin@example.org",
        ]
    )
    assert rc == 0
    assert node_cli.home.enclave_config()["public_log_url"] == "https://log.example.org"


# ---- 4. Client default_connect, discover_network, and set_settings guards ----


def test_default_connect_disables_redirects() -> None:
    client = default_connect("https://node.example.org", "tok")
    try:
        assert client.follow_redirects is False
    finally:
        client.close()


def test_discover_network_security_invariants(tmp_path: Path) -> None:
    gcp_net = init_network(tmp_path / "gcp", "net.example.org", "log.example.org/enclave")
    gcp_pins = gcp_net.pins()
    sim_net = init_network(
        tmp_path / "sim", "net.sim.localhost", "log.sim.localhost/enclave", profile="simulated"
    )
    sim_pins = sim_net.pins()

    # 1. Valid gcp-cs discovery: computes fingerprint locally, never auto-saves.
    calls = 0

    def _ok_handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        assert request.headers.get("accept-encoding") == "identity"
        return httpx.Response(
            200,
            json={"log_url": "https://log.example.org", "pins": gcp_pins.to_json()},
        )

    em = _make_em(
        "https://node.example.org",
        lambda url, _tok: httpx.Client(base_url=url, transport=httpx.MockTransport(_ok_handler)),
    )
    found = em.discover_network()
    assert found is not None
    assert found["network"] == "net.example.org"
    assert found["log_url"] == "https://log.example.org"
    assert found["fingerprint"] == gcp_pins.short_fingerprint()
    assert found["fingerprint_full"] == gcp_pins.fingerprint()
    assert found["witness_count"] == 3 and found["independent_witnesses"] == 2
    assert found["simulated"] is False
    assert em.settings() is None  # NEVER auto-saves!

    # 2. Once configured, discover_network short-circuits with ZERO outbound HTTP.
    em.set_settings(found["log_url"], found["pins"])
    calls_before = calls
    assert em.discover_network() is None
    assert calls == calls_before

    # 3. Downgrade guard: simulated pins refused from remote node, allowed from loopback.
    sim_payload = {"log_url": "http://127.0.0.1:8780", "pins": sim_pins.to_json()}
    em_remote = _make_em(
        "https://node.example.org",
        lambda url, _tok: httpx.Client(
            base_url=url,
            transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=sim_payload)),
        ),
    )
    assert em_remote.discover_network() is None

    for local_url in ("http://127.0.0.1:8787", "https://anagram.localhost:8443"):
        em_local = _make_em(
            local_url,
            lambda url, _tok: httpx.Client(
                base_url=url,
                transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=sim_payload)),
            ),
        )
        local_found = em_local.discover_network()
        assert local_found is not None and local_found["simulated"] is True

    # 4. Rejects non-identity Content-Encoding, oversized body (>64 KiB), duplicate keys,
    #    extra keys (spoofed fingerprint), and origin host mismatch.
    bad_responses = [
        httpx.Response(
            200,
            content=gzip.compress(
                json.dumps(
                    {"log_url": "https://log.example.org", "pins": gcp_pins.to_json()}
                ).encode()
            ),
            headers={"Content-Encoding": "gzip"},
        ),
        httpx.Response(200, content=b" " * (MAX_DISCOVER_BYTES + 1)),
        httpx.Response(
            200,
            content=b'{"log_url":"https://log.example.org","log_url":"https://evil.example.org","pins":{}}',
        ),
        httpx.Response(
            200,
            json={
                "fingerprint": "0000-0000-0000-0000-0000-0000-0000-0000",
                "log_url": "https://log.example.org",
                "pins": gcp_pins.to_json(),
            },
        ),
        httpx.Response(
            200,
            json={"log_url": "https://evil.example.org", "pins": gcp_pins.to_json()},
        ),
        httpx.Response(
            200,
            json={"log_url": "https://[::ffff:127.0.0.1]", "pins": gcp_pins.to_json()},
        ),
    ]

    def _static_connect(resp: httpx.Response):
        return lambda url, _tok: httpx.Client(
            base_url=url,
            transport=httpx.MockTransport(lambda _req: resp),
        )

    for resp in bad_responses:
        em_bad = _make_em("https://node.example.org", _static_connect(resp))
        assert em_bad.discover_network() is None


def test_set_settings_validates_url_canonicalizes_closes_clients_and_blocks_overwrite(
    tmp_path: Path,
) -> None:
    gcp_net = init_network(tmp_path / "gcp", "net.example.org", "log.example.org/enclave")
    pins_doc = gcp_net.pins().to_json()

    created: list[httpx.Client] = []

    def _connect(url: str, _tok: str | None) -> httpx.Client:
        c = httpx.Client(base_url=url)
        created.append(c)
        return c

    em = _make_em("https://node.example.org", _connect)
    # Rejects http://, IPv4-mapped IPv6, and origin mismatch on gcp-cs.
    for bad in ("http://log.example.org", "https://[::ffff:127.0.0.1]", "https://evil.example.org"):
        with pytest.raises(ClientError, match="Invalid enclave log URL"):
            em.set_settings(bad, pins_doc)

    # Valid save closes any cached clients and stores canonical pins.
    cached = em._node()  # noqa: SLF001 - verify client closure on settings change
    assert not cached.is_closed
    saved = em.set_settings("https://log.example.org/", pins_doc)
    assert saved["log_url"] == "https://log.example.org"
    assert saved["pins"] == gcp_net.pins().to_json()
    assert cached.is_closed

    # M-1: replacing pre-enrollment settings with a different network clears approval/ambient state.
    gcp_net_b = init_network(tmp_path / "gcp_b", "net-b.example.org", "log-b.example.org/enclave")
    st_pre = em._load()  # noqa: SLF001
    st_pre["approved"] = {"ambient": True, "statement_hash": "ab" * 32}
    st_pre["mode"] = "ambient"
    st_pre["last_ambient_fp"] = "cd" * 32
    em._save(st_pre)  # noqa: SLF001
    # Re-saving identical settings preserves pre-enrollment approval.
    em.set_settings("https://log.example.org", pins_doc)
    assert em._load()["approved"] is not None  # noqa: SLF001
    # Switching to a different network clears approved, mode, and last_ambient_fp.
    em.set_settings("https://log-b.example.org", gcp_net_b.pins().to_json())
    st_after = em._load()  # noqa: SLF001
    assert st_after["approved"] is None
    assert st_after["mode"] == "manual"
    assert st_after["last_ambient_fp"] is None

    # M-1: remote simulated pins refused when allow_remote_simulated=False.
    sim_net = init_network(
        tmp_path / "sim", "net.sim.localhost", "log.sim.localhost/enclave", profile="simulated"
    )
    with pytest.raises(ClientError, match="local community server"):
        em.set_settings(
            "http://127.0.0.1:8780",
            sim_net.pins().to_json(),
            allow_remote_simulated=False,
        )

    # Once enrolled or on, set_settings refuses overwriting existing settings.
    st = em._load()  # noqa: SLF001
    st["enrolled"] = True
    em._save(st)  # noqa: SLF001
    with pytest.raises(ClientError, match="cannot be changed"):
        em.set_settings("https://log.example.org", pins_doc)


def test_ui_setup_blocks_simulated_pins_on_remote_node(tmp_path: Path) -> None:
    """M-1: real UI (transport=None) refuses simulated pins on a non-loopback node."""
    sim_net = init_network(
        tmp_path / "sim", "net.sim.localhost", "log.sim.localhost/enclave", profile="simulated"
    )
    node = make_net(tmp_path / "node")
    home = tmp_path / "alice"
    node.join(home, "fake-alice", "Alice")

    from test_ui_models_api import RecordingBus

    port = 41999
    token = "remote-sim-test-token"  # noqa: S105 - test token
    base = f"http://127.0.0.1:{port}"
    # transport=None simulates a real production desktop UI against remote node https://node.test
    svc = UIService(home, clock=node.clock)
    app = create_ui_app(svc, port=port, token=token, bus=RecordingBus())
    tc = TestClient(app, base_url=base)
    assert tc.get(f"/open/{token}", follow_redirects=False).status_code == 303

    r = tc.put(
        "/api/enclave/setup",
        json={"log_url": "http://127.0.0.1:8780", "pins": sim_net.pins().to_json()},
        headers={"Origin": base},
    )
    assert r.status_code == 400
    assert "local community server" in r.json()["error"]


# ---- 5. UI /api/enclave/discover route ---------------------------------------


def test_ui_discover_route_returns_discovered_network_and_short_circuits_when_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gcp_net = init_network(tmp_path / "gcp", "net.example.org", "log.example.org/enclave")
    pins_doc = gcp_net.pins().to_json()

    def _parts(nh, clock):
        nh.set_enclave(
            {
                "enabled": True,
                "log_url": "http://10.128.0.2:8780",
                "public_log_url": "https://log.example.org",
                "pins": pins_doc,
                "profile": "gcp-cs",
                "record": {"admin": "admin@example.org", "affiliation": "Consortium Lab"},
                "urls": ["http://10.128.0.10:8790"],
            }
        )
        return nh.enclave(clock)

    node = make_net(tmp_path / "node", enclave_parts=_parts)
    home = tmp_path / "alice"
    node.join(home, "fake-alice", "Alice")

    def _connect(url: str, token: str | None) -> httpx.Client:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return TestClient(node.tc.app, base_url=url, headers=headers)

    monkeypatch.setattr(
        "anagram.shell.client.EnclaveMatching",
        lambda device, kv, clock, **kw: EnclaveMatching(
            device, kv, clock, connect=_connect, **{k: v for k, v in kw.items() if k != "connect"}
        ),
    )

    from test_ui_models_api import RecordingBus

    port = 41998
    token = "discover-test-token"  # noqa: S105 - test token
    base = f"http://127.0.0.1:{port}"
    svc = UIService(home, transport=node.transport, clock=node.clock)
    app = create_ui_app(svc, port=port, token=token, bus=RecordingBus())
    tc = TestClient(app, base_url=base)
    assert tc.get(f"/open/{token}", follow_redirects=False).status_code == 303

    # Before setup: returns available=True with locally-computed 128-bit fingerprint.
    r = tc.get("/api/enclave/discover")
    assert r.status_code == 200
    body = r.json()
    assert body["available"] is True
    assert body["network"] == "net.example.org"
    assert body["log_url"] == "https://log.example.org"
    assert body["fingerprint"] == gcp_net.pins().short_fingerprint()
    assert body["simulated"] is False
    # Discovery did NOT auto-configure the app.
    assert tc.get("/api/enclave").json()["set_up"] is False

    # User explicitly confirms setup via PUT /api/enclave/setup.
    put = tc.put(
        "/api/enclave/setup",
        json={"log_url": body["log_url"], "pins": body["pins"]},
        headers={"Origin": base},
    )
    assert put.status_code == 200
    assert put.json()["set_up"] is True

    # After setup: /api/enclave/discover short-circuits to available=False.
    assert tc.get("/api/enclave/discover").json() == {"available": False}
