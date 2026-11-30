"""Tests for Plan G3: `gcp-cs` release CLI, GCE metadata config loader,
OCI image config parser, node setup profile propagation, and Dockerfile invariants."""

from __future__ import annotations

import argparse
import dataclasses
import gzip
import json
import time
from pathlib import Path
from typing import Any

import gcpkit
import httpx
import pytest
from conftest import make_net
from fastapi.testclient import TestClient

from anagram.core.crypto.signing import SigningKey
from anagram.network.formats.strict import Refused
from anagram.network.matching.enclave.instance import EnclaveInstance
from anagram.network.matching.enclave.real_engines import (
    DEFAULT_EMBED_MODEL,
    fingerprint_model_path,
    judge_descriptor_name,
    real_engines,
)
from anagram.network.matching.enclave.state import Host, Release
from anagram.network.matching.hosting.clients import (
    MAX_FEED_RESPONSE_BYTES,
    MAX_LOG_RESPONSE_BYTES,
    HttpFeed,
    HttpLog,
)
from anagram.network.matching.hosting.enclave import EphemeralSeal
from anagram.network.matching.hosting.gce_config import (
    ATTR_FEED_REWRITES,
    ATTR_FIRST_LINE,
    ATTR_LOG_URL,
    ATTR_RELEASE_JSON,
    ATTR_RELEASE_URL,
    ATTR_ROSTER_URL,
    ATTR_SNAPSHOTS,
    ATTR_STANDBY_OF,
    MAX_RELEASE_BYTES,
    load_gce_runtime_config,
    parse_image_config,
    verify_release_file,
)
from anagram.network.matching.hosting.gcs import GcsBlobs, GcsSnapshots
from anagram.network.matching.hosting.log import LogService, log_app
from anagram.network.matching.hosting.tools.network import NetworkDir, init_network
from anagram.network.matching.hosting.tools.operator import (
    DEFAULT_GCP_CONTAINER_ARGS,
    DEFAULT_GCP_GPU_DRIVER,
    DEFAULT_GCP_GPU_VBIOS,
    DEFAULT_GCP_HWMODEL,
    DEFAULT_GCP_JUDGE_MODEL,
    DEFAULT_GCP_SWVERSION,
    DEFAULT_GCP_TCB_EVAL_NUMBER,
    Operator,
    ReleaseFile,
    gcp_descriptors,
)
from anagram.network.matching.trust.attestation import verify_attestation
from anagram.network.matching.trust.devtrust import (
    ReleasePlan,
    SimulatedLog,
    WitnessKeys,
    line_entry,
    rebuild_entries,
    release_entry,
)
from anagram.network.matching.trust.pins import Pins
from anagram.network.matching.trust.profiles.gcp import (
    PROFILE as GCP_PROFILE,
)
from anagram.network.matching.trust.profiles.gcp import (
    GcpConfidentialSpacePlatform,
)
from anagram.network.matching.trust.release import NOTICE, accept_release
from anagram.network.matching.trust.roots import Roots
from anagram.shell.cli import enclave as enclave_cli
from anagram.shell.cli.main import main
from anagram.shell.node.home import NodeHome
from anagram.shell.node.setup import (
    SetupError,
    check_existing,
    enclave_from_env,
    enclave_line,
    prepare,
)

IMAGE_DIGEST = "sha256:" + "ab" * 32
EMBED_DIGEST = "sha256:" + "cd" * 32
JUDGE_DIGEST = "sha256:" + "ef" * 32
COMMIT_SHA = "1234567890abcdef" * 2 + "12345678"
REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_gcp_log_and_operator(
    tmp_path: Path,
    clock_box: list[int],
    *,
    google: gcpkit.FakeGoogle | None = None,
) -> tuple[NetworkDir, SimulatedLog, Operator, Roots]:
    net = init_network(
        tmp_path / "net",
        "net.example.org",
        "log.example.org/enclave",
        profile=GCP_PROFILE,
    )
    pins = net.pins()
    roots = (
        dataclasses.replace(pins.roots, gcp_cs_root=google.pin())
        if google is not None
        else pins.roots
    )
    witness_keys = [
        WitnessKeys(
            w.name,
            net.witness_keys(i)[0],
            net.witness_keys(i)[1],
            w.independent,
            w.reads_entries,
        )
        for i, w in enumerate(pins.witnesses, start=1)
    ]
    sim_log = SimulatedLog(
        pins.origin,
        net.key("log"),
        witness_keys,
        roots,
        lambda: clock_box[0],
    )
    app = log_app(LogService(sim_log, lambda: clock_box[0]))
    http_client = TestClient(app, base_url="http://log.test")
    http_log = HttpLog(pins.origin, roots, http_client)
    op = Operator(net, http_log, [], lambda: clock_box[0])
    return net, sim_log, op, roots


def _make_signed_gcp_release(
    tmp_path: Path,
    clock_box: list[int],
    *,
    google: gcpkit.FakeGoogle | None = None,
    gpu: bool = False,
    container_args: list[str] | None = None,
    container_env: dict[str, str] | None = None,
    embed_digest: str = EMBED_DIGEST,
    judge_digest: str = JUDGE_DIGEST,
) -> tuple[NetworkDir, SimulatedLog, ReleaseFile, Roots]:
    net, sim_log, op, roots = _make_gcp_log_and_operator(tmp_path, clock_box, google=google)
    rel_file = op.release_gcp(
        image_digest=IMAGE_DIGEST,
        project_numbers=["200", "100", "100"],
        zones=["us-central1-a", "us-east1-b", "us-central1-a"],
        embed_digest=embed_digest,
        judge_digest=judge_digest,
        container_args=container_args or list(DEFAULT_GCP_CONTAINER_ARGS),
        container_env=container_env if container_env is not None else {"HF_HUB_OFFLINE": "1"},
        gpu=gpu,
        commit=COMMIT_SHA,
    )
    return net, sim_log, rel_file, roots


# --- 1. init_network profile="gcp-cs" -----------------------------------------


def test_init_network_gcp_cs_omits_dev_root_and_enclave_key(tmp_path: Path) -> None:
    # Default profile is gcp-cs.
    net = init_network(
        tmp_path / "gcpnet",
        "net.example.org",
        "log.example.org/enclave",
    )
    pins = Pins.read(net.pins_path)
    assert net.pins_path.name == "pins.json"
    assert pins.profile == GCP_PROFILE
    assert pins.dev_root is None
    assert pins.roots.dev_root is None
    assert not (net.keys_dir / "enclave").exists()
    for svc in ("log", "roster", "operator", "witness-1", "witness-2", "witness-3"):
        assert (net.keys_dir / svc / "key.json").exists()

    # Simulated profile requires explicit profile="simulated".
    sim = init_network(
        tmp_path / "simnet", "net.sim.test", "log.sim.test/enclave", profile="simulated"
    )
    assert sim.pins().profile == "simulated"
    assert sim.pins().dev_root is not None
    assert (sim.keys_dir / "enclave" / "key.json").exists()

    with pytest.raises(ValueError, match="unsupported profile"):
        init_network(tmp_path / "bad", "net.x", "log.x/e", profile="raw-tdx")


def test_cli_network_init_gcp_cs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out_dir = tmp_path / "gcp-cli"
    rc = main(
        [
            "enclave",
            "network",
            "init",
            "--dir",
            str(out_dir),
            "--network",
            "net.example.org",
            "--origin",
            "log.example.org/enclave",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "gcp-cs" in out
    assert "Trust-root fingerprint:" in out
    assert "SIMULATED PROFILE" not in out
    pins = Pins.read(out_dir / "pins.json")
    assert pins.profile == "gcp-cs" and pins.dev_root is None
    assert pins.short_fingerprint() in out


# --- 2. ReleasePlan, gcp_descriptors, Operator.release_gcp, parse_image_config


@pytest.mark.parametrize("bad_hw", ["GCP_AMD_SEV", "GCP_AMD_SEV_ES", "GCP_AMD_SEV_SNP", "UNKNOWN"])
def test_release_gcp_refuses_non_tdx_hwmodels(tmp_path: Path, bad_hw: str) -> None:
    clock_box = [gcpkit.T0]
    _, _, op, _ = _make_gcp_log_and_operator(tmp_path, clock_box)
    with pytest.raises(ValueError, match="GCP_INTEL_TDX"):
        op.release_gcp(
            image_digest=IMAGE_DIGEST,
            project_numbers=["123456"],
            zones=["us-central1-a"],
            embed_digest=EMBED_DIGEST,
            judge_digest=JUDGE_DIGEST,
            hwmodel=bad_hw,
        )


def test_release_gcp_validation_guards(tmp_path: Path) -> None:
    clock_box = [gcpkit.T0]
    _, _, op, _ = _make_gcp_log_and_operator(tmp_path, clock_box)
    with pytest.raises(ValueError, match="gpu_driver"):
        op.release_gcp(
            image_digest=IMAGE_DIGEST,
            project_numbers=["123"],
            zones=["us-central1-a"],
            embed_digest=EMBED_DIGEST,
            judge_digest=JUDGE_DIGEST,
            gpu=False,
            gpu_driver="550.90.07",
        )
    with pytest.raises(ValueError, match="Revoked"):
        op.release_gcp(
            image_digest=IMAGE_DIGEST,
            project_numbers=["123"],
            zones=["us-central1-a"],
            embed_digest=EMBED_DIGEST,
            judge_digest=JUDGE_DIGEST,
            tcb_status=["UpToDate", "Revoked"],
        )
    with pytest.raises(ValueError, match="commit"):
        op.release_gcp(
            image_digest=IMAGE_DIGEST,
            project_numbers=["123"],
            zones=["us-central1-a"],
            embed_digest=EMBED_DIGEST,
            judge_digest=JUDGE_DIGEST,
            commit="not-a-sha",
        )


def test_release_entry_and_rebuild_entries_gcp_cs() -> None:
    rel_key = SigningKey.generate()
    rebuilders = (SigningKey.generate(), SigningKey.generate())
    descs = gcp_descriptors(
        "net.example.org",
        "00" * 32,
        embed_digest=EMBED_DIGEST,
        judge_digest=JUDGE_DIGEST,
    )
    from anagram.network.matching.trust import descriptor as dsc

    hashes = sorted(dsc.descriptor_hash(d).hex() for d in descs)
    ref: dict[str, Any] = {
        "args": list(DEFAULT_GCP_CONTAINER_ARGS),
        "env": {"HF_HUB_OFFLINE": "1"},
        "gpu": False,
        "hwmodel": DEFAULT_GCP_HWMODEL,
        "image_digest": IMAGE_DIGEST,
        "restart_policy": "Never",
        "swname": "CONFIDENTIAL_SPACE",
    }
    floor: dict[str, Any] = {
        "swversion": DEFAULT_GCP_SWVERSION,
        "tcb_evaluation_data_number": DEFAULT_GCP_TCB_EVAL_NUMBER,
        "tcb_status": ["SWHardeningNeeded", "UpToDate"],
    }
    plan = ReleasePlan(
        descriptor_hashes=hashes,
        reference=ref,
        tcb_floor=floor,
        not_before=gcpkit.T0 + NOTICE + 3600,
        profile=GCP_PROFILE,
        cloud={"project_numbers": ["20", "10", "10"], "zones": ["z-b", "z-a"]},
        image_digest=IMAGE_DIGEST,
    )
    rel = release_entry(rel_key, plan)
    assert rel["image_digest"] == IMAGE_DIGEST
    prof = rel["profiles"][GCP_PROFILE]
    assert prof["cloud"] == {"project_numbers": ["10", "20"], "zones": ["z-a", "z-b"]}
    rebuilds = rebuild_entries(rel, rebuilders)
    assert len(rebuilds) == 2
    for rb in rebuilds:
        assert rb["image_digest"] == IMAGE_DIGEST
        assert rb["measurements"] == {GCP_PROFILE: prof["measurement"]}


def test_gcp_descriptors_pass_real_engines_strict_check(tmp_path: Path) -> None:
    embed_dir = tmp_path / "embed"
    embed_dir.mkdir()
    (embed_dir / "model.onnx").write_bytes(b"fake-onnx-weights")
    judge_file = tmp_path / "model.gguf"
    judge_file.write_bytes(b"fake-gguf-weights")

    embed_digest = fingerprint_model_path(embed_dir)
    judge_digest = fingerprint_model_path(judge_file)
    descs = gcp_descriptors(
        "net.example.org",
        "11" * 32,
        embed_model=DEFAULT_EMBED_MODEL,
        embed_digest=embed_digest,
        judge_model=DEFAULT_GCP_JUDGE_MODEL,
        judge_digest=judge_digest,
    )
    matching = next(d for d in descs if d["kind"] == "matching")
    assert matching["body"]["accepted_schemas"] == [
        "anagram.known.v1",
        "anagram.pack.v1",
        "anagram.pack.v2",
    ]
    models = [d for d in descs if d["kind"] == "model"]
    judge_desc = next(d for d in models if d["body"]["role"] == "judge")
    assert judge_desc["body"]["name"] == judge_descriptor_name(DEFAULT_GCP_JUDGE_MODEL)

    factory = real_engines(
        judge_model=DEFAULT_GCP_JUDGE_MODEL,
        judge_model_path=judge_file,
        judge_complete_fn=lambda _s, _u: '{"fit_a":"pass","fit_b":"pass","type":"research_fit"}',
        embed_model=DEFAULT_EMBED_MODEL,
        embed_model_path=embed_dir,
        embed_fn=lambda texts: [[1.0] * 384 for _ in texts],
        strict_descriptors=True,
    )
    engines = factory(models)
    assert engines.judge.name == judge_descriptor_name(DEFAULT_GCP_JUDGE_MODEL)
    assert engines.judge.digest == judge_digest


def test_parse_image_config_formats_and_errors() -> None:
    docker_inspect = [
        {
            "Id": "sha256:abc",
            "Config": {
                "Entrypoint": ["anagram", "enclave"],
                "Cmd": ["serve", "--profile", "gcp-cs"],
                "Env": ["PATH=/app/.venv/bin:/usr/bin", "A=b=c"],
            },
        }
    ]
    args, env = parse_image_config(docker_inspect)
    assert args == ["anagram", "enclave", "serve", "--profile", "gcp-cs"]
    assert env == {"PATH": "/app/.venv/bin:/usr/bin", "A": "b=c"}

    oci_config = {
        "config": {
            "Entrypoint": list(DEFAULT_GCP_CONTAINER_ARGS),
            "Cmd": None,
            "Env": ["HF_HUB_OFFLINE=1"],
        }
    }
    args2, env2 = parse_image_config(oci_config)
    assert args2 == list(DEFAULT_GCP_CONTAINER_ARGS)
    assert env2 == {"HF_HUB_OFFLINE": "1"}

    for bad in (
        [],
        "not-a-dict",
        {"Config": {}},
        {"Config": {"Entrypoint": ["ok"], "Env": ["NO_EQUALS"]}},
        {"Config": {"Entrypoint": ["ok"], "Env": ["=empty_key"]}},
    ):
        with pytest.raises(ValueError):
            parse_image_config(bad)


# --- 3. Full verify_attestation() with signed Intel TDX CPU & GPU tokens -----


@pytest.mark.parametrize("gpu", [False, True], ids=["tdx-cpu", "tdx-h100-gpu"])
def test_release_gcp_passes_accept_release_and_full_verify_attestation(
    tmp_path: Path, gpu: bool
) -> None:
    google = gcpkit.FakeGoogle()
    # Log release 15 days before T0 so at T0 (inside FakeGoogle's cert window)
    # the real 14-day NOTICE period has elapsed!
    release_time = gcpkit.T0 - NOTICE - 7200
    clock_box = [release_time]
    env_map = {"HF_HUB_OFFLINE": "1", "ANAGRAM_ENCLAVE_ENGINE": "real"}
    net, sim_log, rel_file, roots = _make_signed_gcp_release(
        tmp_path,
        clock_box,
        google=google,
        gpu=gpu,
        container_args=list(DEFAULT_GCP_CONTAINER_ARGS),
        container_env=env_map,
    )

    # Verify TCB floor contents.
    floor = rel_file.release["profiles"][GCP_PROFILE]["tcb_floor"]
    assert floor["swversion"] == DEFAULT_GCP_SWVERSION
    assert floor["tcb_evaluation_data_number"] == DEFAULT_GCP_TCB_EVAL_NUMBER
    assert set(floor["tcb_status"]) == {"UpToDate", "SWHardeningNeeded"}
    if gpu:
        assert floor["gpu_driver"] == DEFAULT_GCP_GPU_DRIVER
        assert floor["gpu_vbios"] == DEFAULT_GCP_GPU_VBIOS
    else:
        assert "gpu_driver" not in floor and "gpu_vbios" not in floor

    # Advance clock to T0 (real 14+ days later), authorise line, publish fresh
    # cosigned checkpoint at T0, and accept release.
    clock_box[0] = gcpkit.T0
    le = line_entry(net.key("release"), rel_file.release, rel_file.line_id)
    sim_log.append(le)
    sim_log.cosign_entry(le, tuple(w.name for w in sim_log.witness_keys if w.independent))
    sim_log.publish()
    view = sim_log.view()
    accept_release(rel_file.release, view, roots, "1.0.0", clock_box[0])

    # Build a mock teeserver.sock transport that signs real-format TDX CPU/GPU JWTs.
    def teeserver_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert body["token_type"] == "PKI"  # noqa: S105 - Confidential Space PKI token type
        nonce = body["nonces"][0]
        overrides: dict[str, Any] = {
            "eat_nonce": [nonce],
            "submods__container__args": list(DEFAULT_GCP_CONTAINER_ARGS),
            "submods__container__env": env_map,
            "submods__container__image_digest": IMAGE_DIGEST,
            "submods__gce__project_number": "100",
            "submods__gce__zone": "us-central1-a",
        }
        if gpu:
            overrides["submods__nvidia_gpu"] = gcpkit.gpu_submod(("560.35.03", "96.00.90.00.01"))
        token = google.token(gcpkit.changed(**overrides))
        return httpx.Response(200, text=token)

    platform = GcpConfidentialSpacePlatform(
        transport=httpx.MockTransport(teeserver_handler),
    )

    # Instantiate a real EnclaveInstance, register, and start_line!
    class _EmptyFeed:
        def roster(self) -> list[dict[str, Any]]:
            return []

        def controls(self, _node: str, _after: int) -> list[dict[str, Any]]:
            return []

    host = Host(sim_log, _EmptyFeed(), lambda: clock_box[0])  # type: ignore[arg-type]
    embed_dir = tmp_path / "e"
    embed_dir.mkdir()
    (embed_dir / "w.bin").write_bytes(b"e")
    judge_file = tmp_path / "j.gguf"
    judge_file.write_bytes(b"j")
    factory = real_engines(
        judge_model=DEFAULT_GCP_JUDGE_MODEL,
        judge_model_path=judge_file,
        judge_complete_fn=lambda _s, _u: '{"fit_a":"pass","fit_b":"pass","type":"research_fit"}',
        embed_model=DEFAULT_EMBED_MODEL,
        embed_model_path=embed_dir,
        embed_fn=lambda texts: [[1.0] * 384 for _ in texts],
        strict_descriptors=False,
    )
    inst = EnclaveInstance(
        Release(rel_file.release, tuple(rel_file.descriptors)),
        platform,
        roots,
        host,
        rel_file.line_id,
        factory,
    )
    inst.register()
    sim_log.publish()
    inst.start_line()
    sim_log.publish()
    doc = inst.document
    assert doc is not None

    verified = verify_attestation(doc, rel_file.release, sim_log.view(), roots, clock_box[0])
    assert verified["intake_key"] == doc["intake_key"]
    assert verified["output_key"] == doc["output_key"]


# --- 4. gce_config.py tests --------------------------------------------------


def test_gce_config_loads_inline_and_url_release_and_checks_headers(tmp_path: Path) -> None:
    clock_box = [gcpkit.T0]
    _, _, rel_file, roots = _make_signed_gcp_release(tmp_path, clock_box)
    rel_bytes = json.dumps(rel_file.to_json()).encode("utf-8")

    # Case A: release fetched via anagram-release-url + JSON feed rewrites.
    meta_attrs = {
        ATTR_SNAPSHOTS: "gs://anagram-snaps-123/line-1",
        ATTR_LOG_URL: "http://10.128.0.2:8780",
        ATTR_ROSTER_URL: "http://10.128.0.2:8782",
        ATTR_FIRST_LINE: "true",
        ATTR_FEED_REWRITES: '{"https://node.example.org": "http://10.128.0.2:8787"}',
        ATTR_RELEASE_URL: "https://log.example.org/release.json",
    }
    seen_headers: list[tuple[str, str, str]] = []

    def meta_handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(
            (
                request.url.path,
                request.headers.get("Metadata-Flavor", ""),
                request.headers.get("Accept-Encoding", ""),
            )
        )
        key = request.url.path.rsplit("/", 1)[-1]
        if key in meta_attrs:
            return httpx.Response(200, text=meta_attrs[key])
        return httpx.Response(404)

    def rel_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("Accept-Encoding") == "identity"
        assert str(request.url) == "https://log.example.org/release.json"
        return httpx.Response(200, content=rel_bytes)

    cfg = load_gce_runtime_config(
        roots,
        metadata_transport=httpx.MockTransport(meta_handler),
        release_transport=httpx.MockTransport(rel_handler),
    )
    assert cfg.snapshots == "gs://anagram-snaps-123/line-1"
    assert cfg.log_url == "http://10.128.0.2:8780"
    assert cfg.roster_url == "http://10.128.0.2:8782"
    assert cfg.first_line is True
    assert cfg.standby_of is None
    assert cfg.feed_rewrites == {"https://node.example.org": "http://10.128.0.2:8787"}
    assert cfg.release.line_id == rel_file.line_id
    assert all(mf == "Google" and ae == "identity" for _, mf, ae in seen_headers)

    # Case B: inline anagram-release-json + standby + PREFIX=URL rewrites.
    meta_b = {
        ATTR_SNAPSHOTS: "gs://anagram-snaps-123/line-1",
        ATTR_LOG_URL: "http://10.128.0.2:8780",
        ATTR_ROSTER_URL: "http://10.128.0.2:8782",
        ATTR_STANDBY_OF: "http://10.128.0.10:8790",
        ATTR_FEED_REWRITES: "https://a.example.org=http://10.0.0.1:8787,https://b.example.org=http://10.0.0.2:8787",
        ATTR_RELEASE_JSON: rel_bytes.decode("utf-8"),
    }
    cfg_b = load_gce_runtime_config(
        roots,
        metadata_transport=httpx.MockTransport(
            lambda r: (
                httpx.Response(200, text=meta_b[k])
                if (k := r.url.path.rsplit("/", 1)[-1]) in meta_b
                else httpx.Response(404)
            )
        ),
    )
    assert cfg_b.first_line is False
    assert cfg_b.standby_of == "http://10.128.0.10:8790"
    assert cfg_b.feed_rewrites == {
        "https://a.example.org": "http://10.0.0.1:8787",
        "https://b.example.org": "http://10.0.0.2:8787",
    }


def test_gce_config_refuses_tampered_or_wrong_signer_release(tmp_path: Path) -> None:
    clock_box = [gcpkit.T0]
    _, _, rel_file, roots = _make_signed_gcp_release(tmp_path, clock_box)
    doc = rel_file.to_json()

    # Valid passes.
    assert verify_release_file(doc, roots).line_id == rel_file.line_id

    # Tampered release signature refused.
    tampered = json.loads(json.dumps(doc))
    tampered["release"]["max_instances"] = 9
    with pytest.raises(Refused, match="bad_entry_signature"):
        verify_release_file(tampered, roots)

    # Signed by wrong key (not pinned roots.release_key) refused.
    other_roots = dataclasses.replace(roots, release_key=SigningKey.generate().public_bytes().hex())
    with pytest.raises(Refused, match="bad_entry_signature"):
        verify_release_file(doc, other_roots)

    # Tampered descriptor refused.
    bad_desc = json.loads(json.dumps(doc))
    bad_desc["descriptors"][0]["body"]["weekly_cap_max"] = 9
    with pytest.raises(Refused, match="bad_descriptor"):
        verify_release_file(bad_desc, roots)

    # Bad line_id refused.
    bad_line = json.loads(json.dumps(doc))
    bad_line["line_id"] = "not-hex16"
    with pytest.raises(Refused, match="bad_entry"):
        verify_release_file(bad_line, roots)

    # Missing profile refused.
    with pytest.raises(Refused, match="unknown_profile"):
        verify_release_file(doc, roots, profile="simulated")


def test_gce_config_refuses_oversized_compressed_and_conflicting_metadata(tmp_path: Path) -> None:
    clock_box = [gcpkit.T0]
    _, _, rel_file, roots = _make_signed_gcp_release(tmp_path, clock_box)
    base = {
        ATTR_SNAPSHOTS: "gs://anagram-snaps-123/line-1",
        ATTR_LOG_URL: "http://10.128.0.2:8780",
        ATTR_ROSTER_URL: "http://10.128.0.2:8782",
        ATTR_RELEASE_URL: "https://log.example.org/release.json",
    }

    def _meta(attrs: dict[str, str]) -> httpx.MockTransport:
        return httpx.MockTransport(
            lambda r: (
                httpx.Response(200, text=attrs[k])
                if (k := r.url.path.rsplit("/", 1)[-1]) in attrs
                else httpx.Response(404)
            )
        )

    # Oversized release response refused.
    with pytest.raises(ValueError, match="exceeds maximum size"):
        load_gce_runtime_config(
            roots,
            metadata_transport=_meta(base),
            release_transport=httpx.MockTransport(
                lambda _r: httpx.Response(200, content=b"x" * (MAX_RELEASE_BYTES + 1))
            ),
        )

    # Compressed response refused.
    with pytest.raises(ValueError, match="Content-Encoding"):
        load_gce_runtime_config(
            roots,
            metadata_transport=_meta(base),
            release_transport=httpx.MockTransport(
                lambda _r: httpx.Response(
                    200, content=gzip.compress(b"{}"), headers={"Content-Encoding": "gzip"}
                )
            ),
        )

    # Both first-line and standby-of refused.
    with pytest.raises(ValueError, match="anagram-first-line"):
        load_gce_runtime_config(
            roots,
            metadata_transport=_meta(
                {**base, ATTR_FIRST_LINE: "true", ATTR_STANDBY_OF: "http://10.0.0.1:8790"}
            ),
            release_transport=httpx.MockTransport(
                lambda _r: httpx.Response(200, text=json.dumps(rel_file.to_json()))
            ),
        )

    # Both release-url and release-json refused.
    with pytest.raises(ValueError, match="exactly one"):
        load_gce_runtime_config(
            roots,
            metadata_transport=_meta({**base, ATTR_RELEASE_JSON: json.dumps(rel_file.to_json())}),
        )

    # Neither release-url nor release-json refused.
    no_rel = {k: v for k, v in base.items() if k != ATTR_RELEASE_URL}
    with pytest.raises(ValueError, match="exactly one"):
        load_gce_runtime_config(roots, metadata_transport=_meta(no_rel))


# --- 5. CLI tests: serve (--profile gcp-cs), release, fingerprint, node setup


def _stub_real_engines(tmp_path: Path):
    embed_dir = tmp_path / "stub_embed"
    embed_dir.mkdir(exist_ok=True)
    (embed_dir / "model.onnx").write_bytes(b"stub-embed")
    judge_file = tmp_path / "stub_judge.gguf"
    judge_file.write_bytes(b"stub-judge")
    return real_engines(
        judge_model=DEFAULT_GCP_JUDGE_MODEL,
        judge_model_path=judge_file,
        judge_complete_fn=lambda _s, _u: '{"fit_a":"pass","fit_b":"pass","type":"research_fit"}',
        embed_model=DEFAULT_EMBED_MODEL,
        embed_model_path=embed_dir,
        embed_fn=lambda texts: [[1.0] * 384 for _ in texts],
        strict_descriptors=False,
    )


def test_gcp_serve_ignores_dev_clock_and_wires_gcp_platform_gcs_ephemeral(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock_box = [gcpkit.T0]
    net, _, rel_file, _ = _make_signed_gcp_release(tmp_path, clock_box)
    rel_path = tmp_path / "release.json"
    rel_file.write(rel_path)

    # Set ANAGRAM_DEV_CLOCK_FILE to a massive future offset: gcp-cs MUST ignore it!
    clock_file = tmp_path / "offset"
    clock_file.write_text("999999999", encoding="utf-8")
    monkeypatch.setenv("ANAGRAM_DEV_CLOCK_FILE", str(clock_file))

    args = argparse.Namespace(
        profile="gcp-cs",
        pins=str(net.pins_path),
        network_dir=None,
        key=None,
        release=str(rel_path),
        state=None,
        snapshots="gs://anagram-snaps-test/line-1",
        log_url="http://10.128.0.2:8780",
        roster_url="http://10.128.0.2:8782",
        first_line=True,
        standby_of=None,
        feed_rewrite=None,
        config_from_gce_metadata=False,
        teeserver_socket="/tmp/fake-teeserver.sock",  # noqa: S108 - test socket path
    )
    host, first_line = enclave_cli._build_enclave_host(args, engines=_stub_real_engines(tmp_path))
    try:
        assert first_line is True
        assert isinstance(host.instance.platform, GcpConfidentialSpacePlatform)
        assert host.instance.platform.socket_path == "/tmp/fake-teeserver.sock"  # noqa: S108
        assert isinstance(host.sealed, EphemeralSeal)
        assert isinstance(host.instance.host.disk, GcsSnapshots)
        assert isinstance(host.instance.host.blobs, GcsBlobs)
        # Clock MUST be real UTC (within 5s of time.time()), NOT offset by 999999999s.
        now = int(time.time())
        assert abs(host.instance.host.clock() - now) <= 5
        # GCS closer registered alongside log + feed closers.
        assert len(host.closers) == 3
    finally:
        host.close()


def test_gcp_serve_with_gce_metadata_flag_and_conflict_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock_box = [gcpkit.T0]
    net, _, rel_file, _ = _make_signed_gcp_release(tmp_path, clock_box)

    from anagram.network.matching.hosting.gce_config import GceRuntimeConfig

    def fake_load(roots: Roots, **_kw: Any) -> GceRuntimeConfig:
        assert roots.release_key == net.pins().release_key
        return GceRuntimeConfig(
            snapshots=str(tmp_path / "snaps"),
            log_url="http://10.128.0.2:8780",
            roster_url="http://10.128.0.2:8782",
            release=rel_file,
            first_line=False,
            standby_of="http://10.128.0.10:8790",
            feed_rewrites={},
        )

    monkeypatch.setattr("anagram.network.api.load_gce_runtime_config", fake_load)

    args = argparse.Namespace(
        profile="gcp-cs",
        pins=str(net.pins_path),
        network_dir=None,
        key=None,
        release=None,
        state=None,
        snapshots=None,
        log_url=None,
        roster_url=None,
        first_line=False,
        standby_of=None,
        feed_rewrite=None,
        config_from_gce_metadata=True,
        teeserver_socket="/run/container_launcher/teeserver.sock",
    )
    host, first_line = enclave_cli._build_enclave_host(args, engines=_stub_real_engines(tmp_path))
    try:
        assert first_line is False
        assert host.standby_of is not None
        assert isinstance(host.sealed, EphemeralSeal)
    finally:
        host.close()

    # Conflicting CLI flags with --config-from-gce-metadata are refused.
    bad_args = argparse.Namespace(**{**vars(args), "first_line": True})
    with pytest.raises(enclave_cli.ClientError, match="cannot be combined"):
        enclave_cli._build_enclave_host(bad_args)


def test_cli_release_gcp_cs_with_image_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    clock_box = [gcpkit.T0]
    net, sim_log, _, roots = _make_gcp_log_and_operator(tmp_path, clock_box)
    app = log_app(LogService(sim_log, lambda: clock_box[0]))

    def fake_client(url: str) -> httpx.Client:
        return TestClient(app, base_url=url)

    monkeypatch.setattr(enclave_cli, "_client", fake_client)

    img_cfg = tmp_path / "image-config.json"
    img_cfg.write_text(
        json.dumps(
            [
                {
                    "Config": {
                        "Entrypoint": list(DEFAULT_GCP_CONTAINER_ARGS),
                        "Cmd": [],
                        "Env": ["HF_HUB_OFFLINE=1", "ANAGRAM_ENCLAVE_ENGINE=real"],
                    }
                }
            ]
        ),
        encoding="utf-8",
    )
    out_rel = tmp_path / "release.json"
    rc = main(
        [
            "enclave",
            "release",
            "--profile",
            "gcp-cs",
            "--network-dir",
            str(net.dir),
            "--log-url",
            "http://log.test",
            "--out",
            str(out_rel),
            "--image-digest",
            IMAGE_DIGEST,
            "--image-config",
            str(img_cfg),
            "--project-number",
            "123456",
            "--zone",
            "us-central1-a",
            "--embed-digest",
            EMBED_DIGEST,
            "--judge-digest",
            JUDGE_DIGEST,
            "--commit",
            COMMIT_SHA,
        ]
    )
    assert rc == 0
    assert "Release logged" in capsys.readouterr().out
    verified = verify_release_file(json.loads(out_rel.read_text(encoding="utf-8")), roots)
    ref = verified.release["profiles"][GCP_PROFILE]["reference"]
    assert ref["args"] == list(DEFAULT_GCP_CONTAINER_ARGS)
    assert ref["env"] == {"HF_HUB_OFFLINE": "1", "ANAGRAM_ENCLAVE_ENGINE": "real"}


def test_cli_fingerprint_prints_exact_digests(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    embed_dir = tmp_path / "embed"
    embed_dir.mkdir()
    (embed_dir / "model.onnx").write_bytes(b"embed-bytes")
    judge_file = tmp_path / "judge.gguf"
    judge_file.write_bytes(b"judge-bytes")
    want_embed = fingerprint_model_path(embed_dir)
    want_judge = fingerprint_model_path(judge_file)

    rc = main(
        [
            "enclave",
            "fingerprint",
            "--embed-path",
            str(embed_dir),
            "--judge-path",
            str(judge_file),
            "--json",
        ]
    )
    assert rc == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed == {"embed": want_embed, "judge": want_judge}

    rc2 = main(
        [
            "enclave",
            "fingerprint",
            "--embed-path",
            str(embed_dir),
            "--judge-path",
            str(judge_file),
        ]
    )
    assert rc2 == 0
    out = capsys.readouterr().out
    assert f"embed: {want_embed}" in out and f"judge: {want_judge}" in out


def test_node_setup_preserves_gcp_cs_profile_and_suppresses_dev_banner(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    gcp_net = init_network(
        tmp_path / "gcpnet",
        "net.example.org",
        "log.example.org/enclave",
        profile=GCP_PROFILE,
    )
    env = {
        "ANAGRAM_ENCLAVE_URLS": "http://10.128.0.10:8790,http://10.128.0.11:8790",
        "ANAGRAM_ENCLAVE_LOG_URL": "http://10.128.0.2:8780",
        "ANAGRAM_ENCLAVE_PINS": str(gcp_net.pins_path),
        "ANAGRAM_ENCLAVE_AFFILIATION": "Example Lab",
        "ANAGRAM_ENCLAVE_ADMIN": "admin@example.org",
    }
    cfg = enclave_from_env(env)
    assert cfg is not None
    assert cfg["profile"] == "gcp-cs"

    node_env = make_net(tmp_path)
    node_env.home.set_enclave(cfg)
    line = enclave_line(node_env.home)
    assert "gcp-cs profile" in line
    assert "DEVELOPMENT ONLY" not in line

    # CLI `anagram node enclave setup` also preserves profile and suppresses dev banner.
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
            "--pins",
            str(gcp_net.pins_path),
            "--affiliation",
            "Example Lab",
            "--admin",
            "admin@example.org",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "gcp-cs profile" in out
    assert "development only" not in out.lower()
    assert node_cli.home.enclave_config()["profile"] == "gcp-cs"

    # Missing profile in pins file is rejected cleanly.
    bad_pins = tmp_path / "bad_pins.json"
    bad_pins.write_text('{"schema": "anagram.enclave.network.v1"}', encoding="utf-8")
    with pytest.raises(SetupError, match="profile"):
        enclave_from_env({**env, "ANAGRAM_ENCLAVE_PINS": str(bad_pins)})


# --- 6. Dockerfile.enclave & infra security invariants + audit regressions ---


def test_dockerfile_enclave_security_invariants() -> None:
    text = (REPO_ROOT / "deploy" / "Dockerfile.enclave").read_text(encoding="utf-8")
    assert "ARG ACCEL=cpu" in text
    assert "ARG CPU_SIMD=avx2" in text
    assert "portable|avx2|avx512" in text
    assert "-DGGML_AVX2=on -DGGML_FMA=on -DGGML_F16C=on" in text
    assert "-DGGML_AVX512=on -DGGML_AVX512_VNNI=on" in text
    assert "ARG PYTHON_PATCH_VERSION=" in text
    assert "ARG EMBED_DIM=384" in text
    assert "ARG EMBED_MODEL_SHA256=" in text
    assert "ARG JUDGE_CTX=8192" in text
    assert "ARG MIN_SCORE=0.30" in text
    assert "ARG STAGE1_MAX_PEERS=30" in text
    assert "ARG JUDGE_TIMEOUT=60.0" in text
    assert 'ANAGRAM_ENCLAVE_EMBED_DIM="${EMBED_DIM}"' in text
    assert 'ANAGRAM_ENCLAVE_JUDGE_CTX="${JUDGE_CTX}"' in text
    assert 'ANAGRAM_ENCLAVE_MIN_SCORE="${MIN_SCORE}"' in text
    assert 'ANAGRAM_ENCLAVE_STAGE1_MAX_PEERS="${STAGE1_MAX_PEERS}"' in text
    assert 'ANAGRAM_ENCLAVE_JUDGE_TIMEOUT="${JUDGE_TIMEOUT}"' in text
    assert "factory is not simulated_engines" in text
    assert 'emb.embed("warmup")' in text
    assert "debugonly|never" in text
    assert "--proto-redir '=https'" in text
    assert "is_relative_to(root)" in text
    assert "FROM nvidia/cuda:" in text
    assert "/usr/local/cuda/lib64/stubs" in text
    assert "llama-cpp-python==${LLAMA_CPP_PYTHON_VERSION}" in text
    assert '"tee.launch_policy.allow_cmd_override"="false"' in text
    assert '"tee.launch_policy.allow_env_override"=""' in text
    assert '"tee.launch_policy.log_redirect"="${LOG_REDIRECT}"' in text
    # H1: Confidential Space enum is "debugonly" (no underscore).
    assert "ARG LOG_REDIRECT=debugonly" in text
    assert "debug_only" not in text
    # H2: baked pins verified at build time.
    assert 'Pins.read("/app/pins.json")' in text
    assert 'pins.profile == "gcp-cs"' in text
    assert "pins.dev_root is None" in text
    # M1: /app and /models owned by root:root, readable by UID 10001, and read-only.
    assert "COPY --chown=root:root --chmod=0444" in text
    assert "chmod -R a+rX,a-w /app/.venv /models" in text
    assert "chmod 0555 /app /models" in text
    assert "--chown=anagram:anagram" not in text
    assert "sha256sum -c --strict -" in text
    assert "HF_HUB_OFFLINE=1" in text
    assert "ANAGRAM_ENCLAVE_ENGINE=real" in text
    expected_ep = json.dumps(list(DEFAULT_GCP_CONTAINER_ARGS))
    assert f"ENTRYPOINT {expected_ep}" in text
    # build-essential, cmake, and CUDA stubs must NOT appear in runtime instructions.
    runtime_section = text.split("FROM python:3.13-slim-bookworm AS runtime-cpu", 1)[1]
    runtime_instructions = "\n".join(
        line for line in runtime_section.splitlines() if not line.lstrip().startswith("#")
    )
    assert "build-essential" not in runtime_instructions
    assert "cmake" not in runtime_instructions
    assert "lib64/stubs" not in runtime_instructions


def test_h2_pins_dev_root_invariant_and_node_prod_simulated_guard(tmp_path: Path) -> None:
    gcp_net = init_network(
        tmp_path / "gcp", "net.example.org", "log.example.org/enclave", profile=GCP_PROFILE
    )
    gcp_doc = gcp_net.pins().to_json()
    with pytest.raises(ValueError, match="dev_root"):
        Pins.from_json({**gcp_doc, "dev_root": "aa" * 32})

    sim_net = init_network(
        tmp_path / "sim", "net.sim.test", "log.sim.test/enclave", profile="simulated"
    )
    sim_doc = sim_net.pins().to_json()
    with pytest.raises(ValueError, match="dev_root"):
        Pins.from_json({**sim_doc, "dev_root": None})

    # Production node refuses simulated enclave unless explicitly overridden.
    prod_env = {
        "ANAGRAM_DOMAIN": "node.example.org",
        "ANAGRAM_COMMUNITY": "Prod Network",
        "ANAGRAM_ENCLAVE_URLS": "http://10.128.0.10:8790",
        "ANAGRAM_ENCLAVE_LOG_URL": "http://10.128.0.2:8780",
        "ANAGRAM_ENCLAVE_PINS": str(sim_net.pins_path),
        "ANAGRAM_ENCLAVE_AFFILIATION": "Lab",
        "ANAGRAM_ENCLAVE_ADMIN": "admin@example.org",
    }
    nh_refused = NodeHome(tmp_path / "prod-sim-refused")
    with pytest.raises(SetupError, match="simulated enclave profile is refused"):
        prepare(nh_refused, prod_env, out=lambda _s: None)

    # Explicit non-production override allows simulated enclave on a non-dev node.
    nh_override = NodeHome(tmp_path / "prod-sim-override")
    prepare(
        nh_override,
        {**prod_env, "ANAGRAM_DEV_ALLOW_SIMULATED_ENCLAVE": "1"},
        out=lambda _s: None,
    )
    # Subsequent startup without override refuses the persisted simulated enclave.
    with pytest.raises(SetupError, match="simulated enclave profile is refused"):
        check_existing(nh_override, {})

    # Real gcp-cs enclave succeeds cleanly on a production node without any override.
    nh_gcp = NodeHome(tmp_path / "prod-gcp")
    prepare(
        nh_gcp,
        {**prod_env, "ANAGRAM_ENCLAVE_PINS": str(gcp_net.pins_path)},
        out=lambda _s: None,
    )
    check_existing(nh_gcp, {})
    assert nh_gcp.enclave_config()["profile"] == "gcp-cs"


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1:8780",
        "http://[::1]:8780",
        "http://localhost:8780",
        "http://sub.localhost:8780",
        "http://169.254.169.254/computeMetadata/v1/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://metadata/computeMetadata/v1/",
        "http://foo.google.internal/x",
        "http://0.0.0.0:8780",
        "http://224.0.0.1:8780",
        "http://10.128.0.2:notaport",
    ],
)
def test_h3_gce_config_blocks_ssrf_to_loopback_link_local_and_metadata(
    tmp_path: Path, bad_url: str
) -> None:
    clock_box = [gcpkit.T0]
    _, _, rel_file, roots = _make_signed_gcp_release(tmp_path, clock_box)
    rel_text = json.dumps(rel_file.to_json())

    def _meta(attrs: dict[str, str]) -> httpx.MockTransport:
        return httpx.MockTransport(
            lambda r: (
                httpx.Response(200, text=attrs[k])
                if (k := r.url.path.rsplit("/", 1)[-1]) in attrs
                else httpx.Response(404)
            )
        )

    for attr_name in (ATTR_LOG_URL, ATTR_ROSTER_URL, ATTR_STANDBY_OF, ATTR_RELEASE_URL):
        attrs = {
            ATTR_SNAPSHOTS: "gs://anagram-snaps-123/line-1",
            ATTR_LOG_URL: "http://10.128.0.2:8780",
            ATTR_ROSTER_URL: "http://10.128.0.2:8782",
            ATTR_RELEASE_JSON: rel_text,
        }
        if attr_name == ATTR_RELEASE_URL:
            del attrs[ATTR_RELEASE_JSON]
        attrs[attr_name] = bad_url
        with pytest.raises(ValueError):
            load_gce_runtime_config(roots, metadata_transport=_meta(attrs))


def test_h3_http_log_and_feed_reject_gzip_and_oversized_responses(tmp_path: Path) -> None:
    clock_box = [gcpkit.T0]
    net, _, _, roots = _make_gcp_log_and_operator(tmp_path, clock_box)
    seen_accept: list[str] = []

    def gzip_log_handler(request: httpx.Request) -> httpx.Response:
        seen_accept.append(request.headers.get("Accept-Encoding", ""))
        return httpx.Response(
            200, content=gzip.compress(b"checkpoint"), headers={"Content-Encoding": "gzip"}
        )

    bad_log = HttpLog(
        net.pins().origin,
        roots,
        httpx.Client(
            base_url="http://10.128.0.2:8780", transport=httpx.MockTransport(gzip_log_handler)
        ),
    )
    with pytest.raises(Refused, match="Content-Encoding"):
        bad_log.checkpoint()
    assert seen_accept == ["identity"]

    huge_log = HttpLog(
        net.pins().origin,
        roots,
        httpx.Client(
            base_url="http://10.128.0.2:8780",
            transport=httpx.MockTransport(
                lambda _r: httpx.Response(200, content=b"x" * (MAX_LOG_RESPONSE_BYTES + 1))
            ),
        ),
    )
    with pytest.raises(Refused, match="exceeds maximum size"):
        huge_log.checkpoint()

    # HttpFeed fails closed (returns no events) on gzip or oversized roster responses.
    feed_gzip = HttpFeed(
        httpx.Client(
            base_url="http://10.128.0.2:8782",
            transport=httpx.MockTransport(
                lambda _r: httpx.Response(
                    200,
                    content=gzip.compress(b'{"events":[{"kind":"x"}]}'),
                    headers={"Content-Encoding": "gzip"},
                )
            ),
        )
    )
    assert feed_gzip.events("roster", 0) == []

    feed_huge = HttpFeed(
        httpx.Client(
            base_url="http://10.128.0.2:8782",
            transport=httpx.MockTransport(
                lambda _r: httpx.Response(200, content=b"x" * (MAX_FEED_RESPONSE_BYTES + 1))
            ),
        )
    )
    assert feed_huge.events("roster", 0) == []


def test_h3_gcp_serve_hardens_http_clients(tmp_path: Path) -> None:
    clock_box = [gcpkit.T0]
    net, _, rel_file, _ = _make_signed_gcp_release(tmp_path, clock_box)
    rel_path = tmp_path / "release.json"
    rel_file.write(rel_path)
    args = argparse.Namespace(
        profile="gcp-cs",
        pins=str(net.pins_path),
        network_dir=None,
        key=None,
        release=str(rel_path),
        state=None,
        snapshots="gs://anagram-snaps-test/line-1",
        log_url="http://10.128.0.2:8780",
        roster_url="http://10.128.0.2:8782",
        first_line=False,
        standby_of="http://10.128.0.10:8790",
        feed_rewrite=None,
        config_from_gce_metadata=False,
        teeserver_socket="/tmp/fake-teeserver.sock",  # noqa: S108
    )
    host, _ = enclave_cli._build_enclave_host(args, engines=_stub_real_engines(tmp_path))
    try:
        log_http = host.instance.host.log.http  # type: ignore[attr-defined]
        roster_http = host.instance.host.feed.roster  # type: ignore[attr-defined]
        assert host.standby_of is not None
        for client in (log_http, roster_http, host.standby_of):
            assert client.follow_redirects is False
            assert client.headers.get("accept-encoding") == "identity"
    finally:
        host.close()


def test_m1_gce_config_rejects_local_path_in_snapshots_metadata(tmp_path: Path) -> None:
    clock_box = [gcpkit.T0]
    _, _, rel_file, roots = _make_signed_gcp_release(tmp_path, clock_box)
    attrs = {
        ATTR_SNAPSHOTS: "/tmp/local-snapshots",  # noqa: S108 - testing rejection of local path
        ATTR_LOG_URL: "http://10.128.0.2:8780",
        ATTR_ROSTER_URL: "http://10.128.0.2:8782",
        ATTR_RELEASE_JSON: json.dumps(rel_file.to_json()),
    }
    transport = httpx.MockTransport(
        lambda r: (
            httpx.Response(200, text=attrs[k])
            if (k := r.url.path.rsplit("/", 1)[-1]) in attrs
            else httpx.Response(404)
        )
    )
    with pytest.raises(ValueError, match="gs://"):
        load_gce_runtime_config(roots, metadata_transport=transport)


def test_m3_cli_release_gcp_cs_requires_image_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    clock_box = [gcpkit.T0]
    net, sim_log, _, _ = _make_gcp_log_and_operator(tmp_path, clock_box)
    app = log_app(LogService(sim_log, lambda: clock_box[0]))
    monkeypatch.setattr(enclave_cli, "_client", lambda url: TestClient(app, base_url=url))

    rc = main(
        [
            "enclave",
            "release",
            "--profile",
            "gcp-cs",
            "--network-dir",
            str(net.dir),
            "--log-url",
            "http://log.test",
            "--out",
            str(tmp_path / "release.json"),
            "--image-digest",
            IMAGE_DIGEST,
            "--project-number",
            "123456",
            "--zone",
            "us-central1-a",
            "--embed-digest",
            EMBED_DIGEST,
            "--judge-digest",
            JUDGE_DIGEST,
        ]
    )
    assert rc == 1
    assert "--image-config" in capsys.readouterr().err


def test_l1_verify_release_file_checks_dev_root_and_roster_key(tmp_path: Path) -> None:
    clock_box = [gcpkit.T0]
    _, _, rel_file, roots = _make_signed_gcp_release(tmp_path, clock_box)
    doc = rel_file.to_json()

    roots_with_dev = dataclasses.replace(roots, dev_root="aa" * 32)
    with pytest.raises(Refused, match="untrusted_root"):
        verify_release_file(doc, roots_with_dev, profile=GCP_PROFILE)

    roots_wrong_roster = dataclasses.replace(roots, roster_key="bb" * 32)
    with pytest.raises(Refused, match="roster_key"):
        verify_release_file(doc, roots_wrong_roster, profile=GCP_PROFILE)


def test_l2_compose_caddyfile_and_dockerignore_hardening() -> None:
    compose = (REPO_ROOT / "deploy" / "compose.gcp-infra.yaml").read_text(encoding="utf-8")
    assert "./public:/srv/network:ro" in compose
    assert "./network:/srv/network:ro" not in compose
    assert "./network/release.json:/srv/network/release.json:ro" not in compose
    assert "ANAGRAM_ENCLAVE_PUBLIC_LOG_URL: https://${ANAGRAM_LOG_DOMAIN}" in compose
    assert "ANAGRAM_ENCLAVE_PINS: /network/pins.json" in compose
    assert "--network-dir" in compose
    assert "--devnet" not in compose
    assert 'ANAGRAM_FORWARDED_ALLOW_IPS: "172.16.0.0/12,10.0.0.0/8,127.0.0.1"' in compose
    assert '"127.0.0.1:8783:8781"' in compose
    assert '"127.0.0.1:8784:8781"' in compose

    witness_compose = (REPO_ROOT / "deploy" / "compose.witness.yaml").read_text(encoding="utf-8")
    assert '"${WITNESS_BIND_IP:-127.0.0.1}:8781:8781"' in witness_compose
    assert "0.0.0.0:8781" not in witness_compose
    assert "./pins.json:/network/pins.json:ro" in witness_compose
    assert "./key.json:/key/key.json:ro" in witness_compose
    assert "witness-data:/data" in witness_compose
    assert "read_only: true" in witness_compose
    assert "no-new-privileges:true" in witness_compose
    assert "ALL" in witness_compose
    assert "tmpfs:" in witness_compose

    caddyfile = (REPO_ROOT / "deploy" / "Caddyfile.gcp-infra").read_text(encoding="utf-8")
    assert caddyfile.count("method GET HEAD") == 3

    dockerignore = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert "keys/" in dockerignore
    assert "deploy/gcp-infra.env" in dockerignore


def test_l3_operator_project_numbers_tcb_status_and_node_home_real_clock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock_box = [gcpkit.T0]
    _, _, op, _ = _make_gcp_log_and_operator(tmp_path, clock_box)

    # Project ID (non-numeric), empty element, or >16 project numbers/zones rejected.
    with pytest.raises(ValueError, match="numeric GCP project numbers"):
        op.release_gcp(
            image_digest=IMAGE_DIGEST,
            project_numbers=["my-project-id"],
            zones=["us-central1-a"],
            embed_digest=EMBED_DIGEST,
            judge_digest=JUDGE_DIGEST,
        )
    with pytest.raises(ValueError, match="numeric GCP project numbers"):
        op.release_gcp(
            image_digest=IMAGE_DIGEST,
            project_numbers=["123456", ""],
            zones=["us-central1-a"],
            embed_digest=EMBED_DIGEST,
            judge_digest=JUDGE_DIGEST,
        )
    with pytest.raises(ValueError, match="numeric GCP project numbers"):
        op.release_gcp(
            image_digest=IMAGE_DIGEST,
            project_numbers=[str(1000 + i) for i in range(17)],
            zones=["us-central1-a"],
            embed_digest=EMBED_DIGEST,
            judge_digest=JUDGE_DIGEST,
        )
    with pytest.raises(ValueError, match="zones"):
        op.release_gcp(
            image_digest=IMAGE_DIGEST,
            project_numbers=["123456"],
            zones=["us-central1-a", ""],
            embed_digest=EMBED_DIGEST,
            judge_digest=JUDGE_DIGEST,
        )
    with pytest.raises(ValueError, match="zones"):
        op.release_gcp(
            image_digest=IMAGE_DIGEST,
            project_numbers=["123456"],
            zones=[f"us-central1-{chr(ord('a') + i)}" for i in range(17)],
            embed_digest=EMBED_DIGEST,
            judge_digest=JUDGE_DIGEST,
        )
    # Whitespace-padded and duplicated project_numbers / zones are cleaned and deduplicated.
    cleaned_rel = op.release_gcp(
        image_digest=IMAGE_DIGEST,
        project_numbers=[" 200 ", "100", "100"],
        zones=[" us-east1-b ", "us-central1-a", "us-central1-a"],
        embed_digest=EMBED_DIGEST,
        judge_digest=JUDGE_DIGEST,
    )
    assert cleaned_rel.release["profiles"][GCP_PROFILE]["cloud"] == {
        "project_numbers": ["100", "200"],
        "zones": ["us-central1-a", "us-east1-b"],
    }

    # Unknown TDX TCB status rejected.
    with pytest.raises(ValueError, match="unknown Intel TDX tcb_status"):
        op.release_gcp(
            image_digest=IMAGE_DIGEST,
            project_numbers=["123456"],
            zones=["us-central1-a"],
            embed_digest=EMBED_DIGEST,
            judge_digest=JUDGE_DIGEST,
            tcb_status=["BogusStatus"],
        )

    # Duplicate-key release.json rejected on local CLI path via parse_strict_json.
    gcp_net = init_network(
        tmp_path / "dup-net", "net.example.org", "log.example.org/enclave", profile=GCP_PROFILE
    )
    dup_rel = tmp_path / "dup_release.json"
    dup_rel.write_text('{"schema":"a","schema":"b"}', encoding="utf-8")
    dup_args = argparse.Namespace(
        profile="gcp-cs",
        pins=str(gcp_net.pins_path),
        network_dir=None,
        key=None,
        release=str(dup_rel),
        state=None,
        snapshots="gs://anagram-snaps-test/line-1",
        log_url="http://10.128.0.2:8780",
        roster_url="http://10.128.0.2:8782",
        first_line=True,
        standby_of=None,
        feed_rewrite=None,
        config_from_gce_metadata=False,
        teeserver_socket="/tmp/fake-teeserver.sock",  # noqa: S108
    )
    with pytest.raises(enclave_cli.ClientError, match="duplicate keys"):
        enclave_cli._build_enclave_host(dup_args)

    # NodeHome.enclave() ignores ANAGRAM_DEV_CLOCK_FILE when profile != "simulated".
    clock_file = tmp_path / "node_offset"
    clock_file.write_text("888888888", encoding="utf-8")
    monkeypatch.setenv("ANAGRAM_DEV_CLOCK_FILE", str(clock_file))
    node_env = make_net(tmp_path / "node-clock")
    node_env.home.set_enclave(
        {
            "enabled": True,
            "log_url": "http://10.128.0.2:8780",
            "pins": gcp_net.pins().to_json(),
            "profile": GCP_PROFILE,
            "record": {"admin": "admin@example.org", "affiliation": "Lab"},
            "urls": ["http://10.128.0.10:8790"],
        }
    )
    enclave = node_env.home.enclave()
    assert enclave is not None
    try:
        assert abs(enclave.clock() - int(time.time())) <= 5
    finally:
        enclave.close()
