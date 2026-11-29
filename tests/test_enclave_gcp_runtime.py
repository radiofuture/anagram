"""Offline tests for the GCP Confidential Space (`gcp-cs`) enclave runtime:

1. `GcpConfidentialSpacePlatform` Unix socket / mock transport client (CPU TDX
   and Confidential GPU H100 tokens, full `verify_attestation`, fail-closed
   error handling without leaking token contents).
2. `InstanceKeys` atomic lease/token update and `EnclaveInstance` hourly PKI
   token refresh across `WRITER`, `HOLDER`, and `Role.NEW` standby with
   `RENEW_COOLDOWN` and non-blocking `Refused` resilience.
3. `EphemeralSeal`, pluggable `EnclaveHost.open(platform=...)`, zero disk key
   artifacts, dynamic FastAPI title, and cold-boot `first_line` retry.
4. CPU-first / GPU-ready `LlmJointJudge`, `judge_descriptor_name`,
   `real_engines`, and `engines_from_env` validation.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest
from enclavekit import Feed, descriptors, key
from gcpkit import T0, FakeGoogle, changed, gpu_submod

from anagram.core.canonical import JsonObject, canonical_json
from anagram.core.crypto import hpke
from anagram.core.crypto.signing import SigningKey
from anagram.network.formats.roster import ROSTER, event_hash, roster_checkpoint
from anagram.network.formats.strict import Refused, fmt_time
from anagram.network.matching.enclave.funnel import Side
from anagram.network.matching.enclave.instance import (
    RENEW_COOLDOWN,
    TOKEN_RENEW,
    EnclaveInstance,
)
from anagram.network.matching.enclave.instance_keys import InstanceKeys
from anagram.network.matching.enclave.real_engines import (
    DEFAULT_JUDGE_CTX,
    DEFAULT_JUDGE_GPU_LAYERS,
    LlmJointJudge,
    OnnxEmbedder,
    engines_from_env,
    judge_descriptor_name,
    real_engines,
    real_model_descriptors,
)
from anagram.network.matching.enclave.simulated_engines import simulated_engines
from anagram.network.matching.enclave.state import EPOCH, Host, Release, Role
from anagram.network.matching.hosting.enclave import (
    EnclaveHost,
    EphemeralSeal,
    enclave_app,
)
from anagram.network.matching.hosting.tools.operator import ReleaseFile, model_weights
from anagram.network.matching.trust import binding as b
from anagram.network.matching.trust import descriptor as dsc
from anagram.network.matching.trust.attestation import verify_attestation
from anagram.network.matching.trust.devtrust import (
    SimulatedLog,
    WitnessKeys,
    line_entry,
)
from anagram.network.matching.trust.entries import entry_digest, sign_entry
from anagram.network.matching.trust.profiles.gcp import (
    AUDIENCE,
    DEFAULT_TEESERVER_SOCKET,
    MAX_TOKEN,
    PROFILE,
    GcpConfidentialSpacePlatform,
)
from anagram.network.matching.trust.profiles.gcp import (
    TOKEN_RENEW as GCP_TOKEN_RENEW,
)
from anagram.network.matching.trust.release import NOTICE
from anagram.network.matching.trust.roots import Roots, Witness
from anagram.proofs.log.note import NoteSigner

LINE_ID = hashlib.sha256(b"gcp-runtime-test-line").hexdigest()[:32]
NETWORK = "net.anagram.example"
ORIGIN = "gcp-enclave.anagram.example/log"


# ---- Shared GCP test harness ------------------------------------------------


def _gcp_reference(*, gpu: bool = False) -> JsonObject:
    return {
        "args": ["/anagram-enclave"],
        "env": {"HOSTNAME": "enclave"},
        "gpu": gpu,
        "hwmodel": "GCP_INTEL_TDX",
        "image_digest": "sha256:" + "12" * 32,
        "restart_policy": "Never",
        "swname": "CONFIDENTIAL_SPACE",
    }


def _gcp_floor(*, gpu: bool = False) -> JsonObject:
    floor: JsonObject = {
        "swversion": 251100,
        "tcb_evaluation_data_number": 20,
        "tcb_status": ["UpToDate"],
    }
    if gpu:
        floor["gpu_driver"] = "580.0.0"
        floor["gpu_vbios"] = "96.00.00.00.00"
    return floor


def _gcp_release_entry(
    release_key: SigningKey,
    rebuilders: tuple[SigningKey, ...],
    desc_hashes: list[str],
    weights: list[JsonObject],
    not_before: int,
    *,
    gpu: bool = False,
) -> tuple[JsonObject, list[JsonObject]]:
    ref = _gcp_reference(gpu=gpu)
    meas = b.measurement(PROFILE, ref).hex()
    image = "sha256:" + hashlib.sha256(canonical_json(ref)).hexdigest()
    rel = sign_entry(
        "enclave_release",
        {
            "build": {
                "builder": "sha256:" + "0" * 64,
                "lock_sha256": "0" * 64,
                "source_date_epoch": not_before,
            },
            "descriptor_hashes": sorted(desc_hashes),
            "image_digest": image,
            "max_instances": 2,
            "min_app_version": "0.0.0",
            "not_before": fmt_time(not_before),
            "profiles": {
                PROFILE: {
                    "cloud": {"project_numbers": ["2"], "zones": ["z"]},
                    "measurement": meas,
                    "reference": ref,
                    "tcb_floor": _gcp_floor(gpu=gpu),
                }
            },
            "security_fix": False,
            "source_commit": "0" * 40,
            "successor_of": None,
            "vendor_digests": [],
            "weights": weights,
        },
        release_key,
    )
    rebuilds = [
        sign_entry(
            "enclave_rebuild",
            {
                "image_digest": rel["image_digest"],
                "measurements": {PROFILE: meas},
                "release": entry_digest(rel).hex(),
                "same": True,
            },
            rk,
        )
        for rk in rebuilders
    ]
    return rel, rebuilds


@dataclass
class GcpWorld:
    """In-process GCP Confidential Space log, witnesses, launcher, and clock."""

    gpu: bool = False
    t: int = T0
    google: FakeGoogle = field(default_factory=FakeGoogle)
    launcher_calls: list[JsonObject] = field(default_factory=list)
    launcher_fail: bool = False
    log: SimulatedLog = field(init=False)
    roots: Roots = field(init=False)
    feed: Feed = field(default_factory=Feed)
    descriptors: list[JsonObject] = field(init=False)
    release_entry: JsonObject = field(init=False)
    release: Release = field(init=False)
    release_file: ReleaseFile = field(init=False)
    platform: GcpConfidentialSpacePlatform = field(init=False)
    disk: dict[int, bytes] = field(default_factory=dict)
    blobs: dict[str, bytes] = field(default_factory=dict)

    def __post_init__(self) -> None:
        release_key = key("gcp-release")
        rebuilders = (key("gcp-rebuild-ci"), key("gcp-rebuild-ext"))
        roster_key = key("roster")
        witnesses = [
            WitnessKeys(name, key(f"gcp-w-{name}"), key(f"gcp-w-{name}-e"), ind, reads)
            for name, ind, reads in (
                ("witness.radiofuture.example", False, True),
                ("witness.uni.example", True, True),
                ("witness.public.example", True, False),
            )
        ]
        self.roots = Roots(
            log_key=NoteSigner(ORIGIN, key("gcp-log")).verifier,
            witnesses=tuple(
                Witness(w.signer.verifier, w.entry.public_bytes().hex(), w.independent)
                for w in witnesses
            ),
            release_key=release_key.public_bytes().hex(),
            rebuilders=tuple(sorted(k.public_bytes().hex() for k in rebuilders)),
            dev_root=None,
            gcp_cs_root=self.google.pin(),
        )
        # Start the log slightly before T0 so the notice period has already elapsed at T0.
        self.t = T0 - NOTICE - 3600
        self.log = SimulatedLog(ORIGIN, key("gcp-log"), witnesses, self.roots, self.now)
        self.descriptors = descriptors(answer_day=2, min_people=2, min_nodes=1)
        hashes = sorted(dsc.descriptor_hash(d).hex() for d in self.descriptors)
        weights = model_weights(self.descriptors)
        not_before = self.t + NOTICE + 600
        rel, rebuilds = _gcp_release_entry(
            release_key, rebuilders, hashes, weights, not_before, gpu=self.gpu
        )
        self.release_entry = rel
        self.log.append(rel)
        for rb in rebuilds:
            self.log.append(rb)
        le = line_entry(release_key, rel, LINE_ID)
        self.log.append(le)
        ind = tuple(w.name for w in self.log.witness_keys if w.independent)
        self.log.cosign_entry(le, ind)
        self.feed.add(
            ROSTER,
            "roster_created",
            {"network": NETWORK, "roster_key": roster_key.public_bytes().hex()},
            self.t,
            roster_key,
        )
        self.log.publish()
        self.t = T0
        chain = self.feed.chains[ROSTER]
        self.log.append(
            roster_checkpoint(NETWORK, len(chain) - 1, event_hash(chain[-1]), self.t, roster_key)
        )
        self.log.publish()
        self.release = Release(rel, tuple(self.descriptors))
        self.release_file = ReleaseFile(
            release=rel,
            descriptors=list(self.descriptors),
            line_id=LINE_ID,
        )
        self.platform = GcpConfidentialSpacePlatform(
            transport=httpx.MockTransport(self._launcher_handler)
        )

    def now(self) -> int:
        return self.t

    def _launcher_handler(self, request: httpx.Request) -> httpx.Response:
        body: JsonObject = json.loads(request.content)
        self.launcher_calls.append(
            {
                "body": body,
                "method": request.method,
                "url": str(request.url),
            }
        )
        if self.launcher_fail:
            return httpx.Response(500, text="INTERNAL_LAUNCHER_SECRET_DO_NOT_LEAK")
        changes: dict[str, Any] = {
            "eat_nonce": body["nonces"],
            "exp": self.t + 3600,
            "iat": self.t,
            "nbf": self.t,
        }
        if self.gpu:
            changes["submods__nvidia_gpu"] = gpu_submod(("590.48.01", "96.00.CF.00.01"))
        token = self.google.token(changed(**changes))
        return httpx.Response(200, text=token)

    def make_instance(self, label: str, *, log_port: Any = None) -> EnclaveInstance:
        host = Host(
            log_port if log_port is not None else self.log,
            self.feed,
            self.now,
            disk=self.disk,
            blobs=self.blobs,
        )
        return EnclaveInstance(
            release=self.release,
            platform=self.platform,
            roots=self.roots,
            host=host,
            line_id=LINE_ID,
            engines=simulated_engines,
            keys=InstanceKeys(
                output=key(f"gcp-inst-{label}-out"),
                intake=hpke.private_from_bytes(
                    hashlib.sha256(f"gcp-inst-{label}-in".encode()).digest()
                ),
                instance_id=hashlib.sha256(f"gcp-inst-{label}-id".encode()).hexdigest()[:32],
            ),
        )


# ---- 1. GcpConfidentialSpacePlatform mock transport tests -------------------


def test_gcp_platform_constants_and_request_shape() -> None:
    assert DEFAULT_TEESERVER_SOCKET == "/run/container_launcher/teeserver.sock"
    assert GCP_TOKEN_RENEW == 900
    assert TOKEN_RENEW == 900
    assert RENEW_COOLDOWN == 60

    world = GcpWorld(gpu=False)
    binding = b"\xab" * 32
    cpu_ev, gpu_ev = world.platform.evidence(binding)
    assert gpu_ev is None
    assert set(cpu_ev) == {"token"}
    assert isinstance(cpu_ev["token"], str) and len(cpu_ev["token"].split(".")) == 3
    assert len(world.launcher_calls) == 1
    call = world.launcher_calls[0]
    assert call["method"] == "POST"
    assert call["url"] == "http://localhost/v1/token"
    assert call["body"] == {
        "audience": AUDIENCE,
        "nonces": [binding.hex()],
        "token_type": "PKI",
    }

    with pytest.raises(ValueError, match="timeout"):
        GcpConfidentialSpacePlatform(timeout=0)


@pytest.mark.parametrize("gpu", [False, True])
def test_gcp_platform_passes_full_verify_attestation_cpu_and_gpu(gpu: bool) -> None:
    world = GcpWorld(gpu=gpu)
    inst = world.make_instance(f"node-gpu-{gpu}")
    inst.register()
    world.log.publish()
    inst.start_line()
    world.log.publish()

    assert inst.document is not None
    assert inst.document["profile"] == "gcp-cs"
    assert inst.document["gpu_evidence"] is None
    assert inst.keys.token_valid_until == world.t + 3600

    verified = verify_attestation(
        inst.document,
        world.release_entry,
        world.log.view(),
        world.roots,
        world.t,
    )
    assert verified["intake_key"] == inst.keys.intake_public.hex()
    assert verified["output_key"] == inst.keys.output_hex


def test_gcp_platform_fails_closed_on_errors_without_leaking_body() -> None:
    canary_body = "CANARY_JWT_PAYLOAD_99123"
    binding = b"\x01" * 32

    # HTTP 500 -> Refused("bad_attestation") and never leaks body.
    p500 = GcpConfidentialSpacePlatform(
        transport=httpx.MockTransport(lambda _req: httpx.Response(500, text=canary_body))
    )
    with pytest.raises(Refused) as exc500:
        p500.evidence(binding)
    assert exc500.value.code == "bad_attestation"
    assert canary_body not in exc500.value.detail

    # HTTP 302 redirect -> follow_redirects=False -> fails closed.
    p302 = GcpConfidentialSpacePlatform(
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(302, headers={"location": "http://evil.example/token"})
        )
    )
    with pytest.raises(Refused) as exc302:
        p302.evidence(binding)
    assert exc302.value.code == "bad_attestation"

    # Connection / socket error -> fails closed.
    def fail_connect(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no socket", request=req)

    pconn = GcpConfidentialSpacePlatform(transport=httpx.MockTransport(fail_connect))
    with pytest.raises(Refused) as excconn:
        pconn.evidence(binding)
    assert excconn.value.code == "bad_attestation"

    # Malformed / non-ASCII / empty / oversized bodies -> fail closed.
    bad_bodies: list[bytes] = [
        b"",
        b"   \n",
        b"not-a-jwt",
        b"a.b",
        b"a.b.c.d",
        b"a..c",
        b"a!b.cd.ef",
        b"\xff\xfe.bb.cc",
        b"a." + b"b" * (MAX_TOKEN + 1) + b".c",
    ]
    for raw in bad_bodies:
        platform = GcpConfidentialSpacePlatform(
            transport=httpx.MockTransport(lambda _req, data=raw: httpx.Response(200, content=data))
        )
        with pytest.raises(Refused) as exc:
            platform.evidence(binding)
        assert exc.value.code == "bad_attestation"


# ---- 2. Hourly token refresh & atomic lease update tests --------------------


def test_gcp_writer_holder_and_new_standby_all_refresh_before_1h_expiry() -> None:
    world = GcpWorld(gpu=False)
    writer = world.make_instance("writer")
    holder = world.make_instance("holder")
    standby = world.make_instance("standby")

    writer.register()
    holder.register()
    standby.register()
    world.log.publish()
    writer.start_line()
    world.log.publish()

    # Hand off state key to `holder` so we have all 3 active roles: WRITER, HOLDER, NEW.
    assert holder.document is not None
    msg = writer.hand_off(holder.document, world.release_entry, standby=True)
    holder.accept_hand_off(msg)
    sid = writer.check_ready(holder.ready(msg))
    writer.finish_hand_off(sid)
    world.log.publish()

    assert writer.role == Role.WRITER
    assert holder.role == Role.HOLDER
    assert standby.role == Role.NEW and standby.document is not None

    initial_calls = len(world.launcher_calls)
    assert initial_calls == 3
    first_valid_until = T0 + 3600
    assert writer.keys.token_valid_until == first_valid_until
    assert holder.keys.token_valid_until == first_valid_until
    assert standby.keys.token_valid_until == first_valid_until

    # 1 second before the renewal window (valid_until - 901): nobody refreshes yet.
    world.t = first_valid_until - TOKEN_RENEW - 1
    world.log.publish()
    for inst in (writer, holder, standby):
        inst.tick()
    assert len(world.launcher_calls) == initial_calls

    # At exactly valid_until - 900: WRITER, HOLDER, and Role.NEW standby all refresh!
    world.t = first_valid_until - TOKEN_RENEW
    world.log.publish()
    for inst in (writer, holder, standby):
        inst.tick()
    world.log.publish()

    assert len(world.launcher_calls) == initial_calls + 3
    expected_new_valid = world.t + 3600
    for inst in (writer, holder, standby):
        assert inst.keys.token_valid_until == expected_new_valid

    # Advance past the first token's 1h expiry: writer's refreshed doc still passes full attestation!
    world.t = first_valid_until + 100
    world.log.publish()
    assert writer.document is not None
    verify_attestation(
        writer.document,
        world.release_entry,
        world.log.view(),
        world.roots,
        world.t,
    )


def test_transient_renewal_failure_respects_cooldown_and_does_not_block_writer_tick() -> None:
    world = GcpWorld(gpu=False)
    writer = world.make_instance("resilient-writer")
    writer.register()
    world.log.publish()
    writer.start_line()
    world.log.publish()
    initial_counter = writer.journal.counter if writer.journal is not None else -1
    assert initial_counter == 1

    # Enter the 15-minute token renewal window AND advance across a 10-minute epoch boundary,
    # while the Confidential Space launcher is temporarily returning HTTP 500.
    world.launcher_fail = True
    world.t = T0 + 3600 - TOKEN_RENEW  # T0 + 2700 (several 10-min epochs later)
    world.log.publish()
    calls_before = len(world.launcher_calls)

    # tick() catches Refused from register(), increments register_failed, and STILL writes epoch!
    writer.tick()
    world.log.publish()
    assert len(world.launcher_calls) == calls_before + 1
    assert writer.journal is not None
    assert writer.journal.counter == initial_counter + 1
    assert writer.journal.ledger.audit.get("register_failed") == 1
    # Failed renewal must not bump lease_until or token_valid_until.
    assert writer.keys.token_valid_until == T0 + 3600

    # Within RENEW_COOLDOWN (30s later): throttled, no launcher call!
    world.t += RENEW_COOLDOWN // 2
    world.log.publish()
    writer.tick()
    assert len(world.launcher_calls) == calls_before + 1
    assert writer.journal.ledger.audit.get("register_failed") == 1

    # After RENEW_COOLDOWN (60s from attempt): launcher recovers and renewal succeeds!
    world.launcher_fail = False
    world.t += RENEW_COOLDOWN - (RENEW_COOLDOWN // 2)
    world.log.publish()
    writer.tick()
    world.log.publish()
    assert len(world.launcher_calls) == calls_before + 2
    assert writer.keys.token_valid_until == world.t + 3600
    assert writer.journal.ledger.audit.get("register_failed") == 1


def test_failed_append_instance_key_does_not_mutate_lease_or_token_state() -> None:
    world = GcpWorld(gpu=False)

    class FlakyLog:
        def __init__(self, inner: SimulatedLog) -> None:
            self._inner = inner
            self.fail_append = False
            self.origin = inner.origin

        def view(self) -> Any:
            return self._inner.view()

        def checkpoint(self) -> str:
            return self._inner.checkpoint()

        def append(self, entry: JsonObject) -> int:
            return self._inner.append(entry)

        def append_instance_key(self, entry: JsonObject, document: JsonObject) -> int:
            if self.fail_append:
                raise Refused("unavailable", "log temporarily unavailable")
            return self._inner.append_instance_key(entry, document)

        def root_at(self, size: int) -> bytes:
            return self._inner.root_at(size)

    flaky = FlakyLog(world.log)
    inst = world.make_instance("atomic-lease", log_port=flaky)
    inst.register()
    orig_lease = inst.keys.lease_until
    orig_valid = inst.keys.token_valid_until
    orig_doc = inst.keys.document
    assert orig_lease == T0 + 86_400
    assert orig_valid == T0 + 3600
    assert orig_doc is not None

    # Advance time and fail append_instance_key: keys state MUST stay completely unchanged!
    world.t += 3000
    world.log.publish()
    flaky.fail_append = True
    with pytest.raises(Refused, match="unavailable"):
        inst.register()
    assert inst.keys.lease_until == orig_lease
    assert inst.keys.token_valid_until == orig_valid
    assert inst.keys.document == orig_doc


def test_instance_keys_record_round_trip_and_backward_compatibility() -> None:
    world = GcpWorld(gpu=False)
    inst = world.make_instance("record-check")
    inst.register()
    rec = inst.keys.record()
    assert rec["token_valid_until"] == T0 + 3600
    restored = InstanceKeys.from_record(rec)
    assert restored.token_valid_until == T0 + 3600
    assert restored.lease_until == inst.keys.lease_until

    # Old sealed records without `token_valid_until` load cleanly with None.
    legacy = dict(rec)
    del legacy["token_valid_until"]
    restored_legacy = InstanceKeys.from_record(legacy)
    assert restored_legacy.token_valid_until is None


def test_simulated_profile_does_not_reregister_at_2800s() -> None:
    from enclavekit import World

    world = World()
    writer = world.writer()
    assert writer.keys.token_valid_until is None
    before = len(list(world.log.view().of_kind("enclave_instance_key")))

    world.t += 2800
    world.publish()
    writer.tick()
    world.publish()

    after = len(list(world.log.view().of_kind("enclave_instance_key")))
    assert after == before


# ---- 3. EphemeralSeal, EnclaveHost.open, & cold-boot start_line retry -------


def test_ephemeral_seal_in_ram_and_defensive_copy() -> None:
    seal = EphemeralSeal()
    assert seal.read() is None
    seal.write({"line_id": LINE_ID, "role": "new"})
    first = seal.read()
    assert first == {"line_id": LINE_ID, "role": "new"}
    assert first is not None
    first["role"] = "tampered"
    assert seal.read() == {"line_id": LINE_ID, "role": "new"}


def test_enclave_host_open_gcp_uses_ephemeral_seal_and_retries_first_line(tmp_path: Path) -> None:
    world = GcpWorld(gpu=False)
    state_dir = tmp_path / "never-created-state-dir"

    class StubLog:
        def __init__(self, inner: SimulatedLog) -> None:
            self._inner = inner
            self.origin = inner.origin
            self.closed = False
            self.fail_register = True
            self.http = type("FakeHttp", (), {"close": self._close})()

        def _close(self) -> None:
            self.closed = True

        def view(self) -> Any:
            return self._inner.view()

        def checkpoint(self) -> str:
            return self._inner.checkpoint()

        def append(self, entry: JsonObject) -> int:
            return self._inner.append(entry)

        def append_instance_key(self, entry: JsonObject, document: JsonObject) -> int:
            if self.fail_register:
                raise Refused("unavailable", "cold boot log not ready")
            return self._inner.append_instance_key(entry, document)

        def root_at(self, size: int) -> bytes:
            return self._inner.root_at(size)

    class StubFeed:
        def __init__(self, inner: Feed) -> None:
            self._inner = inner
            self.closed = False

        def events(self, chain: str, after: int) -> list[JsonObject]:
            return self._inner.events(chain, after)

        def close(self) -> None:
            self.closed = True

    stub_log = StubLog(world.log)
    stub_feed = StubFeed(world.feed)
    extra_closed: list[str] = []

    host = EnclaveHost.open(
        state_dir,
        world.release_file,
        world.roots,
        stub_log,  # type: ignore[arg-type]
        stub_feed,  # type: ignore[arg-type]
        world.now,
        platform=world.platform,
        disk=world.disk,
        blobs=world.blobs,
        engines=simulated_engines,
        closers=(lambda: extra_closed.append("gcs"),),
    )

    # Zero files or directories created in state_dir!
    assert isinstance(host.sealed, EphemeralSeal)
    assert not state_dir.exists()

    # Dynamic FastAPI title matches gcp-cs profile.
    app = enclave_app(host, first_line=True, tick_every=1_000)
    assert app.title == "Anagram matching enclave (gcp-cs profile)"

    # Cold boot: start(True) fails with Refused on log, leaving role=NEW and first_line=True.
    with pytest.raises(Refused, match="unavailable"):
        host.start(first_line=True)
    assert host.first_line is True
    assert host.instance.document is None
    assert host.instance.role == Role.NEW

    # Log recovers -> tick() automatically calls register() AND retries start_line()!
    stub_log.fail_register = False
    host.tick()
    world.log.publish()
    assert host.instance.document is not None
    assert host.instance.role == Role.WRITER
    assert host.health()["profile"] == "gcp-cs"
    assert host.health()["role"] == "writer"
    assert not state_dir.exists()

    # Advance 10 minutes -> writer ticks normally without restarting the line.
    world.t += EPOCH
    world.log.publish()
    host.tick()
    assert host.instance.journal is not None and host.instance.journal.counter == 2

    # close() invokes log, feed, and extra closers.
    host.close()
    assert stub_log.closed and stub_feed.closed and extra_closed == ["gcs"]


def test_enclave_host_open_validation_errors(tmp_path: Path) -> None:
    world = GcpWorld(gpu=False)
    dummy = type(
        "Dummy", (), {"http": type("H", (), {"close": lambda _s: None})(), "close": lambda _s: None}
    )()

    # Missing dev_root when platform is omitted (simulated default).
    with pytest.raises(ValueError, match="dev_root"):
        EnclaveHost.open(
            tmp_path / "s1",
            world.release_file,
            world.roots,
            dummy,  # type: ignore[arg-type]
            dummy,  # type: ignore[arg-type]
            world.now,
            snapshots=tmp_path / "snaps",
        )

    # Missing snapshots when disk or blobs is omitted.
    with pytest.raises(ValueError, match="snapshots"):
        EnclaveHost.open(
            tmp_path / "s2",
            world.release_file,
            world.roots,
            dummy,  # type: ignore[arg-type]
            dummy,  # type: ignore[arg-type]
            world.now,
            platform=world.platform,
            blobs={},
        )
    with pytest.raises(ValueError, match="snapshots"):
        EnclaveHost.open(
            tmp_path / "s3",
            world.release_file,
            world.roots,
            dummy,  # type: ignore[arg-type]
            dummy,  # type: ignore[arg-type]
            world.now,
            platform=world.platform,
            disk={},
        )


# ---- 4. LlmJointJudge / real_engines / engines_from_env CPU & GPU tests -----


def _make_weights(tmp_path: Path) -> tuple[Path, Path]:
    embed_dir = tmp_path / "embed"
    embed_dir.mkdir()
    (embed_dir / "model.onnx").write_bytes(b"fake-onnx")
    judge_file = tmp_path / "judge.gguf"
    judge_file.write_bytes(b"fake-gguf")
    return embed_dir, judge_file


def test_judge_descriptor_name_and_llama_cpp_cpu_and_gpu_kwargs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    embed_dir, judge_file = _make_weights(tmp_path)
    assert judge_descriptor_name("qwen2.5:14b") == "anagram-llm-judge-v1:qwen2.5:14b"

    captured_calls: list[dict[str, object]] = []

    class _RecordingLlama:
        def __init__(self, **kwargs: object) -> None:
            captured_calls.append(dict(kwargs))

        def create_chat_completion(self, **_kwargs: object) -> JsonObject:
            return {
                "choices": [
                    {
                        "message": {
                            "content": '{"fit_a": "fit", "fit_b": "fit", "type": "research_fit"}'
                        }
                    }
                ]
            }

    fake_mod = type("FakeLlamaMod", (), {"Llama": _RecordingLlama})()
    monkeypatch.setattr(
        "importlib.util.find_spec", lambda name: object() if name == "llama_cpp" else None
    )
    monkeypatch.setattr(
        "importlib.import_module", lambda name: fake_mod if name == "llama_cpp" else None
    )

    sa = Side(
        wants=({"class": "method", "text": "Need cryo-EM", "types": ["research_fit"]},),
        offers=(),
    )
    sb = Side(
        wants=(),
        offers=({"class": "method", "text": "Offer cryo-EM", "types": ["research_fit"]},),
    )

    # 1. CPU-first default: n_gpu_layers=0, n_ctx=4096, n_threads omitted.
    cpu_judge = LlmJointJudge(model="qwen2.5:7b", model_path=judge_file)
    assert cpu_judge.name == judge_descriptor_name("qwen2.5:7b")
    assert cpu_judge.n_gpu_layers == DEFAULT_JUDGE_GPU_LAYERS == 0
    assert cpu_judge.n_ctx == DEFAULT_JUDGE_CTX == 4096
    assert cpu_judge.n_threads is None
    assert cpu_judge.decide(sa, sb, ["research_fit"])["fit_a"] == "fit"
    assert captured_calls[-1] == {
        "model_path": str(judge_file),
        "n_ctx": 4096,
        "n_gpu_layers": 0,
        "verbose": False,
    }
    assert "n_threads" not in captured_calls[-1]

    # 2. GPU-ready via engines_from_env: n_gpu_layers=-1, n_ctx=8192, n_threads=16.
    emb = OnnxEmbedder(model_path=embed_dir)
    gpu_judge = LlmJointJudge(
        model="qwen2.5:14b",
        model_path=judge_file,
        n_gpu_layers=-1,
        n_ctx=8192,
        n_threads=16,
    )
    descs = real_model_descriptors(emb, gpu_judge)
    factory = engines_from_env(
        {
            "ANAGRAM_ENCLAVE_ENGINE": "real",
            "ANAGRAM_ENCLAVE_JUDGE_MODEL": "qwen2.5:14b",
            "ANAGRAM_ENCLAVE_EMBED_MODEL_PATH": str(embed_dir),
            "ANAGRAM_ENCLAVE_JUDGE_MODEL_PATH": str(judge_file),
            "ANAGRAM_ENCLAVE_JUDGE_GPU_LAYERS": "-1",
            "ANAGRAM_ENCLAVE_JUDGE_CTX": "8192",
            "ANAGRAM_ENCLAVE_JUDGE_THREADS": "16",
        }
    )
    built = factory(descs)
    assert isinstance(built.judge, LlmJointJudge)
    assert built.judge.decide(sa, sb, ["research_fit"])["fit_b"] == "fit"
    assert captured_calls[-1] == {
        "model_path": str(judge_file),
        "n_ctx": 8192,
        "n_gpu_layers": -1,
        "n_threads": 16,
        "verbose": False,
    }


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"n_gpu_layers": -2}, "n_gpu_layers"),
        ({"n_gpu_layers": True}, "n_gpu_layers"),
        ({"n_ctx": 0}, "n_ctx"),
        ({"n_ctx": -512}, "n_ctx"),
        ({"n_ctx": False}, "n_ctx"),
        ({"n_threads": 0}, "n_threads"),
        ({"n_threads": -4}, "n_threads"),
        ({"n_threads": True}, "n_threads"),
    ],
)
def test_llm_judge_and_real_engines_reject_invalid_runtime_options(
    tmp_path: Path, kwargs: dict[str, Any], match: str
) -> None:
    embed_dir, judge_file = _make_weights(tmp_path)
    with pytest.raises(ValueError, match=match):
        LlmJointJudge(
            model="qwen2.5:7b",
            model_path=judge_file,
            complete_fn=lambda _s, _u: "",
            **kwargs,
        )
    with pytest.raises(ValueError, match=match):
        real_engines(
            "qwen2.5:7b",
            judge_model_path=judge_file,
            judge_complete_fn=lambda _s, _u: "",
            embed_model_path=embed_dir,
            **kwargs,
        )


@pytest.mark.parametrize(
    ("env_override", "match"),
    [
        ({"ANAGRAM_ENCLAVE_JUDGE_GPU_LAYERS": "-2"}, "n_gpu_layers"),
        ({"ANAGRAM_ENCLAVE_JUDGE_GPU_LAYERS": "all"}, "ANAGRAM_ENCLAVE_JUDGE_GPU_LAYERS"),
        ({"ANAGRAM_ENCLAVE_JUDGE_CTX": "0"}, "n_ctx"),
        ({"ANAGRAM_ENCLAVE_JUDGE_CTX": "abc"}, "ANAGRAM_ENCLAVE_JUDGE_CTX"),
        ({"ANAGRAM_ENCLAVE_JUDGE_THREADS": "0"}, "n_threads"),
        ({"ANAGRAM_ENCLAVE_JUDGE_THREADS": "many"}, "ANAGRAM_ENCLAVE_JUDGE_THREADS"),
    ],
)
def test_engines_from_env_rejects_invalid_judge_tuning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    env_override: dict[str, str],
    match: str,
) -> None:
    embed_dir, judge_file = _make_weights(tmp_path)
    monkeypatch.setattr(
        "importlib.util.find_spec", lambda name: object() if name == "llama_cpp" else None
    )
    env = {
        "ANAGRAM_ENCLAVE_ENGINE": "real",
        "ANAGRAM_ENCLAVE_JUDGE_MODEL": "qwen2.5:7b",
        "ANAGRAM_ENCLAVE_EMBED_MODEL_PATH": str(embed_dir),
        "ANAGRAM_ENCLAVE_JUDGE_MODEL_PATH": str(judge_file),
        **env_override,
    }
    with pytest.raises(ValueError, match=match):
        engines_from_env(env)
