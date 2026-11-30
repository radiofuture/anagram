"""The operator's release-key steps for an enclave matching network.

    anagram enclave release   log a release, its two rebuild records, and write release.json
    anagram enclave line      authorise the first line of the release (5.6)
    anagram enclave failover  name a live holder the writer of a line (5.7)

Each step signs with the release key (or a rebuilder key) and writes to the
log's write API. A line and a failover hold only with an
`enclave_entry_cosign` of both independent witnesses: the operator asks
each witness (`POST /witness/entry-cosign`), which checks the entry at its
own time, and appends the cosign entries it gets back.

`release.json` is what each enclave process runs: the release entry, its
descriptors and the line ID. It holds no secret.

The engines of the `simulated` profile are the deterministic test
embedder and judge (`enclave/simulated_engines.py`): they prove the plumbing,
not the quality of matches.
"""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import httpx

from anagram.core.canonical import JsonObject
from anagram.core.files import atomic_write
from anagram.network.formats.strict import Refused
from anagram.network.matching.enclave.real_engines import (
    DEFAULT_EMBED_MODEL,
    check_screen_model,
    judge_descriptor_name,
)
from anagram.network.matching.enclave.simulated_engines import model_descriptors
from anagram.network.matching.hosting.clients import HttpLog
from anagram.network.matching.hosting.tools.network import NetworkDir
from anagram.network.matching.trust import descriptor as dsc
from anagram.network.matching.trust.attestation import NEVER_PASSES
from anagram.network.matching.trust.devtrust import (
    ReleasePlan,
    line_entry,
    rebuild_entries,
    release_entry,
    writer_entry,
)
from anagram.network.matching.trust.profiles.gcp import (
    GPU_HWMODEL_PREFIX,
)
from anagram.network.matching.trust.profiles.gcp import (
    PROFILE as GCP_PROFILE,
)
from anagram.network.matching.trust.release import NOTICE, version_key
from anagram.network.matching.trust.translog import check_failover

HOUR = 3_600
REFERENCE = {"gpu": False, "image_digest": "sha256:" + "1" * 64}
TCB_FLOOR = {"svn": 3}
STATEMENT = "Anagram matches you inside a sealed service; names go out only after two yes answers."
RELEASE_SCHEMA = "anagram.enclave.release_file.v1"

DEFAULT_GCP_HWMODEL = "GCP_INTEL_TDX"
DEFAULT_GCP_SWNAME = "CONFIDENTIAL_SPACE"
DEFAULT_GCP_RESTART_POLICY = "Never"
DEFAULT_GCP_SWVERSION = 251100
DEFAULT_GCP_TCB_EVAL_NUMBER = 19
DEFAULT_GCP_TCB_STATUS = ("UpToDate", "SWHardeningNeeded")
DEFAULT_GCP_GPU_DRIVER = "550.90.07"
DEFAULT_GCP_GPU_VBIOS = "96.00.89.00.01"
DEFAULT_GCP_JUDGE_MODEL = "Qwen2.5-3B-Instruct-Q4_K_M"
DEFAULT_GCP_ACCEPTED_SCHEMAS = ("anagram.known.v1", "anagram.pack.v1", "anagram.pack.v2")
DEFAULT_GCP_CONTAINER_ARGS = (
    "anagram",
    "enclave",
    "serve",
    "--profile",
    "gcp-cs",
    "--config-from-gce-metadata",
    "--pins",
    "/app/pins.json",
    "--host",
    "0.0.0.0",  # noqa: S104 - container entrypoint inside Confidential Space VM
    "--port",
    "8790",
)

_IMAGE_DIGEST_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
_COMMIT_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_PROJECT_NUMBER_RE = re.compile(r"\A[0-9]{1,20}\Z")
_DECIMAL_VERSION_RE = re.compile(r"\A[0-9]{1,8}(\.[0-9]{1,8}){0,7}\Z")
_HEX_VERSION_RE = re.compile(r"\A[0-9A-Fa-f]{1,8}(\.[0-9A-Fa-f]{1,8}){0,7}\Z")
VALID_TDX_TCB_STATUSES = frozenset(
    {
        "UpToDate",
        "SWHardeningNeeded",
        "ConfigurationNeeded",
        "ConfigurationAndSWHardeningNeeded",
        "OutOfDate",
        "OutOfDateConfigurationNeeded",
    }
)


def simulated_descriptors(
    network: str,
    roster_key: str,
    answer_day: int = 2,
    min_people: int = 2,
    min_nodes: int = 1,
    statement: str = STATEMENT,
    accepted_schemas: Sequence[str] | None = None,
) -> list[JsonObject]:
    """The descriptor set of a `simulated` release (spec/enclave-trust.md
    3.6): the matching rules, the vocabulary, and the two test engines."""
    schemas = (
        sorted(set(accepted_schemas))
        if accepted_schemas is not None
        else ["anagram.known.v1", "anagram.pack.v1"]
    )
    docs = [
        {
            "body": {
                "accepted_schemas": schemas,
                "anonymity_min_nodes": min_nodes,
                "anonymity_min_people": min_people,
                "answer_day": answer_day,
                "card_option": "a",
                "consent_statement": statement,
                "network": network,
                "roster_key": roster_key,
                "weekly_cap_max": 3,
            },
            "kind": "matching",
        },
        {
            "body": {"concepts": 1_000, "id": "anagram-vocab-test", "sha256": "0" * 64},
            "kind": "vocabulary",
        },
    ]
    return [{**d, "schema": dsc.SCHEMA} for d in docs] + model_descriptors()


def gcp_descriptors(
    network: str,
    roster_key: str,
    *,
    embed_digest: str,
    judge_digest: str,
    embed_model: str = DEFAULT_EMBED_MODEL,
    judge_model: str = DEFAULT_GCP_JUDGE_MODEL,
    screen_model: str | None = None,
    screen_digest: str | None = None,
    answer_day: int = 2,
    min_people: int = 2,
    min_nodes: int = 1,
    statement: str = STATEMENT,
    accepted_schemas: Sequence[str] | None = None,
) -> list[JsonObject]:
    """The descriptor set of a `gcp-cs` release (spec/enclave-trust.md 3.6):
    matching rules (including `anagram.pack.v2`), vocabulary, real embedder +
    LLM judge model descriptors using `judge_descriptor_name(judge_model)`,
    and an optional `role="screen"` cross-encoder reranker descriptor."""
    schemas = (
        sorted(set(accepted_schemas))
        if accepted_schemas is not None
        else list(DEFAULT_GCP_ACCEPTED_SCHEMAS)
    )
    if not _IMAGE_DIGEST_RE.match(embed_digest):
        raise ValueError("embed_digest must be 'sha256:<64 lowercase hex chars>'")
    if not _IMAGE_DIGEST_RE.match(judge_digest):
        raise ValueError("judge_digest must be 'sha256:<64 lowercase hex chars>'")
    if (screen_model is None) != (screen_digest is None):
        raise ValueError(
            "screen_model and screen_digest must both be provided when configuring a screen reranker"
        )
    if screen_model is not None:
        check_screen_model(screen_model)
    if screen_digest is not None and not _IMAGE_DIGEST_RE.match(screen_digest):
        raise ValueError("screen_digest must be 'sha256:<64 lowercase hex chars>'")
    judge_name = judge_descriptor_name(judge_model)
    docs: list[JsonObject] = [
        {
            "body": {
                "accepted_schemas": schemas,
                "anonymity_min_nodes": min_nodes,
                "anonymity_min_people": min_people,
                "answer_day": answer_day,
                "card_option": "a",
                "consent_statement": statement,
                "network": network,
                "roster_key": roster_key,
                "weekly_cap_max": 3,
            },
            "kind": "matching",
            "schema": dsc.SCHEMA,
        },
        {
            "body": {"concepts": 1_000, "id": "anagram-vocab-v1", "sha256": "0" * 64},
            "kind": "vocabulary",
            "schema": dsc.SCHEMA,
        },
        {
            "body": {"digest": embed_digest, "name": embed_model, "role": "embed"},
            "kind": "model",
            "schema": dsc.SCHEMA,
        },
        {
            "body": {"digest": judge_digest, "name": judge_name, "role": "judge"},
            "kind": "model",
            "schema": dsc.SCHEMA,
        },
    ]
    if screen_model is not None and screen_digest is not None:
        docs.append(
            {
                "body": {"digest": screen_digest, "name": screen_model, "role": "screen"},
                "kind": "model",
                "schema": dsc.SCHEMA,
            }
        )
    return [dsc.check_descriptor(d) for d in docs]


def _check_gcp_hwmodel(hwmodel: str) -> str:
    if hwmodel != DEFAULT_GCP_HWMODEL:
        raise ValueError(
            f"unsupported gcp-cs hwmodel {hwmodel!r}: only {DEFAULT_GCP_HWMODEL!r} is "
            "supported (GCP_AMD_SEV and GCP_AMD_SEV_ES lack memory integrity and the Intel TDX "
            "tcb_evaluation_data_number/tcb_status claims required by spec/enclave-trust.md 4.5)"
        )
    return hwmodel


def _build_gcp_tcb_floor(
    *,
    swversion: int,
    tcb_eval_number: int,
    tcb_status: Sequence[str],
    gpu: bool,
    gpu_driver: str | None,
    gpu_vbios: str | None,
) -> JsonObject:
    if type(swversion) is not int or swversion <= 0:
        raise ValueError("swversion must be a positive integer (e.g. 251100)")
    if type(tcb_eval_number) is not int or not 0 <= tcb_eval_number < 2**32:
        raise ValueError("tcb_eval_number must be a non-negative 32-bit integer")
    statuses = sorted({s.strip() for s in tcb_status if isinstance(s, str) and s.strip()})
    if not statuses:
        raise ValueError("tcb_status must include at least one allowed Intel TDX TCB status")
    for status in statuses:
        if status in NEVER_PASSES:
            raise ValueError(f"tcb_status must not allow {status!r}")
        if status not in VALID_TDX_TCB_STATUSES:
            raise ValueError(
                f"unknown Intel TDX tcb_status {status!r}; expected one of "
                f"{sorted(VALID_TDX_TCB_STATUSES)}"
            )
    floor: JsonObject = {
        "swversion": swversion,
        "tcb_evaluation_data_number": tcb_eval_number,
        "tcb_status": statuses,
    }
    if gpu:
        driver = (gpu_driver or DEFAULT_GCP_GPU_DRIVER).strip()
        vbios = (gpu_vbios or DEFAULT_GCP_GPU_VBIOS).strip()
        if not _DECIMAL_VERSION_RE.match(driver):
            raise ValueError(f"invalid gpu_driver version {driver!r}")
        if not _HEX_VERSION_RE.match(vbios):
            raise ValueError(f"invalid gpu_vbios version {vbios!r}")
        version_key(driver, 10)
        version_key(vbios, 16)
        floor["gpu_driver"] = driver
        floor["gpu_vbios"] = vbios
    elif gpu_driver is not None or gpu_vbios is not None:
        raise ValueError("gpu_driver and gpu_vbios may only be set when gpu=True")
    return floor


def _build_gcp_reference(
    *,
    image_digest: str,
    container_args: Sequence[str],
    container_env: Mapping[str, str] | None,
    hwmodel: str,
    gpu: bool,
    swname: str,
    restart_policy: str,
    gpu_hwmodels: Sequence[str] | None = None,
) -> JsonObject:
    if not _IMAGE_DIGEST_RE.match(image_digest):
        raise ValueError("image_digest must be 'sha256:<64 lowercase hex chars>'")
    args_list = list(container_args)
    if not args_list or not all(isinstance(a, str) for a in args_list):
        raise ValueError("container_args must be a non-empty list of strings")
    env_map: dict[str, str] = {}
    for k, v in (container_env or {}).items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise ValueError("container_env keys and values must be strings")
        env_map[k] = v
    if not isinstance(swname, str) or not swname.strip():
        raise ValueError("swname must be a non-empty string")
    if not isinstance(restart_policy, str) or not restart_policy.strip():
        raise ValueError("restart_policy must be a non-empty string")
    ref: JsonObject = {
        "args": args_list,
        "env": env_map,
        "gpu": bool(gpu),
        "hwmodel": _check_gcp_hwmodel(hwmodel),
        "image_digest": image_digest,
        "restart_policy": restart_policy,
        "swname": swname,
    }
    if gpu_hwmodels is not None:
        if not gpu:
            raise ValueError("gpu_hwmodels may only be set when gpu=True")
        cleaned = sorted({m.strip() for m in gpu_hwmodels if isinstance(m, str) and m.strip()})
        if not cleaned or any(
            not m.startswith(GPU_HWMODEL_PREFIX) or len(m) <= len(GPU_HWMODEL_PREFIX)
            for m in cleaned
        ):
            raise ValueError(
                f"gpu_hwmodels must be non-empty strings starting with {GPU_HWMODEL_PREFIX!r}"
            )
        ref["gpu_hwmodels"] = cleaned
    return ref


def model_weights(descriptors: list[JsonObject]) -> list[JsonObject]:
    """The `weights` of a release: the name and digest of each model."""
    return sorted(
        (
            {"digest": d["body"]["digest"], "name": d["body"]["name"]}
            for d in descriptors
            if d["kind"] == "model"
        ),
        key=lambda w: w["name"],
    )


@dataclass(frozen=True)
class ReleaseFile:
    """`release.json`: what an enclave process runs."""

    release: JsonObject
    descriptors: list[JsonObject]
    line_id: str

    def to_json(self) -> JsonObject:
        return {
            "descriptors": self.descriptors,
            "line_id": self.line_id,
            "release": self.release,
            "schema": RELEASE_SCHEMA,
        }

    @classmethod
    def read(cls, path: str | Path) -> ReleaseFile:
        doc = json.loads(Path(path).read_text())
        if doc.get("schema") != RELEASE_SCHEMA:
            raise ValueError(f"{path} is not a release file")
        return cls(doc["release"], doc["descriptors"], doc["line_id"])

    def write(self, path: str | Path) -> None:
        text = json.dumps(self.to_json(), indent=2, sort_keys=True) + "\n"
        atomic_write(path, text.encode(), mode=0o644)  # public: a release


@dataclass
class Operator:
    net: NetworkDir
    log: HttpLog
    witnesses: list[httpx.Client]  # the two independent witnesses
    clock: Callable[[], int]

    def release(
        self,
        answer_day: int,
        min_people: int,
        min_nodes: int,
        *,
        statement: str = STATEMENT,
        accepted_schemas: Sequence[str] | None = None,
    ) -> ReleaseFile:
        """Log a release that apps accept after the notice period (2.5),
        and both rebuild records. The line ID is new."""
        pins = self.net.pins()
        descriptors = simulated_descriptors(
            pins.network,
            pins.roster_key,
            answer_day,
            min_people,
            min_nodes,
            statement=statement,
            accepted_schemas=accepted_schemas,
        )
        hashes = sorted(dsc.descriptor_hash(d).hex() for d in descriptors)
        not_before = self.clock() + NOTICE + HOUR
        plan = ReleasePlan(
            hashes, REFERENCE, TCB_FLOOR, not_before, weights=model_weights(descriptors)
        )
        rel = release_entry(self.net.key("release"), plan)
        self.log.append(rel)
        rebuilders = (self.net.key("rebuild-ci"), self.net.key("rebuild-ext"))
        for entry in rebuild_entries(rel, rebuilders):
            self.log.append(entry)
        return ReleaseFile(rel, descriptors, secrets.token_hex(16))

    def release_gcp(
        self,
        *,
        image_digest: str,
        project_numbers: Sequence[str],
        zones: Sequence[str],
        embed_digest: str,
        judge_digest: str,
        embed_model: str = DEFAULT_EMBED_MODEL,
        judge_model: str = DEFAULT_GCP_JUDGE_MODEL,
        screen_model: str | None = None,
        screen_digest: str | None = None,
        container_args: Sequence[str] = DEFAULT_GCP_CONTAINER_ARGS,
        container_env: Mapping[str, str] | None = None,
        hwmodel: str = DEFAULT_GCP_HWMODEL,
        gpu: bool = False,
        swname: str = DEFAULT_GCP_SWNAME,
        restart_policy: str = DEFAULT_GCP_RESTART_POLICY,
        swversion: int = DEFAULT_GCP_SWVERSION,
        tcb_eval_number: int = DEFAULT_GCP_TCB_EVAL_NUMBER,
        tcb_status: Sequence[str] = DEFAULT_GCP_TCB_STATUS,
        gpu_driver: str | None = None,
        gpu_vbios: str | None = None,
        gpu_hwmodels: Sequence[str] | None = None,
        answer_day: int = 2,
        min_people: int = 2,
        min_nodes: int = 1,
        commit: str = "0" * 40,
        not_before: int | None = None,
        successor_of: str | None = None,
        max_instances: int = 2,
    ) -> ReleaseFile:
        """Log a spec-compliant `gcp-cs` (Intel TDX) release and both rebuild
        records. Returns a new `ReleaseFile` with a fresh line ID."""
        pins = self.net.pins()
        if pins.profile != GCP_PROFILE:
            raise ValueError(f"network pins profile is {pins.profile!r}, expected {GCP_PROFILE!r}")
        if not _COMMIT_RE.match(commit):
            raise ValueError("commit must be a 40-character lowercase hex git SHA")
        if not project_numbers or any(
            not isinstance(p, str) or not p.strip() for p in project_numbers
        ):
            raise ValueError(
                "project_numbers must be 1 to 16 numeric GCP project numbers (digits only, "
                "not project IDs)"
            )
        cleaned_projects = sorted({p.strip() for p in project_numbers})
        if not (1 <= len(cleaned_projects) <= 16) or any(
            not _PROJECT_NUMBER_RE.match(p) for p in cleaned_projects
        ):
            raise ValueError(
                "project_numbers must be 1 to 16 numeric GCP project numbers (digits only, "
                "not project IDs)"
            )
        if not zones or any(not isinstance(z, str) or not z.strip() for z in zones):
            raise ValueError("zones must be 1 to 16 non-empty GCP zone names")
        cleaned_zones = sorted({z.strip() for z in zones})
        if not (1 <= len(cleaned_zones) <= 16):
            raise ValueError("zones must be 1 to 16 non-empty GCP zone names")
        reference = _build_gcp_reference(
            image_digest=image_digest,
            container_args=container_args,
            container_env=container_env,
            hwmodel=hwmodel,
            gpu=gpu,
            swname=swname,
            restart_policy=restart_policy,
            gpu_hwmodels=gpu_hwmodels,
        )
        tcb_floor = _build_gcp_tcb_floor(
            swversion=swversion,
            tcb_eval_number=tcb_eval_number,
            tcb_status=tcb_status,
            gpu=gpu,
            gpu_driver=gpu_driver,
            gpu_vbios=gpu_vbios,
        )
        descriptors = gcp_descriptors(
            pins.network,
            pins.roster_key,
            embed_digest=embed_digest,
            judge_digest=judge_digest,
            embed_model=embed_model,
            judge_model=judge_model,
            screen_model=screen_model,
            screen_digest=screen_digest,
            answer_day=answer_day,
            min_people=min_people,
            min_nodes=min_nodes,
        )
        hashes = sorted(dsc.descriptor_hash(d).hex() for d in descriptors)
        nb = not_before if not_before is not None else self.clock() + NOTICE + HOUR
        cloud: JsonObject = {
            "project_numbers": cleaned_projects,
            "zones": cleaned_zones,
        }
        plan = ReleasePlan(
            descriptor_hashes=hashes,
            reference=reference,
            tcb_floor=tcb_floor,
            not_before=nb,
            successor_of=successor_of,
            max_instances=max_instances,
            weights=model_weights(descriptors),
            commit=commit,
            profile=GCP_PROFILE,
            cloud=cloud,
            image_digest=image_digest,
        )
        rel = release_entry(self.net.key("release"), plan)
        self.log.append(rel)
        rebuilders = (self.net.key("rebuild-ci"), self.net.key("rebuild-ext"))
        for entry in rebuild_entries(rel, rebuilders):
            self.log.append(entry)
        return ReleaseFile(rel, descriptors, secrets.token_hex(16))

    def authorise_line(self, release: ReleaseFile) -> JsonObject:
        entry = line_entry(self.net.key("release"), release.release, release.line_id)
        self._cosigned(entry)
        return entry

    def fail_over(self, line_id: str, writer: str) -> JsonObject:
        """The operator checks rules 3 to 5 first; each witness checks them
        again at its own time before it cosigns."""
        latest = check_failover(self.log.view(), line_id, writer, self.log.roots, self.clock())
        entry = writer_entry(self.net.key("release"), line_id, writer, latest)
        self._cosigned(entry)
        return entry

    def _cosigned(self, entry: JsonObject) -> None:
        index = self.log.append(entry)
        self.log.wait_cosigned(index)
        for w in self.witnesses:
            r = w.post("/witness/entry-cosign", json={"entry": entry})
            if r.status_code != 200:
                raise Refused("bad_entry", f"a witness refused to cosign ({r.status_code})")
            self.log.append(r.json()["entry"])
