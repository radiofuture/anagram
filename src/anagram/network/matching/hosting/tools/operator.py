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
from anagram.network.formats.strict import HEX16, HEX32, Refused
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
from anagram.network.matching.trust.entries import entry_digest
from anagram.network.matching.trust.lines import (
    latest_epoch,
    line_authorised,
    line_forked,
    line_writer,
)
from anagram.network.matching.trust.logview import LogView
from anagram.network.matching.trust.profiles.gcp import (
    GPU_HWMODEL_PREFIX,
)
from anagram.network.matching.trust.profiles.gcp import (
    PROFILE as GCP_PROFILE,
)
from anagram.network.matching.trust.release import (
    APP_VERSION,
    NOTICE,
    accept_release,
    check_successor,
    version_key,
)
from anagram.network.matching.trust.roots import Roots, quorum_times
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


def _validate_line_id(line_id: str | None) -> str:
    if line_id is None:
        return secrets.token_hex(16)
    cleaned = line_id.strip()
    if not HEX16.match(cleaned):
        raise ValueError("line_id must be 32 lowercase hex characters")
    return cleaned


def _validate_successor_of(successor_of: str | None) -> str | None:
    if successor_of is None:
        return None
    cleaned = successor_of.strip()
    if not HEX32.match(cleaned):
        raise ValueError("successor_of must be 64 lowercase hex characters")
    return cleaned


def _validate_max_instances(max_instances: int) -> int:
    if type(max_instances) is not int or not (1 <= max_instances <= 64):
        raise ValueError("max_instances must be an integer between 1 and 64")
    return max_instances


def resolve_successor(
    value: str,
    line_id: str | None,
    roots: Roots,
    *,
    profile: str,
) -> tuple[str, str, ReleaseFile | None]:
    """Resolve `--successor-of <prior-release-json-or-hex>` and `--line-id`.

    When `value` points to a prior `release.json`, strictly parses and verifies
    it against `roots`, extracting both `successor_of` (entry digest) and
    `line_id`. When `value` is a raw 64-hex digest, requires an explicit valid
    32-hex `--line-id` fail-closed.
    """
    from anagram.network.matching.hosting.gce_config import (
        parse_strict_json,
        verify_release_file,
    )

    cleaned = value.strip()
    if not cleaned:
        raise ValueError("--successor-of must be a prior release.json path or 64-hex digest")
    path = Path(cleaned)
    if HEX32.match(cleaned) and not path.exists():
        if not line_id:
            raise ValueError(
                "--successor-of with a raw 64-hex digest requires explicit --line-id <32-hex>"
            )
        return cleaned, _validate_line_id(line_id), None
    if not path.is_file():
        raise ValueError(
            f"--successor-of {value!r} is neither an existing release.json file nor a 64-hex digest"
        )
    raw = parse_strict_json(path.read_bytes(), "prior release.json")
    prior = verify_release_file(raw, roots, profile=profile)
    digest = entry_digest(prior.release).hex()
    if line_id is not None:
        explicit = _validate_line_id(line_id)
        if explicit != prior.line_id:
            raise ValueError(
                f"--line-id {explicit!r} does not match prior release line_id {prior.line_id!r}"
            )
    return digest, prior.line_id, prior


def _line_readiness_issue(view: LogView, line_id: str, roots: Roots) -> str | None:
    if view.revoked({"line_id": line_id}, roots):
        return "line_revoked"
    if line_forked(view, line_id, roots):
        return "line_forked"
    try:
        line_authorised(view, line_id, roots, None)
    except Refused as exc:
        return exc.code
    return None


def check_upgrade_readiness(
    release_file: ReleaseFile,
    roots: Roots,
    view: LogView,
    now: int,
    *,
    profile: str | None = None,
    checkpoint: str | None = None,
) -> JsonObject:
    """Read-only operator pre-flight before booting a successor-release VM.

    Verifies:
    - `release_file` is cryptographically valid against `roots`;
    - `successor_of` names a logged prior release signed by `roots.release_key`
      and passes `check_successor()`;
    - `accept_release()` passes at signed quorum time (when `checkpoint` is
      given, uses `quorum_times(checkpoint, roots)[2]` rather than trusting
      workstation wall clock alone);
    - the target line is authorised (`line_authorised`), not revoked, and not
      forked (returning `ready: False` with a clear `reason` if not);
    - if the line already has a cosigned state epoch, adding a successor fits
      within `max_instances` and the current writer runs `successor_of`.
    """
    from anagram.network.matching.hosting.gce_config import verify_release_file

    effective_now = quorum_times(checkpoint, roots)[2] if checkpoint is not None else now
    resolved_profile = profile or next(iter(release_file.release.get("profiles", {})), "")
    verified = verify_release_file(release_file.to_json(), roots, profile=resolved_profile)
    rel = verified.release
    successor_of = rel.get("successor_of")
    if not isinstance(successor_of, str) or not HEX32.match(successor_of):
        raise Refused(
            "handoff_not_successor",
            "release does not declare successor_of (not a rolling upgrade release)",
        )
    prior_idx = view.find(bytes.fromhex(successor_of))
    if prior_idx is None:
        raise Refused(
            "handoff_not_successor",
            f"prior release {successor_of} is not in the transparency log",
        )
    prior_entry = view.entries[prior_idx]
    if (
        prior_entry.get("kind") != "enclave_release"
        or prior_entry.get("signer") != roots.release_key
    ):
        raise Refused(
            "handoff_not_successor",
            "successor_of does not point to an enclave_release signed by the release key",
        )
    check_successor(prior_entry, rel)
    accept_release(rel, view, roots, APP_VERSION, effective_now)

    latest = latest_epoch(view, verified.line_id)
    current_writer: str | None = None
    current_holders: list[str] = []
    writer_release: str | None = None
    if latest is not None:
        current_holders = list(latest["holders"])
        current_writer = line_writer(view, verified.line_id, roots)
        if current_writer is not None:
            for _, entry in reversed(view.of_kind("enclave_instance_key")):
                if entry["instance_id"] == current_writer and entry["line_id"] == verified.line_id:
                    writer_release = entry["release"]
                    break

    base: JsonObject = {
        "current_holders": current_holders,
        "current_writer": current_writer,
        "line_id": verified.line_id,
        "max_instances": rel["max_instances"],
        "not_before": rel["not_before"],
        "rebuilders_verified": len(roots.rebuilders),
        "release": entry_digest(rel).hex(),
        "signed_time": effective_now,
        "successor_of": successor_of,
        "writer_release": writer_release,
    }
    line_issue = _line_readiness_issue(view, verified.line_id, roots)
    if line_issue is not None:
        return {**base, "ready": False, "reason": line_issue}

    if latest is not None:
        if len(set(current_holders)) + 1 > rel["max_instances"]:
            raise Refused(
                "instance_limit",
                f"line already has {len(current_holders)} holder(s); adding successor exceeds "
                f"max_instances={rel['max_instances']}",
            )
        if writer_release is not None and writer_release != successor_of:
            raise Refused(
                "handoff_not_successor",
                f"current writer {current_writer} runs release {writer_release}, "
                f"expected {successor_of}",
            )

    return {**base, "ready": True, "reason": None}


@dataclass
class Operator:
    net: NetworkDir
    log: HttpLog
    witnesses: list[httpx.Client]  # the two independent witnesses
    clock: Callable[[], int]

    def _check_prior_release_logged(
        self,
        successor_of: str,
        rel: JsonObject,
        prior_release: JsonObject | None,
    ) -> None:
        """Verify that `successor_of` names a logged `enclave_release` signed by
        this network's release key before appending a successor release."""
        view = self.log.view()
        idx = view.find(bytes.fromhex(successor_of))
        if idx is None:
            raise ValueError(f"successor_of release {successor_of} is not in the transparency log")
        logged_prior = view.entries[idx]
        if (
            logged_prior.get("kind") != "enclave_release"
            or logged_prior.get("signer") != self.net.pins().roots.release_key
        ):
            raise ValueError(
                f"successor_of {successor_of} does not name an enclave_release "
                "signed by the release key"
            )
        check_successor(logged_prior, rel)
        if prior_release is not None:
            check_successor(prior_release, rel)

    def release(
        self,
        answer_day: int,
        min_people: int,
        min_nodes: int,
        *,
        statement: str = STATEMENT,
        accepted_schemas: Sequence[str] | None = None,
        successor_of: str | None = None,
        line_id: str | None = None,
        max_instances: int = 2,
        not_before: int | None = None,
        commit: str = "0" * 40,
        reference: JsonObject | None = None,
        prior_release: JsonObject | None = None,
    ) -> ReleaseFile:
        """Log a release that apps accept after the notice period (2.5),
        and both rebuild records. Mints a new line ID unless `line_id` is given."""
        if not _COMMIT_RE.match(commit):
            raise ValueError("commit must be a 40-character lowercase hex git SHA")
        resolved_successor = _validate_successor_of(successor_of)
        resolved_line = _validate_line_id(line_id)
        resolved_max = _validate_max_instances(max_instances)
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
        nb = not_before if not_before is not None else self.clock() + NOTICE + HOUR
        plan = ReleasePlan(
            hashes,
            reference if reference is not None else REFERENCE,
            TCB_FLOOR,
            nb,
            successor_of=resolved_successor,
            max_instances=resolved_max,
            weights=model_weights(descriptors),
            commit=commit,
        )
        rel = release_entry(self.net.key("release"), plan)
        if resolved_successor is not None:
            self._check_prior_release_logged(resolved_successor, rel, prior_release)
        elif prior_release is not None:
            check_successor(prior_release, rel)
        self.log.append(rel)
        rebuilders = (self.net.key("rebuild-ci"), self.net.key("rebuild-ext"))
        for entry in rebuild_entries(rel, rebuilders):
            self.log.append(entry)
        return ReleaseFile(rel, descriptors, resolved_line)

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
        line_id: str | None = None,
        max_instances: int = 2,
        prior_release: JsonObject | None = None,
    ) -> ReleaseFile:
        """Log a spec-compliant `gcp-cs` (Intel TDX) release and both rebuild
        records. Returns a `ReleaseFile` with `line_id` (or a fresh random line
        ID when `line_id` is omitted)."""
        pins = self.net.pins()
        if pins.profile != GCP_PROFILE:
            raise ValueError(f"network pins profile is {pins.profile!r}, expected {GCP_PROFILE!r}")
        if not _COMMIT_RE.match(commit):
            raise ValueError("commit must be a 40-character lowercase hex git SHA")
        resolved_successor = _validate_successor_of(successor_of)
        resolved_line = _validate_line_id(line_id)
        resolved_max = _validate_max_instances(max_instances)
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
            successor_of=resolved_successor,
            max_instances=resolved_max,
            weights=model_weights(descriptors),
            commit=commit,
            profile=GCP_PROFILE,
            cloud=cloud,
            image_digest=image_digest,
        )
        rel = release_entry(self.net.key("release"), plan)
        if resolved_successor is not None:
            self._check_prior_release_logged(resolved_successor, rel, prior_release)
        elif prior_release is not None:
            check_successor(prior_release, rel)
        self.log.append(rel)
        rebuilders = (self.net.key("rebuild-ci"), self.net.key("rebuild-ext"))
        for entry in rebuild_entries(rel, rebuilders):
            self.log.append(entry)
        return ReleaseFile(rel, descriptors, resolved_line)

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
