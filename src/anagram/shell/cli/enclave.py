"""CLI of the matching enclave processes (`gcp-cs` and `simulated` profiles).

    anagram enclave network init --dir DIR --network NET --origin ORIGIN
                                 [--profile gcp-cs|simulated] [--keys DIR]
    anagram enclave fingerprint  --embed-path DIR --judge-path FILE [--json]
    anagram enclave release      --network-dir DIR --log-url URL --out release.json
                                 [--profile gcp-cs|simulated] ...
    anagram enclave line         --network-dir DIR --log-url URL --release FILE
                                 --witness URL --witness URL
    anagram enclave failover     --network-dir DIR --log-url URL --release FILE
                                 --witness URL --witness URL --writer INSTANCE_ID
    anagram enclave serve        --profile gcp-cs|simulated ...
    anagram log serve            --network-dir DIR --state DIR --witness URL (3 times)
    anagram witness serve        --network-dir DIR --number N --state DIR --log-url URL
    anagram roster serve         --network-dir DIR --state DIR --log-url URL
    anagram roster admit         --network-dir DIR --state DIR --log-url URL RECORD.json

Each command that uses a secret key takes `--key FILE`, the key file of its
service (`network init` writes DIR/keys/SERVICE/key.json); then it reads no
other key. Without `--key` it reads the key files under `--network-dir`/keys.

On `gcp-cs`, `anagram enclave serve` ignores `ANAGRAM_DEV_CLOCK_FILE` (always
uses real UTC time), uses `GcpConfidentialSpacePlatform` + `EphemeralSeal`,
loads trust pins from `--pins FILE` (baked into the container image), and can
load per-VM untrusted wiring from non-`tee-*` GCE instance metadata via
`--config-from-gce-metadata`. See docs/network-operator-gcp.md and docs/enclave.md.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

from anagram.core.errors import ClientError

TIMEOUT = 30.0
_DEFAULT_TEESERVER_SOCKET = "/run/container_launcher/teeserver.sock"
_DEFAULT_GCP_HWMODEL = "GCP_INTEL_TDX"
_DEFAULT_GCP_SWVERSION = 251100
_DEFAULT_GCP_TCB_EVAL_NUMBER = 19
_DEFAULT_GCP_EMBED_MODEL = "BAAI/bge-small-en-v1.5"
_DEFAULT_GCP_JUDGE_MODEL = "Qwen2.5-3B-Instruct-Q4_K_M"


def _network_dir(args):
    from anagram.network.api import NetworkDir

    key = getattr(args, "key", None)
    net = NetworkDir(Path(args.network_dir), key_file=Path(key) if key else None)
    if not net.pins_path.exists():
        raise ClientError(f"no network pins in {net.dir}; run `anagram enclave network init`")
    return net


def _client(url: str):
    import httpx

    return httpx.Client(base_url=url, timeout=TIMEOUT)


def _gcp_client(url: str):
    """Hardened HTTP client for `gcp-cs` enclaves: no env proxies, no HTTP
    redirects, and identity-only content encoding."""
    import httpx

    return httpx.Client(
        base_url=url,
        timeout=TIMEOUT,
        trust_env=False,
        follow_redirects=False,
        headers={"Accept-Encoding": "identity"},
    )


def _log(net, url: str):
    from anagram.network.api import HttpLog

    pins = net.pins()
    return HttpLog(pins.origin, pins.roots, _client(url))


def _operator(args):
    from anagram.core.devclock import clock_from_env
    from anagram.network.api import Operator

    net = _network_dir(args)
    witnesses = [_client(u) for u in args.witness or []]
    return Operator(net, _log(net, args.log_url), witnesses, clock_from_env())


def cmd_network_init(args) -> int:
    from anagram.network.api import init_network

    try:
        net = init_network(args.dir, args.network, args.origin, args.keys, profile=args.profile)
    except (ValueError, FileExistsError) as exc:
        raise ClientError(str(exc)) from exc
    pins = net.pins()
    print(f"Network {args.network} ({args.profile} profile) in {net.dir}")
    print(f"Pins (for nodes and apps): {net.pins_path}")
    print(f"Trust-root fingerprint: {pins.short_fingerprint()}")
    print(f"Key files (one for each service): {net.keys_dir}")
    if args.profile == "simulated":
        print("SIMULATED PROFILE: development only; it protects nothing.")
    else:
        print("GCP CONFIDENTIAL SPACE PROFILE (gcp-cs): no dev_root; pins Google CS Root CA.")
    return 0


def cmd_fingerprint(args) -> int:
    from anagram.network.api import fingerprint_model_path

    try:
        embed = fingerprint_model_path(Path(args.embed_path))
        judge = fingerprint_model_path(Path(args.judge_path))
        screen = (
            fingerprint_model_path(Path(args.screen_path))
            if getattr(args, "screen_path", None)
            else None
        )
    except ValueError as exc:
        raise ClientError(str(exc)) from exc
    if args.json:
        payload = {"embed": embed, "judge": judge}
        if screen is not None:
            payload["screen"] = screen
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"embed: {embed}")
        print(f"judge: {judge}")
        if screen is not None:
            print(f"screen: {screen}")
    return 0


def _release_gcp(args, op):
    from anagram.network.api import parse_image_config, parse_strict_json

    missing = [
        flag
        for flag, val in (
            ("--image-digest", args.image_digest),
            ("--image-config", args.image_config),
            ("--project-number", args.project_number),
            ("--zone", args.zone),
            ("--embed-digest", args.embed_digest),
            ("--judge-digest", args.judge_digest),
        )
        if not val
    ]
    if missing:
        raise ClientError(f"--profile gcp-cs requires: {', '.join(missing)}")
    screen_model = getattr(args, "screen_model", None)
    screen_digest = getattr(args, "screen_digest", None)
    if (screen_model is None) != (screen_digest is None):
        raise ClientError("--screen-model and --screen-digest must be provided together")
    try:
        raw_doc = parse_strict_json(
            Path(args.image_config).read_bytes(),
            "image config",
        )
        container_args, container_env = parse_image_config(raw_doc)
    except (OSError, ValueError) as exc:
        raise ClientError(f"--image-config: {exc}") from exc
    extra: dict[str, object] = {
        "container_args": container_args,
        "container_env": container_env,
    }
    if args.tcb_status:
        extra["tcb_status"] = args.tcb_status
    try:
        return op.release_gcp(
            image_digest=args.image_digest,
            project_numbers=args.project_number,
            zones=args.zone,
            embed_model=args.embed_model,
            embed_digest=args.embed_digest,
            judge_model=args.judge_model,
            judge_digest=args.judge_digest,
            screen_model=screen_model,
            screen_digest=screen_digest,
            hwmodel=args.hwmodel,
            gpu=args.gpu,
            swversion=args.swversion,
            tcb_eval_number=args.tcb_eval_number,
            gpu_driver=args.gpu_driver,
            gpu_vbios=args.gpu_vbios,
            answer_day=args.answer_day,
            min_people=args.min_people,
            min_nodes=args.min_nodes,
            commit=args.commit,
            **extra,
        )
    except ValueError as exc:
        raise ClientError(str(exc)) from exc


def cmd_release(args) -> int:
    op = _operator(args)
    pins_profile = op.net.pins().profile
    profile = args.profile or pins_profile
    if profile != pins_profile:
        raise ClientError(
            f"--profile {profile!r} does not match network pins profile {pins_profile!r}"
        )
    if profile == "simulated":
        if getattr(args, "screen_model", None) or getattr(args, "screen_digest", None):
            raise ClientError("--screen-model and --screen-digest require --profile gcp-cs")
        rel = op.release(args.answer_day, args.min_people, args.min_nodes)
    elif profile == "gcp-cs":
        rel = _release_gcp(args, op)
    else:
        raise ClientError(f"unsupported release profile {profile!r}")
    rel.write(args.out)
    print(f"Release logged; not before {rel.release['not_before']}. Line ID: {rel.line_id}")
    print(f"Release file: {args.out}")
    return 0


def cmd_line(args) -> int:
    from anagram.network.api import ReleaseFile

    if len(args.witness or []) != 2:
        raise ClientError("give the two independent witnesses (--witness URL twice)")
    rel = ReleaseFile.read(args.release)
    _operator(args).authorise_line(rel)
    print(f"Line {rel.line_id} authorised and cosigned by both independent witnesses.")
    return 0


def cmd_failover(args) -> int:
    from anagram.network.api import ReleaseFile

    if len(args.witness or []) != 2:
        raise ClientError("give the two independent witnesses (--witness URL twice)")
    rel = ReleaseFile.read(args.release)
    _operator(args).fail_over(rel.line_id, args.writer)
    print(f"Failover logged: {args.writer} writes line {rel.line_id}.")
    return 0


def _rewrites(values: list[str] | None) -> dict[str, str]:
    out = {}
    for v in values or []:
        prefix, sep, url = v.partition("=")
        if not sep or not url:
            raise ClientError(f"--feed-rewrite needs PREFIX=URL, not {v!r}")
        out[prefix] = url
    return out


def _require_flags(args, pairs: tuple[tuple[str, object], ...], context: str) -> None:
    missing = [flag for flag, val in pairs if not val]
    if missing:
        raise ClientError(f"{context} requires: {', '.join(missing)}")


def _load_gcp_pins(args):
    from anagram.network.api import Pins

    if args.pins and args.network_dir:
        raise ClientError("specify either --pins or --network-dir on gcp-cs, not both")
    if args.pins:
        try:
            pins = Pins.read(args.pins)
        except (OSError, ValueError) as exc:
            raise ClientError(f"--pins: {exc}") from exc
    elif args.network_dir:
        pins = _network_dir(args).pins()
    else:
        raise ClientError("gcp-cs serve requires --pins FILE (baked in image) or --network-dir DIR")
    if pins.profile != "gcp-cs":
        raise ClientError(f"pins profile is {pins.profile!r}, expected 'gcp-cs'")
    if pins.roots.dev_root is not None:
        raise ClientError("gcp-cs pins must not include dev_root")
    return pins


def _resolve_gcp_wiring(args, pins):
    from anagram.network.api import load_gce_runtime_config, parse_strict_json, verify_release_file

    if args.config_from_gce_metadata:
        conflicts = [
            flag
            for flag, val in (
                ("--release", args.release),
                ("--snapshots", args.snapshots),
                ("--log-url", args.log_url),
                ("--roster-url", args.roster_url),
                ("--first-line", args.first_line),
                ("--standby-of", args.standby_of),
                ("--feed-rewrite", args.feed_rewrite),
            )
            if val
        ]
        if conflicts:
            raise ClientError(
                f"--config-from-gce-metadata cannot be combined with: {', '.join(conflicts)}"
            )
        return load_gce_runtime_config(pins.roots)

    if args.first_line and args.standby_of:
        raise ClientError("an instance starts the line or is a standby, not both")
    _require_flags(
        args,
        (
            ("--release", args.release),
            ("--snapshots", args.snapshots),
            ("--log-url", args.log_url),
            ("--roster-url", args.roster_url),
        ),
        "gcp-cs serve without --config-from-gce-metadata",
    )
    try:
        raw_release = parse_strict_json(Path(args.release).read_bytes(), "release.json")
    except (OSError, ValueError) as exc:
        raise ClientError(f"--release: {exc}") from exc
    release = verify_release_file(raw_release, pins.roots, profile="gcp-cs")
    return SimpleNamespace(
        snapshots=args.snapshots,
        log_url=args.log_url,
        roster_url=args.roster_url,
        release=release,
        first_line=bool(args.first_line),
        standby_of=args.standby_of,
        feed_rewrites=_rewrites(args.feed_rewrite),
    )


def _real_utc_clock() -> int:
    return int(time.time())


def _open_gcp_host(args, *, engines=None):
    from anagram.network.api import (
        EnclaveHost,
        EphemeralSeal,
        GcpConfidentialSpacePlatform,
        HttpFeed,
        HttpLog,
        open_snapshot_stores,
    )

    if getattr(args, "key", None):
        raise ClientError("gcp-cs serve does not accept --key")
    pins = _load_gcp_pins(args)
    wiring = _resolve_gcp_wiring(args, pins)
    disk, blobs, store_closer = open_snapshot_stores(wiring.snapshots)
    platform = GcpConfidentialSpacePlatform(socket_path=args.teeserver_socket)
    feed = HttpFeed(_gcp_client(wiring.roster_url), wiring.feed_rewrites, connect=_gcp_client)
    log_client = HttpLog(pins.origin, pins.roots, _gcp_client(wiring.log_url))
    state_dir = Path(args.state) if args.state else Path("/tmp/anagram-enclave")  # noqa: S108 - EphemeralSeal never writes to disk
    host = EnclaveHost.open(
        state_dir,
        wiring.release,
        pins.roots,
        log_client,
        feed,
        _real_utc_clock,
        platform=platform,
        seal=EphemeralSeal(),
        disk=disk,
        blobs=blobs,
        engines=engines,
        closers=[store_closer],
    )
    if wiring.standby_of:
        host.standby_of = _gcp_client(wiring.standby_of)
    return host, bool(wiring.first_line)


def _open_simulated_host(args, *, engines=None):
    from anagram.core.devclock import clock_from_env
    from anagram.network.api import EnclaveHost, HttpFeed, ReleaseFile

    if args.config_from_gce_metadata or args.pins:
        raise ClientError("--config-from-gce-metadata and --pins are only for --profile gcp-cs")
    if args.first_line and args.standby_of:
        raise ClientError("an instance starts the line or is a standby, not both")
    _require_flags(
        args,
        (
            ("--network-dir", args.network_dir),
            ("--release", args.release),
            ("--state", args.state),
            ("--snapshots", args.snapshots),
            ("--log-url", args.log_url),
            ("--roster-url", args.roster_url),
        ),
        "simulated serve",
    )
    net = _network_dir(args)
    clock = clock_from_env()
    feed = HttpFeed(_client(args.roster_url), _rewrites(args.feed_rewrite))
    host = EnclaveHost.open(
        Path(args.state),
        ReleaseFile.read(args.release),
        net.pins().roots,
        _log(net, args.log_url),
        feed,
        clock,
        net.key("dev-root"),
        Path(args.snapshots),
        engines=engines,
    )
    if args.standby_of:
        host.standby_of = _client(args.standby_of)
    return host, bool(args.first_line)


def _build_enclave_host(args, *, engines=None):
    if args.profile == "simulated":
        return _open_simulated_host(args, engines=engines)
    if args.profile == "gcp-cs":
        return _open_gcp_host(args, engines=engines)
    raise ClientError(f"unsupported enclave profile {args.profile!r}")


def cmd_enclave_serve(args) -> int:  # pragma: no cover - runs a server
    from anagram.network.api import enclave_app, serve_service, setup_service_logging

    setup_service_logging("enclave")
    host, first_line = _build_enclave_host(args)
    serve_service(enclave_app(host, first_line=first_line), args.host, args.port)
    return 0


def cmd_log_serve(args) -> int:  # pragma: no cover - runs a server
    from anagram.core.devclock import clock_from_env
    from anagram.network.api import (
        HttpCosigner,
        LogService,
        LogStore,
        TransparencyLog,
        log_app,
        serve_service,
        setup_service_logging,
        witness_name,
    )

    if len(args.witness or []) != 3:
        raise ClientError("give the three witnesses in order (--witness URL three times)")
    setup_service_logging("log")
    net = _network_dir(args)
    pins = net.pins()
    state = Path(args.state)
    state.mkdir(parents=True, exist_ok=True)
    clock = clock_from_env()
    cosigners = [
        HttpCosigner(witness_name(pins.network, n), _client(url))
        for n, url in enumerate(args.witness, start=1)
    ]
    log = TransparencyLog(
        pins.origin, net.key("log"), pins.roots, clock, cosigners, LogStore(state / "log.sqlite")
    )
    serve_service(log_app(LogService(log, clock)), args.host, args.port)
    return 0


def cmd_witness_serve(args) -> int:  # pragma: no cover - runs a server
    from anagram.core.devclock import clock_from_env
    from anagram.network.api import (
        EntryWitness,
        LogStore,
        serve_service,
        setup_service_logging,
        witness_app,
    )

    setup_service_logging(f"witness-{args.number}")
    net = _network_dir(args)
    pins = net.pins()
    pin = next((w for w in pins.witnesses if w.name.startswith(f"witness-{args.number}.")), None)
    if pin is None:
        raise ClientError(f"no witness {args.number} in the network pins")
    state = Path(args.state)
    state.mkdir(parents=True, exist_ok=True)
    cosign, entry = net.witness_keys(args.number)
    witness = EntryWitness(
        pin.name,
        cosign,
        entry,
        pin.reads_entries,
        pins.roots.log_key,
        pins.roots,
        clock_from_env(),
        state=state / "witness.sqlite",
        store=LogStore(state / "entries.sqlite") if pin.reads_entries else None,
    )
    serve_service(witness_app(witness, _log(net, args.log_url)), args.host, args.port)
    return 0


def _roster(args):
    from anagram.core.devclock import clock_from_env
    from anagram.network.api import RosterService, RosterStore

    net = _network_dir(args)
    state = Path(args.state)
    state.mkdir(parents=True, exist_ok=True)
    return RosterService(
        net.pins().network,
        net.key("roster"),
        RosterStore(state / "roster.sqlite"),
        _log(net, args.log_url),
        clock_from_env(),
    )


def cmd_roster_serve(args) -> int:  # pragma: no cover - runs a server
    from anagram.network.api import roster_app, serve_service, setup_service_logging

    setup_service_logging("roster")
    service = _roster(args)
    serve_service(roster_app(service), args.host, args.port)
    return 0


def cmd_roster_admit(args) -> int:
    text = sys.stdin.read() if args.record == "-" else Path(args.record).read_text()
    service = _roster(args)
    service.start()
    try:
        ev = service.admit(json.loads(text))
    except ValueError as exc:
        raise ClientError(str(exc)) from exc
    print(f"Admitted {ev['body']['node']['id']} at roster seq {ev['seq']}.")
    return 0


def cmd_roster_remove(args) -> int:
    service = _roster(args)
    service.start()
    try:
        ev = service.remove(args.node, args.reason)
    except ValueError as exc:
        raise ClientError(str(exc)) from exc
    print(f"Removed {args.node} ({args.reason}) at roster seq {ev['seq']}.")
    return 0


def _key_arg(p) -> None:
    p.add_argument("--key", help="the key file of this service (read no other key)")


def _serve_args(p, port: int) -> None:
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=port)


def _register_release_args(s) -> None:
    s.add_argument("--out", required=True)
    s.add_argument("--profile", choices=["simulated", "gcp-cs"], default=None)
    s.add_argument("--answer-day", type=int, default=2)
    s.add_argument("--min-people", type=int, default=2)
    s.add_argument("--min-nodes", type=int, default=1)
    s.add_argument("--image-digest", help="container image digest (sha256:...) for gcp-cs")
    s.add_argument("--image-config", help="docker image inspect / OCI config JSON file (gcp-cs)")
    s.add_argument("--project-number", action="append", help="GCP project number pin (repeatable)")
    s.add_argument("--zone", action="append", help="GCP zone pin (repeatable)")
    s.add_argument("--hwmodel", default=_DEFAULT_GCP_HWMODEL, help="gcp-cs hardware model (TDX)")
    s.add_argument("--gpu", action="store_true", help="require Confidential GPU attestation")
    s.add_argument("--swversion", type=int, default=_DEFAULT_GCP_SWVERSION)
    s.add_argument("--tcb-eval-number", type=int, default=_DEFAULT_GCP_TCB_EVAL_NUMBER)
    s.add_argument(
        "--tcb-status", action="append", help="allowed Intel TDX TCB status (repeatable)"
    )
    s.add_argument("--gpu-driver", help="minimum NVIDIA driver version (with --gpu)")
    s.add_argument("--gpu-vbios", help="minimum NVIDIA VBIOS version (with --gpu)")
    s.add_argument("--embed-model", default=_DEFAULT_GCP_EMBED_MODEL)
    s.add_argument("--embed-digest", help="sha256:... fingerprint of embedder directory")
    s.add_argument("--judge-model", default=_DEFAULT_GCP_JUDGE_MODEL)
    s.add_argument("--judge-digest", help="sha256:... fingerprint of GGUF judge file")
    s.add_argument(
        "--screen-model",
        default=None,
        help="optional ONNX cross-encoder reranker model name (gcp-cs)",
    )
    s.add_argument(
        "--screen-digest",
        default=None,
        help="sha256:... fingerprint of optional screen reranker directory (gcp-cs)",
    )
    s.add_argument("--commit", default="0" * 40, help="40-char git commit SHA")


def _register_serve_args(s) -> None:
    s.add_argument("--profile", required=True, choices=["simulated", "gcp-cs"])
    s.add_argument("--network-dir", help="network directory containing pins.json")
    s.add_argument("--pins", help="baked network pins JSON file (gcp-cs)")
    _key_arg(s)
    s.add_argument("--release", help="release.json file")
    s.add_argument("--state", help="local state directory (simulated)")
    s.add_argument("--snapshots", help="sealed snapshots dir or gs://bucket[/prefix]")
    s.add_argument("--log-url", help="URL of the enclave transparency log")
    s.add_argument("--roster-url", help="URL of the network roster")
    s.add_argument("--first-line", action="store_true", help="the first instance of the line")
    s.add_argument("--standby-of", help="URL of the writer: become a standby")
    s.add_argument("--feed-rewrite", action="append", help="PREFIX=URL: read node chains here")
    s.add_argument(
        "--config-from-gce-metadata",
        action="store_true",
        help="load per-VM untrusted wiring from non-tee-* GCE instance metadata (gcp-cs)",
    )
    s.add_argument(
        "--teeserver-socket",
        default=_DEFAULT_TEESERVER_SOCKET,
        help="Confidential Space launcher Unix socket path (gcp-cs)",
    )
    _serve_args(s, 8790)


def register(sub) -> None:
    """Add `anagram enclave`, `anagram log`, `anagram witness` and `anagram roster`."""
    _register_enclave(sub)
    _register_services(sub)


def _register_enclave(sub) -> None:
    p = sub.add_parser("enclave", help="matching enclave processes (gcp-cs and simulated)")
    esub = p.add_subparsers(dest="enclave_command", required=True)
    s = esub.add_parser("network", help="the keys and pins of an enclave network")
    nsub = s.add_subparsers(dest="network_command", required=True)
    d = nsub.add_parser("init", help="make the service keys and pins.json")
    d.add_argument("--dir", required=True)
    d.add_argument("--network", required=True, help="network ID, e.g. net.example.org")
    d.add_argument("--origin", required=True, help="log origin, e.g. log.example.org/enclave")
    d.add_argument("--profile", choices=["gcp-cs", "simulated"], default="gcp-cs")
    d.add_argument("--keys", help="directory of the key files (default: DIR/keys)")
    d.set_defaults(func=cmd_network_init)

    fp = esub.add_parser("fingerprint", help="print exact sha256 digests of baked model weights")
    fp.add_argument("--embed-path", required=True, help="ONNX embedder model directory")
    fp.add_argument("--judge-path", required=True, help="GGUF judge model file")
    fp.add_argument(
        "--screen-path",
        default=None,
        help="optional ONNX cross-encoder reranker model directory",
    )
    fp.add_argument("--json", action="store_true", help="output JSON")
    fp.set_defaults(func=cmd_fingerprint)

    for name, func, text in (
        ("release", cmd_release, "log a release (release key)"),
        ("line", cmd_line, "authorise the first line of the release"),
        ("failover", cmd_failover, "name a standby the writer of the line"),
    ):
        s = esub.add_parser(name, help=text)
        s.add_argument(
            "--network-dir", required=True, help="network directory containing pins.json"
        )
        _key_arg(s)
        s.add_argument("--log-url", required=True)
        s.add_argument("--witness", action="append", help="URL of an independent witness")
        s.set_defaults(func=func)
        if name == "release":
            _register_release_args(s)
        else:
            s.add_argument("--release", required=True)
        if name == "failover":
            s.add_argument("--writer", required=True, help="instance ID of the standby")

    s = esub.add_parser("serve", help="run one enclave instance")
    _register_serve_args(s)
    s.set_defaults(func=cmd_enclave_serve)


def _register_services(sub) -> None:
    p = sub.add_parser("log", help="the enclave transparency log")
    lsub = p.add_subparsers(dest="log_command", required=True)
    s = lsub.add_parser("serve")
    s.add_argument("--network-dir", required=True, help="network directory containing pins.json")
    _key_arg(s)
    s.add_argument("--state", required=True)
    s.add_argument("--witness", action="append", help="witness URL, in order 1 to 3")
    _serve_args(s, 8780)
    s.set_defaults(func=cmd_log_serve)

    p = sub.add_parser("witness", help="one witness of the enclave log")
    wsub = p.add_subparsers(dest="witness_command", required=True)
    s = wsub.add_parser("serve")
    s.add_argument("--network-dir", required=True, help="network directory containing pins.json")
    _key_arg(s)
    s.add_argument("--number", type=int, required=True, choices=[1, 2, 3])
    s.add_argument("--state", required=True)
    s.add_argument("--log-url", required=True)
    _serve_args(s, 8781)
    s.set_defaults(func=cmd_witness_serve)

    p = sub.add_parser("roster", help="the network roster")
    rsub = p.add_subparsers(dest="roster_command", required=True)
    for name in ("serve", "admit", "remove"):
        s = rsub.add_parser(name)
        s.add_argument(
            "--network-dir", required=True, help="network directory containing pins.json"
        )
        _key_arg(s)
        s.add_argument("--state", required=True)
        s.add_argument("--log-url", required=True)
        if name == "serve":
            _serve_args(s, 8782)
            s.set_defaults(func=cmd_roster_serve)
        elif name == "admit":
            s.add_argument("record", help="node record JSON file, or - for stdin")
            s.set_defaults(func=cmd_roster_admit)
        else:
            s.add_argument("node", help="the node ID")
            s.add_argument("--reason", default="abuse", help="abuse, compromised, left or other")
            s.set_defaults(func=cmd_roster_remove)
