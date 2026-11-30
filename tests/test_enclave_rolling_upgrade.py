"""Plan T4 tests: two-release rolling enclave upgrades over real HTTP, retry
resilience on `/v1/handoff/upgrade/ready`, negative security checks, safe
production `gcp-cs` defaults, `--successor-of` / `--line-id` / `--max-instances`,
`gce_config.py` `anagram-upgrade-from` + 3-way mutual exclusion, and
`anagram enclave upgrade-check`."""

from __future__ import annotations

import argparse
import dataclasses
import json
import threading
from pathlib import Path
from typing import Any

import gcpkit
import httpx
import pytest
from conftest import NODE_URL, make_net
from fastapi.testclient import TestClient

from anagram.core.canonical import JsonObject, canonical_json
from anagram.core.crypto import hpke
from anagram.core.crypto.signing import SigningKey
from anagram.network.formats import pack_v2
from anagram.network.formats.roster import credential_request
from anagram.network.formats.strict import DAY
from anagram.network.matching.app.archive_sync import ArchiveSyncManager
from anagram.network.matching.app.enclave_client import EnclaveClient, pack_v2_doc
from anagram.network.matching.enclave.real_engines import (
    DEFAULT_EMBED_MODEL,
    real_engines,
)
from anagram.network.matching.enclave.state import Role
from anagram.network.matching.hosting.clients import HttpFeed, HttpLog
from anagram.network.matching.hosting.enclave import (
    MAX_UPGRADE_READY_BYTES,
    MAX_UPGRADE_REQUEST_BYTES,
    EnclaveHost,
    enclave_app,
)
from anagram.network.matching.hosting.gce_config import (
    ATTR_FIRST_LINE,
    ATTR_LOG_URL,
    ATTR_RELEASE_JSON,
    ATTR_ROSTER_URL,
    ATTR_SNAPSHOTS,
    ATTR_STANDBY_OF,
    ATTR_UPGRADE_FROM,
    GceRuntimeConfig,
    load_gce_runtime_config,
    verify_release_file,
)
from anagram.network.matching.hosting.log import HttpCosigner, LogService, log_app
from anagram.network.matching.hosting.roster import RosterService, RosterStore, roster_app
from anagram.network.matching.hosting.tools.network import NetworkDir, init_network, witness_name
from anagram.network.matching.hosting.tools.operator import (
    DEFAULT_GCP_CONTAINER_ARGS,
    DEFAULT_GCP_JUDGE_MODEL,
    Operator,
    ReleaseFile,
)
from anagram.network.matching.hosting.witness import witness_app
from anagram.network.matching.trust.devtrust import (
    ReleasePlan,
    SimulatedLog,
    WitnessKeys,
    line_entry,
    release_entry,
)
from anagram.network.matching.trust.entries import entry_digest, sign_entry
from anagram.network.matching.trust.lines import latest_epoch, line_forked, line_writer
from anagram.network.matching.trust.profiles.gcp import PROFILE as GCP_PROFILE
from anagram.network.matching.trust.release import NOTICE
from anagram.network.matching.trust.roots import Roots
from anagram.network.matching.trust.translog import EntryWitness, LogStore, TransparencyLog
from anagram.shell.cli import enclave as enclave_cli
from anagram.shell.cli.main import main

HOUR = 3_600
NETWORK = "net.upgrade.test"
ORIGIN = "log.upgrade.test/enclave"
LOG_URL = "http://log.test"
ROSTER_URL = "http://roster.test"
V1_URL = "http://enclave-v1.test"
V2_URL = "http://enclave-v2.test"
V2_SCHEMAS = ("anagram.known.v1", "anagram.pack.v1", "anagram.pack.v2")
IMAGE_DIGEST_V1 = "sha256:" + "11" * 32
IMAGE_DIGEST_V2 = "sha256:" + "22" * 32
EMBED_DIGEST = "sha256:" + "cd" * 32
JUDGE_DIGEST = "sha256:" + "ef" * 32
COMMIT_V1 = "a" * 40
COMMIT_V2 = "b" * 40

CRYO = "Single-particle cryo-EM map refinement of membrane proteins"
MD = "Molecular dynamics simulations of membrane transporters"
FIELD = "Field surveys of alpine plant pollinators"
PHYLO = "Bayesian phylogenetics of beetle radiations"
ARCHIVE_CARD_TEXT = "Graphene oxide cryo-EM grid protocol fixing preferred orientation artifacts"


class _LazyClient:
    """Forwards calls to the currently active TestClient for `url`."""

    def __init__(self, clients: dict[str, Any], url: str) -> None:
        self.clients = clients
        self.url = url

    def close(self) -> None:
        pass

    def __getattr__(self, name: str) -> Any:
        return getattr(self.clients[self.url], name)


class _FaultOnceClient:
    """Wraps a TestClient to inject transient failures on a target path."""

    def __init__(
        self,
        inner: Any,
        *,
        fail_path: str,
        failures: int = 1,
        mode: str = "http_503",
    ) -> None:
        self.inner = inner
        self.fail_path = fail_path
        self.remaining = failures
        self.mode = mode
        self.attempts = 0
        self.closed = False

    def stream(self, method: str, url: str, *args: Any, **kwargs: Any) -> Any:
        if url == self.fail_path:
            self.attempts += 1
            if self.remaining > 0:
                self.remaining -= 1
                if self.mode == "connect_error":
                    raise httpx.ConnectError("transient network drop")
                return _StaticStreamResponse(503, b'{"detail":"temporary outage"}')
        return self.inner.stream(method, url, *args, **kwargs)

    def close(self) -> None:
        self.closed = True


class _StaticStreamResponse:
    def __init__(self, status_code: int, content: bytes) -> None:
        self.status_code = status_code
        self.content = content
        self.headers = httpx.Headers({"content-length": str(len(content))})
        self.is_stream_consumed = True

    def __enter__(self) -> _StaticStreamResponse:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None


def _draft(offer: str, want: str) -> dict[str, list[JsonObject]]:
    return {
        "offers": [{"class": "method", "match_types": ["T1"], "scope": "both", "text": offer}],
        "wants": [{"class": "skill", "match_types": ["T1"], "scope": "both", "text": want}],
    }


def _pack_v2_line(lid: str, text: str) -> JsonObject:
    return {
        "class": "method",
        "concepts": [101],
        "id": lid,
        "scope": "both",
        "text": text,
        "types": ["research_fit"],
    }


def _card(name: str) -> JsonObject:
    return {
        "email": f"{name.lower()}@lab.example.org",
        "institution": "Test Lab",
        "lab": None,
        "name": name,
        "orcid": None,
    }


def _refused(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("connection refused", request=request)


class RollingUpgradeWorld:
    """Real FastAPI services (`log`, `witness` x3, `roster`, `node`, `enclave`)
    supporting multi-release rolling upgrades (`V1 -> V2`) over HTTP."""

    def __init__(self, root: Path, *, max_instances: int = 4) -> None:
        self.root = root
        self.network = init_network(root / "network", NETWORK, ORIGIN, profile="simulated")
        self.pins = self.network.pins()
        self.clients: dict[str, Any] = {
            V1_URL: httpx.Client(transport=httpx.MockTransport(_refused), base_url=V1_URL),
            V2_URL: httpx.Client(transport=httpx.MockTransport(_refused), base_url=V2_URL),
        }
        self.hosts: dict[str, EnclaveHost] = {}
        self.enclave_urls = [V1_URL, V2_URL]
        self.net = make_net(root, enclave_parts=self._node_parts)
        self.clock = self.net.clock
        self._init_services()
        self.roster.start()
        self.roster.admit(self.node_record)
        self.release_v1 = self.operator().release(
            answer_day=2,
            min_people=2,
            min_nodes=1,
            accepted_schemas=V2_SCHEMAS,
            max_instances=max_instances,
            commit=COMMIT_V1,
            reference={"gpu": False, "image_digest": IMAGE_DIGEST_V1},
        )
        self.release_v1_path = root / "release-v1.json"
        self.release_v1.write(self.release_v1_path)
        self.clock.t = self.now() + NOTICE + 2 * HOUR
        self.tick()
        self.operator().authorise_line(self.release_v1)
        self.v1 = self.open_enclave("v1", V1_URL, self.release_v1, first_line=True)
        self.tick()

    def now(self) -> int:
        return int(self.clock())

    def connect(self, url: str, token: str | None = None) -> Any:
        if url.rstrip("/") == NODE_URL:
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            return TestClient(self.net.tc.app, base_url=NODE_URL, headers=headers)
        return _LazyClient(self.clients, url.rstrip("/"))

    def _node_parts(self, nh: Any, clock: Any) -> Any:
        nh.set_enclave(
            {
                "enabled": True,
                "log_url": LOG_URL,
                "pins": self.pins.to_json(),
                "record": {"admin": "admin@node.test", "affiliation": "Test Lab"},
                "urls": list(self.enclave_urls),
            }
        )
        self.parts = nh.enclave(clock, connect=self.connect)
        self.node_record = nh.node_record()
        return self.parts

    def _dir(self, name: str) -> Path:
        d = self.root / "services" / name
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _init_services(self) -> None:
        cosigners = []
        for n in (1, 2, 3):
            pin = next(w for w in self.pins.witnesses if w.name == witness_name(NETWORK, n))
            cosign, entry = self.network.witness_keys(n)
            d = self._dir(f"witness-{n}")
            witness = EntryWitness(
                pin.name,
                cosign,
                entry,
                pin.reads_entries,
                self.pins.roots.log_key,
                self.pins.roots,
                self.now,
                state=d / "witness.sqlite",
                store=LogStore(d / "entries.sqlite") if pin.reads_entries else None,
            )
            url = f"http://witness-{n}.test"
            self.clients[url] = TestClient(witness_app(witness, self.http_log()), base_url=url)
            cosigners.append(HttpCosigner(pin.name, self.clients[url]))
        tlog = TransparencyLog(
            ORIGIN,
            self.network.key("log"),
            self.pins.roots,
            self.now,
            cosigners,
            LogStore(self._dir("log") / "log.sqlite"),
        )
        self.log_service = LogService(tlog, self.now)
        self.clients[LOG_URL] = TestClient(log_app(self.log_service), base_url=LOG_URL)
        self.roster = RosterService(
            NETWORK,
            self.network.key("roster"),
            RosterStore(self._dir("roster") / "roster.sqlite"),
            self.http_log(),
            self.now,
        )
        self.clients[ROSTER_URL] = TestClient(roster_app(self.roster), base_url=ROSTER_URL)

    def http_log(self) -> HttpLog:
        return HttpLog(ORIGIN, self.pins.roots, _LazyClient(self.clients, LOG_URL))

    def operator(self) -> Operator:
        independent = [self.clients["http://witness-2.test"], self.clients["http://witness-3.test"]]
        return Operator(self.network, self.http_log(), independent, self.now)

    def open_enclave(
        self,
        name: str,
        url: str,
        release: ReleaseFile,
        *,
        first_line: bool = False,
        standby_of: Any = None,
        upgrade_from: Any = None,
    ) -> EnclaveHost:
        feed = HttpFeed(_LazyClient(self.clients, ROSTER_URL), every=0, connect=self.connect)
        host = EnclaveHost.open(
            self._dir(f"enclave-{name}"),
            release,
            self.pins.roots,
            self.http_log(),
            feed,
            self.now,
            self.network.key("dev-root"),
            self._dir("snapshots"),
            standby_of=standby_of,
            upgrade_from=upgrade_from,
        )
        self.clients[url] = TestClient(enclave_app(host, first_line=first_line), base_url=url)
        host.start(first_line)
        self.hosts[name] = host
        return host

    def tick(self) -> None:
        self.roster.tick()
        self.log_service.tick()
        for host in list(self.hosts.values()):
            host.tick()
            host.wait_for_sweep()
        self.log_service.tick()
        if self.hosts:
            self.parts.relay.tick()

    def at(self, t: int) -> None:
        self.clock.t = t
        self.tick()
        self.clock.t = t + 660
        self.tick()

    def join_member(self, name: str, lines: dict[str, list[JsonObject]]) -> Any:
        root = self.root / "people" / name.lower()
        client = self.net.join(root, f"fake-{name.lower()}", name).client
        client.enclave.connect = self.connect
        client.enclave.set_settings(LOG_URL, self.pins.to_json())
        client.enclave.set_draft(lines)
        client.enclave.approve(client.enclave.consent()["statement_hash"])
        client.enclave.turn_on()
        return client

    def close(self) -> None:
        for host in self.hosts.values():
            host.close()


def _make_gcp_log_and_operator(
    tmp_path: Path,
    clock_box: list[int],
) -> tuple[NetworkDir, SimulatedLog, Operator, Roots]:
    net = init_network(
        tmp_path / "net",
        "net.example.org",
        "log.example.org/enclave",
        profile=GCP_PROFILE,
    )
    pins = net.pins()
    roots = pins.roots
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


def _write_image_config(path: Path, *, extra_env: list[str] | None = None) -> Path:
    env = ["HF_HUB_OFFLINE=1", "ANAGRAM_ENCLAVE_ENGINE=real", *(extra_env or [])]
    path.write_text(
        json.dumps(
            [
                {
                    "Config": {
                        "Entrypoint": list(DEFAULT_GCP_CONTAINER_ARGS),
                        "Cmd": [],
                        "Env": env,
                    }
                }
            ]
        ),
        encoding="utf-8",
    )
    return path


def _stub_real_engines(tmp_path: Path) -> Any:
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


# --- 1. End-to-End Two-Release Rolling Upgrade over real HTTP ----------------


def test_rolling_upgrade_v1_to_v2_preserves_state_and_tier2_archives(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Full V1 -> V2 rolling upgrade over real EnclaveHost FastAPI HTTP:
    subjects, open proposals, decline history, and Tier-2 pack.v2 archives all
    survive intact with zero `total_loss`."""
    w = RollingUpgradeWorld(tmp_path, max_instances=4)
    try:
        # 1. Log release V2 via CLI `--successor-of <v1_file>`!
        monkeypatch.setattr(enclave_cli, "_client", lambda url: _LazyClient(w.clients, url))
        monkeypatch.setattr("anagram.core.devclock.clock_from_env", lambda: w.now)
        v2_path = tmp_path / "release-v2.json"
        rc = main(
            [
                "enclave",
                "release",
                "--profile",
                "simulated",
                "--network-dir",
                str(w.network.dir),
                "--log-url",
                LOG_URL,
                "--out",
                str(v2_path),
                "--successor-of",
                str(w.release_v1_path),
                "--max-instances",
                "4",
                "--commit",
                COMMIT_V2,
            ]
        )
        assert rc == 0
        cli_v2 = ReleaseFile.read(v2_path)
        assert cli_v2.line_id == w.release_v1.line_id
        assert cli_v2.release["successor_of"] == entry_digest(w.release_v1.release).hex()
        assert cli_v2.release["max_instances"] == 4

        # Also log a V2 release accepting pack.v2 with a distinct image_digest for the live cutover.
        release_v2 = w.operator().release(
            answer_day=2,
            min_people=2,
            min_nodes=1,
            accepted_schemas=V2_SCHEMAS,
            successor_of=entry_digest(w.release_v1.release).hex(),
            line_id=w.release_v1.line_id,
            max_instances=4,
            commit=COMMIT_V2,
            reference={"gpu": False, "image_digest": IMAGE_DIGEST_V2},
            prior_release=w.release_v1.release,
        )
        release_v2_path = tmp_path / "release-v2-live.json"
        release_v2.write(release_v2_path)

        # Before 14-day NOTICE elapses: upgrade-check must fail with release_not_yet!
        w.log_service.tick()
        rc_early = main(
            [
                "enclave",
                "upgrade-check",
                "--network-dir",
                str(w.network.dir),
                "--log-url",
                LOG_URL,
                "--release",
                str(release_v2_path),
            ]
        )
        assert rc_early == 1

        # Advance signed clock past 14-day NOTICE.
        w.at(w.now() + NOTICE + 2 * HOUR)
        assert w.v1.instance.role == Role.WRITER

        # 2. Populate rich live state on V1 right before cutover:
        #    - Alice & Bob form an open proposal (stays open across upgrade).
        #    - Carol & Dan form a proposal where Carol declines -> decline record.
        #    - Eve uploads a Tier-2 pack.v2 with an archive card.
        d0 = w.now() // DAY + 1
        w.at(d0 * DAY + 9 * HOUR)
        alice = w.join_member("Alice", _draft(CRYO, MD))
        bob = w.join_member("Bob", _draft(MD, CRYO))
        carol = w.join_member("Carol", _draft(FIELD, PHYLO))
        dan = w.join_member("Dan", _draft(PHYLO, FIELD))
        eve_joined = w.net.join(tmp_path / "people" / "eve", "fake-eve", "Eve")
        eve_key = SigningKey.generate()
        eve_node = w.connect(NODE_URL, eve_joined.client.device.http.token)
        eve_client = EnclaveClient(
            subject=eve_key,
            reply=hpke.generate(),
            node=eve_node,
            roots=w.pins.roots,
            log=w.http_log(),
            clock=w.now,
        )
        node_info = eve_node.get("/net/node").json()
        cred_req = credential_request(
            eve_key,
            eve_joined.client.device.device_key().public_bytes().hex(),
            node_info["id"],
            "11" * 16,
            w.now(),
        )
        cred_got = eve_node.post("/net/credential", content=canonical_json(cred_req)).json()
        w.log_service.tick()
        cred_proof = eve_node.get(f"/net/credential/{cred_got['hash']}/proof").json()
        eve_cred = {**cred_got["credential"], "log": cred_proof["log"]}

        target = eve_client.refresh()
        card_id = pack_v2.make_card_id("upgrade-archive-card-01")
        eve_card: JsonObject = {
            "class": "method",
            "concepts": [101],
            "id": card_id,
            "kind": "solved_problem",
            "scope": "both",
            "text": ARCHIVE_CARD_TEXT,
            "types": ["research_fit"],
            "year": 2025,
        }
        eve_delta, _ = ArchiveSyncManager().plan_delta({card_id: eve_card}, kind="person")
        assert eve_delta is not None
        eve_doc = pack_v2_doc(
            eve_key,
            eve_client.reply_key,
            eve_cred,
            target,
            {
                "offers": [_pack_v2_line("o01", "Cryo-EM specimen prep")],
                "wants": [_pack_v2_line("w01", "Grid vitrification")],
            },
            {
                "disclosure": "d0",
                "protocols": ["research_fit"],
                "rules": {"research_fit": "any"},
                "weekly_cap": 3,
            },
            1,
            w.now(),
            w.now(),
            archive_delta=eve_delta,
        )
        eve_digest = eve_client.upload_pack_v2(eve_doc)

        for c in (alice, bob, carol, dan):
            c.enclave.run()
        w.at((d0 + 1) * DAY - HOUR)
        w.at((d0 + 1) * DAY + 8 * HOUR)
        eve_receipt = eve_client.receipt(eve_digest)
        assert eve_receipt is not None and eve_receipt["status"] == "accepted"

        for c in (alice, bob, carol, dan):
            c.enclave.run()

        # Alice answers yes; Bob waits until after upgrade (proposal stays open).
        alice_prop = next(x for x in alice.enclave.status()["cards"] if x["kind"] == "proposal")
        alice.enclave.answer(alice_prop["id"], "yes", _card("Alice"))

        # Carol declines Dan -> recorded in ledger.declines.
        carol_prop = next(x for x in carol.enclave.status()["cards"] if x["kind"] == "proposal")
        carol.enclave.answer(carol_prop["id"], "no")

        for day in (d0 + 2, d0 + 3):
            w.at(day * DAY - HOUR)
            w.at(day * DAY + 8 * HOUR)
            for c in (alice, bob, carol, dan):
                c.enclave.run()

        # Commit final epoch on V1 before upgrade.
        w.at(w.now() + HOUR)
        v1_ledger = w.v1.instance.ledger
        eve_subject = eve_key.public_bytes().hex()
        assert len(v1_ledger.subjects) == 5
        assert eve_subject in v1_ledger.subjects
        assert v1_ledger.subjects[eve_subject].archive_id is not None
        assert v1_ledger.subjects[eve_subject].archive_seq == 1
        assert len(v1_ledger.pairs) >= 1
        assert len(v1_ledger.declines) >= 1
        v1_subjects = set(v1_ledger.subjects.keys())
        v1_open_pairs = {pid: dataclasses.asdict(p) for pid, p in v1_ledger.pairs.items()}
        v1_declines = {k: dict(v) for k, v in v1_ledger.declines.items()}
        v1_eve_archive_id = v1_ledger.subjects[eve_subject].archive_id

        # upgrade-check MUST pass now!
        rc_ready = main(
            [
                "enclave",
                "upgrade-check",
                "--network-dir",
                str(w.network.dir),
                "--log-url",
                LOG_URL,
                "--release",
                str(release_v2_path),
            ]
        )
        assert rc_ready == 0

        # 3. Boot Successor V2 pointed at V1 over real HTTP (`upgrade_from`)!
        v2 = w.open_enclave(
            "v2",
            V2_URL,
            release_v2,
            upgrade_from=_LazyClient(w.clients, V1_URL),
        )
        for _ in range(4):
            w.tick()
            if v2.instance.role == Role.WRITER and w.v1.instance.role == Role.RETIRED:
                break

        assert w.v1.instance.role == Role.RETIRED
        assert w.v1.instance.state_key is None
        assert v2.instance.role == Role.WRITER
        assert v2._pending_upgrade_ready is None
        assert w.v1.health()["role"] == Role.RETIRED
        assert v2.health()["role"] == Role.WRITER

        # 4. Assert zero state loss and zero total_loss!
        view = w.http_log().view()
        assert not line_forked(view, w.release_v1.line_id, w.pins.roots)
        assert line_writer(view, w.release_v1.line_id, w.pins.roots) == v2.instance.instance_id
        total_loss_lines = [
            e for _, e in view.of_kind("enclave_line") if e.get("reason") == "total_loss"
        ]
        assert total_loss_lines == []

        v2_ledger = v2.instance.ledger
        assert set(v2_ledger.subjects.keys()) == v1_subjects
        assert {pid: dataclasses.asdict(p) for pid, p in v2_ledger.pairs.items()} == v1_open_pairs
        assert {k: dict(v) for k, v in v2_ledger.declines.items()} == v1_declines

        # Tier-2 archive survived intact AND in-RAM VectorIndex was rebuilt on V2!
        v2_eve = v2_ledger.subjects[eve_subject]
        assert v2_eve.archive_id == v1_eve_archive_id
        assert v2_eve.archive_seq == 1
        cards, vecs = v2.instance.archive.load_with_vectors(v2_eve)
        assert len(cards) == 1
        assert card_id in cards
        assert cards[card_id]["text"] == ARCHIVE_CARD_TEXT
        assert vecs.shape[0] == 1
        assert eve_subject in v2.instance.vector_index.indexed_subjects()

        # Retired V1 refuses relay requests (503).
        r_v1 = w.clients[V1_URL].get("/v1/attestation")
        assert r_v1.status_code == 503
    finally:
        w.close()


# --- 2. Retry resilience on transient `/v1/handoff/upgrade/ready` failure ----


@pytest.mark.parametrize("fault_mode", ["http_503", "connect_error"])
def test_rolling_upgrade_retries_transient_ready_failure_without_stranding(
    tmp_path: Path, fault_mode: str
) -> None:
    """Inject a transient failure on the first POST /v1/handoff/upgrade/ready:
    V1 stays DRAINING and V2 stays HOLDER with `_pending_upgrade_ready` set;
    on the next `tick()` V2 retries `/v1/handoff/upgrade/ready` and completes
    promotion cleanly to WRITER."""
    w = RollingUpgradeWorld(tmp_path, max_instances=4)
    try:
        release_v2 = w.operator().release(
            answer_day=2,
            min_people=2,
            min_nodes=1,
            accepted_schemas=V2_SCHEMAS,
            successor_of=entry_digest(w.release_v1.release).hex(),
            line_id=w.release_v1.line_id,
            max_instances=4,
            commit=COMMIT_V2,
            reference={"gpu": False, "image_digest": IMAGE_DIGEST_V2},
            prior_release=w.release_v1.release,
        )
        w.at(w.now() + NOTICE + 2 * HOUR)

        faulty_v1_client = _FaultOnceClient(
            w.clients[V1_URL],
            fail_path="/v1/handoff/upgrade/ready",
            failures=1,
            mode=fault_mode,
        )
        v2 = w.open_enclave(
            "v2",
            V2_URL,
            release_v2,
            upgrade_from=faulty_v1_client,
        )
        # Publish V2's instance_key into the cosigned log first.
        w.log_service.tick()

        # Tick V2 once: /v1/handoff/upgrade succeeds (V1 -> DRAINING, V2 -> HOLDER),
        # but the first /v1/handoff/upgrade/ready fails transiently!
        v2.tick()
        assert faulty_v1_client.attempts == 1
        assert w.v1.instance.role == Role.DRAINING
        assert v2.instance.role == Role.HOLDER
        assert v2._pending_upgrade_ready is not None

        # Next tick: V2 retries /v1/handoff/upgrade/ready -> succeeds (HTTP 200)!
        # V1 writes next_writer=V2 epoch and retires; pending note clears!
        v2.tick()
        assert faulty_v1_client.attempts == 2
        assert w.v1.instance.role == Role.RETIRED
        assert v2._pending_upgrade_ready is None

        # Log cosigns V1's final epoch; V2 promotes to WRITER on next tick!
        w.log_service.tick()
        v2.tick()
        assert v2.instance.role == Role.WRITER
        assert (
            line_writer(w.http_log().view(), w.release_v1.line_id, w.pins.roots)
            == v2.instance.instance_id
        )
    finally:
        w.close()


def test_give_upgrade_cancels_in_flight_background_sweep(tmp_path: Path) -> None:
    """Entering DRAINING via `give_upgrade()` immediately signals `_sweep_cancel`."""
    w = RollingUpgradeWorld(tmp_path, max_instances=4)
    try:
        release_v2 = w.operator().release(
            answer_day=2,
            min_people=2,
            min_nodes=1,
            accepted_schemas=V2_SCHEMAS,
            successor_of=entry_digest(w.release_v1.release).hex(),
            line_id=w.release_v1.line_id,
            max_instances=4,
            commit=COMMIT_V2,
            reference={"gpu": False, "image_digest": IMAGE_DIGEST_V2},
            prior_release=w.release_v1.release,
        )
        w.at(w.now() + NOTICE + 2 * HOUR)
        v2 = w.open_enclave("v2", V2_URL, release_v2)
        w.log_service.tick()

        # Simulate an active background sweep on V1.
        w.v1._sweep_in_flight = True
        w.v1._sweep_cancel = threading.Event()
        w.v1._sweep_ledger_ref = w.v1.instance.ledger
        w.v1._sweep_state_gen = w.v1.instance.state_gen
        assert not w.v1._sweep_cancel.is_set()

        r = w.clients[V1_URL].post(
            "/v1/handoff/upgrade",
            json={"document": v2.instance.document, "release": release_v2.release},
        )
        assert r.status_code == 200
        assert w.v1.instance.role == Role.DRAINING
        assert w.v1._sweep_cancel.is_set()
    finally:
        w.v1._sweep_in_flight = False
        w.close()


# --- 3. Negative security tests on `/v1/handoff/upgrade` & `/upgrade/ready` --


def test_upgrade_endpoints_negative_security_checks(tmp_path: Path) -> None:
    """`/v1/handoff/upgrade` and `/v1/handoff/upgrade/ready` fail closed on:
    (a) missing/wrong `successor_of`,
    (b) release still inside 14-day `NOTICE`,
    (c) unverified / rebuilder-short release,
    (d) cross-line attestation doc,
    (e) oversized body (>256 KiB / >64 KiB) & malformed/duplicate-key JSON,
    (f) forged `ready` note on `/v1/handoff/upgrade/ready`."""
    w = RollingUpgradeWorld(tmp_path, max_instances=4)
    try:
        v1_client: TestClient = w.clients[V1_URL]

        # (b) Release still inside 14-day NOTICE (logged now, not_before = now + 14d + 1h).
        rel_early = w.operator().release(
            answer_day=2,
            min_people=2,
            min_nodes=1,
            accepted_schemas=V2_SCHEMAS,
            successor_of=entry_digest(w.release_v1.release).hex(),
            line_id=w.release_v1.line_id,
            max_instances=4,
            commit="1" * 40,
            reference={"gpu": False, "image_digest": "sha256:" + "33" * 32},
        )
        v2_early = w.open_enclave("v2-early", "http://v2-early.test", rel_early)
        w.log_service.tick()
        r_early = v1_client.post(
            "/v1/handoff/upgrade",
            json={"document": v2_early.instance.document, "release": rel_early.release},
        )
        assert r_early.status_code == 409
        assert r_early.json()["detail"]["code"] == "release_not_yet"
        assert w.v1.instance.role == Role.WRITER

        # (a1) Missing `successor_of` (None) — even after NOTICE passes!
        rel_no_succ = w.operator().release(
            answer_day=2,
            min_people=2,
            min_nodes=1,
            accepted_schemas=V2_SCHEMAS,
            successor_of=None,
            line_id=w.release_v1.line_id,
            max_instances=4,
            commit="2" * 40,
            reference={"gpu": False, "image_digest": "sha256:" + "44" * 32},
        )
        # (a2) Wrong `successor_of` (points to another logged release, not V1).
        rel_wrong_succ = w.operator().release(
            answer_day=2,
            min_people=2,
            min_nodes=1,
            accepted_schemas=V2_SCHEMAS,
            successor_of=entry_digest(rel_no_succ.release).hex(),
            line_id=w.release_v1.line_id,
            max_instances=4,
            commit="3" * 40,
            reference={"gpu": False, "image_digest": "sha256:" + "55" * 32},
        )
        # Operator refuses an unlogged raw 64-hex successor_of before appending!
        with pytest.raises(ValueError, match="not in the transparency log"):
            w.operator().release(
                answer_day=2,
                min_people=2,
                min_nodes=1,
                accepted_schemas=V2_SCHEMAS,
                successor_of="ff" * 32,
                line_id=w.release_v1.line_id,
                max_instances=4,
            )
        # (c) Rebuilder-short release (logged directly without rebuild entries!).
        from anagram.network.matching.hosting.tools.operator import (
            TCB_FLOOR,
            model_weights,
            simulated_descriptors,
        )
        from anagram.network.matching.trust import descriptor as dsc

        descs_short = simulated_descriptors(
            w.pins.network, w.pins.roster_key, 2, 2, 1, accepted_schemas=V2_SCHEMAS
        )
        plan_short = ReleasePlan(
            sorted(dsc.descriptor_hash(d).hex() for d in descs_short),
            {"gpu": False, "image_digest": "sha256:" + "66" * 32},
            TCB_FLOOR,
            w.now() + NOTICE + HOUR,
            successor_of=entry_digest(w.release_v1.release).hex(),
            max_instances=4,
            weights=model_weights(descs_short),
            commit="4" * 40,
        )
        rel_short_entry = release_entry(w.network.key("release"), plan_short)
        w.http_log().append(rel_short_entry)
        rel_short = ReleaseFile(rel_short_entry, descs_short, w.release_v1.line_id)

        # (d) Cross-line successor doc (valid successor_of release, wrong line_id!).
        rel_valid = w.operator().release(
            answer_day=2,
            min_people=2,
            min_nodes=1,
            accepted_schemas=V2_SCHEMAS,
            successor_of=entry_digest(w.release_v1.release).hex(),
            line_id=w.release_v1.line_id,
            max_instances=4,
            commit="5" * 40,
            reference={"gpu": False, "image_digest": "sha256:" + "77" * 32},
        )
        rel_cross_line = ReleaseFile(rel_valid.release, rel_valid.descriptors, "aa" * 16)

        # Advance past NOTICE so only the specific security violation triggers each refusal.
        w.at(w.now() + NOTICE + 2 * HOUR)

        v2_no_succ = w.open_enclave("v2-nosucc", "http://v2-nosucc.test", rel_no_succ)
        v2_wrong_succ = w.open_enclave("v2-wrongsucc", "http://v2-wrongsucc.test", rel_wrong_succ)
        v2_short = w.open_enclave("v2-short", "http://v2-short.test", rel_short)
        v2_cross = w.open_enclave("v2-cross", "http://v2-cross.test", rel_cross_line)
        v2_good = w.open_enclave("v2-good", "http://v2-good.test", rel_valid)
        v2_other = w.open_enclave("v2-other", "http://v2-other.test", rel_valid)
        w.log_service.tick()

        # (a1) Missing successor_of -> 409 handoff_not_successor
        r = v1_client.post(
            "/v1/handoff/upgrade",
            json={"document": v2_no_succ.instance.document, "release": rel_no_succ.release},
        )
        assert r.status_code == 409
        assert r.json()["detail"]["code"] == "handoff_not_successor"

        # (a2) Wrong successor_of -> 409 handoff_not_successor
        r = v1_client.post(
            "/v1/handoff/upgrade",
            json={"document": v2_wrong_succ.instance.document, "release": rel_wrong_succ.release},
        )
        assert r.status_code == 409
        assert r.json()["detail"]["code"] == "handoff_not_successor"

        # (c) Rebuilder-short release -> 409 release_rebuilds_missing
        r = v1_client.post(
            "/v1/handoff/upgrade",
            json={"document": v2_short.instance.document, "release": rel_short.release},
        )
        assert r.status_code == 409
        assert r.json()["detail"]["code"] == "release_rebuilds_missing"

        # (d) Cross-line doc -> 409 handoff_not_successor
        r = v1_client.post(
            "/v1/handoff/upgrade",
            json={"document": v2_cross.instance.document, "release": rel_cross_line.release},
        )
        assert r.status_code == 409
        assert r.json()["detail"]["code"] == "handoff_not_successor"

        # (e) Oversized body (>256 KiB on /v1/handoff/upgrade, >64 KiB on /upgrade/ready) -> 413
        big_upgrade = (
            b'{"document":{},"release":{"pad":"' + b"x" * MAX_UPGRADE_REQUEST_BYTES + b'"}}'
        )
        r_big = v1_client.post(
            "/v1/handoff/upgrade",
            content=big_upgrade,
            headers={"content-type": "application/json"},
        )
        assert r_big.status_code == 413

        big_ready = b'{"ready":{"pad":"' + b"x" * MAX_UPGRADE_READY_BYTES + b'"}}'
        r_big_ready = v1_client.post(
            "/v1/handoff/upgrade/ready",
            content=big_ready,
            headers={"content-type": "application/json"},
        )
        assert r_big_ready.status_code == 413

        # Duplicate JSON keys & unexpected extra keys -> 400
        r_dup = v1_client.post(
            "/v1/handoff/upgrade",
            content=b'{"document":{},"document":{},"release":{}}',
            headers={"content-type": "application/json"},
        )
        assert r_dup.status_code == 400
        r_extra = v1_client.post(
            "/v1/handoff/upgrade",
            json={"document": {}, "release": {}, "extra": 1},
        )
        assert r_extra.status_code == 400

        # Calling /v1/handoff/upgrade/ready while V1 is still WRITER (not DRAINING) -> 409
        r_not_draining = v1_client.post("/v1/handoff/upgrade/ready", json={"ready": {}})
        assert r_not_draining.status_code == 409
        assert r_not_draining.json()["detail"]["code"] == "handoff_not_successor"

        # (f) Start genuine upgrade to v2_good, then hammer /v1/handoff/upgrade/ready with
        # forged / wrong-signer / tampered `ready` notes -> all refused with 409!
        r_ok = v1_client.post(
            "/v1/handoff/upgrade",
            json={"document": v2_good.instance.document, "release": rel_valid.release},
        )
        assert r_ok.status_code == 200
        msg = r_ok.json()["message"]
        assert w.v1.instance.role == Role.DRAINING

        v2_good.instance.accept_hand_off(msg)
        genuine_note = v2_good.instance.ready(msg)
        forged_notes: list[Any] = [
            None,
            {},
            {**genuine_note, "signature": "00" * 64},
            {**genuine_note, "handoff": "00" * 32},
            v2_other.instance.ready(msg),  # signed by a different instance!
            v2_good.instance.ready({**msg, "counter": 999}),  # wrong handoff message!
        ]
        for bad_note in forged_notes:
            r_bad = v1_client.post("/v1/handoff/upgrade/ready", json={"ready": bad_note})
            assert r_bad.status_code == 409
            assert w.v1.instance.role == Role.DRAINING

        # Finally send the genuine `ready` note -> V1 retires cleanly!
        r_done = v1_client.post("/v1/handoff/upgrade/ready", json={"ready": genuine_note})
        assert r_done.status_code == 200
        assert r_done.json() == {"retired": True, "next_writer": v2_good.instance.instance_id}
        assert w.v1.instance.role == Role.RETIRED
    finally:
        w.close()


# --- 4. Safe prod defaults, `--successor-of`, `--line-id`, `--max-instances` -


def test_gcp_release_safe_anonymity_defaults_and_successor_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    clock_box = [gcpkit.T0]
    net, sim_log, _, roots = _make_gcp_log_and_operator(tmp_path, clock_box)
    app = log_app(LogService(sim_log, lambda: clock_box[0]))
    monkeypatch.setattr(enclave_cli, "_client", lambda url: TestClient(app, base_url=url))
    img_cfg = _write_image_config(tmp_path / "image-config.json")

    def base_args(out: Path, image_digest: str = IMAGE_DIGEST_V1) -> list[str]:
        return [
            "enclave",
            "release",
            "--profile",
            "gcp-cs",
            "--network-dir",
            str(net.dir),
            "--log-url",
            "http://log.test",
            "--out",
            str(out),
            "--image-digest",
            image_digest,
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
            COMMIT_V1,
        ]

    # 1. Default gcp-cs release uses min_people=15, min_nodes=3, max_instances=4.
    v1_out = tmp_path / "release-v1.json"
    assert main(base_args(v1_out)) == 0
    v1 = verify_release_file(json.loads(v1_out.read_text(encoding="utf-8")), roots)
    matching_v1 = next(d for d in v1.descriptors if d["kind"] == "matching")
    assert matching_v1["body"]["anonymity_min_people"] == 15
    assert matching_v1["body"]["anonymity_min_nodes"] == 3
    assert v1.release["max_instances"] == 4
    assert v1.release["successor_of"] is None

    # 2. Refuses --min-people 2 or --min-nodes 1 on gcp-cs without --allow-small-anonymity-set.
    capsys.readouterr()
    assert main([*base_args(tmp_path / "small1.json"), "--min-people", "2"]) == 1
    assert "--allow-small-anonymity-set" in capsys.readouterr().err

    assert main([*base_args(tmp_path / "small2.json"), "--min-nodes", "1"]) == 1
    assert "--allow-small-anonymity-set" in capsys.readouterr().err

    # 3. Succeeds when --allow-small-anonymity-set is explicitly passed.
    small_out = tmp_path / "small-ok.json"
    assert (
        main(
            [
                *base_args(small_out),
                "--min-people",
                "2",
                "--min-nodes",
                "1",
                "--allow-small-anonymity-set",
            ]
        )
        == 0
    )
    small_rel = verify_release_file(json.loads(small_out.read_text(encoding="utf-8")), roots)
    small_m = next(d for d in small_rel.descriptors if d["kind"] == "matching")
    assert small_m["body"]["anonymity_min_people"] == 2
    assert small_m["body"]["anonymity_min_nodes"] == 1

    # 4. --successor-of <v1.json> inherits line_id & sets successor_of automatically.
    v2_out = tmp_path / "release-v2.json"
    assert main([*base_args(v2_out, IMAGE_DIGEST_V2), "--successor-of", str(v1_out)]) == 0
    v2 = verify_release_file(json.loads(v2_out.read_text(encoding="utf-8")), roots)
    assert v2.line_id == v1.line_id
    assert v2.release["successor_of"] == entry_digest(v1.release).hex()
    assert v2.release["max_instances"] == 4

    # 5. Mismatched --line-id alongside --successor-of <v1.json> is refused fail-closed.
    capsys.readouterr()
    assert (
        main(
            [
                *base_args(tmp_path / "bad-line.json", IMAGE_DIGEST_V2),
                "--successor-of",
                str(v1_out),
                "--line-id",
                "00" * 16,
            ]
        )
        == 1
    )
    assert "does not match prior release line_id" in capsys.readouterr().err

    # 6. Raw 64-hex --successor-of without --line-id is refused fail-closed; succeeds with --line-id.
    v1_hex = entry_digest(v1.release).hex()
    capsys.readouterr()
    assert (
        main([*base_args(tmp_path / "raw-fail.json", IMAGE_DIGEST_V2), "--successor-of", v1_hex])
        == 1
    )
    assert "requires explicit --line-id" in capsys.readouterr().err

    raw_ok = tmp_path / "raw-ok.json"
    assert (
        main(
            [
                *base_args(raw_ok, IMAGE_DIGEST_V2),
                "--successor-of",
                v1_hex,
                "--line-id",
                v1.line_id,
                "--max-instances",
                "6",
            ]
        )
        == 0
    )
    v2_raw = verify_release_file(json.loads(raw_ok.read_text(encoding="utf-8")), roots)
    assert v2_raw.line_id == v1.line_id
    assert v2_raw.release["successor_of"] == v1_hex
    assert v2_raw.release["max_instances"] == 6


def test_simulated_release_keeps_dev_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = RollingUpgradeWorld(tmp_path)
    try:
        monkeypatch.setattr(enclave_cli, "_client", lambda url: _LazyClient(w.clients, url))
        out = tmp_path / "sim-rel.json"
        assert (
            main(
                [
                    "enclave",
                    "release",
                    "--profile",
                    "simulated",
                    "--network-dir",
                    str(w.network.dir),
                    "--log-url",
                    LOG_URL,
                    "--out",
                    str(out),
                ]
            )
            == 0
        )
        rel = ReleaseFile.read(out)
        m_desc = next(d for d in rel.descriptors if d["kind"] == "matching")
        assert m_desc["body"]["anonymity_min_people"] == 2
        assert m_desc["body"]["anonymity_min_nodes"] == 1
        assert rel.release["max_instances"] == 2
    finally:
        w.close()


# --- 5. `gce_config.py` `anagram-upgrade-from` & 3-way mutual exclusion ------


def test_gce_config_upgrade_from_validation_and_3way_exclusion(tmp_path: Path) -> None:
    clock_box = [gcpkit.T0]
    _, _, op, roots = _make_gcp_log_and_operator(tmp_path, clock_box)
    rel_file = op.release_gcp(
        image_digest=IMAGE_DIGEST_V1,
        project_numbers=["123456"],
        zones=["us-central1-a"],
        embed_digest=EMBED_DIGEST,
        judge_digest=JUDGE_DIGEST,
        commit=COMMIT_V1,
    )
    base = {
        ATTR_SNAPSHOTS: "gs://anagram-snaps-123/line-1",
        ATTR_LOG_URL: "http://10.128.0.2:8780",
        ATTR_ROSTER_URL: "http://10.128.0.2:8782",
        ATTR_RELEASE_JSON: json.dumps(rel_file.to_json()),
    }

    def _meta(attrs: dict[str, str]) -> httpx.MockTransport:
        return httpx.MockTransport(
            lambda r: (
                httpx.Response(200, text=attrs[k])
                if (k := r.url.path.rsplit("/", 1)[-1]) in attrs
                else httpx.Response(404)
            )
        )

    # Valid upgrade_from loads cleanly.
    cfg = load_gce_runtime_config(
        roots,
        metadata_transport=_meta({**base, ATTR_UPGRADE_FROM: "http://10.128.0.10:8790"}),
    )
    assert cfg.first_line is False
    assert cfg.standby_of is None
    assert cfg.upgrade_from == "http://10.128.0.10:8790"

    # SSRF / loopback / metadata host in anagram-upgrade-from is rejected.
    for bad_url in (
        "http://127.0.0.1:8790",
        "http://metadata.google.internal/computeMetadata/v1",
        "http://169.254.169.254/latest",
        "ftp://10.128.0.10:8790",
    ):
        with pytest.raises(ValueError, match=ATTR_UPGRADE_FROM):
            load_gce_runtime_config(
                roots,
                metadata_transport=_meta({**base, ATTR_UPGRADE_FROM: bad_url}),
            )

    # 3-way mutual exclusion across first_line, standby_of, upgrade_from.
    for conflicting in (
        {ATTR_FIRST_LINE: "true", ATTR_STANDBY_OF: "http://10.128.0.10:8790"},
        {ATTR_FIRST_LINE: "true", ATTR_UPGRADE_FROM: "http://10.128.0.10:8790"},
        {
            ATTR_STANDBY_OF: "http://10.128.0.10:8790",
            ATTR_UPGRADE_FROM: "http://10.128.0.11:8790",
        },
        {
            ATTR_FIRST_LINE: "true",
            ATTR_STANDBY_OF: "http://10.128.0.10:8790",
            ATTR_UPGRADE_FROM: "http://10.128.0.11:8790",
        },
    ):
        with pytest.raises(ValueError, match="mutually exclusive"):
            load_gce_runtime_config(roots, metadata_transport=_meta({**base, **conflicting}))


def test_cli_serve_upgrade_from_wiring_and_3way_exclusion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock_box = [gcpkit.T0]
    net, _, op, _ = _make_gcp_log_and_operator(tmp_path, clock_box)
    rel_file = op.release_gcp(
        image_digest=IMAGE_DIGEST_V1,
        project_numbers=["123456"],
        zones=["us-central1-a"],
        embed_digest=EMBED_DIGEST,
        judge_digest=JUDGE_DIGEST,
        commit=COMMIT_V1,
    )
    rel_path = tmp_path / "release.json"
    rel_file.write(rel_path)

    # 1. Direct CLI `--upgrade-from` wires `host.upgrade_from` with follow_redirects=False.
    base_ns = dict(
        profile="gcp-cs",
        pins=str(net.pins_path),
        network_dir=None,
        key=None,
        release=str(rel_path),
        state=None,
        snapshots=str(tmp_path / "snaps"),
        log_url="http://10.128.0.2:8780",
        roster_url="http://10.128.0.2:8782",
        first_line=False,
        standby_of=None,
        upgrade_from="http://10.128.0.10:8790",
        feed_rewrite=None,
        config_from_gce_metadata=False,
        teeserver_socket="/tmp/fake-teeserver.sock",  # noqa: S108
    )
    host, first_line = enclave_cli._build_enclave_host(
        argparse.Namespace(**base_ns), engines=_stub_real_engines(tmp_path)
    )
    try:
        assert first_line is False
        assert host.standby_of is None
        assert host.upgrade_from is not None
        assert host.upgrade_from.follow_redirects is False
        assert host.upgrade_from.headers.get("accept-encoding") == "identity"
    finally:
        host.close()

    # 2. GCE metadata `upgrade_from` wires `host.upgrade_from` cleanly.
    monkeypatch.setattr(
        "anagram.network.api.load_gce_runtime_config",
        lambda _roots, **_kw: GceRuntimeConfig(
            snapshots=str(tmp_path / "snaps"),
            log_url="http://10.128.0.2:8780",
            roster_url="http://10.128.0.2:8782",
            release=rel_file,
            first_line=False,
            standby_of=None,
            upgrade_from="http://10.128.0.10:8790",
            feed_rewrites={},
        ),
    )
    meta_ns = argparse.Namespace(
        **{
            **base_ns,
            "release": None,
            "snapshots": None,
            "log_url": None,
            "roster_url": None,
            "upgrade_from": None,
            "config_from_gce_metadata": True,
        }
    )
    host_meta, first_meta = enclave_cli._build_enclave_host(
        meta_ns, engines=_stub_real_engines(tmp_path)
    )
    try:
        assert first_meta is False
        assert host_meta.upgrade_from is not None
        assert host_meta.upgrade_from.follow_redirects is False
    finally:
        host_meta.close()

    # 3. --config-from-gce-metadata + --upgrade-from is refused.
    bad_meta = argparse.Namespace(**{**vars(meta_ns), "upgrade_from": "http://10.128.0.10:8790"})
    with pytest.raises(enclave_cli.ClientError, match="cannot be combined"):
        enclave_cli._build_enclave_host(bad_meta)

    # 4. 3-way mutual exclusion on CLI flags.
    for overrides in (
        {"first_line": True, "standby_of": "http://10.128.0.10:8790", "upgrade_from": None},
        {"first_line": True, "standby_of": None, "upgrade_from": "http://10.128.0.10:8790"},
        {
            "first_line": False,
            "standby_of": "http://10.128.0.10:8790",
            "upgrade_from": "http://10.128.0.11:8790",
        },
    ):
        with pytest.raises(enclave_cli.ClientError, match="mutually exclusive"):
            enclave_cli._build_enclave_host(argparse.Namespace(**{**base_ns, **overrides}))


# --- 6. `anagram enclave upgrade-check` CLI pre-flight -----------------------


def test_cli_upgrade_check_reports_readiness_and_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    clock_box = [gcpkit.T0]
    net, sim_log, op, _ = _make_gcp_log_and_operator(tmp_path, clock_box)
    app = log_app(LogService(sim_log, lambda: clock_box[0]))
    monkeypatch.setattr(enclave_cli, "_client", lambda url: TestClient(app, base_url=url))
    monkeypatch.setattr("anagram.core.devclock.clock_from_env", lambda: (lambda: clock_box[0]))

    v1 = op.release_gcp(
        image_digest=IMAGE_DIGEST_V1,
        project_numbers=["123456"],
        zones=["us-central1-a"],
        embed_digest=EMBED_DIGEST,
        judge_digest=JUDGE_DIGEST,
        commit=COMMIT_V1,
        max_instances=4,
    )
    v1_path = tmp_path / "v1.json"
    v1.write(v1_path)
    sim_log.publish()

    # Non-successor release (V1 itself) is refused.
    capsys.readouterr()
    assert (
        main(
            [
                "enclave",
                "upgrade-check",
                "--network-dir",
                str(net.dir),
                "--log-url",
                "http://log.test",
                "--release",
                str(v1_path),
            ]
        )
        == 1
    )
    assert "handoff_not_successor" in capsys.readouterr().err

    # Log V2 as successor of V1.
    v2 = op.release_gcp(
        image_digest=IMAGE_DIGEST_V2,
        project_numbers=["123456"],
        zones=["us-central1-a"],
        embed_digest=EMBED_DIGEST,
        judge_digest=JUDGE_DIGEST,
        commit=COMMIT_V2,
        successor_of=entry_digest(v1.release).hex(),
        line_id=v1.line_id,
        max_instances=4,
        prior_release=v1.release,
    )
    v2_path = tmp_path / "v2.json"
    v2.write(v2_path)
    sim_log.publish()

    # Inside 14-day NOTICE -> refused with release_not_yet even if workstation
    # wall clock is falsely jumped +30 days ahead (signed quorum time wins!).
    monkeypatch.setattr(
        "anagram.core.devclock.clock_from_env", lambda: (lambda: clock_box[0] + 30 * DAY)
    )
    capsys.readouterr()
    assert (
        main(
            [
                "enclave",
                "upgrade-check",
                "--network-dir",
                str(net.dir),
                "--log-url",
                "http://log.test",
                "--release",
                str(v2_path),
            ]
        )
        == 1
    )
    assert "release_not_yet" in capsys.readouterr().err
    monkeypatch.setattr("anagram.core.devclock.clock_from_env", lambda: (lambda: clock_box[0]))

    # Advance signed log clock past 14-day NOTICE, BEFORE line is authorised:
    # must report ready=False, reason="line_not_authorised" and exit 1!
    clock_box[0] += NOTICE + 2 * HOUR
    sim_log.publish()
    capsys.readouterr()
    assert (
        main(
            [
                "enclave",
                "upgrade-check",
                "--network-dir",
                str(net.dir),
                "--log-url",
                "http://log.test",
                "--release",
                str(v2_path),
                "--json",
            ]
        )
        == 1
    )
    unauth = json.loads(capsys.readouterr().out)
    assert unauth["ready"] is False
    assert unauth["reason"] == "line_not_authorised"

    # Authorise the line with both independent witnesses -> now ready=True!
    le = line_entry(net.key("release"), v1.release, v1.line_id)
    sim_log.append(le)
    sim_log.cosign_entry(le, tuple(w.name for w in sim_log.witness_keys if w.independent))
    sim_log.publish()
    capsys.readouterr()
    assert (
        main(
            [
                "enclave",
                "upgrade-check",
                "--network-dir",
                str(net.dir),
                "--log-url",
                "http://log.test",
                "--release",
                str(v2_path),
                "--json",
            ]
        )
        == 0
    )
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["ready"] is True
    assert parsed["reason"] is None
    assert parsed["line_id"] == v1.line_id
    assert parsed["successor_of"] == entry_digest(v1.release).hex()
    assert parsed["rebuilders_verified"] == 2
    assert parsed["max_instances"] == 4
    assert parsed["signed_time"] == clock_box[0]

    # Revoking the line makes upgrade-check report ready=False, reason="line_revoked"!
    revoke = sign_entry(
        "enclave_revoke",
        {"reason": "superseded", "target": {"line_id": v1.line_id}},
        net.key("release"),
    )
    sim_log.append(revoke)
    sim_log.publish()
    capsys.readouterr()
    assert (
        main(
            [
                "enclave",
                "upgrade-check",
                "--network-dir",
                str(net.dir),
                "--log-url",
                "http://log.test",
                "--release",
                str(v2_path),
                "--json",
            ]
        )
        == 1
    )
    revoked = json.loads(capsys.readouterr().out)
    assert revoked["ready"] is False
    assert revoked["reason"] == "line_revoked"


def test_upgrade_check_catches_instance_limit_on_live_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """If the live line already has `holders == max_instances` (e.g. writer +
    standby with max_instances=2), `upgrade-check` refuses with `instance_limit`."""
    w = RollingUpgradeWorld(tmp_path, max_instances=2)
    try:
        # Log V2 with max_instances=2 (too small for V1 + live V1-standby + V2!).
        v2_tight = w.operator().release(
            answer_day=2,
            min_people=2,
            min_nodes=1,
            accepted_schemas=V2_SCHEMAS,
            successor_of=entry_digest(w.release_v1.release).hex(),
            line_id=w.release_v1.line_id,
            max_instances=2,
            commit=COMMIT_V2,
            reference={"gpu": False, "image_digest": IMAGE_DIGEST_V2},
        )
        v2_path = tmp_path / "v2-tight.json"
        v2_tight.write(v2_path)
        w.at(w.now() + NOTICE + 2 * HOUR)

        # Boot a live standby so line has 2 active holders (writer + standby).
        standby = w.open_enclave(
            "v1-standby",
            "http://v1-standby.test",
            w.release_v1,
            standby_of=_LazyClient(w.clients, V1_URL),
        )
        for _ in range(4):
            w.tick()
            if standby.instance.role == Role.HOLDER:
                break
        assert standby.instance.role == Role.HOLDER
        latest = latest_epoch(w.http_log().view(), w.release_v1.line_id)
        assert latest is not None and len(latest["holders"]) == 2

        monkeypatch.setattr(enclave_cli, "_client", lambda url: _LazyClient(w.clients, url))
        monkeypatch.setattr("anagram.core.devclock.clock_from_env", lambda: w.now)
        capsys.readouterr()
        assert (
            main(
                [
                    "enclave",
                    "upgrade-check",
                    "--network-dir",
                    str(w.network.dir),
                    "--log-url",
                    LOG_URL,
                    "--release",
                    str(v2_path),
                ]
            )
            == 1
        )
        assert "instance_limit" in capsys.readouterr().err
    finally:
        w.close()


# --- 7. Review regression tests (H1, H2, L2) ---------------------------------


class _DropResponseAfterServerHandles:
    """Forwards a request to the real server (so server state mutates!), then
    drops the response on the first `drops` calls to simulate a TCP reset after
    server processing."""

    def __init__(self, inner: Any, *, drop_path: str, drops: int = 1) -> None:
        self.inner = inner
        self.drop_path = drop_path
        self.remaining = drops
        self.calls: dict[str, int] = {}

    def stream(self, method: str, url: str, *args: Any, **kwargs: Any) -> Any:
        self.calls[url] = self.calls.get(url, 0) + 1
        if url == self.drop_path and self.remaining > 0:
            self.remaining -= 1
            with self.inner.stream(method, url, *args, **kwargs) as resp:
                resp.read()
            raise httpx.ConnectError("simulated TCP drop after server handled request")
        return self.inner.stream(method, url, *args, **kwargs)

    def close(self) -> None:
        pass


def test_h1_dropped_upgrade_response_idempotent_retry_and_other_doc_refused(
    tmp_path: Path,
) -> None:
    """[H1] If POST /v1/handoff/upgrade succeeds on V1 (entering Role.DRAINING)
    but the HTTP response drops before V2 receives it:
    - a DIFFERENT successor doc is still refused with 409;
    - V2 retrying POST /v1/handoff/upgrade receives the exact idempotent sealed
      message and completes promotion cleanly to Role.WRITER."""
    w = RollingUpgradeWorld(tmp_path, max_instances=4)
    try:
        release_v2 = w.operator().release(
            answer_day=2,
            min_people=2,
            min_nodes=1,
            accepted_schemas=V2_SCHEMAS,
            successor_of=entry_digest(w.release_v1.release).hex(),
            line_id=w.release_v1.line_id,
            max_instances=4,
            commit=COMMIT_V2,
            reference={"gpu": False, "image_digest": IMAGE_DIGEST_V2},
            prior_release=w.release_v1.release,
        )
        w.at(w.now() + NOTICE + 2 * HOUR)

        dropping = _DropResponseAfterServerHandles(
            w.clients[V1_URL], drop_path="/v1/handoff/upgrade", drops=1
        )
        v2 = w.open_enclave("v2", V2_URL, release_v2, upgrade_from=dropping)
        v2_other = w.open_enclave("v2-other", "http://v2-other.test", release_v2)
        w.log_service.tick()

        # First tick: V1 processes /v1/handoff/upgrade and enters DRAINING,
        # but the response drops before V2 receives it (V2 remains NEW!).
        v2.tick()
        assert dropping.calls.get("/v1/handoff/upgrade") == 1
        assert w.v1.instance.role == Role.DRAINING
        assert v2.instance.role == Role.NEW

        # Another instance trying /v1/handoff/upgrade while V1 is DRAINING is REFUSED!
        r_other = w.clients[V1_URL].post(
            "/v1/handoff/upgrade",
            json={"document": v2_other.instance.document, "release": release_v2.release},
        )
        assert r_other.status_code == 409
        assert r_other.json()["detail"]["code"] == "handoff_not_successor"

        # Second tick: V2 retries /v1/handoff/upgrade -> idempotent replay returns
        # the sealed message -> V2 sends /v1/handoff/upgrade/ready -> V1 retires!
        v2.tick()
        assert dropping.calls.get("/v1/handoff/upgrade") == 2
        assert w.v1.instance.role == Role.RETIRED
        assert v2._pending_upgrade_ready is None

        w.log_service.tick()
        v2.tick()
        assert v2.instance.role == Role.WRITER
    finally:
        w.close()


def test_h1_draining_writer_retires_and_wipes_key_on_failover(tmp_path: Path) -> None:
    """[H1] If a writer is wedged in Role.DRAINING and the operator executes a
    failover to a live standby after V1's lease expires, the DRAINING V1 sees
    the new writer on tick(), retires cleanly, and wipes `state_key`."""
    w = RollingUpgradeWorld(tmp_path, max_instances=4)
    try:
        release_v2 = w.operator().release(
            answer_day=2,
            min_people=2,
            min_nodes=1,
            accepted_schemas=V2_SCHEMAS,
            successor_of=entry_digest(w.release_v1.release).hex(),
            line_id=w.release_v1.line_id,
            max_instances=4,
            commit=COMMIT_V2,
            reference={"gpu": False, "image_digest": IMAGE_DIGEST_V2},
            prior_release=w.release_v1.release,
        )
        w.at(w.now() + NOTICE + 2 * HOUR)

        # Boot live standby on V1 so it holds a fresh lease in `holders`.
        standby = w.open_enclave(
            "v1-standby",
            "http://v1-standby.test",
            w.release_v1,
            standby_of=_LazyClient(w.clients, V1_URL),
        )
        for _ in range(4):
            w.tick()
            if standby.instance.role == Role.HOLDER:
                break
        assert standby.instance.role == Role.HOLDER

        v2 = w.open_enclave("v2", V2_URL, release_v2)
        w.log_service.tick()

        # Put V1 into Role.DRAINING (V2 never sends ready).
        r = w.clients[V1_URL].post(
            "/v1/handoff/upgrade",
            json={"document": v2.instance.document, "release": release_v2.release},
        )
        assert r.status_code == 200
        assert w.v1.instance.role == Role.DRAINING
        assert w.v1.instance.state_key is not None

        # Advance 25h so V1's lease expires (keep standby renewing at +12h, without ticking V1).
        w.clock.t += 12 * HOUR
        w.log_service.tick()
        standby.tick()
        w.clock.t += 13 * HOUR
        w.log_service.tick()
        standby.tick()

        # Operator fails over to standby; standby becomes WRITER.
        w.operator().fail_over(w.release_v1.line_id, standby.instance.instance_id)
        w.log_service.tick()
        standby.tick()
        assert standby.instance.role == Role.WRITER

        # Now the wedged DRAINING V1 ticks -> MUST retire and wipe state_key!
        w.v1.tick()
        assert w.v1.instance.role == Role.RETIRED
        assert w.v1.instance.state_key is None
        assert w.v1.instance.handoff.sent is None
    finally:
        w.close()


def test_h2_multi_hop_v1_to_v2_to_v3_prunes_retired_and_expired_holders(
    tmp_path: Path,
) -> None:
    """[H2] Multi-hop rolling upgrade `V1 + standby -> V2 + standby -> V3` at
    `max_instances=4`:
    - V2 `_take_over()` drops retired V1 from `holders`;
    - After V1-standby shuts down and its 24h lease expires, V2's next epoch
      prunes V1-standby from `holders`;
    - V3 upgrades cleanly from V2 with zero `instance_limit` deadlock."""
    w = RollingUpgradeWorld(tmp_path, max_instances=4)
    try:
        # 1. Log V2 (max_instances=4) and advance past NOTICE, then ensure V1 +
        #    V1-standby are both live holders right before cutover.
        release_v2 = w.operator().release(
            answer_day=2,
            min_people=2,
            min_nodes=1,
            accepted_schemas=V2_SCHEMAS,
            successor_of=entry_digest(w.release_v1.release).hex(),
            line_id=w.release_v1.line_id,
            max_instances=4,
            commit=COMMIT_V2,
            reference={"gpu": False, "image_digest": IMAGE_DIGEST_V2},
            prior_release=w.release_v1.release,
        )
        w.at(w.now() + NOTICE + 2 * HOUR)

        v1_standby = w.open_enclave(
            "v1-standby",
            "http://v1-standby.test",
            w.release_v1,
            standby_of=_LazyClient(w.clients, V1_URL),
        )
        for _ in range(4):
            w.tick()
            if v1_standby.instance.role == Role.HOLDER:
                break
        assert v1_standby.instance.role == Role.HOLDER
        ep1 = latest_epoch(w.http_log().view(), w.release_v1.line_id)
        assert ep1 is not None
        assert set(ep1["holders"]) == {w.v1.instance.instance_id, v1_standby.instance.instance_id}

        # 2. Upgrade V1 -> V2!
        v2 = w.open_enclave("v2", V2_URL, release_v2, upgrade_from=_LazyClient(w.clients, V1_URL))
        for _ in range(4):
            w.tick()
            if v2.instance.role == Role.WRITER and w.v1.instance.role == Role.RETIRED:
                break
        assert v2.instance.role == Role.WRITER
        assert w.v1.instance.role == Role.RETIRED

        # Retired V1 MUST have been dropped from `holders` immediately on takeover!
        ep2 = latest_epoch(w.http_log().view(), w.release_v1.line_id)
        assert ep2 is not None
        assert w.v1.instance.instance_id not in ep2["holders"]
        assert set(ep2["holders"]) == {v1_standby.instance.instance_id, v2.instance.instance_id}

        # 3. Boot V2 standby -> holders = [V1-standby, V2, V2-standby] (3/4).
        v2_standby = w.open_enclave(
            "v2-standby",
            "http://v2-standby.test",
            release_v2,
            standby_of=_LazyClient(w.clients, V2_URL),
        )
        for _ in range(4):
            w.tick()
            if v2_standby.instance.role == Role.HOLDER:
                break
        assert v2_standby.instance.role == Role.HOLDER
        ep3 = latest_epoch(w.http_log().view(), w.release_v1.line_id)
        assert ep3 is not None and len(ep3["holders"]) == 3

        # 4. Shut down V1 and V1-standby (so V1-standby stops renewing its lease),
        #    advance >24h with V2 + V2-standby active and renewing every 10h.
        w.hosts.pop("v1")
        w.hosts.pop("v1-standby")
        v1_standby.close()
        for _ in range(3):
            w.clock.t += 10 * HOUR
            w.tick()
        w.clock.t += 660
        w.tick()

        # V1-standby's lease expired -> V2's `_write_epoch()` pruned it from holders!
        ep4 = latest_epoch(w.http_log().view(), w.release_v1.line_id)
        assert ep4 is not None
        assert v1_standby.instance.instance_id not in ep4["holders"]
        assert set(ep4["holders"]) == {v2.instance.instance_id, v2_standby.instance.instance_id}

        # 5. Log V3 (max_instances=4), advance past NOTICE in 12h steps so
        #    V2 & V2-standby keep renewing their leases cleanly, then upgrade V2 -> V3!
        release_v3 = w.operator().release(
            answer_day=2,
            min_people=2,
            min_nodes=1,
            accepted_schemas=V2_SCHEMAS,
            successor_of=entry_digest(release_v2.release).hex(),
            line_id=w.release_v1.line_id,
            max_instances=4,
            commit="c" * 40,
            reference={"gpu": False, "image_digest": "sha256:" + "33" * 32},
            prior_release=release_v2.release,
        )
        target_t = w.now() + NOTICE + 2 * HOUR
        while w.now() < target_t:
            w.clock.t = min(target_t, w.now() + 10 * HOUR)
            w.tick()
        w.clock.t += 660
        w.tick()

        v3_url = "http://enclave-v3.test"
        w.enclave_urls.append(v3_url)
        v3 = w.open_enclave("v3", v3_url, release_v3, upgrade_from=_LazyClient(w.clients, V2_URL))
        for _ in range(4):
            w.tick()
            if v3.instance.role == Role.WRITER and v2.instance.role == Role.RETIRED:
                break
        assert v2.instance.role == Role.RETIRED
        assert v3.instance.role == Role.WRITER
        ep5 = latest_epoch(w.http_log().view(), w.release_v1.line_id)
        assert ep5 is not None
        assert v2.instance.instance_id not in ep5["holders"]
        assert set(ep5["holders"]) == {v2_standby.instance.instance_id, v3.instance.instance_id}
        assert not line_forked(w.http_log().view(), w.release_v1.line_id, w.pins.roots)
    finally:
        w.close()


def test_l2_skips_redundant_ready_post_when_already_named_writer(tmp_path: Path) -> None:
    """[L2] If V1 already processed `/v1/handoff/upgrade/ready`, wrote the
    `next_writer=V2` epoch, and retired, but V2 missed the HTTP 200 response:
    once the epoch is cosigned, V2 skips any redundant POST to V1 and promotes
    immediately via `_take_over()`."""
    w = RollingUpgradeWorld(tmp_path, max_instances=4)
    try:
        release_v2 = w.operator().release(
            answer_day=2,
            min_people=2,
            min_nodes=1,
            accepted_schemas=V2_SCHEMAS,
            successor_of=entry_digest(w.release_v1.release).hex(),
            line_id=w.release_v1.line_id,
            max_instances=4,
            commit=COMMIT_V2,
            reference={"gpu": False, "image_digest": IMAGE_DIGEST_V2},
            prior_release=w.release_v1.release,
        )
        w.at(w.now() + NOTICE + 2 * HOUR)

        drop_ready = _DropResponseAfterServerHandles(
            w.clients[V1_URL], drop_path="/v1/handoff/upgrade/ready", drops=1
        )
        v2 = w.open_enclave("v2", V2_URL, release_v2, upgrade_from=drop_ready)
        w.log_service.tick()

        # First tick: V1 processes both /upgrade and /upgrade/ready (writes
        # next_writer=V2 and retires), but V2 misses the 200 on /upgrade/ready!
        v2.tick()
        assert drop_ready.calls.get("/v1/handoff/upgrade/ready") == 1
        assert w.v1.instance.role == Role.RETIRED
        # Log already cosigned the epoch during V1's append, or on next tick:
        if v2.instance.role != Role.WRITER:
            assert v2._pending_upgrade_ready is not None
            w.log_service.tick()
            v2.tick()

        # V2 promoted to WRITER WITHOUT sending a redundant second /upgrade/ready!
        assert v2.instance.role == Role.WRITER
        assert v2._pending_upgrade_ready is None
        assert drop_ready.calls.get("/v1/handoff/upgrade/ready") == 1
    finally:
        w.close()
