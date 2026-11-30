"""Plan T3 tests: strict loopback-only BYO local LLM auto-detection, live
connection testing, 1-click connect, zero-setup deterministic fallback
(`DeterministicProfileModel`), cache-bust upgrade to local LLM, and UI checks."""

from __future__ import annotations

import functools
import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from enclavestack import LOG_URL, Stack
from fastapi.testclient import TestClient
from modelkit import NOT_A_KEY, chat
from test_ui_models_api import RecordingBus

from anagram.identity.app.keychain import open_keystore
from anagram.local.api import (
    DeterministicProfileModel,
    FolderConnector,
    ProfileLens,
    TrustStore,
)
from anagram.local.trust.policy import PRIVATE, make_policy
from anagram.local.understanding.profile.schema import LensItem
from anagram.models import ModelError, TextRequest, local_detect
from anagram.models.embed import FakeEmbedder
from anagram.models.providers.fake import FakeTextModel
from anagram.network.api import EnclaveMatching
from anagram.shell.ui.enclave import _items_fingerprint, _local_draft_model
from anagram.shell.ui.server import create_ui_app
from anagram.shell.ui.service import UIService

PORT = 41994
TOKEN = "launch-token-t3-tests"  # noqa: S105 - test value
BASE = f"http://127.0.0.1:{PORT}"
ORIGIN = {"Origin": BASE}

SSRF_AND_BAD_URLS = (
    "https://api.openai.com",
    "https://api.openai.com/v1",
    "http://169.254.169.254",
    "http://169.254.169.254/latest/meta-data",
    "http://[::ffff:10.0.0.1]:8080",
    "http://[::ffff:127.0.0.1]:1234",
    "http://user@127.0.0.1:1234",
    "http://user:pass@127.0.0.1:1234/v1",
    "http://127.0.0.1:1234?x=1",
    "http://127.0.0.1:1234#frag",
    "http://127.0.0.1:0/v1",
    "http://127.0.0.1:99999/v1",
    "http://127.0.0.1:/v1",
    "ftp://127.0.0.1:1234",
    "http://127.0.0.1.evil.com:1234/v1",
    "http://localhost.evil.com:11434",
    "http://127.0.0.1:1234/v1\x7f",
    "http://127.0.0.1:1234/v1\n",
    "http://127.0.0.1:1234/café",
)


class _T3UI:
    def __init__(self, stack: Stack, name: str, *, embedder=None) -> None:
        home = stack.root / "people" / name
        stack.net.join(home, f"fake-{name}", name.title())
        self.home = home
        self.svc = UIService(
            home,
            transport=stack.net.transport,
            clock=stack.clock,
            embedder=embedder,
        )
        self.svc.models.local_default = False
        self.bus = RecordingBus()
        self.app = create_ui_app(self.svc, port=PORT, token=TOKEN, bus=self.bus)
        self.tc = TestClient(self.app, base_url=BASE)
        assert self.tc.get(f"/open/{TOKEN}", follow_redirects=False).status_code == 303

    def call(self, method: str, path: str, body: dict | None = None, status: int = 200) -> dict:
        r = self.tc.request(method, path, json=body, headers=ORIGIN)
        assert r.status_code == status, (method, path, r.status_code, r.text)
        return r.json()


@pytest.fixture
def stack(tmp_path, monkeypatch):
    s = Stack(tmp_path / "t3stack")
    monkeypatch.setattr(
        "anagram.shell.client.EnclaveMatching",
        functools.partial(EnclaveMatching, connect=s.connect),
    )
    return s


# ---------------------------------------------------------------------------
# 1. SSRF / privacy guards and /v1 normalization
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("no_network")
@pytest.mark.parametrize("bad_url", SSRF_AND_BAD_URLS)
@pytest.mark.parametrize("provider", ("openai_compatible", "ollama"))
def test_check_loopback_url_rejects_ssrf_and_malformed(bad_url: str, provider: str) -> None:
    with pytest.raises(ModelError):
        local_detect.check_loopback_url(bad_url, provider=provider)


@pytest.mark.usefixtures("no_network")
def test_check_loopback_url_normalizes_openai_compatible_v1() -> None:
    assert (
        local_detect.check_loopback_url("http://127.0.0.1:1234", provider="openai_compatible")
        == "http://127.0.0.1:1234/v1"
    )
    assert (
        local_detect.check_loopback_url("http://127.0.0.1:1234/", provider="openai_compatible")
        == "http://127.0.0.1:1234/v1"
    )
    assert (
        local_detect.check_loopback_url("http://127.0.0.1:8080", provider="openai_compatible")
        == "http://127.0.0.1:8080/v1"
    )
    assert (
        local_detect.check_loopback_url("http://127.0.0.1:1234/v1/", provider="openai_compatible")
        == "http://127.0.0.1:1234/v1"
    )
    assert (
        local_detect.check_loopback_url("http://[::1]:8000", provider="openai_compatible")
        == "http://[::1]:8000/v1"
    )
    assert (
        local_detect.check_loopback_url(
            "http://localhost:1234/api/v1", provider="openai_compatible"
        )
        == "http://localhost:1234/api/v1"
    )
    assert (
        local_detect.check_loopback_url("http://localhost:11434/", provider="ollama")
        == "http://localhost:11434"
    )


@pytest.mark.usefixtures("no_network")
def test_local_test_and_connect_endpoints_reject_ssrf_with_400(stack) -> None:
    ui = _T3UI(stack, "ssrf")
    for bad_url in (
        "https://api.openai.com",
        "http://169.254.169.254",
        "http://[::ffff:10.0.0.1]",
        "http://user@127.0.0.1:1234",
        "http://127.0.0.1:1234?x=1",
        "http://127.0.0.1:1234#frag",
    ):
        payload = {"provider": "openai_compatible", "base_url": bad_url, "model": "qwen2.5-7b"}
        err_test = ui.call("POST", "/api/models/local/test", payload, status=400)
        assert "error" in err_test
        err_conn = ui.call("POST", "/api/models/local/connect", payload, status=400)
        assert "error" in err_conn
    # Nothing saved to profiles.
    assert ui.call("GET", "/api/models")["profiles"] == []


# ---------------------------------------------------------------------------
# 2. Auto-detection, redirect refusal, oversized response bound, and live test
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("no_network")
def test_detect_local_servers_probes_all_and_handles_faults() -> None:
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        seen_urls.append(url)
        if url == "http://127.0.0.1:11434/api/tags":
            return httpx.Response(
                200, json={"models": [{"name": "qwen2.5:7b"}, {"name": "llama3.2:latest"}]}
            )
        if url == "http://127.0.0.1:1234/v1/models":
            return httpx.Response(200, json={"data": [{"id": "qwen2.5-7b-instruct"}]})
        if url == "http://127.0.0.1:8080/v1/models":
            return httpx.Response(200, json={"data": [{"id": "llama-3.2-3b.gguf"}]})
        if url == "http://127.0.0.1:8000/v1/models":
            raise httpx.ConnectError("connection refused")
        return httpx.Response(404)

    servers = local_detect.detect_local_servers(transport=httpx.MockTransport(handler))
    by_kind = {s["kind"]: s for s in servers}
    assert seen_urls == [
        "http://127.0.0.1:11434/api/tags",
        "http://127.0.0.1:1234/v1/models",
        "http://127.0.0.1:8080/v1/models",
        "http://127.0.0.1:8000/v1/models",
    ]
    assert by_kind["ollama"]["available"] is True
    assert by_kind["ollama"]["models"] == ["llama3.2:latest", "qwen2.5:7b"]
    assert by_kind["lm_studio"]["available"] is True
    assert by_kind["lm_studio"]["models"] == ["qwen2.5-7b-instruct"]
    assert by_kind["llama_server"]["available"] is True
    assert by_kind["llama_server"]["models"] == ["llama-3.2-3b.gguf"]
    assert by_kind["mlx_vllm"]["available"] is False
    assert by_kind["mlx_vllm"]["models"] == []


@pytest.mark.usefixtures("no_network")
def test_detect_local_servers_rejects_redirects_timeouts_and_oversized_bodies() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "http://127.0.0.1:11434/api/tags":
            # 302 redirect to an external host MUST NOT be followed!
            return httpx.Response(302, headers={"Location": "https://evil.example/api/tags"})
        if url == "http://127.0.0.1:1234/v1/models":
            # > 256 KiB response must be dropped cleanly.
            pad = "a" * (local_detect.MAX_RESPONSE_BYTES + 2048)
            return httpx.Response(200, content=f'{{"data":[{{"id":"{pad}"}}]}}'.encode())
        if url == "http://127.0.0.1:8080/v1/models":
            raise httpx.ReadTimeout("timed out")
        raise httpx.ConnectError("closed")

    servers = local_detect.detect_local_servers(transport=httpx.MockTransport(handler))
    assert all(s["available"] is False and s["models"] == [] for s in servers)


@pytest.mark.usefixtures("no_network")
def test_local_detect_and_test_routes_with_mocked_loopback(stack) -> None:
    ui = _T3UI(stack, "tester")
    calls: list[tuple[str, str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        calls.append((request.method, url, request.headers.get("authorization")))
        if url == "http://127.0.0.1:1234/v1/models":
            return httpx.Response(200, json={"data": [{"id": "qwen2.5-7b-instruct"}]})
        if url == "http://127.0.0.1:1234/v1/chat/completions":
            return httpx.Response(200, json=chat('{"ok": true}'))
        if url == "http://127.0.0.1:11434/api/chat":
            return httpx.Response(
                200, json={"message": {"content": '{"ok": true}'}, "model": "qwen2.5:7b"}
            )
        raise httpx.ConnectError("refused")

    ui.svc.models.transport = httpx.MockTransport(handler)

    detected = ui.call("GET", "/api/models/local/detect")
    lm = next(s for s in detected["servers"] if s["kind"] == "lm_studio")
    assert lm["available"] is True and lm["models"] == ["qwen2.5-7b-instruct"]

    # Bare URL http://127.0.0.1:1234 normalizes to /v1 and passes optional key without echoing it.
    secret = "local-" + NOT_A_KEY
    res = ui.call(
        "POST",
        "/api/models/local/test",
        {
            "provider": "openai_compatible",
            "base_url": "http://127.0.0.1:1234",
            "model": "qwen2.5-7b-instruct",
            "api_key": secret,
        },
    )
    assert res["ok"] is True
    assert res["base_url"] == "http://127.0.0.1:1234/v1"
    assert isinstance(res["latency_ms"], int) and res["latency_ms"] >= 0
    assert secret not in json.dumps(res)
    assert ("POST", "http://127.0.0.1:1234/v1/chat/completions", f"Bearer {secret}") in calls

    # Also works for Ollama via real OllamaModel!
    res_ollama = ui.call(
        "POST",
        "/api/models/local/test",
        {"provider": "ollama", "base_url": "http://127.0.0.1:11434", "model": "qwen2.5:7b"},
    )
    assert res_ollama["ok"] is True
    assert ("POST", "http://127.0.0.1:11434/api/chat", None) in calls


# ---------------------------------------------------------------------------
# 3. Real-entrypoint BYO loopback openai_compatible -> EnclaveUI.draft()
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("no_network")
def test_real_entrypoint_byo_loopback_openai_compatible_drives_enclave_draft(
    stack, tmp_path
) -> None:
    ui = _T3UI(stack, "byo", embedder=FakeEmbedder())
    notes = tmp_path / "byo-notes"
    notes.mkdir()
    (notes / "cryo.md").write_text(
        "# Cryo-EM\n\n"
        "We can offer high-throughput cryo-EM single-particle grid screening pipelines.\n"
        "We need access to a native mass spectrometer for intact complex verification.\n"
    )
    with ui.svc.session(index=True) as (_c, idx):
        sid = idx.add_source(FolderConnector(notes))
        idx.scan([sid], process=True)

    llm_calls: list[dict] = []
    secret = "lmstudio-" + NOT_A_KEY

    class _LoopbackServerTransport:
        def request(self, method: str, url: str, headers: dict, body: bytes | None, timeout: float):
            assert url == "http://127.0.0.1:1234/v1/chat/completions"
            assert headers.get("Authorization") == f"Bearer {secret}"
            req_json = json.loads((body or b"{}").decode("utf-8"))
            llm_calls.append(req_json)
            sys_msg = req_json["messages"][0]["content"]
            if "research topics" in sys_msg:
                ans = json.dumps({"topics": []})
            else:
                ans = json.dumps(
                    {
                        "items": [
                            {"index": 1, "kind": "offer", "class": "method"},
                            {"index": 2, "kind": "ask", "class": "instrument"},
                        ]
                    }
                )
            return 200, {}, json.dumps(chat(ans)).encode("utf-8")

        def lines(self, method: str, url: str, headers: dict, body: bytes | None, timeout: float):
            return iter(())

    ui.svc.models.transport = _LoopbackServerTransport()

    # Connect bare LM Studio URL via real POST /api/models/local/connect.
    connected = ui.call(
        "POST",
        "/api/models/local/connect",
        {
            "provider": "openai_compatible",
            "base_url": "http://127.0.0.1:1234",
            "model": "qwen2.5-7b-instruct",
            "label": "LM Studio: qwen2.5-7b-instruct",
            "api_key": secret,
        },
    )
    pid = connected["saved"]
    assert secret not in json.dumps(connected)
    assert open_keystore(ui.home).get(f"model-key-{pid}") == secret.encode("utf-8")
    (prof,) = connected["profiles"]
    assert prof["provider"] == "openai_compatible"
    assert prof["base_url"] == "http://127.0.0.1:1234/v1"
    assert prof["external"] is False and prof["paid"] is False and prof["has_key"] is True
    assert connected["use"]["draft"] == pid
    assert connected["use"]["understand"] == pid
    assert connected["use"]["ask"] == pid

    # _local_draft_model() immediately picks it up with external == False!
    with ui.svc.session(index=True) as (c, idx):
        model = _local_draft_model(ui.svc, c, idx)
    assert model is not None
    assert model.external is False
    assert model.model_id == "qwen2.5-7b-instruct"

    # EnclaveUI.state() reports draft_mode == "local_llm", and EnclaveUI.draft() runs through it!
    st0 = ui.call("GET", "/api/enclave")
    assert st0["draft_mode"] == "local_llm" and st0["can_ambient"] is True

    drafted = ui.call("POST", "/api/enclave/draft")
    assert drafted["draft_mode"] == "local_llm"
    assert llm_calls, (
        "EnclaveUI.draft() must invoke the connected loopback openai_compatible server"
    )
    assert any("grid screening" in ln["text"] for ln in drafted["draft"]["offers"])
    assert any("mass spectrometer" in ln["text"] for ln in drafted["draft"]["wants"])


# ---------------------------------------------------------------------------
# 4. Zero-setup DeterministicProfileModel fallback + seamless upgrade E2E
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("no_network")
def test_deterministic_profile_model_classifies_offline() -> None:
    model = DeterministicProfileModel()
    assert model.external is False and model.paid is False
    assert model.model_id == "builtin:deterministic-profile-v1"
    user = (
        "From a document or note of the owner:\n"
        "0. We can offer a zero-indexed line that must be skipped.\n"
        "1. We can offer cryo-EM single-particle reconstruction pipelines for membrane proteins.\n"
        "2. We need access to a 300 kV transmission electron microscope for tilt series.\n"
        "3. Our detergent micelle stabilization assay failed to converge at low temperature.\n"
        "4. We solved graphene oxide preferred orientation artifacts with pre-irradiation.\n"
        "5. Protocol step 2: incubate the vitrified grids at liquid nitrogen temperature.\n"
        "6. Hello everyone, see you on Tuesday.\n"
        "7. Fixed cells were washed three times in PBS buffer.\n"
        "8. We used a fixed threshold of 0.05 across all experiments.\n"
        "9. Time-resolved fluorescence spectroscopy measured lifetime decay.\n"
        "10. We have not solved the ice thickness drift artifact yet.\n"
        "11. The cryo-EM charging issue remains unsolved across grids.\n"
        "12. We run 100 bootstrap replicates per dataset.\n"
    )
    reply = model.generate(
        TextRequest(
            system="You classify numbered sentences.",
            user=user,
            purpose="profile.sentences",
        )
    )
    data = json.loads(reply.text)
    by_idx = {row["index"]: row for row in data["items"]}
    assert 0 not in by_idx
    assert by_idx[1]["kind"] == "offer"
    assert by_idx[2]["kind"] == "ask" and by_idx[2]["class"] == "instrument"
    assert by_idx[3]["kind"] == "stuck"
    assert by_idx[4]["kind"] == "solved"
    assert by_idx[5]["kind"] == "method"
    assert 6 not in by_idx
    assert by_idx.get(7, {}).get("kind") not in ("solved", "offer")
    assert by_idx.get(8, {}).get("kind") not in ("solved", "offer")
    assert by_idx.get(9, {}).get("kind") not in ("solved", "offer")
    assert by_idx[10]["kind"] == "stuck"
    assert by_idx[11]["kind"] == "stuck"
    assert by_idx.get(12, {}).get("kind") != "offer"

    topics_reply = model.generate(
        TextRequest(
            system="Give up to three research topics.",
            user="Membrane protein folding kinetics and cryo-EM grid screening protocols.",
            purpose="profile.topics",
        )
    )
    topics_data = json.loads(topics_reply.text)
    assert isinstance(topics_data["topics"], list) and len(topics_data["topics"]) >= 1


@pytest.mark.usefixtures("no_network")
def test_real_entrypoint_zero_setup_basic_fallback_and_seamless_upgrade(stack, tmp_path) -> None:
    """Fresh UIService with embedder != None and NO local LLM:
    1. `can_ambient == True`, `draft_mode == "basic"`.
    2. `EnclaveUI.draft()` produces valid offers, wants, and archive_candidates
       while strictly honoring private-tier walls.
    3. `approve(ambient=True)` + `set_on(True)` succeed in basic mode.
    4. Connecting a local LLM via `POST /api/models/local/connect` busts BOTH
       `ProfileLens.cache_key()` and `EnclaveUI.refresh_ambient()`'s fingerprint
       and upgrades active ambient lines to `"local_llm"` with ZERO file edits!
    """
    ui = _T3UI(stack, "fallback", embedder=FakeEmbedder())
    notes = tmp_path / "fallback-notes"
    notes.mkdir()
    now_dt = datetime.fromtimestamp(stack.now(), UTC)

    (notes / "active.md").write_text(
        "# Active Work\n\n"
        "We can offer high-throughput cryo-EM single-particle grid screening pipelines.\n"
        "We need access to a native mass spectrometer for membrane complex verification.\n"
    )
    old_solved = notes / "archive_2022.md"
    old_solved.write_text(
        "# Archive\n\n"
        "We solved solid-state nanopore baseline drift using lipid bilayer passivation.\n"
    )
    old_ts = (now_dt - timedelta(days=800)).timestamp()
    Path(old_solved).touch()
    import os

    os.utime(old_solved, (old_ts, old_ts))

    private_canary = "PRIVATE-FALLBACK-SECRET-4242"
    (notes / "secret.md").write_text(
        f"# Private\n\nWe can offer {private_canary} proprietary synthesis protocols.\n"
    )

    with ui.svc.session(index=True) as (c, idx):
        sid = idx.add_source(FolderConnector(notes))
        idx.scan([sid], process=True)
        policy_doc = make_policy(
            owner=c.device.subject,
            rev=1,
            key=c.device.device_key(),
            updated_at=now_dt,
            items={sid: {"secret.md": PRIVATE}},
        )
        TrustStore(idx.store, c.device.subject, [c.device.device_key().public_bytes()]).save(
            policy_doc
        )

    # 1. Fresh state with embedder != None and NO local LLM: can_ambient=True, draft_mode="basic".
    st0 = ui.call("GET", "/api/enclave")
    assert st0["can_ambient"] is True
    assert st0["draft_mode"] == "basic"

    # 2. EnclaveUI.draft() succeeds offline in basic mode & stages archive_candidates without leaks.
    ui.call("PUT", "/api/enclave/setup", {"log_url": LOG_URL, "pins": stack.pins.to_json()})
    drafted = ui.call("POST", "/api/enclave/draft")
    assert drafted["draft_mode"] == "basic"
    assert drafted["draft"]["offers"], "basic mode must extract offers"
    assert drafted["draft"]["wants"], "basic mode must extract wants"
    assert private_canary not in repr(drafted)
    with ui.svc.session() as c:
        staged = c.enclave._load()["draft_archive_cards"]
    assert staged, "basic mode must also stage evergreen archive_candidates"
    assert all(private_canary not in entry["card"]["text"] for entry in staged.values())

    # 3. approve(ambient=True) and turn on succeed in basic mode!
    consent = ui.call("GET", "/api/enclave/consent")
    ui.call(
        "POST",
        "/api/enclave/approve",
        {"statement_hash": consent["statement_hash"], "ambient": True},
    )
    st_on = ui.call("POST", "/api/enclave/on", {"on": True})
    assert st_on["on"] is True and st_on["mode"] == "ambient"

    # First refresh_ambient records the "basic" fingerprint; repeat call hits the fingerprint cache.
    ui.svc.enclave.refresh_ambient()
    with ui.svc.session() as c:
        basic_fp = c.enclave.ambient_fingerprint()
    assert basic_fp is not None
    assert ui.svc.enclave.refresh_ambient() is None

    # Verify ProfileLens.cache_key() differs between basic fallback and a local LLM on identical items.
    sample_item = LensItem("s:1", "doc", "2026-10-15", "We can offer cryo-EM screening.")
    basic_lens = ProfileLens(DeterministicProfileModel(), FakeEmbedder())
    llm_lens = ProfileLens(FakeTextModel(lambda _r: {"items": []}), FakeEmbedder())
    today = date(2026, 10, 15)
    assert basic_lens.cache_key([sample_item], today) != llm_lens.cache_key([sample_item], today)
    assert _items_fingerprint(
        [sample_item],
        default_scope="both",
        draft_mode="basic",
        model_id="builtin:deterministic-profile-v1",
    ) != _items_fingerprint(
        [sample_item], default_scope="both", draft_mode="local_llm", model_id="qwen2.5-7b-instruct"
    )

    # 4. Now connect a real local LLM (LM Studio loopback) with ZERO file edits!
    upgraded_offer_summary = (
        "Cryo-EM single-particle grid screening pipelines for structural biology"
    )
    llm_hits = 0

    class _UpgradeTransport:
        def request(self, method: str, url: str, headers: dict, body: bytes | None, timeout: float):
            nonlocal llm_hits
            llm_hits += 1
            req_json = json.loads((body or b"{}").decode("utf-8"))
            sys_msg = req_json["messages"][0]["content"]
            if "research topics" in sys_msg:
                ans = json.dumps({"topics": []})
            else:
                ans = json.dumps(
                    {
                        "items": [
                            {
                                "index": 1,
                                "kind": "offer",
                                "class": "method",
                                "summary": upgraded_offer_summary,
                            },
                            {"index": 2, "kind": "ask", "class": "instrument"},
                        ]
                    }
                )
            return 200, {}, json.dumps(chat(ans)).encode("utf-8")

        def lines(self, method: str, url: str, headers: dict, body: bytes | None, timeout: float):
            return iter(())

    ui.svc.models.transport = _UpgradeTransport()
    ui.call(
        "POST",
        "/api/models/local/connect",
        {
            "provider": "openai_compatible",
            "base_url": "http://127.0.0.1:1234",
            "model": "qwen2.5-7b-instruct",
        },
    )

    st_upgraded = ui.call("GET", "/api/enclave")
    assert st_upgraded["draft_mode"] == "local_llm"

    # ZERO files changed, yet refresh_ambient() busts fingerprint and upgrades via the new local LLM!
    upgraded = ui.svc.enclave.refresh_ambient()
    assert upgraded is not None, "Connecting a local LLM must bust refresh_ambient() fingerprint"
    assert llm_hits > 0
    with ui.svc.session() as c:
        llm_fp = c.enclave.ambient_fingerprint()
    assert llm_fp is not None and llm_fp != basic_fp
    st_final = ui.call("GET", "/api/enclave")
    assert any(upgraded_offer_summary in ln["text"] for ln in st_final["draft"]["offers"])
    # Repeat refresh with same LLM is now cached cleanly.
    assert ui.svc.enclave.refresh_ambient() is None


@pytest.mark.usefixtures("no_network")
def test_transient_llm_failure_does_not_poison_ambient_fingerprint(stack, tmp_path) -> None:
    """HIGH #1 regression: if a newly connected local LLM is temporarily down
    during `refresh_ambient()`, `view.errors > 0` must abort BEFORE saving
    `last_ambient_fp`, so the upgrade succeeds once the server recovers."""
    ui = _T3UI(stack, "transient", embedder=FakeEmbedder())
    notes = tmp_path / "transient-notes"
    notes.mkdir()
    (notes / "work.md").write_text(
        "# Work\n\nWe can offer high-throughput cryo-EM single-particle grid screening pipelines.\n"
    )
    with ui.svc.session(index=True) as (_c, idx):
        sid = idx.add_source(FolderConnector(notes))
        idx.scan([sid], process=True)

    ui.call("PUT", "/api/enclave/setup", {"log_url": LOG_URL, "pins": stack.pins.to_json()})
    ui.call("POST", "/api/enclave/draft")
    consent = ui.call("GET", "/api/enclave/consent")
    ui.call(
        "POST",
        "/api/enclave/approve",
        {"statement_hash": consent["statement_hash"], "ambient": True},
    )
    ui.call("POST", "/api/enclave/on", {"on": True})
    ui.svc.enclave.refresh_ambient()
    with ui.svc.session() as c:
        basic_fp = c.enclave.ambient_fingerprint()
    assert basic_fp is not None

    server_up = False
    upgraded_summary = "Cryo-EM grid screening pipelines upgraded after recovery"

    class _FlakyTransport:
        def request(self, method: str, url: str, headers: dict, body: bytes | None, timeout: float):
            if not server_up:
                raise OSError("connection refused")
            req_json = json.loads((body or b"{}").decode("utf-8"))
            sys_msg = req_json["messages"][0]["content"]
            ans = (
                json.dumps({"topics": []})
                if "research topics" in sys_msg
                else json.dumps(
                    {
                        "items": [
                            {
                                "index": 1,
                                "kind": "offer",
                                "class": "method",
                                "summary": upgraded_summary,
                            }
                        ]
                    }
                )
            )
            return 200, {}, json.dumps(chat(ans)).encode("utf-8")

        def lines(self, method: str, url: str, headers: dict, body: bytes | None, timeout: float):
            return iter(())

    ui.svc.models.transport = _FlakyTransport()
    ui.call(
        "POST",
        "/api/models/local/connect",
        {
            "provider": "openai_compatible",
            "base_url": "http://127.0.0.1:1234",
            "model": "qwen2.5-7b-instruct",
        },
    )

    # First refresh while server is DOWN: must NOT poison last_ambient_fp!
    assert ui.svc.enclave.refresh_ambient() is None
    with ui.svc.session() as c:
        assert c.enclave.ambient_fingerprint() == basic_fp

    # Server comes back up (zero file edits): refresh MUST now upgrade!
    server_up = True
    upgraded = ui.svc.enclave.refresh_ambient()
    assert upgraded is not None
    st = ui.call("GET", "/api/enclave")
    assert any(upgraded_summary in ln["text"] for ln in st["draft"]["offers"])


@pytest.mark.usefixtures("no_network")
def test_connect_local_clears_stale_key_on_port_change_truncates_long_labels_and_publishes_events(
    stack,
) -> None:
    """MEDIUM #3, MEDIUM #5, and LOW #10 regressions:
    - Changing loopback port/path on the same profile id without a new key clears
      the old keystore token so port 1234's Bearer token never leaks to port 8080;
    - Long >80-char GGUF/HF model IDs truncate cleanly to <= 80-char labels;
    - Non-string labels are rejected with HTTP 400;
    - Disconnecting via `PUT /api/models/use` (draft) or `DELETE /api/models/profiles/{id}`
      publishes `enclave.changed` for live UI updates.
    """
    ui = _T3UI(stack, "hygiene")
    secret = "port1234-" + NOT_A_KEY
    first = ui.call(
        "POST",
        "/api/models/local/connect",
        {
            "provider": "openai_compatible",
            "base_url": "http://127.0.0.1:1234",
            "model": "qwen2.5-7b-instruct",
            "label": "Local Server",
            "api_key": secret,
        },
    )
    pid = first["saved"]
    assert open_keystore(ui.home).get(f"model-key-{pid}") == secret.encode("utf-8")

    # Reconnect same label on port 8080 with NO api_key -> stale key MUST be deleted!
    second = ui.call(
        "POST",
        "/api/models/local/connect",
        {
            "provider": "openai_compatible",
            "base_url": "http://127.0.0.1:8080",
            "model": "llama-3.2.gguf",
            "label": "Local Server",
        },
    )
    assert second["saved"] == pid
    assert open_keystore(ui.home).get(f"model-key-{pid}") is None
    prof = next(p for p in second["profiles"] if p["id"] == pid)
    assert prof["base_url"] == "http://127.0.0.1:8080/v1" and prof["has_key"] is False

    # Long >80-char HF/GGUF model name auto-derives and truncates cleanly to <= 80 chars.
    long_model = (
        "hf.co/bartowski/Qwen2.5-Coder-32B-Instruct-GGUF/Qwen2.5-Coder-32B-Instruct-Q4_K_M.gguf"
    )
    assert len(long_model) > 80
    long_out = ui.call(
        "POST",
        "/api/models/local/connect",
        {
            "provider": "openai_compatible",
            "base_url": "http://127.0.0.1:1234",
            "model": long_model,
        },
    )
    long_prof = next(p for p in long_out["profiles"] if p["id"] == long_out["saved"])
    assert 0 < len(long_prof["label"]) <= 80
    long_labeled = ui.call(
        "POST",
        "/api/models/local/connect",
        {
            "provider": "openai_compatible",
            "base_url": "http://127.0.0.1:1234",
            "model": long_model,
            "label": f"LM Studio: {long_model}",
        },
    )
    labeled_prof = next(p for p in long_labeled["profiles"] if p["id"] == long_labeled["saved"])
    assert 0 < len(labeled_prof["label"]) <= 80
    ui.call(
        "POST",
        "/api/models/local/connect",
        {
            "provider": "openai_compatible",
            "base_url": "http://127.0.0.1:1234",
            "model": "qwen2.5-7b",
            "label": 12345,
        },
        status=400,
    )

    # Disconnecting draft via set_use and delete_profile publishes enclave.changed.
    ui.bus.seen.clear()
    ui.call("PUT", "/api/models/use", {"task": "draft", "profile": None})
    assert ("enclave.changed", {}) in ui.bus.seen

    ui.call("PUT", "/api/models/use", {"task": "draft", "profile": pid})
    ui.bus.seen.clear()
    ui.call("DELETE", f"/api/models/profiles/{pid}")
    assert ("enclave.changed", {}) in ui.bus.seen


@pytest.mark.usefixtures("no_network")
def test_local_test_honors_offline_mode_and_bounded_ollama_transport(stack, monkeypatch) -> None:
    """MEDIUM #4 regression:
    - With `ollama=None` and `transport=None`, `POST /api/models/local/test`
      uses `_UnavailableTransport` (zero sockets, returns `ok=False`).
    - With a production `OllamaClient()` (`transport is None`), `test_local()`
      does NOT pass `ollama_client` (unbounded urllib) so `local_detect` uses
      its bounded 256 KiB `_LoopbackHttpxTransport`.
    - Oversized >256 KiB responses on Ollama `/api/chat` are rejected cleanly.
    """
    from anagram.models.ollama_client import OllamaClient

    ui = _T3UI(stack, "bounded")
    assert ui.svc.ollama is None and ui.svc.models.transport is None
    offline = ui.call(
        "POST",
        "/api/models/local/test",
        {"provider": "ollama", "base_url": "http://127.0.0.1:11434", "model": "qwen2.5:7b"},
    )
    assert offline["ok"] is False

    # Production OllamaClient (transport is None): must NOT bypass bounded httpx transport.
    seen_kwargs: dict[str, object] = {}

    def spy_test(provider, base_url, model, **kwargs):
        seen_kwargs.update(kwargs)
        return {"detail": "ok", "latency_ms": 1, "ok": True}

    ui.svc.ollama = OllamaClient()
    monkeypatch.setattr(local_detect, "test_local_model", spy_test)
    ok_res = ui.call(
        "POST",
        "/api/models/local/test",
        {"provider": "ollama", "base_url": "http://127.0.0.1:11434", "model": "qwen2.5:7b"},
    )
    assert ok_res["ok"] is True
    assert seen_kwargs["ollama_client"] is None
    assert seen_kwargs["transport"] is None

    # Directly verify bounded 256 KiB read rejects oversized Ollama /api/chat payload.
    monkeypatch.undo()
    huge = "x" * (local_detect.MAX_RESPONSE_BYTES + 2048)

    def huge_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=f'{{"message":{{"content":"{huge}"}}}}'.encode())

    res = local_detect.test_local_model(
        "ollama",
        "http://127.0.0.1:11434",
        "qwen2.5:7b",
        transport=httpx.MockTransport(huge_handler),
    )
    assert res["ok"] is False


# ---------------------------------------------------------------------------
# 5. Browser verification: whereOf(), BYO Local Model UI, and Netmatch basic note
# ---------------------------------------------------------------------------


def test_browser_whereof_byo_local_ui_and_basic_mode_note(browser, stack, tmp_path) -> None:
    """Verify in real headless Chromium:
    1. `parts/model_form.js:whereOf()` classifies loopback `openai_compatible`
       profiles (`127.0.0.1`, `localhost`, `[::1]`) as `'local'` (zero
       external-university warning), and remote URLs as `'university'`.
    2. Account -> Model -> "This computer" displays detected local servers
       (LM Studio + llama-server) AND "Use another local model server" disclosure
       with Test connection + Use this model.
    3. Network matching shows the subtle non-blocking basic-mode note linking
       to `#/account?section=models-title` when `draft_mode === 'basic'`, and
       hides it once a local model is connected.
    """
    from uikit import clean, copy, ready

    from anagram.shell.ui.server import UIServer

    sync_api = pytest.importorskip("playwright.sync_api")
    expect = sync_api.expect

    home = stack.root / "people" / "ui_t3"
    stack.net.join(home, "fake-ui-t3", "UI T3")
    svc = UIService(
        home,
        transport=stack.net.transport,
        clock=stack.clock,
        embedder=FakeEmbedder(),
    )
    svc.models.local_default = False

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "http://127.0.0.1:1234/v1/models":
            return httpx.Response(200, json={"data": [{"id": "qwen2.5-7b-instruct"}]})
        if url == "http://127.0.0.1:8080/v1/models":
            return httpx.Response(200, json={"data": [{"id": "llama-3.2.gguf"}]})
        if url.endswith("/chat/completions"):
            return httpx.Response(200, json=chat('{"ok": true}'))
        raise httpx.ConnectError("closed")

    svc.models.transport = httpx.MockTransport(handler)
    svc.account.kit_saved()
    svc.account.set_identity("UI T3", "05dxps055", "Test University")
    with svc.session() as c:
        c.enclave.set_settings(LOG_URL, stack.pins.to_json(), allow_remote_simulated=True)

    srv = UIServer(svc).start()
    ctx = browser.new_context(viewport={"width": 1280, "height": 900}, color_scheme="light")
    page = ctx.new_page()
    faults = clean(page)
    try:
        # 1. Network matching shows basic-mode note linking to Account -> Model.
        page.goto(srv.url + "#/network-matching")
        ready(page, "netmatch")
        link = page.get_by_role("link", name=copy("netmatch.basic_mode_link"))
        expect(link).to_be_visible()
        expect(link).to_have_attribute("href", "#/account?section=models-title")

        # 2. Verify `parts/model_form.js:whereOf()` and `isLoopbackUrl()` directly in browser JS.
        where_results = page.evaluate(
            """async () => {
              const { isLoopbackUrl, whereOf } = await import('/static/js/parts/model_form.js');
              return {
                lm: whereOf({ provider: 'openai_compatible', base_url: 'http://127.0.0.1:1234/v1' }),
                lh: whereOf({ provider: 'openai_compatible', base_url: 'http://localhost:8080/v1' }),
                v6: whereOf({ provider: 'openai_compatible', base_url: 'http://[::1]:8000/v1' }),
                uni: whereOf({ provider: 'openai_compatible', base_url: 'https://llm.example.edu/v1' }),
                ol: whereOf({ provider: 'ollama' }),
                userinfo: isLoopbackUrl('http://user@127.0.0.1:1234/v1'),
                query: isLoopbackUrl('http://127.0.0.1:1234/v1?x=1'),
                frag: isLoopbackUrl('http://127.0.0.1:1234/v1#frag'),
              };
            }"""
        )
        assert where_results == {
            "lm": "local",
            "lh": "local",
            "v6": "local",
            "uni": "university",
            "ol": "local",
            "userinfo": False,
            "query": False,
            "frag": False,
        }

        # 3. Click the basic-mode link -> lands on Account -> Model, open "Choose a model",
        #    verify detected servers (LM Studio & llama.cpp) + custom disclosure + Test & Connect!
        link.click()
        ready(page, "account")
        page.get_by_role("button", name="Choose a model").click()
        expect(page.get_by_text("LM Studio", exact=True)).to_be_visible()
        expect(page.get_by_text("llama.cpp (llama-server)", exact=True)).to_be_visible()

        # Open "Use another local model server" disclosure and test + connect a custom loopback URL.
        page.get_by_text(copy("models.local_other")).click()
        page.get_by_label(copy("models.local_url")).fill("http://127.0.0.1:1234")
        page.get_by_label(copy("models.local_custom_model")).fill("qwen2.5-7b-instruct")
        page.get_by_role("button", name=copy("models.local_test")).click()
        expect(page.get_by_text("Connected (")).to_be_visible()
        page.locator(".ag-local-custom").get_by_role("button", name=copy("models.add_use")).click()
        expect(page.get_by_text("A local model keeps all text on this computer.")).to_be_visible()

        # 4. Return to Network matching: basic-mode note is gone (now local_llm)!
        page.goto(srv.url.split("/open/")[0] + "/#/network-matching")
        ready(page, "netmatch")
        expect(page.get_by_role("link", name=copy("netmatch.basic_mode_link"))).to_have_count(0)
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        assert faults == []
    finally:
        ctx.close()
        srv.stop()
