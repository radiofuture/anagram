"""Tests for Plan T1:
1. Smarter in-TEE Judge (`coffeehouse.v3`, strict `json_schema`, privacy wall discarding
   `bridge_a`/`bridge_b`, backward-compatible legacy 3-key replies, guarded overlapping-type
   canonical tie-break, `judge_score` ranking + canonical-JSON-safe `ledger.waiting` round-trip).
2. Optional CPU ONNX Cross-Encoder Reranker (`FastReranker`, `OnnxReranker`, bidirectional
   `role="screen"` descriptor parity, Stage 1.5 candidate reduction with per-node Sybil
   diversity, CLI `--screen-*` & `operator.py` wiring, `ANAGRAM_ENCLAVE_SCREEN_*` validation,
   and `Dockerfile.enclave` invariants).
3. Tuple-preserving vectorized Tier-1 Stage 1 (`Vectors` compact `int8` NumPy storage,
   batch `embed_lines()`, BLAS `SGEMV`/`SGEMM` scoring across Tracks A/B/C, cosine parity,
   Rule 7.1 `.fill(0)` erasure, lock-free `VectorsSnapshot`, and 500-party Stage-1 speed).
"""

from __future__ import annotations

import json
import math
import sys
import threading
import time
from collections.abc import Sequence
from pathlib import Path

import gcpkit
import httpx
import numpy as np
import pytest
from fastapi.testclient import TestClient

from anagram.core.canonical import JsonObject, canonical_json
from anagram.models.rerank import DEFAULT_MODEL as DEFAULT_FAST_RERANK_MODEL
from anagram.models.rerank import FastReranker, RerankerError
from anagram.network.matching.enclave.funnel import (
    DEFAULT_JUDGE_SCORE,
    DEFAULT_SCREEN_TOP_K,
    SCORE_SCALE,
    SCREEN_BATCH_SIZE,
    Embedder,
    Engines,
    MayProposeSnapshot,
    PackMatch,
    Party,
    Reranker,
    Rules,
    Side,
    SweepPlan,
    Vectors,
    cosine,
    line_digest,
)
from anagram.network.matching.enclave.ledger import Ledger, Subject, pair_key
from anagram.network.matching.enclave.real_engines import (
    DEFAULT_SCREEN_MODEL,
    JUDGE_PROMPT_VERSION,
    JUDGE_SYSTEM_PROMPT,
    MAX_JUDGE_BRIDGE_CHARS,
    MAX_JUDGE_TOKENS,
    LlmJointJudge,
    OnnxEmbedder,
    OnnxReranker,
    engines_from_env,
    fingerprint_model_path,
    judge_json_schema,
    judge_llama_cpp_response_format,
    judge_response_format,
    parse_judge_reply,
    real_engines,
    real_model_descriptors,
)
from anagram.network.matching.enclave.simulated_engines import (
    FakeEmbedder,
    FakeJointJudge,
    model_descriptors,
    simulated_engines,
)
from anagram.network.matching.enclave.vector_index import (
    VectorIndex,
    VectorIndexSnapshot,
    int8_matrix,
)
from anagram.network.matching.hosting.clients import HttpLog
from anagram.network.matching.hosting.log import LogService, log_app
from anagram.network.matching.hosting.tools.network import init_network
from anagram.network.matching.hosting.tools.operator import (
    DEFAULT_GCP_CONTAINER_ARGS,
    Operator,
    ReleaseFile,
    gcp_descriptors,
)
from anagram.network.matching.trust import descriptor as dsc
from anagram.network.matching.trust.devtrust import SimulatedLog, WitnessKeys
from anagram.network.matching.trust.profiles.gcp import PROFILE as GCP_PROFILE
from anagram.shell.cli import enclave as enclave_cli
from anagram.shell.cli.main import main

NOW = 1_795_608_000
REPO_ROOT = Path(__file__).resolve().parents[1]
T_RF = "research_fit"
T_MH = "method_help"
T_DS = "data_share"


def _node(label: str) -> JsonObject:
    return {
        "affiliation": f"Institute {label}",
        "domain": f"inst-{label}.example.org",
        "id": f"node-{label:0<32}",
        "ror": f"0abc{label:0<5}",
    }


def _line(
    lid: str,
    text: str,
    *,
    cls: str = "method",
    kinds: list[str] | None = None,
    scope: str = "both",
) -> JsonObject:
    return {
        "class": cls,
        "concepts": [],
        "id": lid,
        "scope": scope,
        "text": text,
        "types": kinds or [T_RF],
    }


def _pack(
    *,
    offers: list[JsonObject],
    wants: list[JsonObject],
    protocols: list[str] | None = None,
    readings: list[JsonObject] | None = None,
    topics: list[int] | None = None,
    weekly_cap: int = 3,
    version: int = 1,
) -> JsonObject:
    protos = protocols or [T_RF]
    return {
        "block": {"hide": [], "people": []},
        "charter": {
            "disclosure": "d0",
            "protocols": protos,
            "rules": {p: "any" for p in protos},
            "weekly_cap": weekly_cap,
        },
        "deny": {"domains": [], "nodes": [], "rors": []},
        "lines": {"offers": offers, "wants": wants},
        "readings": readings or [],
        "topics": topics or [],
        "version": version,
    }


def _party(subj_hex: str, node_label: str, pack: JsonObject) -> Party:
    return Party(subj_hex, f"pid:{subj_hex}", _node(node_label), pack)


def _ledger(*parties: Party) -> Ledger:
    led = Ledger()
    for p in parties:
        led.subjects[p.subject] = Subject(
            version=int(p.pack["version"]),
            pack=p.pack,
            changed=True,
            reply_key="11" * 32,
        )
    return led


def _make_weights(tmp_path: Path) -> tuple[Path, Path, Path]:
    embed_dir = tmp_path / "embed"
    embed_dir.mkdir(exist_ok=True)
    (embed_dir / "model.onnx").write_bytes(b"t1-embed-onnx")
    screen_dir = tmp_path / "screen"
    screen_dir.mkdir(exist_ok=True)
    (screen_dir / "model.onnx").write_bytes(b"t1-screen-onnx")
    judge_file = tmp_path / "judge.gguf"
    judge_file.write_bytes(b"t1-judge-gguf")
    return embed_dir, screen_dir, judge_file


def _chat_response(content: str) -> httpx.Response:
    return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})


# =============================================================================
# 1. Smarter in-TEE Judge (coffeehouse.v3)
# =============================================================================


def test_judge_v3_json_schema_payload_for_http_and_llama_cpp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, _, judge_file = _make_weights(tmp_path)
    assert JUDGE_PROMPT_VERSION == "coffeehouse.v3"
    assert MAX_JUDGE_TOKENS == 224
    assert "bridge_a" in JUDGE_SYSTEM_PROMPT
    assert "bridge_b" in JUDGE_SYSTEM_PROMPT
    assert "score" in JUDGE_SYSTEM_PROMPT

    sa = Side(wants=(_line("w01", "Need cryo-EM", kinds=[T_MH, T_RF]),), offers=())
    sb = Side(wants=(), offers=(_line("o01", "Offer cryo-EM", kinds=[T_MH, T_RF]),))
    kinds = [T_RF, T_MH]
    expected_schema = judge_json_schema(kinds)
    expected_http_fmt = judge_response_format(kinds)
    expected_llama_fmt = judge_llama_cpp_response_format(kinds)
    assert expected_http_fmt["type"] == "json_schema"
    assert expected_http_fmt["json_schema"]["strict"] is True
    assert expected_http_fmt["json_schema"]["schema"] == expected_schema
    assert expected_llama_fmt == {"schema": expected_schema, "type": "json_object"}
    assert expected_schema["additionalProperties"] is False
    assert expected_schema["required"] == [
        "bridge_a",
        "bridge_b",
        "fit_a",
        "fit_b",
        "score",
        "type",
    ]
    assert expected_schema["properties"]["bridge_a"]["maxLength"] == MAX_JUDGE_BRIDGE_CHARS
    assert expected_schema["properties"]["score"] == {"enum": [1, 2, 3, 4, 5], "type": "integer"}
    assert expected_schema["properties"]["type"]["enum"] == [T_MH, T_RF]

    # 1. Loopback OpenAI-compatible HTTP payload
    http_payloads: list[JsonObject] = []

    def http_handler(req: httpx.Request) -> httpx.Response:
        http_payloads.append(json.loads(req.content))
        return _chat_response(
            json.dumps(
                {
                    "bridge_a": "B offers cryo-EM grid prep for A",
                    "bridge_b": "A shares purified protein for B",
                    "fit_a": "fit",
                    "fit_b": "fit",
                    "score": 5,
                    "type": T_MH,
                }
            )
        )

    http_judge = LlmJointJudge(
        model="qwen2.5:7b",
        model_path=judge_file,
        base_url="http://127.0.0.1:8000",
        transport=httpx.MockTransport(http_handler),
    )
    try:
        out_http = http_judge.decide(sa, sb, kinds)
    finally:
        http_judge.close()
    assert out_http == {"fit_a": "fit", "fit_b": "fit", "score": 5, "type": T_MH}
    assert http_payloads[0]["response_format"] == expected_http_fmt
    assert http_payloads[0]["max_tokens"] == 224

    # 2. In-process llama_cpp payload (must use {"type": "json_object", "schema": ...} for GBNF!)
    llama_kwargs: list[dict[str, object]] = []

    class _FakeLlama:
        def __init__(self, **_kw: object) -> None:
            pass

        def create_chat_completion(self, **kwargs: object) -> JsonObject:
            llama_kwargs.append(dict(kwargs))
            return {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "bridge_a": "B unblocks A",
                                    "bridge_b": "A unblocks B",
                                    "fit_a": "fit",
                                    "fit_b": "fit",
                                    "score": 4,
                                    "type": T_RF,
                                }
                            )
                        }
                    }
                ]
            }

    fake_mod = type("FakeLlamaMod", (), {"Llama": _FakeLlama})()
    monkeypatch.setattr(
        "importlib.util.find_spec", lambda name: object() if name == "llama_cpp" else None
    )
    monkeypatch.setattr(
        "importlib.import_module", lambda name: fake_mod if name == "llama_cpp" else None
    )
    local_judge = LlmJointJudge(model="qwen2.5:7b", model_path=judge_file)
    out_local = local_judge.decide(sa, sb, kinds)
    assert out_local == {"fit_a": "fit", "fit_b": "fit", "score": 4, "type": T_RF}
    assert llama_kwargs[0]["response_format"] == expected_llama_fmt
    assert llama_kwargs[0]["max_tokens"] == 224


@pytest.mark.parametrize(
    "raw",
    [
        # Extra key on legacy 3-key
        '{"fit_a": "fit", "fit_b": "fit", "type": "research_fit", "reason": "leak"}',
        # Extra key on v3 6-key
        json.dumps(
            {
                "bridge_a": "ok",
                "bridge_b": "ok",
                "fit_a": "fit",
                "fit_b": "fit",
                "reason": "extra",
                "score": 4,
                "type": T_RF,
            }
        ),
        # Partial v3 (missing bridge_b)
        json.dumps({"bridge_a": "ok", "fit_a": "fit", "fit_b": "fit", "score": 4, "type": T_RF}),
        # Score bool (True/False must be rejected!)
        json.dumps(
            {
                "bridge_a": "ok",
                "bridge_b": "ok",
                "fit_a": "fit",
                "fit_b": "fit",
                "score": True,
                "type": T_RF,
            }
        ),
        # Score float
        json.dumps(
            {
                "bridge_a": "ok",
                "bridge_b": "ok",
                "fit_a": "fit",
                "fit_b": "fit",
                "score": 4.5,
                "type": T_RF,
            }
        ),
        # Score out of range (0 and 6)
        json.dumps(
            {
                "bridge_a": "ok",
                "bridge_b": "ok",
                "fit_a": "fit",
                "fit_b": "fit",
                "score": 0,
                "type": T_RF,
            }
        ),
        json.dumps(
            {
                "bridge_a": "ok",
                "bridge_b": "ok",
                "fit_a": "fit",
                "fit_b": "fit",
                "score": 6,
                "type": T_RF,
            }
        ),
        # bridge_a exceeds 160 chars
        json.dumps(
            {
                "bridge_a": "x" * (MAX_JUDGE_BRIDGE_CHARS + 1),
                "bridge_b": "ok",
                "fit_a": "fit",
                "fit_b": "fit",
                "score": 4,
                "type": T_RF,
            }
        ),
        # bridge_b non-string
        json.dumps(
            {
                "bridge_a": "ok",
                "bridge_b": None,
                "fit_a": "fit",
                "fit_b": "fit",
                "score": 4,
                "type": T_RF,
            }
        ),
    ],
)
def test_parse_judge_reply_v3_strict_fail_closed(raw: str) -> None:
    out = parse_judge_reply(raw, [T_RF, T_MH])
    assert out == {"fit_a": "pass", "fit_b": "pass", "type": T_RF}
    assert "score" not in out
    assert "bridge_a" not in out
    assert "bridge_b" not in out


def test_bridge_scratchpad_never_leaks_to_proposal_decisions_ledger_or_logs(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _, _, judge_file = _make_weights(tmp_path)
    canary_a = "SECRET_BRIDGE_A_CANARY_98765"
    canary_b = "SECRET_BRIDGE_B_CANARY_54321"

    def v3_complete(_sys: str, _usr: str) -> str:
        return json.dumps(
            {
                "bridge_a": canary_a,
                "bridge_b": canary_b,
                "fit_a": "fit",
                "fit_b": "fit",
                "score": 5,
                "type": T_RF,
            }
        )

    a = _party(
        "a" * 64,
        "a",
        _pack(
            offers=[_line("o01", "Cryo-EM single particle workflow")],
            wants=[_line("w01", "Native mass spectrometry calibration")],
            weekly_cap=1,
        ),
    )
    b = _party(
        "b" * 64,
        "b",
        _pack(
            offers=[_line("o01", "Native mass spectrometry calibration")],
            wants=[_line("w01", "Cryo-EM single particle workflow")],
            weekly_cap=1,
        ),
    )
    c = _party(
        "c" * 64,
        "c",
        _pack(
            offers=[_line("o01", "Native mass spectrometry calibration")],
            wants=[_line("w01", "Cryo-EM single particle workflow")],
            weekly_cap=1,
        ),
    )
    parties = {p.subject: p for p in (a, b, c)}
    led = _ledger(a, b, c)
    judge = LlmJointJudge(model="qwen2.5:7b", model_path=judge_file, complete_fn=v3_complete)
    pm = PackMatch(Engines(Vectors(FakeEmbedder()), judge), Rules(1, 1, 3, 7))

    with caplog.at_level("DEBUG"):
        direct = judge.decide(
            Side(wants=(a.pack["lines"]["wants"][0],), offers=()),
            Side(wants=(), offers=(b.pack["lines"]["offers"][0],)),
            [T_RF],
        )
        sw = pm.sweep(led, parties, NOW)

    assert "bridge_a" not in direct and "bridge_b" not in direct
    assert len(sw.proposals) >= 1
    assert len(led.waiting) >= 1  # a's cap=1 pushes second pair into waiting

    dumped = (
        json.dumps(direct)
        + repr(sw.proposals)
        + repr(sw.decisions.rows)
        + canonical_json(led.to_json()).decode("utf-8")
        + caplog.text
    )
    assert canary_a not in dumped
    assert canary_b not in dumped


def test_judge_score_ranks_proposals_and_survives_ledger_waiting_round_trip(
    tmp_path: Path,
) -> None:
    _, _, judge_file = _make_weights(tmp_path)
    alice = _party(
        "a" * 64,
        "a",
        _pack(
            offers=[_line("o01", "Cryo-EM protein structure determination")],
            wants=[_line("w01", "Molecular dynamics membrane simulations")],
            weekly_cap=1,
        ),
    )
    # Bob: exact lexical match (high stage-1 score ~1.0) but low judge_score (2 & 3 -> avg 2.5)
    bob = _party(
        "b" * 64,
        "b",
        _pack(
            offers=[_line("o01", "Molecular dynamics membrane simulations")],
            wants=[_line("w01", "Cryo-EM protein structure determination")],
            weekly_cap=2,
        ),
    )
    # Carol: partial lexical match (lower stage-1 score) but highest judge_score (5 & 5 -> 5.0)
    carol = _party(
        "c" * 64,
        "c",
        _pack(
            offers=[_line("o01", "Molecular dynamics simulations lipid bilayer")],
            wants=[_line("w01", "Cryo-EM protein imaging")],
            weekly_cap=2,
        ),
    )
    # Dave: partial lexical match, lowest judge_score (2 & 2 -> 2.0)
    dave = _party(
        "d" * 64,
        "d",
        _pack(
            offers=[_line("o01", "Molecular dynamics membrane simulations extra")],
            wants=[_line("w01", "Cryo-EM protein structure determination extra")],
            weekly_cap=2,
        ),
    )
    parties = {p.subject: p for p in (alice, bob, carol, dave)}
    led = _ledger(alice, bob, carol, dave)

    bob_calls = 0

    def scored_judge(_sys: str, user: str) -> str:
        nonlocal bob_calls
        if "lipid bilayer" in user:
            return json.dumps(
                {
                    "bridge_a": "strong bridge",
                    "bridge_b": "strong bridge",
                    "fit_a": "fit",
                    "fit_b": "fit",
                    "score": 5,
                    "type": T_RF,
                }
            )
        if "extra" in user:
            return json.dumps(
                {
                    "bridge_a": "weak bridge",
                    "bridge_b": "weak bridge",
                    "fit_a": "fit",
                    "fit_b": "fit",
                    "score": 2,
                    "type": T_RF,
                }
            )
        # Bob: call 1 returns 2, call 2 returns 3 -> average 2.5
        bob_calls += 1
        sc = 2 if bob_calls % 2 == 1 else 3
        return json.dumps(
            {
                "bridge_a": "medium bridge",
                "bridge_b": "medium bridge",
                "fit_a": "fit",
                "fit_b": "fit",
                "score": sc,
                "type": T_RF,
            }
        )

    judge = LlmJointJudge(model="qwen2.5:7b", model_path=judge_file, complete_fn=scored_judge)
    pm = PackMatch(Engines(Vectors(FakeEmbedder()), judge), Rules(1, 1, 3, 7))
    sw = pm.sweep(led, parties, NOW)

    # Alice has weekly_cap=1; Carol (judge_score=5.0) MUST beat Bob (judge_score=2.5)
    # despite Bob having higher Stage-1 cosine!
    alice_props = [p for p in sw.proposals if alice.subject in (p.a, p.b)]
    assert len(alice_props) == 1
    assert alice_props[0].b == carol.subject
    assert alice_props[0].judge_score == pytest.approx(5.0)

    # Bob's waiting entry persists integer-scaled judge_score (zero floats in canonical JSON!).
    bob_key = pair_key(alice.subject, bob.subject, T_RF)
    dave_key = pair_key(alice.subject, dave.subject, T_RF)
    assert bob_key in led.waiting
    assert dave_key in led.waiting
    assert type(led.waiting[bob_key]["judge_score"]) is int
    assert led.waiting[bob_key]["judge_score"] == round(2.5 * SCORE_SCALE)
    assert led.waiting[dave_key]["judge_score"] == round(2.0 * SCORE_SCALE)
    # Canonical JSON round-trip must succeed with zero floats.
    raw_state = canonical_json(led.to_json())
    restored = Ledger.from_json(json.loads(raw_state))
    assert restored.waiting[bob_key]["judge_score"] == round(2.5 * SCORE_SCALE)

    # Next week: waiting pairs reload with exact judge_score; Bob (2.5) beats Dave (2.0).
    seq = 0

    def next_id() -> str:
        nonlocal seq
        seq += 1
        return f"prop-{seq:04d}"

    for p in sw.proposals:
        led.propose(p.a, p.b, p.kind, p.reasons, NOW, next_id, nodes=p.nodes)
    reloaded = pm.waiting(restored, parties, NOW + 8 * 86_400, set())
    by_peer = {p.b: p for p in reloaded if p.a == alice.subject}
    assert by_peer[bob.subject].judge_score == pytest.approx(2.5)
    assert by_peer[dave.subject].judge_score == pytest.approx(2.0)
    ranked_next = pm.rank(restored, parties, reloaded, NOW + 8 * 86_400)
    alice_next = [p for p in ranked_next if alice.subject in (p.a, p.b)]
    assert len(alice_next) == 1
    assert alice_next[0].b == bob.subject

    # Legacy waiting entry without "judge_score" key defaults cleanly to 3.0.
    del restored.waiting[dave_key]["judge_score"]
    reloaded_legacy = pm.waiting(restored, parties, NOW + 8 * 86_400, set())
    by_peer_legacy = {p.b: p for p in reloaded_legacy if p.a == alice.subject}
    assert by_peer_legacy[dave.subject].judge_score == pytest.approx(DEFAULT_JUDGE_SCORE)


@pytest.mark.parametrize("order", [(T_RF, T_MH), (T_MH, T_RF)])
def test_guarded_overlapping_type_canonical_tie_break_and_rejections(
    tmp_path: Path, order: tuple[str, str]
) -> None:
    _, _, judge_file = _make_weights(tmp_path)
    alice = _party(
        "a" * 64,
        "a",
        _pack(
            offers=[_line("o01", "Cryo-EM workflow", kinds=[T_RF, T_MH, T_DS])],
            wants=[_line("w01", "Mass spec workflow", kinds=[T_RF, T_MH, T_DS])],
            protocols=[T_RF, T_MH, T_DS],
        ),
    )
    bob = _party(
        "b" * 64,
        "b",
        _pack(
            offers=[_line("o01", "Mass spec workflow", kinds=[T_RF, T_MH, T_DS])],
            wants=[_line("w01", "Cryo-EM workflow", kinds=[T_RF, T_MH, T_DS])],
            protocols=[T_RF, T_MH, T_DS],
        ),
    )
    parties = {alice.subject: alice, bob.subject: bob}

    # Case 1: Mutual fit + {research_fit, method_help} in EITHER order -> resolves to method_help!
    calls = 0

    def flip_overlap(_sys: str, _usr: str) -> str:
        nonlocal calls
        calls += 1
        kind = order[0] if calls % 2 == 1 else order[1]
        sc = 4 if calls % 2 == 1 else 5
        return json.dumps(
            {
                "bridge_a": "b helps a",
                "bridge_b": "a helps b",
                "fit_a": "fit",
                "fit_b": "fit",
                "score": sc,
                "type": kind,
            }
        )

    led1 = _ledger(alice, bob)
    pm1 = PackMatch(
        Engines(
            Vectors(FakeEmbedder()),
            LlmJointJudge(model="qwen", model_path=judge_file, complete_fn=flip_overlap),
        ),
        Rules(1, 1, 3, 7),
    )
    sw1 = pm1.sweep(led1, parties, NOW)
    assert sw1.disagreements == 0
    assert len(sw1.proposals) == 1
    assert sw1.proposals[0].kind == T_MH
    assert sw1.proposals[0].judge_score == pytest.approx(4.5)

    # Case 2: Non-overlapping type flip (research_fit vs data_share) MUST fail closed!
    calls2 = 0

    def flip_non_overlap(_sys: str, _usr: str) -> str:
        nonlocal calls2
        calls2 += 1
        kind = T_RF if calls2 % 2 == 1 else T_DS
        return json.dumps({"fit_a": "fit", "fit_b": "fit", "type": kind})

    led2 = _ledger(alice, bob)
    pm2 = PackMatch(
        Engines(
            Vectors(FakeEmbedder()),
            LlmJointJudge(model="qwen", model_path=judge_file, complete_fn=flip_non_overlap),
        ),
        Rules(1, 1, 3, 7),
    )
    sw2 = pm2.sweep(led2, parties, NOW)
    assert sw2.proposals == []
    assert sw2.disagreements == 1

    # Case 3: Fit/pass flip on call 2 MUST still fail closed even with overlapping types!
    calls3 = 0

    def flip_fit_pass(_sys: str, _usr: str) -> str:
        nonlocal calls3
        calls3 += 1
        if calls3 % 2 == 1:
            return json.dumps({"fit_a": "fit", "fit_b": "fit", "type": T_RF})
        return json.dumps({"fit_a": "pass", "fit_b": "fit", "type": T_MH})

    led3 = _ledger(alice, bob)
    pm3 = PackMatch(
        Engines(
            Vectors(FakeEmbedder()),
            LlmJointJudge(model="qwen", model_path=judge_file, complete_fn=flip_fit_pass),
        ),
        Rules(1, 1, 3, 7),
    )
    sw3 = pm3.sweep(led3, parties, NOW)
    assert sw3.proposals == []
    assert sw3.disagreements == 1

    # Case 4: Guard when canonical "method_help" is NOT in candidates!
    verdict_no_cand, status_no_cand = pm1._judge_checked(
        alice,
        bob,
        [T_RF, T_MH],
        candidates={(alice.subject, bob.subject, T_RF): [(1.0, alice.subject, "o01")]},
    )
    assert verdict_no_cand is None
    assert status_no_cand == "disagreement"


# =============================================================================
# 2. Optional CPU ONNX Cross-Encoder Reranker (`screen` role)
# =============================================================================


def test_fast_reranker_offline_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert DEFAULT_FAST_RERANK_MODEL == DEFAULT_SCREEN_MODEL
    # Missing local model fails closed with RerankerError
    missing_dir = tmp_path / "empty-screen"
    missing_dir.mkdir()
    rr = FastReranker(model=DEFAULT_SCREEN_MODEL, cache_dir=missing_dir, local_files_only=True)
    with pytest.raises(RerankerError):
        rr.rerank_pairs([("a", "b")])
    assert rr.rerank_pairs([]) == []

    # Mock TextCrossEncoder verifies cache_dir + local_files_only=True propagation
    init_kwargs: list[dict[str, object]] = []

    class _FakeCrossEncoder:
        def __init__(self, *, model_name: str, **kwargs: object) -> None:
            init_kwargs.append({"model_name": model_name, **kwargs})

        def rerank_pairs(
            self, pairs: Sequence[tuple[str, str]], batch_size: int = 64
        ) -> list[float]:
            assert batch_size > 0
            return [float(len(a) + len(b)) for a, b in pairs]

    fake_ce_mod = type("FakeCEMod", (), {"TextCrossEncoder": _FakeCrossEncoder})()
    monkeypatch.setitem(sys.modules, "fastembed.rerank.cross_encoder", fake_ce_mod)
    rr_ok = FastReranker(model=DEFAULT_SCREEN_MODEL, cache_dir=missing_dir, local_files_only=True)
    scores = rr_ok.rerank_pairs([("cryo", "em"), ("mass", "spec")])
    assert scores == [6.0, 8.0]
    assert init_kwargs == [
        {
            "model_name": DEFAULT_SCREEN_MODEL,
            "cache_dir": str(missing_dir),
            "local_files_only": True,
        }
    ]


def test_bidirectional_screen_descriptor_parity_and_env_validation(tmp_path: Path) -> None:
    embed_dir, screen_dir, judge_file = _make_weights(tmp_path)

    emb = OnnxEmbedder(dim=8, model_path=embed_dir, embed_fn=lambda t: [[1.0] * 8 for _ in t])
    judge = LlmJointJudge(
        model="qwen2.5:7b",
        model_path=judge_file,
        complete_fn=lambda _s, _u: '{"fit_a":"pass","fit_b":"pass","type":"research_fit"}',
    )
    screen = OnnxReranker(
        model=DEFAULT_SCREEN_MODEL,
        model_path=screen_dir,
        rerank_fn=lambda pairs: [0.5] * len(pairs),
    )
    assert screen.digest == fingerprint_model_path(screen_dir)

    descs_with_screen = real_model_descriptors(emb, judge, screen=screen)
    descs_without_screen = real_model_descriptors(emb, judge)
    assert len(descs_with_screen) == 3
    assert len(descs_without_screen) == 2

    factory_with_screen = real_engines(
        "qwen2.5:7b",
        judge_model_path=judge_file,
        judge_complete_fn=judge.complete_fn,
        embed_dim=8,
        embed_model_path=embed_dir,
        embed_fn=emb.embed_fn,
        screen_model=DEFAULT_SCREEN_MODEL,
        screen_model_path=screen_dir,
        screen_fn=screen.rerank_fn,
        screen_top_k=7,
    )
    factory_no_screen = real_engines(
        "qwen2.5:7b",
        judge_model_path=judge_file,
        judge_complete_fn=judge.complete_fn,
        embed_dim=8,
        embed_model_path=embed_dir,
        embed_fn=emb.embed_fn,
    )

    # 1. With screen configured -> accepts matching 3 descriptors
    eng = factory_with_screen(descs_with_screen)
    assert eng.screen is not None
    assert eng.screen_top_k == 7

    # 2. With screen configured -> refuses release missing role="screen"
    with pytest.raises(ValueError, match="screen reranker"):
        factory_with_screen(descs_without_screen)

    # 3. With screen configured -> refuses mismatched screen digest
    bad_digest_descs = [
        d
        if d["body"]["role"] != "screen"
        else {**d, "body": {**d["body"], "digest": "sha256:" + "0" * 64}}
        for d in descs_with_screen
    ]
    with pytest.raises(ValueError, match="screen reranker digest"):
        factory_with_screen(bad_digest_descs)

    # 4. With screen configured -> refuses mismatched screen name
    bad_name_descs = [
        d
        if d["body"]["role"] != "screen"
        else {**d, "body": {**d["body"], "name": "other/reranker"}}
        for d in descs_with_screen
    ]
    with pytest.raises(ValueError, match="screen reranker"):
        factory_with_screen(bad_name_descs)

    # 5. Without screen configured -> refuses ANY release that declares role="screen"!
    assert factory_no_screen(descs_without_screen).screen is None
    with pytest.raises(ValueError, match="declares a screen reranker"):
        factory_no_screen(descs_with_screen)

    # 6. simulated_engines also refuses unexpected role="screen"!
    sim_with_screen = [
        *model_descriptors(),
        {
            "body": {"digest": screen.digest, "name": screen.name, "role": "screen"},
            "kind": "model",
            "schema": dsc.SCHEMA,
        },
    ]
    with pytest.raises(ValueError, match="declares a screen reranker"):
        simulated_engines(sim_with_screen)

    # 7. engines_from_env validation for ANAGRAM_ENCLAVE_SCREEN_*
    base_env = {
        "ANAGRAM_ENCLAVE_ENGINE": "real",
        "ANAGRAM_ENCLAVE_EMBED_MODEL_PATH": str(embed_dir),
        "ANAGRAM_ENCLAVE_JUDGE_MODEL": "qwen2.5:7b",
        "ANAGRAM_ENCLAVE_JUDGE_MODEL_PATH": str(judge_file),
        "ANAGRAM_ENCLAVE_JUDGE_URL": "http://127.0.0.1:8000",
    }
    # Valid screen env
    f_env = engines_from_env(
        {
            **base_env,
            "ANAGRAM_ENCLAVE_SCREEN_MODEL": DEFAULT_SCREEN_MODEL,
            "ANAGRAM_ENCLAVE_SCREEN_MODEL_PATH": str(screen_dir),
            "ANAGRAM_ENCLAVE_SCREEN_TOP_K": "9",
        }
    )
    e_env = f_env(
        real_model_descriptors(
            OnnxEmbedder(model_path=embed_dir),
            LlmJointJudge(
                model="qwen2.5:7b", model_path=judge_file, base_url="http://127.0.0.1:8000"
            ),
            screen=OnnxReranker(model=DEFAULT_SCREEN_MODEL, model_path=screen_dir),
        )
    )
    assert e_env.screen is not None
    assert e_env.screen_top_k == 9

    # Fail closed on bad ANAGRAM_ENCLAVE_SCREEN_TOP_K values
    for bad_k in ("0", "-1", "201", "abc", "12.5"):
        with pytest.raises(ValueError):
            engines_from_env({**base_env, "ANAGRAM_ENCLAVE_SCREEN_TOP_K": bad_k})

    # Fail closed if only one of SCREEN_MODEL / SCREEN_MODEL_PATH is set
    with pytest.raises(ValueError, match="must both be set"):
        engines_from_env({**base_env, "ANAGRAM_ENCLAVE_SCREEN_MODEL": DEFAULT_SCREEN_MODEL})
    with pytest.raises(ValueError, match="must both be set"):
        engines_from_env({**base_env, "ANAGRAM_ENCLAVE_SCREEN_MODEL_PATH": str(screen_dir)})


def test_stage1_5_reranker_reduces_judge_calls_with_per_node_sybil_diversity(
    tmp_path: Path,
) -> None:
    _, _, judge_file = _make_weights(tmp_path)

    # Alice (changed) matches 15 Sybils on malicious node M + 3 honest peers on H1 + 3 on H2.
    alice = _party(
        "0" * 64,
        "a",
        _pack(
            offers=[_line("o01", "Cryo-EM reconstruction pipeline")],
            wants=[_line("w01", "Membrane protein biochemistry protocol")],
        ),
    )
    parties: dict[str, Party] = {alice.subject: alice}
    sybil_subjects: set[str] = set()
    honest_h1: set[str] = set()
    honest_h2: set[str] = set()

    for i in range(15):
        subj = f"1{i:063x}"
        sybil_subjects.add(subj)
        parties[subj] = _party(
            subj,
            "m",
            _pack(
                offers=[_line("o01", f"SYBIL_{i:02d} Membrane protein biochemistry protocol")],
                wants=[_line("w01", f"SYBIL_{i:02d} Cryo-EM reconstruction pipeline")],
            ),
        )
    for i in range(3):
        subj1 = f"2{i:063x}"
        honest_h1.add(subj1)
        parties[subj1] = _party(
            subj1,
            "h1",
            _pack(
                offers=[_line("o01", f"HONEST_H1_{i:02d} Membrane protein biochemistry protocol")],
                wants=[_line("w01", f"HONEST_H1_{i:02d} Cryo-EM reconstruction pipeline")],
            ),
        )
        subj2 = f"3{i:063x}"
        honest_h2.add(subj2)
        parties[subj2] = _party(
            subj2,
            "h2",
            _pack(
                offers=[_line("o01", f"HONEST_H2_{i:02d} Membrane protein biochemistry protocol")],
                wants=[_line("w01", f"HONEST_H2_{i:02d} Cryo-EM reconstruction pipeline")],
            ),
        )

    class _FakeSybilScoringReranker(Reranker):
        name = "fake-screen"
        digest = "sha256:" + "1" * 64

        def __init__(self) -> None:
            self.batches: list[list[tuple[str, str]]] = []

        def score_pairs(self, pairs: Sequence[tuple[str, str]]) -> list[float]:
            self.batches.append(list(pairs))
            out: list[float] = []
            for a_txt, b_txt in pairs:
                joined = f"{a_txt} {b_txt}"
                # Sybils get inflated cross-encoder score 10.0; honest nodes get 5.0!
                out.append(10.0 if "SYBIL_" in joined else 5.0)
            return out

    judged_peers: list[str] = []

    def tracking_judge(_sys: str, user: str) -> str:
        for tag in ("SYBIL_", "HONEST_H1_", "HONEST_H2_"):
            if tag in user:
                judged_peers.append(tag)
                break
        return '{"fit_a": "pass", "fit_b": "pass", "type": "research_fit"}'

    reranker = _FakeSybilScoringReranker()
    judge = LlmJointJudge(model="qwen", model_path=judge_file, complete_fn=tracking_judge)
    engines = Engines(
        Vectors(FakeEmbedder()),
        judge,
        stage1_max_peers=50,
        screen=reranker,
        screen_top_k=6,
    )
    pm = PackMatch(engines, Rules(1, 1, 3, 7))

    # 1. Test via compute_sweep() (production off-lock path)
    led = _ledger(*parties.values())
    for s in parties:
        led.subjects[s].changed = s == alice.subject
    plan = SweepPlan(
        day=1,
        now=NOW,
        journal_ref=object(),
        ledger_ref=led,
        state_gen=0,
        parties=parties,
        changed=frozenset({alice.subject}),
        digests={s: line_digest(p.pack) for s, p in parties.items()},
        decided={},
        may_propose=MayProposeSnapshot.from_ledger(led),
        vector_snapshot=VectorIndexSnapshot(None, {}, None),
    )
    computed = pm.compute_sweep(plan)
    assert len(reranker.batches) == 1
    assert len(reranker.batches[0]) == 21  # all 21 Stage-1 pairs scored in 1 batch
    assert len(computed.decided_updates) == 6  # reduced from 21 down to screen_top_k=6!
    assert len(judged_peers) == 6
    # Round-robin per-node fairness: 2 Sybils (M), 2 honest H1, 2 honest H2!
    assert judged_peers.count("SYBIL_") == 2
    assert judged_peers.count("HONEST_H1_") == 2
    assert judged_peers.count("HONEST_H2_") == 2

    # 2. Verify sweep() path matches identically
    judged_peers.clear()
    reranker.batches.clear()
    led2 = _ledger(*parties.values())
    for s in parties:
        led2.subjects[s].changed = s == alice.subject
    pm.sweep(led2, parties, NOW)
    assert len(judged_peers) == 6
    assert judged_peers.count("HONEST_H1_") == 2
    assert judged_peers.count("HONEST_H2_") == 2
    assert DEFAULT_SCREEN_TOP_K == 12


def test_cli_fingerprint_and_release_screen_wiring(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    embed_dir, screen_dir, judge_file = _make_weights(tmp_path)

    # 1. `anagram enclave fingerprint --screen-path ... --json`
    rc = main(
        [
            "enclave",
            "fingerprint",
            "--embed-path",
            str(embed_dir),
            "--judge-path",
            str(judge_file),
            "--screen-path",
            str(screen_dir),
            "--json",
        ]
    )
    assert rc == 0
    fp_doc = json.loads(capsys.readouterr().out)
    assert fp_doc["embed"] == fingerprint_model_path(embed_dir)
    assert fp_doc["judge"] == fingerprint_model_path(judge_file)
    assert fp_doc["screen"] == fingerprint_model_path(screen_dir)

    # Without --screen-path, JSON output keeps backward-compatible 2 keys
    rc2 = main(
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
    assert rc2 == 0
    fp_no_screen = json.loads(capsys.readouterr().out)
    assert set(fp_no_screen) == {"embed", "judge"}

    # 2. `gcp_descriptors` + `Operator.release_gcp` + CLI `enclave release --screen-model --screen-digest`
    net = init_network(
        tmp_path / "net", "net.example.org", "log.example.org/enclave", profile=GCP_PROFILE
    )
    pins = net.pins()
    sim_log = SimulatedLog(
        pins.origin,
        net.key("log"),
        [
            WitnessKeys(
                w.name,
                net.witness_keys(i)[0],
                net.witness_keys(i)[1],
                w.independent,
                w.reads_entries,
            )
            for i, w in enumerate(pins.witnesses, start=1)
        ],
        pins.roots,
        lambda: gcpkit.T0,
    )
    log_client = TestClient(log_app(LogService(sim_log, lambda: gcpkit.T0)))
    image_cfg = tmp_path / "image.json"
    image_cfg.write_text(
        json.dumps(
            {
                "Config": {
                    "Entrypoint": list(DEFAULT_GCP_CONTAINER_ARGS),
                    "Env": ["HF_HUB_OFFLINE=1", "ANAGRAM_ENCLAVE_ENGINE=real"],
                }
            }
        )
    )
    out_release = tmp_path / "release.json"

    def _fake_operator(_args: object) -> Operator:
        return Operator(net, HttpLog(pins.origin, pins.roots, log_client), [], lambda: gcpkit.T0)

    monkeypatch.setattr(enclave_cli, "_operator", _fake_operator)
    rc_rel = main(
        [
            "enclave",
            "release",
            "--network-dir",
            str(net.dir),
            "--log-url",
            "http://log.test",
            "--out",
            str(out_release),
            "--profile",
            "gcp-cs",
            "--image-digest",
            "sha256:" + "ab" * 32,
            "--image-config",
            str(image_cfg),
            "--project-number",
            "123456",
            "--zone",
            "us-central1-a",
            "--embed-digest",
            fp_doc["embed"],
            "--judge-digest",
            fp_doc["judge"],
            "--screen-model",
            DEFAULT_SCREEN_MODEL,
            "--screen-digest",
            fp_doc["screen"],
        ]
    )
    assert rc_rel == 0
    rf = ReleaseFile.read(out_release)
    screen_descs = [
        d for d in rf.descriptors if d["kind"] == "model" and d["body"]["role"] == "screen"
    ]
    assert len(screen_descs) == 1
    assert screen_descs[0]["body"]["name"] == DEFAULT_SCREEN_MODEL
    assert screen_descs[0]["body"]["digest"] == fp_doc["screen"]
    weight_names = {w["name"] for w in rf.release["weights"]}
    assert DEFAULT_SCREEN_MODEL in weight_names

    # Mismatched half-flags fail closed in both gcp_descriptors and CLI
    with pytest.raises(ValueError, match="screen_model and screen_digest"):
        gcp_descriptors(
            pins.network,
            pins.roster_key,
            embed_digest=fp_doc["embed"],
            judge_digest=fp_doc["judge"],
            screen_model=DEFAULT_SCREEN_MODEL,
        )
    rc_bad = main(
        [
            "enclave",
            "release",
            "--network-dir",
            str(net.dir),
            "--log-url",
            "http://log.test",
            "--out",
            str(tmp_path / "bad.json"),
            "--profile",
            "gcp-cs",
            "--image-digest",
            "sha256:" + "ab" * 32,
            "--image-config",
            str(image_cfg),
            "--project-number",
            "123456",
            "--zone",
            "us-central1-a",
            "--embed-digest",
            fp_doc["embed"],
            "--judge-digest",
            fp_doc["judge"],
            "--screen-model",
            DEFAULT_SCREEN_MODEL,
        ]
    )
    assert rc_bad != 0


def test_dockerfile_enclave_screen_reranker_invariants() -> None:
    text = (REPO_ROOT / "deploy" / "Dockerfile.enclave").read_text(encoding="utf-8")
    assert "ARG SCREEN_MODEL=" in text
    assert "ARG SCREEN_MODEL_SHA256=" in text
    assert "ARG SCREEN_TOP_K=12" in text
    assert 'ANAGRAM_ENCLAVE_SCREEN_MODEL="${SCREEN_MODEL}"' in text
    assert 'ANAGRAM_ENCLAVE_SCREEN_MODEL_PATH="${SCREEN_MODEL:+/models/screen}"' in text
    assert 'ANAGRAM_ENCLAVE_SCREEN_TOP_K="${SCREEN_TOP_K}"' in text
    assert "FastReranker" in text
    assert "OnnxReranker" in text
    assert "LlamaGrammar.from_json_schema" in text
    assert "judge_json_schema" in text
    assert "--screen-path /models/screen" in text
    assert '"tee.launch_policy.allow_env_override"=""' in text


# =============================================================================
# 3. Tuple-Preserving Vectorized Tier-1 Stage 1
# =============================================================================


def test_vectors_tuple_api_int8_storage_cosine_parity_and_fill0_erasure() -> None:
    emb = FakeEmbedder()
    vecs = Vectors(emb)
    sa, sb = "a" * 64, "b" * 64
    t_unique = "Unique cryo-EM tilt series alpha"
    t_shared = "Shared molecular dynamics lipid simulation"
    line_a = _line("o01", t_unique, cls="method")
    line_b = _line("w01", t_shared, cls="method")

    # Tuple-preserving API
    u = vecs.of(t_unique, subject=sa)
    v = vecs.of_line(line_a, subject=sa)
    assert isinstance(u, tuple)
    assert isinstance(v, tuple)
    assert math.sqrt(sum(x * x for x in u)) == pytest.approx(1.0, abs=1e-6)
    assert math.sqrt(sum(x * x for x in v)) == pytest.approx(1.0, abs=1e-6)

    # Compact int8 NumPy storage under the hood
    buf_unique = vecs._cache[t_unique]
    assert isinstance(buf_unique, np.ndarray)
    assert buf_unique.dtype == np.int8
    assert np.any(buf_unique != 0)

    # Shared text ownership + cosine parity vs reference cosine()
    vecs.of(t_shared, subject=sa)
    vecs.of(t_shared, subject=sb)
    buf_shared = vecs._cache[t_shared]
    assert np.any(buf_shared != 0)

    ref_cos = cosine(emb.embed(t_unique), emb.embed(t_shared))
    assert vecs.score_text(t_unique, t_shared) == pytest.approx(ref_cos, abs=1e-6)
    mat = vecs.score_matrix([t_unique, t_shared], [t_unique, t_shared])
    assert mat.shape == (2, 2)
    assert float(mat[0, 0]) == pytest.approx(1.0, abs=1e-6)
    assert float(mat[0, 1]) == pytest.approx(ref_cos, abs=1e-6)
    one_to_many = vecs.score_one_to_many(t_unique, [t_unique, t_shared])
    assert float(one_to_many[1]) == pytest.approx(ref_cos, abs=1e-6)

    # Lock-free immutable snapshot survives live purge_subject() and clear()
    snap = vecs.snapshot()
    snap_int8_ref = snap._vectors_int8
    snap_unit_ref = snap._vectors_unit
    assert np.any(snap_int8_ref != 0)

    # Rule 7.1: purge_subject(sa) zeroes unique buffer with .fill(0) while preserving shared
    assert vecs.purge_subject(sa) is True
    assert np.all(buf_unique == 0)
    assert np.any(buf_shared != 0)  # still owned by sb!

    # Snapshot still scores cleanly even after live purge & clear!
    vecs.of_line(line_b, subject=sb)
    vecs.clear()
    assert np.all(buf_shared == 0)
    assert vecs._cache == {}
    snap_sims = snap.score_matrix([t_unique], [t_shared])
    assert float(snap_sims[0, 0]) == pytest.approx(ref_cos, abs=1e-6)

    # Wiping snapshot zeroes copied buffers too
    snap.wipe()
    assert np.all(snap_int8_ref == 0)
    assert np.all(snap_unit_ref == 0.0)


def test_stage1_uses_batch_embed_lines_and_archive_track_d_compatibility() -> None:
    class _BatchCountingEmbedder(Embedder):
        def __init__(self) -> None:
            self._inner = FakeEmbedder()
            self.single_calls = 0
            self.batch_calls = 0
            self.batch_sizes: list[int] = []

        def embed(self, text: str) -> list[int]:
            self.single_calls += 1
            return self._inner.embed(text)

        def embed_lines(self, lines: Sequence[JsonObject]) -> list[list[int]]:
            self.batch_calls += 1
            self.batch_sizes.append(len(lines))
            return [self._inner.embed(str(ln["text"])) for ln in lines]

    emb = _BatchCountingEmbedder()
    alice = _party(
        "a" * 64,
        "a",
        _pack(
            offers=[
                _line("o01", "Cryo-EM single particle workflow"),
                _line("o02", "Single cell spatial transcriptomics"),
            ],
            wants=[
                _line("w01", "Native mass spectrometry calibration"),
                _line("w02", "Graphene oxide grid passivation"),
            ],
        ),
    )
    bob = _party(
        "b" * 64,
        "b",
        _pack(
            offers=[
                _line("o01", "Native mass spectrometry calibration"),
                _line("o02", "X-ray crystallography diffraction"),
            ],
            wants=[
                _line("w01", "Cryo-EM single particle workflow"),
                _line("w02", "NMR relaxation dispersion"),
            ],
        ),
    )
    vi = VectorIndex()
    card = {
        "class": "method",
        "concepts": [],
        "id": "c01",
        "kind": "solved_problem",
        "scope": "both",
        "text": "Graphene oxide grid passivation protocol",
        "types": [T_RF],
        "year": 2024,
    }
    vi.upsert_subject(
        bob.subject, {"c01": card}, int8_matrix([emb._inner.embed(card["text"])], 256)
    )

    vecs = Vectors(emb)
    pm = PackMatch(Engines(vecs, FakeJointJudge(vecs)), Rules(1, 1, 3, 7), vector_index=vi)
    cands = pm.stage1({alice.subject: alice, bob.subject: bob}, {alice.subject})

    assert (alice.subject, bob.subject, T_RF) in cands
    # Stage 1 warmed both parties in batches of 4 lines (2 wants + 2 offers each),
    # NOT 8 individual single calls!
    assert emb.batch_calls >= 2
    assert 4 in emb.batch_sizes
    assert emb.single_calls == 0


def test_stage1_500_party_vectorized_speed_smoke() -> None:
    """500 parties with vectorized BLAS Tier-1 Stage 1 completes well under 1.0 s."""
    topics_vocab = [
        "cryo electron microscopy vitrification grid",
        "native mass spectrometry protein complex",
        "molecular dynamics lipid bilayer forcefield",
        "single cell spatial transcriptomics atlas",
        "adaptive optics multiphoton calcium imaging",
        "microfluidic droplet sorting high throughput",
        "bayesian variational inference stochastic differential",
        "solid state nuclear magnetic resonance spectroscopy",
        "crispr prime editing hematopoietic stem cells",
        "synchrotron x-ray crystallography beamline phasing",
    ]
    parties: dict[str, Party] = {}
    for i in range(500):
        subj = f"{i:064x}"
        node_lbl = f"n{i % 20}"
        t_offer = topics_vocab[i % len(topics_vocab)]
        t_want = topics_vocab[(i + 3) % len(topics_vocab)]
        parties[subj] = _party(
            subj,
            node_lbl,
            _pack(
                offers=[
                    _line("o01", f"{t_offer} protocol variant {i % 17}"),
                    _line("o02", f"instrument calibration {t_offer} batch {i % 13}"),
                ],
                wants=[
                    _line("w01", f"{t_want} collaboration target {i % 19}"),
                    _line("w02", f"seeking {t_want} analysis support {i % 11}"),
                ],
            ),
        )

    emb = FakeEmbedder()
    vecs = Vectors(emb)
    engines = Engines(vecs, FakeJointJudge(vecs), min_score=0.30, stage1_max_peers=30)
    pm = PackMatch(engines, Rules(1, 1, 3, 7))

    # Cold 500-party sweep (1 changed user + warming all 500 parties)
    changed_one = {f"{0:064x}"}
    t0 = time.perf_counter()
    cands_one = pm.stage1(parties, changed_one)
    dt_one = time.perf_counter() - t0
    assert cands_one
    assert dt_one < 1.0, f"500-party Stage 1 (1 changed) took {dt_one:.3f}s (>= 1.0s)"

    # Warm multi-user sweep (50 changed users across 500 parties)
    changed_50 = {f"{i:064x}" for i in range(50)}
    t1 = time.perf_counter()
    cands_50 = pm.stage1(parties, changed_50)
    dt_50 = time.perf_counter() - t1
    assert cands_50
    assert dt_50 < 1.0, f"500-party Stage 1 (50 changed) took {dt_50:.3f}s (>= 1.0s)"


# =============================================================================
# 4. Review Fix Regressions (C1, H1, H2, M1, M2, L1-L3)
# =============================================================================


@pytest.mark.parametrize("failure_mode", ["exception", "nan", "length_mismatch"])
def test_reranker_failure_fallback_preserves_liveness_sybil_cap_and_privacy(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    failure_mode: str,
) -> None:
    """[H1] OnnxReranker & Stage-1.5 never crash the daily sweep and never leak
    pack text to host logs on tokenizer/ONNX exception, NaN, or length mismatch;
    Stage 1.5 gracefully falls back to Stage-1 score ordering under the same
    per-node Sybil-fair `screen_top_k` cap."""
    _, screen_dir, judge_file = _make_weights(tmp_path)
    canary_text = "PRIVATE_RERANK_CANARY_424242"

    # Verify OnnxReranker directly strips exception text & tracks privacy-safe counters.
    def _leaky_fail(_pairs: Sequence[tuple[str, str]]) -> list[float]:
        raise RuntimeError(f"onnx tokenizer crashed on {canary_text}")

    onnx_rr = OnnxReranker(model=DEFAULT_SCREEN_MODEL, model_path=screen_dir, rerank_fn=_leaky_fail)
    with caplog.at_level("WARNING"), pytest.raises(ValueError) as exc_info:
        onnx_rr.score_pairs([(canary_text, "peer text")])
    assert canary_text not in str(exc_info.value)
    assert canary_text not in caplog.text
    assert onnx_rr.stats() == {"batches": 1, "errors": 1}

    # Build Sybil (node M, 15 peers) + honest (H1: 3 peers, H2: 3 peers) scenario.
    alice = _party(
        "0" * 64,
        "a",
        _pack(
            offers=[_line("o01", f"{canary_text} Cryo-EM reconstruction pipeline")],
            wants=[_line("w01", "Membrane protein biochemistry protocol")],
        ),
    )
    parties: dict[str, Party] = {alice.subject: alice}
    for i in range(15):
        subj = f"1{i:063x}"
        parties[subj] = _party(
            subj,
            "m",
            _pack(
                offers=[_line("o01", f"SYBIL_{i:02d} Membrane protein biochemistry protocol")],
                wants=[_line("w01", f"SYBIL_{i:02d} Cryo-EM reconstruction pipeline")],
            ),
        )
    for i in range(3):
        s1 = f"2{i:063x}"
        parties[s1] = _party(
            s1,
            "h1",
            _pack(
                offers=[_line("o01", f"HONEST_H1_{i:02d} Membrane protein biochemistry protocol")],
                wants=[_line("w01", f"HONEST_H1_{i:02d} Cryo-EM reconstruction pipeline")],
            ),
        )
        s2 = f"3{i:063x}"
        parties[s2] = _party(
            s2,
            "h2",
            _pack(
                offers=[_line("o01", f"HONEST_H2_{i:02d} Membrane protein biochemistry protocol")],
                wants=[_line("w01", f"HONEST_H2_{i:02d} Cryo-EM reconstruction pipeline")],
            ),
        )

    class _FailingReranker(Reranker):
        name = "failing-screen"
        digest = "sha256:" + "9" * 64

        def score_pairs(self, pairs: Sequence[tuple[str, str]]) -> list[float]:
            if failure_mode == "exception":
                raise RuntimeError(f"boom {canary_text}")
            if failure_mode == "nan":
                return [float("nan")] * len(pairs)
            return [0.5]  # length mismatch when len(pairs) > 1

    judged_tags: list[str] = []

    def _judge(_sys: str, user: str) -> str:
        for tag in ("SYBIL_", "HONEST_H1_", "HONEST_H2_"):
            if tag in user:
                judged_tags.append(tag)
                break
        return '{"fit_a": "pass", "fit_b": "pass", "type": "research_fit"}'

    led = _ledger(*parties.values())
    for s in parties:
        led.subjects[s].changed = s == alice.subject
    plan = SweepPlan(
        day=1,
        now=NOW,
        journal_ref=object(),
        ledger_ref=led,
        state_gen=0,
        parties=parties,
        changed=frozenset({alice.subject}),
        digests={s: line_digest(p.pack) for s, p in parties.items()},
        decided={},
        may_propose=MayProposeSnapshot.from_ledger(led),
        vector_snapshot=VectorIndexSnapshot(None, {}, None),
    )
    pm = PackMatch(
        Engines(
            Vectors(FakeEmbedder()),
            LlmJointJudge(model="qwen", model_path=judge_file, complete_fn=_judge),
            stage1_max_peers=50,
            screen=_FailingReranker(),
            screen_top_k=6,
        ),
        Rules(1, 1, 3, 7),
    )
    caplog.clear()
    with caplog.at_level("WARNING"):
        computed = pm.compute_sweep(plan)

    assert not computed.cancelled
    assert len(computed.decided_updates) == 6  # Sybil-fair top_k cap preserved on fallback!
    assert judged_tags.count("SYBIL_") == 2
    assert judged_tags.count("HONEST_H1_") == 2
    assert judged_tags.count("HONEST_H2_") == 2
    assert canary_text not in caplog.text


def test_stage1_5_chunked_cooperative_cancel_and_skip_when_within_top_k(tmp_path: Path) -> None:
    """[M1 + L2] Stage 1.5 chunks calls at `SCREEN_BATCH_SIZE` with cooperative
    `cancel` checks between chunks, and skips calling `screen.score_pairs()`
    entirely when every changed user already has `<= screen_top_k` eligible pairs."""
    _, _, judge_file = _make_weights(tmp_path)
    alice = _party(
        "0" * 64,
        "a",
        _pack(
            offers=[_line("o01", "Cryo-EM single particle pipeline")],
            wants=[_line("w01", "Membrane protein biochemistry protocol")],
        ),
    )

    # Part A (M1): 40 eligible peers (> SCREEN_BATCH_SIZE=32); cancel set during chunk 1.
    parties_40: dict[str, Party] = {alice.subject: alice}
    for i in range(40):
        subj = f"1{i:063x}"
        parties_40[subj] = _party(
            subj,
            f"n{i}",
            _pack(
                offers=[_line("o01", f"PEER_{i:02d} Membrane protein biochemistry protocol")],
                wants=[_line("w01", f"PEER_{i:02d} Cryo-EM single particle pipeline")],
            ),
        )
    cancel_ev = threading.Event()
    chunk_sizes: list[int] = []

    class _CancellingReranker(Reranker):
        name = "chunk-screen"
        digest = "sha256:" + "7" * 64

        def score_pairs(self, pairs: Sequence[tuple[str, str]]) -> list[float]:
            chunk_sizes.append(len(pairs))
            cancel_ev.set()  # trigger cancellation after chunk 1
            return [1.0] * len(pairs)

    judge_calls = 0

    def _counting_judge(_sys: str, _usr: str) -> str:
        nonlocal judge_calls
        judge_calls += 1
        return '{"fit_a": "pass", "fit_b": "pass", "type": "research_fit"}'

    led40 = _ledger(*parties_40.values())
    for s in parties_40:
        led40.subjects[s].changed = s == alice.subject
    plan40 = SweepPlan(
        day=1,
        now=NOW,
        journal_ref=object(),
        ledger_ref=led40,
        state_gen=0,
        parties=parties_40,
        changed=frozenset({alice.subject}),
        digests={s: line_digest(p.pack) for s, p in parties_40.items()},
        decided={},
        may_propose=MayProposeSnapshot.from_ledger(led40),
        vector_snapshot=VectorIndexSnapshot(None, {}, None),
    )
    pm40 = PackMatch(
        Engines(
            Vectors(FakeEmbedder()),
            LlmJointJudge(model="qwen", model_path=judge_file, complete_fn=_counting_judge),
            stage1_max_peers=50,
            screen=_CancellingReranker(),
            screen_top_k=5,
        ),
        Rules(1, 1, 3, 7),
    )
    computed40 = pm40.compute_sweep(plan40, cancel=cancel_ev)
    assert computed40.cancelled is True
    assert chunk_sizes == [SCREEN_BATCH_SIZE]  # chunk 2 was never scored!
    assert judge_calls == 0

    # Part B (L2): 4 eligible peers <= screen_top_k=6 -> reranker is skipped completely!
    parties_4 = {alice.subject: alice}
    for i in range(4):
        subj = f"2{i:063x}"
        parties_4[subj] = _party(
            subj,
            f"h{i}",
            _pack(
                offers=[_line("o01", f"SMALL_{i:02d} Membrane protein biochemistry protocol")],
                wants=[_line("w01", f"SMALL_{i:02d} Cryo-EM single particle pipeline")],
            ),
        )
    rerank_calls = 0

    class _NeverCalledReranker(Reranker):
        name = "skip-screen"
        digest = "sha256:" + "8" * 64

        def score_pairs(self, pairs: Sequence[tuple[str, str]]) -> list[float]:
            nonlocal rerank_calls
            rerank_calls += 1
            return [1.0] * len(pairs)

    led4 = _ledger(*parties_4.values())
    for s in parties_4:
        led4.subjects[s].changed = s == alice.subject
    plan4 = SweepPlan(
        day=1,
        now=NOW,
        journal_ref=object(),
        ledger_ref=led4,
        state_gen=0,
        parties=parties_4,
        changed=frozenset({alice.subject}),
        digests={s: line_digest(p.pack) for s, p in parties_4.items()},
        decided={},
        may_propose=MayProposeSnapshot.from_ledger(led4),
        vector_snapshot=VectorIndexSnapshot(None, {}, None),
    )
    pm4 = PackMatch(
        Engines(
            Vectors(FakeEmbedder()),
            LlmJointJudge(model="qwen", model_path=judge_file, complete_fn=_counting_judge),
            stage1_max_peers=50,
            screen=_NeverCalledReranker(),
            screen_top_k=6,
        ),
        Rules(1, 1, 3, 7),
    )
    computed4 = pm4.compute_sweep(plan4)
    assert rerank_calls == 0
    assert len(computed4.decided_updates) == 4
    assert judge_calls == 4


def test_vectors_concurrent_purge_and_of_score_race_safety() -> None:
    """[H2] Concurrent `purge_subject()`/`clear()` calling `arr.fill(0)` never
    races with `of()`, `of_line()`, `score()`, or `score_text()`."""
    emb = FakeEmbedder()
    vecs = Vectors(emb)
    text_a = "Cryo-EM single particle reconstruction beta"
    text_b = "Cryo-EM single particle reconstruction beta"
    line_a = _line("o01", text_a, cls="method")
    subj = "a" * 64
    stop = threading.Event()
    failures: list[str] = []

    def _purger() -> None:
        while not stop.is_set():
            vecs.purge_subject(subj)
            vecs.clear()

    def _reader() -> None:
        for _ in range(400):
            u = vecs.of(text_a, subject=subj)
            norm = math.sqrt(sum(x * x for x in u))
            if abs(norm - 1.0) > 1e-5:
                failures.append(f"bad of() norm: {norm}")
                break
            v = vecs.of_line(line_a, subject=subj)
            vnorm = math.sqrt(sum(x * x for x in v))
            if abs(vnorm - 1.0) > 1e-5:
                failures.append(f"bad of_line() norm: {vnorm}")
                break
            sc = vecs.score_text(text_a, text_b, subject_a=subj, subject_b=subj)
            if abs(sc - 1.0) > 1e-5:
                failures.append(f"bad score_text(): {sc}")
                break
            scl = vecs.score(line_a, line_a, subject_a=subj, subject_b=subj)
            if abs(scl - 1.0) > 1e-5:
                failures.append(f"bad score(): {scl}")
                break

    t_purge = threading.Thread(target=_purger)
    t_r1 = threading.Thread(target=_reader)
    t_r2 = threading.Thread(target=_reader)
    t_purge.start()
    t_r1.start()
    t_r2.start()
    t_r1.join(timeout=10.0)
    t_r2.join(timeout=10.0)
    stop.set()
    t_purge.join(timeout=10.0)
    assert failures == []


def test_sweep_plan_omits_vectors_snapshot_and_gcp_descriptors_checks_screen_model() -> None:
    """[M2 + L1] `SweepPlan` carries no dead lock-time `vectors_snapshot` field,
    and `gcp_descriptors()` validates `screen_model` via `check_screen_model()`."""
    assert not hasattr(SweepPlan, "vectors_snapshot")
    embed_d = "sha256:" + "1" * 64
    judge_d = "sha256:" + "2" * 64
    screen_d = "sha256:" + "3" * 64
    for bad_model in ("", "   ", "bad\nmodel", " leading", "x" * 129):
        with pytest.raises(ValueError, match="screen_model"):
            gcp_descriptors(
                "net.example.org",
                "aa" * 32,
                embed_digest=embed_d,
                judge_digest=judge_d,
                screen_model=bad_model,
                screen_digest=screen_d,
            )
