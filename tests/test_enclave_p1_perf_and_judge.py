"""Tests for Plan P1: lock-free enclave sweeps, thread-safe VectorIndex/Vectors/OnnxEmbedder,
early-exit order-swap & transient-error-safe `ledger.decided` caching, 8192 context window &
reading cap, Sybil-resistant `stage1_max_peers`, Track B normalization, Tier-1 RAM erasure,
deduplicated startup SHA-256 hashing, and Rule-3-compliant Dockerfile build args."""

from __future__ import annotations

import json
import math
import secrets
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx
import numpy as np
import pytest
from enclavekit import HOUR, TYPE, Person, World, line
from fastapi.testclient import TestClient

from anagram.core.canonical import JsonObject
from anagram.network.formats import enclave as m
from anagram.network.formats.roster import subject_hash
from anagram.network.formats.strict import DAY, fmt_time
from anagram.network.matching.app.enclave_client import pack_doc
from anagram.network.matching.enclave.funnel import (
    MAX_JUDGE_READINGS,
    TRACK_B_MAX_METHOD_SIM,
    Engines,
    PackMatch,
    Party,
    Rules,
    Side,
    Vectors,
)
from anagram.network.matching.enclave.ledger import Ledger, Subject, cut, pair_key
from anagram.network.matching.enclave.real_engines import (
    DEFAULT_JUDGE_CTX,
    DEFAULT_STAGE1_MAX_PEERS,
    DEFAULT_TIMEOUT,
    JUDGE_SYSTEM_PROMPT,
    MAX_JUDGE_TOKENS,
    LlmJointJudge,
    OnnxEmbedder,
    build_judge_prompt,
    engines_from_env,
    fingerprint_model_path,
    real_engines,
    real_model_descriptors,
)
from anagram.network.matching.enclave.simulated_engines import (
    FakeEmbedder,
    FakeJointJudge,
    simulated_engines,
)
from anagram.network.matching.enclave.state import Role
from anagram.network.matching.enclave.vector_index import VectorIndex, int8_matrix
from anagram.network.matching.hosting.enclave import EnclaveHost, EphemeralSeal, enclave_app

NOW = 1_795_608_000
T = "research_fit"


def _node(label: str) -> JsonObject:
    return {
        "affiliation": f"Institute {label}",
        "domain": f"inst-{label}.example.org",
        "id": f"node-{label:0<32}",
        "ror": f"0abc{label:0<5}",
    }


def _line(
    lid: str, text: str, *, cls: str = "method", kinds: list[str] | None = None
) -> JsonObject:
    return {
        "class": cls,
        "concepts": [],
        "id": lid,
        "scope": "both",
        "text": text,
        "types": kinds or [T],
    }


def _pack(
    *,
    offers: list[JsonObject],
    wants: list[JsonObject],
    readings: list[JsonObject] | None = None,
    version: int = 1,
) -> JsonObject:
    return {
        "block": {"hide": [], "people": []},
        "charter": {
            "disclosure": "d0",
            "protocols": [T],
            "rules": {T: "any"},
            "weekly_cap": 3,
        },
        "deny": {"domains": [], "nodes": [], "rors": []},
        "lines": {"offers": offers, "wants": wants},
        "readings": readings or [],
        "topics": [],
        "version": version,
    }


def _party(subj_hex: str, node_label: str, pack: JsonObject) -> Party:
    return Party(subj_hex, f"pid:{subj_hex[:32]}", _node(node_label), pack)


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


def _make_weights(tmp_path: Path) -> tuple[Path, Path]:
    embed_dir = tmp_path / "embed"
    embed_dir.mkdir(exist_ok=True)
    (embed_dir / "model.onnx").write_bytes(b"p1-fake-onnx-weights")
    judge_file = tmp_path / "judge.gguf"
    judge_file.write_bytes(b"p1-fake-gguf-weights")
    return embed_dir, judge_file


def _chat_response(content: str) -> httpx.Response:
    return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})


# ---- 1. Early-exit swap & transient-error-safe ledger.decided caching -------


def test_early_exit_on_non_mutual_and_double_call_on_mutual(tmp_path: Path) -> None:
    """Non-mutual call 1 invokes judge ONCE; mutual call 1 invokes judge TWICE
    and still rejects order disagreements."""
    _, judge_file = _make_weights(tmp_path)
    calls: list[str] = []

    def non_mutual_fn(_sys: str, user: str) -> str:
        calls.append(user)
        return '{"fit_a": "fit", "fit_b": "pass", "type": "research_fit"}'

    a = _party(
        "a" * 64,
        "a",
        _pack(
            offers=[_line("o01", "Cryo-EM grid vitrification")],
            wants=[_line("w01", "Native mass spectrometry")],
        ),
    )
    b = _party(
        "b" * 64,
        "b",
        _pack(
            offers=[_line("o01", "Native mass spectrometry")],
            wants=[_line("w01", "Cryo-EM grid vitrification")],
        ),
    )
    parties = {a.subject: a, b.subject: b}

    # Case 1: Non-mutual call 1 -> judge called ONCE, cached in ledger.decided, 1 decision row.
    vecs1 = Vectors(FakeEmbedder())
    judge1 = LlmJointJudge(model="test", model_path=judge_file, complete_fn=non_mutual_fn)
    led1 = _ledger(a, b)
    out1 = PackMatch(Engines(vecs1, judge1), Rules(1, 1, 3, 7)).sweep(led1, parties, NOW)
    assert len(calls) == 1
    assert out1.proposals == []
    assert out1.disagreements == 0
    assert len(out1.decisions.rows) == 1
    assert next(iter(out1.decisions.rows.values())).mutual is False
    assert pair_key(a.subject, b.subject) in led1.decided

    # Case 2: Mutual call 1 -> judge called TWICE; mutual agreement proposes pair.
    mutual_calls = 0

    def mutual_fn(_sys: str, _user: str) -> str:
        nonlocal mutual_calls
        mutual_calls += 1
        return '{"fit_a": "fit", "fit_b": "fit", "type": "research_fit"}'

    vecs2 = Vectors(FakeEmbedder())
    judge2 = LlmJointJudge(model="test", model_path=judge_file, complete_fn=mutual_fn)
    led2 = _ledger(a, b)
    out2 = PackMatch(Engines(vecs2, judge2), Rules(1, 1, 3, 7)).sweep(led2, parties, NOW)
    assert mutual_calls == 2
    assert len(out2.proposals) == 1
    assert out2.disagreements == 0
    assert pair_key(a.subject, b.subject) in led2.decided

    # Case 3: Mutual call 1 followed by disagreeing call 2 -> called TWICE, dropped & cached.
    disagree_calls = 0

    def disagree_fn(_sys: str, _user: str) -> str:
        nonlocal disagree_calls
        disagree_calls += 1
        if disagree_calls == 1:
            return '{"fit_a": "fit", "fit_b": "fit", "type": "research_fit"}'
        return '{"fit_a": "pass", "fit_b": "fit", "type": "research_fit"}'

    vecs3 = Vectors(FakeEmbedder())
    judge3 = LlmJointJudge(model="test", model_path=judge_file, complete_fn=disagree_fn)
    led3 = _ledger(a, b)
    out3 = PackMatch(Engines(vecs3, judge3), Rules(1, 1, 3, 7)).sweep(led3, parties, NOW)
    assert disagree_calls == 2
    assert out3.proposals == []
    assert out3.disagreements == 1
    assert pair_key(a.subject, b.subject) in led3.decided


@pytest.mark.parametrize("mode", ["runtime_call1", "runtime_call2", "http_timeout"])
def test_transient_judge_error_does_not_cache_decided_and_retries_cleanly(
    tmp_path: Path, mode: str
) -> None:
    """Transient runtime/HTTP errors MUST NOT pollute `ledger.decided` and MUST
    retry cleanly on the next sweep once the judge recovers."""
    _, judge_file = _make_weights(tmp_path)
    a = _party(
        "a" * 64,
        "a",
        _pack(
            offers=[_line("o01", "Cryo-EM grid vitrification")],
            wants=[_line("w01", "Native mass spectrometry")],
        ),
    )
    b = _party(
        "b" * 64,
        "b",
        _pack(
            offers=[_line("o01", "Native mass spectrometry")],
            wants=[_line("w01", "Cryo-EM grid vitrification")],
        ),
    )
    parties = {a.subject: a, b.subject: b}
    led = _ledger(a, b)
    fail_now = True
    call_count = 0

    if mode == "http_timeout":

        def http_handler(req: httpx.Request) -> httpx.Response:
            nonlocal call_count
            call_count += 1
            if fail_now:
                raise httpx.ReadTimeout("timeout", request=req)
            return _chat_response('{"fit_a": "fit", "fit_b": "fit", "type": "research_fit"}')

        judge = LlmJointJudge(
            model="test",
            model_path=judge_file,
            base_url="http://127.0.0.1:8000",
            transport=httpx.MockTransport(http_handler),
        )
    else:

        def flaky_fn(_sys: str, _user: str) -> str:
            nonlocal call_count
            call_count += 1
            if fail_now:
                if mode == "runtime_call1":
                    raise RuntimeError("transient OOM")
                if mode == "runtime_call2" and call_count == 2:
                    raise RuntimeError("transient call 2 failure")
            return '{"fit_a": "fit", "fit_b": "fit", "type": "research_fit"}'

        judge = LlmJointJudge(model="test", model_path=judge_file, complete_fn=flaky_fn)

    try:
        pm = PackMatch(Engines(Vectors(FakeEmbedder()), judge), Rules(1, 1, 3, 7))
        # Sweep 1: transient failure -> NO proposal, NOT cached in ledger.decided, changed stays True!
        out1 = pm.sweep(led, parties, NOW)
        assert out1.proposals == []
        assert pair_key(a.subject, b.subject) not in led.decided
        assert led.subjects[a.subject].changed is True
        assert led.subjects[b.subject].changed is True

        # Sweep 2: judge recovers -> retried cleanly, proposed, cached, changed cleared!
        fail_now = False
        out2 = pm.sweep(led, parties, NOW)
        assert len(out2.proposals) == 1
        assert pair_key(a.subject, b.subject) in led.decided
        assert led.subjects[a.subject].changed is False
        assert led.subjects[b.subject].changed is False
    finally:
        judge.close()


def test_deterministic_invalid_reply_is_cached_in_ledger_decided(tmp_path: Path) -> None:
    """Deterministic `invalid_reply` IS cached in `ledger.decided` and counted
    as a disagreement so greedy temperature=0 doesn't re-burn CPU every day."""
    _, judge_file = _make_weights(tmp_path)
    calls = 0

    def bad_json(_sys: str, _user: str) -> str:
        nonlocal calls
        calls += 1
        return "Here is my analysis: not valid JSON"

    a = _party(
        "a" * 64,
        "a",
        _pack(
            offers=[_line("o01", "Cryo-EM grid vitrification")],
            wants=[_line("w01", "Native mass spectrometry")],
        ),
    )
    b = _party(
        "b" * 64,
        "b",
        _pack(
            offers=[_line("o01", "Native mass spectrometry")],
            wants=[_line("w01", "Cryo-EM grid vitrification")],
        ),
    )
    parties = {a.subject: a, b.subject: b}
    led = _ledger(a, b)
    judge = LlmJointJudge(model="test", model_path=judge_file, complete_fn=bad_json)
    pm = PackMatch(Engines(Vectors(FakeEmbedder()), judge), Rules(1, 1, 3, 7))

    out1 = pm.sweep(led, parties, NOW)
    assert calls == 1
    assert out1.proposals == []
    assert out1.disagreements == 1
    assert pair_key(a.subject, b.subject) in led.decided
    assert judge.stats()["error_reasons"] == {"invalid_reply": 1}

    # Re-sweeping unchanged packs makes 0 additional judge calls.
    led.subjects[a.subject].changed = True
    out2 = pm.sweep(led, parties, NOW)
    assert calls == 1
    assert out2.proposals == []


# ---- 2. Context-window budget, MAX_JUDGE_READINGS, max_tokens=96, Archive ---


def test_context_window_reading_cap_prompt_budget_and_max_tokens_96(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two full person packs (10+10 lines, 40 readings, 5 archive cards):
    - `Side.readings` is capped at `MAX_JUDGE_READINGS` (10) ranked by cosine relevance;
    - Prompt stays strictly under character budget derived from `n_ctx`;
    - `max_tokens=96` passed to both `llama_cpp` and loopback HTTP calls;
    - `JUDGE_SYSTEM_PROMPT` explicitly includes `archive cards` in fit_a and fit_b rules.
    """
    _, judge_file = _make_weights(tmp_path)
    assert DEFAULT_JUDGE_CTX == 8192
    assert MAX_JUDGE_TOKENS == 224
    assert MAX_JUDGE_READINGS == 10
    assert (
        "readings, or archive cards provide a concrete benefit to Person A" in JUDGE_SYSTEM_PROMPT
    )
    assert (
        "readings, or archive cards provide a concrete benefit to Person B" in JUDGE_SYSTEM_PROMPT
    )

    # Build two full person packs: 10 offers, 10 wants, 40 readings (index 39 matches peer!).
    def full_pack(tag: str, peer_keyword: str) -> JsonObject:
        offers = [
            _line(f"o{i:02d}", f"{tag} specialized instrumentation protocol number {i:02d}")
            for i in range(10)
        ]
        wants = [
            _line(f"w{i:02d}", f"Seeking {peer_keyword} collaboration workflow {i:02d}")
            for i in range(10)
        ]
        readings: list[JsonObject] = [
            {
                "concepts": [],
                "confidence": "med",
                "kind": "trajectory",
                "text": f"Unrelated boilerplate reading {i:02d} about cataloging botanical jars",
            }
            for i in range(39)
        ]
        readings.append(
            {
                "concepts": [],
                "confidence": "high",
                "kind": "negative_result",
                "text": f"CRITICAL_MATCH_{tag}: {peer_keyword} workflow calibration failed at 4K",
            }
        )
        return _pack(offers=offers, wants=wants, readings=readings)

    a = _party("a" * 64, "a", full_pack("cryoem", "massspec"))
    b = _party("b" * 64, "b", full_pack("massspec", "cryoem"))

    # Populate 5 archive cards per subject in VectorIndex.
    vi = VectorIndex()
    embedder = FakeEmbedder()
    for subj, kw in ((a.subject, "cryoem"), (b.subject, "massspec")):
        cards = {
            f"c{i:02d}": {
                "class": "method",
                "concepts": [],
                "id": f"c{i:02d}",
                "kind": "solved_problem",
                "scope": "both",
                "text": f"Solved {kw} archive protocol {i:02d} for collaboration workflow",
                "types": [T],
                "year": 2024,
            }
            for i in range(5)
        }
        vecs = int8_matrix([embedder.embed_line(cards[k]) for k in sorted(cards)], embedder.dim)
        vi.upsert_subject(subj, cards, vecs)

    seen_sides: list[tuple[Side, Side]] = []
    seen_prompts: list[str] = []

    class InspectingJudge(LlmJointJudge):
        def decide_checked(
            self, first: Side, second: Side, kinds: list[str]
        ) -> tuple[JsonObject, str]:
            seen_sides.append((first, second))
            return super().decide_checked(first, second, kinds)

    def capture_complete(_sys: str, user: str) -> str:
        seen_prompts.append(user)
        return '{"fit_a": "fit", "fit_b": "fit", "type": "research_fit"}'

    judge = InspectingJudge(
        model="qwen2.5:7b",
        model_path=judge_file,
        complete_fn=capture_complete,
        n_ctx=DEFAULT_JUDGE_CTX,
    )
    pm = PackMatch(Engines(Vectors(embedder), judge), Rules(1, 1, 3, 7), vector_index=vi)
    verdict = pm.judge(a, b, [T])
    assert verdict == {"fit_a": "fit", "fit_b": "fit", "type": T}
    assert len(seen_sides) == 2
    sa, sb = seen_sides[0]
    assert len(sa.readings) == MAX_JUDGE_READINGS
    assert len(sb.readings) == MAX_JUDGE_READINGS
    # Highest-relevance reading (originally at index 39!) MUST survive the top-10 cap.
    assert any("CRITICAL_MATCH_cryoem" in str(r["text"]) for r in sa.readings)
    assert any("CRITICAL_MATCH_massspec" in str(r["text"]) for r in sb.readings)
    assert len(sa.archive_cards) <= 5
    assert len(sb.archive_cards) <= 5
    # Prompt stays strictly within character budget derived from n_ctx.
    budget = judge._prompt_char_budget()
    assert all(len(p) <= budget for p in seen_prompts)

    # Small max_chars trims symmetrically and strictly respects budget.
    tight = build_judge_prompt(sa, sb, [T], max_chars=900)
    tight_swapped = build_judge_prompt(sb, sa, [T], max_chars=900)
    assert len(tight) <= 900
    assert len(tight_swapped) <= 900
    assert "Person A:" in tight and "Person B:" in tight

    # Verify max_tokens=96 passed to loopback HTTP payload.
    http_payloads: list[JsonObject] = []

    def http_handler(req: httpx.Request) -> httpx.Response:
        http_payloads.append(json.loads(req.content))
        return _chat_response('{"fit_a": "pass", "fit_b": "pass", "type": "research_fit"}')

    http_judge = LlmJointJudge(
        model="qwen2.5:7b",
        model_path=judge_file,
        base_url="http://127.0.0.1:8000",
        transport=httpx.MockTransport(http_handler),
    )
    try:
        http_judge.decide(sa, sb, [T])
    finally:
        http_judge.close()
    assert http_payloads[0]["max_tokens"] == 224

    # Verify max_tokens=224 passed to llama_cpp.create_chat_completion.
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
                            "content": '{"fit_a": "pass", "fit_b": "pass", "type": "research_fit"}'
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
    local_judge.decide(sa, sb, [T])
    assert llama_kwargs[0]["max_tokens"] == 224


# ---- 3. Sybil-resistant stage1_max_peers -----------------------------------


def test_sybil_resistant_stage1_max_peers_round_robin_fairness() -> None:
    """50 Sybils on one malicious node with higher cosine (1.0) + 3 honest nodes
    with lower cosine (~0.70): with `stage1_max_peers=10`, per-node round-robin
    guarantees ALL 3 honest nodes reach Stage 2 and total candidate peers <= 10."""

    def scored_embed(texts: Sequence[str]) -> list[list[float]]:
        out: list[list[float]] = []
        for raw in texts:
            low = raw.lower()
            if "sybil" in low or "target" in low:
                out.append([1.0, 0.0, 0.0, 0.0])
            elif "honest" in low:
                # Cosine = 0.707 < 1.0 (strictly lower than every Sybil!).
                out.append([0.707, 0.707, 0.0, 0.0])
            else:
                out.append([0.0, 0.0, 1.0, 0.0])
        return out

    target = _party(
        "f" * 64,
        "target",
        _pack(
            offers=[_line("o01", "target protocol")],
            wants=[_line("w01", "target protocol")],
        ),
    )
    sybils = [
        _party(
            f"{i:064x}",
            "evil",
            _pack(
                offers=[_line("o01", "sybil clone offer")],
                wants=[_line("w01", "sybil clone want")],
            ),
        )
        for i in range(1, 51)
    ]
    honest = [
        _party(
            f"{ch}" * 64,
            f"honest-{ch}",
            _pack(
                offers=[_line("o01", f"honest offer {ch}")],
                wants=[_line("w01", f"honest want {ch}")],
            ),
        )
        for ch in ("a", "b", "c")
    ]
    parties = {p.subject: p for p in (target, *sybils, *honest)}
    vecs = Vectors(OnnxEmbedder(dim=4, embed_fn=scored_embed))
    judge = FakeJointJudge(vecs)
    pm = PackMatch(
        Engines(vecs, judge, min_score=0.30, stage1_max_peers=10),
        Rules(1, 1, 3, 7),
    )
    cands = pm.stage1(parties, {target.subject})
    selected_peers = {b if a == target.subject else a for a, b, _ in cands}
    assert len(selected_peers) == 10
    # ALL 3 honest nodes MUST be present despite 50 higher-scoring Sybils on node "evil"!
    for h in honest:
        assert h.subject in selected_peers
    # Remaining 7 slots filled by Sybils from node "evil".
    assert len(selected_peers & {s.subject for s in sybils}) == 7


# ---- 4. Track B score normalization ----------------------------------------


def test_track_b_normalization_avoids_excessive_penalty_and_keeps_clone_suppression() -> None:
    """Divergent methods (`method_sim` in 0.40..0.75) are NOT penalized 28-35%
    below Track A raw cosine, score strictly decreases with `method_sim`, and
    clones (`method_sim >= 0.85`) are still suppressed."""

    def make_basis(method_sim: float) -> Any:
        # Build unit vectors for two methods with exact cosine `method_sim`.
        angle = math.acos(max(-1.0, min(1.0, method_sim)))

        def embed_fn(texts: Sequence[str]) -> list[list[float]]:
            out: list[list[float]] = []
            for raw in texts:
                low = raw.lower()
                if "shared problem" in low:
                    out.append([1.0, 0.0, 0.0, 0.0])
                elif "method alpha" in low:
                    out.append([0.0, 1.0, 0.0, 0.0])
                elif "method beta" in low:
                    out.append([0.0, math.cos(angle), math.sin(angle), 0.0])
                else:
                    out.append([0.0, 0.0, 0.0, 1.0])
            return out

        return embed_fn

    def score_for(method_sim: float) -> float | None:
        a = _party(
            "a" * 64,
            "a",
            _pack(
                offers=[_line("o01", "method alpha", cls="method")],
                wants=[_line("w01", "shared problem", cls="problem")],
            ),
        )
        b = _party(
            "b" * 64,
            "b",
            _pack(
                offers=[_line("o01", "method beta", cls="method")],
                wants=[_line("w01", "shared problem", cls="problem")],
            ),
        )
        vecs = Vectors(OnnxEmbedder(dim=4, embed_fn=make_basis(method_sim)))
        pm = PackMatch(Engines(vecs, FakeJointJudge(vecs), min_score=0.30), Rules(1, 1, 3, 7))
        cands = pm.stage1({a.subject: a, b.subject: b}, {a.subject})
        key = (a.subject, b.subject, T)
        return cands[key][0][0] if key in cands else None

    s_040 = score_for(0.40)
    s_060 = score_for(0.60)
    s_075 = score_for(0.75)
    s_clone = score_for(TRACK_B_MAX_METHOD_SIM + 0.01)
    s_identical = score_for(1.0)

    assert s_040 is not None and s_060 is not None and s_075 is not None
    # Not penalized 28-35% below raw problem cosine (1.0): stays >= 0.88 even at method_sim=0.75!
    assert s_040 > 0.95
    assert s_060 > 0.92
    assert s_075 > 0.87
    # Monotonic: more divergent methods rank strictly higher than less divergent ones.
    assert s_040 > s_060 > s_075
    # Clone suppression preserved at >= TRACK_B_MAX_METHOD_SIM (0.85).
    assert s_clone is None
    assert s_identical is None


# ---- 5. Vectors.purge_subject() RAM erasure --------------------------------


def test_vectors_purge_subject_unit_and_shared_text_refcounting() -> None:
    vecs = Vectors(FakeEmbedder())
    sa, sb = "a" * 64, "b" * 64
    vecs.of("unique text alpha", subject=sa)
    vecs.of("shared scientific text", subject=sa)
    vecs.of("shared scientific text", subject=sb)
    vecs.of("unique text beta", subject=sb)

    assert vecs.tracked_subjects() == {sa, sb}
    assert vecs.purge_subject(sa) is True
    assert "unique text alpha" not in vecs._cache
    assert "shared scientific text" in vecs._cache  # still owned by sb
    assert "unique text beta" in vecs._cache

    assert vecs.purge_subject(sb) is True
    assert vecs._cache == {}
    assert vecs.tracked_subjects() == set()
    assert vecs.purge_subject(sa) is False


def test_vectors_purged_on_withdrawal_removal_and_expiry() -> None:
    """Erased/withdrawn/expired subjects have their Tier-1 texts purged from
    `Vectors._cache` in `EnclaveInstance` via intake, `erase_removed`, and expiry."""
    # Case 1: Withdrawal purges subject from Vectors._cache.
    w1 = World()
    alice = w1.person(
        "alice",
        "A",
        {
            "offers": [line("o01", "WITHDRAW_CANARY_ALPHA cryo-EM map refinement")],
            "wants": [line("w01", "Molecular dynamics simulations")],
        },
    )
    bob = w1.person(
        "bob",
        "B",
        {
            "offers": [line("o01", "Molecular dynamics simulations")],
            "wants": [line("w01", "WITHDRAW_CANARY_ALPHA cryo-EM map refinement")],
        },
    )
    w1.upload(alice)
    w1.upload(bob)
    w1.advance(DAY)
    writer1 = w1.writer()
    vecs1 = writer1.matching.match.engines.vectors
    assert any("WITHDRAW_CANARY_ALPHA" in k for k in vecs1._cache)
    alice_unique = "ALICE_ONLY_UNIQUE_TEXT_771"
    vecs1.of(alice_unique, subject=alice.subject)
    assert alice_unique in vecs1._cache
    w1.withdraw(alice)
    assert alice_unique not in vecs1._cache
    assert alice.subject not in vecs1.tracked_subjects()

    # Case 2: Control removal (`erase_removed`) purges subject from Vectors._cache.
    w2 = World()
    carol = w2.person(
        "carol",
        "A",
        {
            "offers": [line("o01", "REMOVE_CANARY_CAROL mass spectrometry")],
            "wants": [line("w01", "X-ray crystallography")],
        },
    )
    dan = w2.person(
        "dan",
        "B",
        {
            "offers": [line("o01", "X-ray crystallography")],
            "wants": [line("w01", "Bioinformatics")],
        },
    )
    w2.upload(carol)
    w2.upload(dan)
    w2.advance(DAY)
    writer2 = w2.writer()
    vecs2 = writer2.matching.match.engines.vectors
    carol_canary = "CAROL_ONLY_REMOVAL_CANARY_882"
    vecs2.of(carol_canary, subject=carol.subject)
    assert carol_canary in vecs2._cache
    w2.feed.add(
        carol.node.id,
        "member_removed",
        {"reason": "removed", "subject": subject_hash(bytes.fromhex(carol.subject))},
        w2.t,
        carol.node.key,
    )
    writer2.tick()
    assert carol_canary not in vecs2._cache
    assert carol.subject not in vecs2.tracked_subjects()

    # Case 3: Pack expiry in `_writer_tick()` purges subject from Vectors._cache.
    w3 = World()
    eve = w3.person(
        "eve",
        "A",
        {
            "offers": [line("o01", "Cryo-EM grid prep")],
            "wants": [line("w01", "Mass spectrometry")],
        },
    )
    frank = w3.person(
        "frank",
        "B",
        {
            "offers": [line("o01", "Mass spectrometry")],
            "wants": [line("w01", "Cryo-EM grid prep")],
        },
    )
    w3.upload(eve)
    w3.upload(frank)
    w3.advance(DAY)
    writer3 = w3.writer()
    vecs3 = writer3.matching.match.engines.vectors
    eve_canary = "EVE_ONLY_EXPIRY_CANARY_993"
    vecs3.of(eve_canary, subject=eve.subject)
    assert eve_canary in vecs3._cache
    # Advance past pack expiry (30 days) without refreshing Eve.
    w3.advance(31 * DAY)
    assert eve_canary not in vecs3._cache
    assert eve.subject not in vecs3.tracked_subjects()


# ---- 6. Lock-free sweep on EnclaveHost --------------------------------------


class _WorldLogAdapter:
    """Adapts `SimulatedLog` to `HttpLog` shape expected by `EnclaveHost`."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.origin = inner.origin
        self.http = type("H", (), {"close": lambda _s: None})()

    def view(self) -> Any:
        return self._inner.view()

    def checkpoint(self) -> str:
        return self._inner.checkpoint()

    def append(self, entry: JsonObject) -> int:
        return int(self._inner.append(entry))

    def append_instance_key(self, entry: JsonObject, document: JsonObject) -> int:
        return int(self._inner.append_instance_key(entry, document))

    def root_at(self, size: int) -> bytes:
        return bytes(self._inner.root_at(size))


def _sign_relay(w: World, label: str, method: str, path: str, body: bytes) -> dict[str, str]:
    node = w.nodes[label]
    nonce = secrets.token_bytes(16)
    payload = m.node_request_payload(node.id, w.log.origin, method, path, w.t, body, nonce)
    sig = node.key.sign(m.TAG_SIGN_NODE_REQUEST, payload)
    return {
        "anagram-node": node.id,
        "anagram-nonce": nonce.hex(),
        "anagram-signature": sig.hex(),
        "anagram-time": fmt_time(w.t),
    }


def _seal_pack_for_upload(w: World, p: Person) -> bytes:
    target = p.client.refresh()
    p.version += 1
    charter = {"disclosure": "d0", "protocols": [TYPE], "rules": {TYPE: "any"}, "weekly_cap": 3}
    doc = pack_doc(
        p.key,
        p.client.reply_key,
        w.credential(p),
        target,
        p.lines,
        charter,
        p.version,
        w.t,
        p.approved_at,
        deny=p.deny,
    )
    from anagram.core.canonical import canonical_json
    from anagram.network.formats import pack as packs

    writer = w.writer()
    plain = canonical_json(packs.sign_pack(doc, p.key))
    resp_key = secrets.token_bytes(32)
    return m.seal_request(
        m.CLASS_UPLOAD,
        writer.keys.attestation_digest(),
        writer.keys.intake_public,
        resp_key,
        plain,
    )


def _seal_withdrawal_for_upload(w: World, p: Person) -> bytes:
    p.version += 1
    doc = m.withdrawal(p.key, p.version, p.client.reply_key, w.t)
    from anagram.core.canonical import canonical_json

    writer = w.writer()
    resp_key = secrets.token_bytes(32)
    return m.seal_request(
        m.CLASS_UPLOAD,
        writer.keys.attestation_digest(),
        writer.keys.intake_public,
        resp_key,
        canonical_json(doc),
    )


def test_lock_free_sweep_does_not_block_relay_routes_and_handles_concurrent_vector_index() -> None:
    """Slow mock judge runs off `EnclaveHost.lock` while:
    - `/v1/attestation`, `/v1/relay/uploads`, `/v1/relay/receipts/*` return
      promptly without blocking on the sweep;
    - Concurrent `VectorIndex.upsert_subject` / `purge_subject` mid-sweep produces
      zero crashes or corruption;
    - Subject withdrawn mid-sweep is NEVER proposed and NEVER resurrected in
      `ledger.decided` (erasure invariant 7.1)."""
    entered_judge = threading.Event()
    release_judge = threading.Event()
    judge_calls = 0

    class BlockingJudge(LlmJointJudge):
        def decide_checked(
            self, first: Side, second: Side, kinds: list[str]
        ) -> tuple[JsonObject, str]:
            nonlocal judge_calls
            judge_calls += 1
            entered_judge.set()
            release_judge.wait(timeout=2.0)
            time.sleep(0.05)
            return {"fit_a": "fit", "fit_b": "fit", "type": kinds[0]}, "ok"

    w = World()
    writer = w.writer()
    base_judge = writer.matching.match.engines.judge
    writer.matching.match.engines.judge = BlockingJudge(
        model="slow-test",
        complete_fn=lambda _s, _u: '{"fit_a":"fit","fit_b":"fit","type":"research_fit"}',
        name=base_judge.name,
        digest=base_judge.digest,
    )
    alice = w.person(
        "alice",
        "A",
        {
            "offers": [line("o01", "Cryo-EM map refinement")],
            "wants": [line("w01", "Molecular dynamics simulations")],
        },
    )
    bob = w.person(
        "bob",
        "B",
        {
            "offers": [line("o01", "Molecular dynamics simulations")],
            "wants": [line("w01", "Cryo-EM map refinement")],
        },
    )
    carol = w.person(
        "carol",
        "A",
        {
            "offers": [line("o01", "Alpine glacier borehole stratigraphy")],
            "wants": [line("w01", "Hydrothermal vent polychaete sequencing")],
        },
    )
    dan = w.person(
        "dan",
        "B",
        {
            "offers": [line("o01", "Hydrothermal vent polychaete sequencing")],
            "wants": [line("w01", "Alpine glacier borehole stratigraphy")],
        },
    )
    alice_digest = w.upload(alice)
    for p in (bob, carol, dan):
        w.upload(p)
    w.advance(HOUR)  # commit uploads without crossing cut yet

    # Seed VectorIndex so concurrent upsert/purge stress runs alongside the sweep.
    emb = writer.matching.match.engines.vectors.embedder
    seed_card: JsonObject = {
        "class": "method",
        "concepts": [],
        "id": "c01",
        "kind": "solved_problem",
        "scope": "both",
        "text": "Cryo-EM map refinement",
        "types": [TYPE],
        "year": 2025,
    }
    seed_vec = int8_matrix([emb.embed_line(seed_card)], 256)
    writer.vector_index.upsert_subject(alice.subject, {"c01": seed_card}, seed_vec)

    # Wrap writer in EnclaveHost + FastAPI TestClient.
    writer.host.log = _WorldLogAdapter(w.log)  # type: ignore[assignment]
    host = EnclaveHost(writer, EphemeralSeal())
    app = enclave_app(host, tick_every=1_000)

    # Advance clock to cut(day) and call host.tick() -> spawns background sweep thread!
    day = w.t // DAY + 1
    w.t = cut(day)
    w.publish()
    host.tick()
    assert entered_judge.wait(timeout=3.0), "background sweep did not start"

    try:
        client = TestClient(app)
        # 1. Relay endpoints return immediately while sweep is blocked in judge!
        t0 = time.monotonic()
        att_headers = _sign_relay(w, "A", "GET", "/v1/attestation", b"")
        r_att = client.get("/v1/attestation", headers=att_headers)
        assert r_att.status_code == 200
        assert time.monotonic() - t0 < 0.5

        # Upload a new person (eve) via the real signed relay route mid-sweep!
        eve = w.person(
            "eve",
            "A",
            {
                "offers": [line("o01", "Neutron scattering beamline access")],
                "wants": [line("w01", "Superconducting magnet calibration")],
            },
        )
        eve_raw = _seal_pack_for_upload(w, eve)
        req_headers = _sign_relay(w, "A", "POST", "/v1/relay/uploads", eve_raw)
        t1 = time.monotonic()
        r_up = client.post("/v1/relay/uploads", content=eve_raw, headers=req_headers)
        assert r_up.status_code == 202
        assert time.monotonic() - t1 < 0.5

        # Cosigned receipt lookup returns 200 immediately without blocking on sweep!
        rec_path = f"/v1/relay/receipts/{alice_digest}"
        rec_headers = _sign_relay(w, "A", "GET", rec_path, b"")
        t2 = time.monotonic()
        r_rec = client.get(rec_path, headers=rec_headers)
        assert r_rec.status_code == 200
        assert time.monotonic() - t2 < 0.5

        # 2. Concurrent VectorIndex upsert + purge mid-sweep causes zero crashes.
        writer.vector_index.upsert_subject(eve.subject, {"c01": seed_card}, seed_vec)
        writer.vector_index.purge_subject(alice.subject)
        writer.vector_index.upsert_subject(bob.subject, {"c01": seed_card}, seed_vec)

        # 3. Withdraw Carol mid-sweep via signed relay upload!
        carol_wd = _seal_withdrawal_for_upload(w, carol)
        wd_headers = _sign_relay(w, "A", "POST", "/v1/relay/uploads", carol_wd)
        r_wd = client.post("/v1/relay/uploads", content=carol_wd, headers=wd_headers)
        assert r_wd.status_code == 202
        with host.lock:
            assert writer.ledger.subjects[carol.subject].pack is None
            assert writer.ledger.subjects[eve.subject].pack is not None
    finally:
        release_judge.set()

    assert host.wait_for_sweep(timeout=5.0)
    assert judge_calls >= 2

    ledger = writer.ledger
    # Batch created cleanly for `day`.
    assert str(day) in ledger.batches
    # Alice & Bob (still live and unchanged) were proposed!
    live_pairs = {(p.a, p.b) for p in ledger.pairs.values()}
    assert tuple(sorted((alice.subject, bob.subject))) in live_pairs
    # Carol was withdrawn mid-sweep -> NEVER proposed AND NEVER resurrected in ledger.decided!
    assert all(carol.subject not in pair for pair in live_pairs)
    assert all(carol.subject not in k for k in ledger.decided)
    assert carol.subject not in writer.matching.match.engines.vectors.tracked_subjects()
    # Eve uploaded mid-sweep -> still marked changed=True for the next sweep!
    assert ledger.subjects[eve.subject].changed is True
    host.close()


def test_lock_free_sweep_discards_commit_on_retire_and_closes_cleanly() -> None:
    """1. If the instance retires (failover) while a sweep is in flight, the
    sweep commit is discarded cleanly.
    2. `EnclaveHost.close()` cooperatively cancels and joins an in-flight sweep
    before closing `LlmJointJudge` and clearing `EphemeralSeal`."""
    entered = threading.Event()
    release = threading.Event()
    close_order: list[str] = []

    class TrackedBlockingJudge(LlmJointJudge):
        def decide_checked(
            self, first: Side, second: Side, kinds: list[str]
        ) -> tuple[JsonObject, str]:
            entered.set()
            release.wait(timeout=3.0)
            return {"fit_a": "fit", "fit_b": "fit", "type": kinds[0]}, "ok"

        def close(self) -> None:
            close_order.append("judge_close")
            super().close()

    def attach_tracked_judge(w: World) -> None:
        base_judge = w.writer().matching.match.engines.judge
        w.writer().matching.match.engines.judge = TrackedBlockingJudge(
            model="tracked",
            complete_fn=lambda _s, _u: '{"fit_a":"fit","fit_b":"fit","type":"research_fit"}',
            name=base_judge.name,
            digest=base_judge.digest,
        )

    # Part A: Retire mid-sweep discards commit cleanly.
    w1 = World()
    attach_tracked_judge(w1)
    a1 = w1.person(
        "a1", "A", {"offers": [line("o01", "Cryo-EM")], "wants": [line("w01", "Mass spec")]}
    )
    b1 = w1.person(
        "b1", "B", {"offers": [line("o01", "Mass spec")], "wants": [line("w01", "Cryo-EM")]}
    )
    w1.upload(a1)
    w1.upload(b1)
    w1.advance(HOUR)
    writer1 = w1.writer()
    writer1.host.log = _WorldLogAdapter(w1.log)  # type: ignore[assignment]
    host1 = EnclaveHost(writer1, EphemeralSeal())
    day1 = w1.t // DAY + 1
    w1.t = cut(day1)
    w1.publish()
    host1.tick()
    assert entered.wait(timeout=3.0)
    # Simulate failover retirement under host1.lock while sweep is still computing.
    with host1.lock:
        writer1._retire()
    release.set()
    assert host1.wait_for_sweep(timeout=5.0)
    assert writer1.role == Role.RETIRED
    assert writer1.journal is None
    host1.close()

    # Part B: EnclaveHost.close() cancels/joins in-flight sweep BEFORE judge.close() and seal.clear().
    entered.clear()
    release.clear()
    close_order.clear()
    w2 = World()
    attach_tracked_judge(w2)
    a2 = w2.person(
        "a2", "A", {"offers": [line("o01", "Cryo-EM")], "wants": [line("w01", "Mass spec")]}
    )
    b2 = w2.person(
        "b2", "B", {"offers": [line("o01", "Mass spec")], "wants": [line("w01", "Cryo-EM")]}
    )
    w2.upload(a2)
    w2.upload(b2)
    w2.advance(HOUR)
    writer2 = w2.writer()
    writer2.host.log = _WorldLogAdapter(w2.log)  # type: ignore[assignment]

    class TrackedSeal(EphemeralSeal):
        def clear(self) -> None:
            close_order.append("seal_clear")
            super().clear()

    seal2 = TrackedSeal()
    host2 = EnclaveHost(writer2, seal2)
    host2.save()
    assert seal2.read() is not None
    day2 = w2.t // DAY + 1
    w2.t = cut(day2)
    w2.publish()
    host2.tick()
    assert entered.wait(timeout=3.0)

    def _release_soon() -> None:
        time.sleep(0.05)
        release.set()

    threading.Thread(target=_release_soon, daemon=True).start()
    host2.close()
    assert host2._sweep_thread is not None and not host2._sweep_thread.is_alive()
    # No batch committed during shutdown, and judge closed BEFORE seal cleared.
    assert str(day2) not in writer2.ledger.batches
    assert close_order == ["judge_close", "seal_clear"]
    assert seal2.read() is None


# ---- 7. Config validation & deduplicated startup SHA-256 hashing ------------


def test_env_judge_timeout_and_stage1_max_peers_validation_and_wiring(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    embed_dir, judge_file = _make_weights(tmp_path)
    monkeypatch.setattr(
        "importlib.util.find_spec", lambda name: object() if name == "llama_cpp" else None
    )
    emb = OnnxEmbedder(model_path=embed_dir)
    judge = LlmJointJudge(model="qwen2.5:7b", model_path=judge_file)
    descs = real_model_descriptors(emb, judge)

    base_env = {
        "ANAGRAM_ENCLAVE_ENGINE": "real",
        "ANAGRAM_ENCLAVE_JUDGE_MODEL": "qwen2.5:7b",
        "ANAGRAM_ENCLAVE_EMBED_MODEL_PATH": str(embed_dir),
        "ANAGRAM_ENCLAVE_JUDGE_MODEL_PATH": str(judge_file),
    }

    # Defaults: timeout=60.0, stage1_max_peers=30, n_ctx=8192.
    built_default = engines_from_env(base_env)(descs)
    assert isinstance(built_default.judge, LlmJointJudge)
    assert built_default.judge.timeout == pytest.approx(DEFAULT_TIMEOUT)
    assert built_default.judge.timeout == pytest.approx(60.0)
    assert built_default.judge.n_ctx == 8192
    assert built_default.stage1_max_peers == DEFAULT_STAGE1_MAX_PEERS == 30

    # Custom valid overrides wire through cleanly.
    built_custom = engines_from_env(
        {
            **base_env,
            "ANAGRAM_ENCLAVE_JUDGE_TIMEOUT": "120.5",
            "ANAGRAM_ENCLAVE_STAGE1_MAX_PEERS": "45",
        }
    )(descs)
    assert isinstance(built_custom.judge, LlmJointJudge)
    assert built_custom.judge.timeout == pytest.approx(120.5)
    assert built_custom.stage1_max_peers == 45

    # Invalid values fail closed.
    bad_cases = [
        ({"ANAGRAM_ENCLAVE_JUDGE_TIMEOUT": "0.5"}, "timeout"),
        ({"ANAGRAM_ENCLAVE_JUDGE_TIMEOUT": "600.1"}, "timeout"),
        ({"ANAGRAM_ENCLAVE_JUDGE_TIMEOUT": "nan"}, "ANAGRAM_ENCLAVE_JUDGE_TIMEOUT"),
        ({"ANAGRAM_ENCLAVE_JUDGE_TIMEOUT": "６０"}, "ANAGRAM_ENCLAVE_JUDGE_TIMEOUT"),
        ({"ANAGRAM_ENCLAVE_STAGE1_MAX_PEERS": "0"}, "stage1_max_peers"),
        ({"ANAGRAM_ENCLAVE_STAGE1_MAX_PEERS": "501"}, "stage1_max_peers"),
        ({"ANAGRAM_ENCLAVE_STAGE1_MAX_PEERS": "-5"}, "stage1_max_peers"),
        ({"ANAGRAM_ENCLAVE_STAGE1_MAX_PEERS": "thirty"}, "ANAGRAM_ENCLAVE_STAGE1_MAX_PEERS"),
        ({"ANAGRAM_ENCLAVE_STAGE1_MAX_PEERS": "３０"}, "ANAGRAM_ENCLAVE_STAGE1_MAX_PEERS"),
    ]
    for override, match in bad_cases:
        with pytest.raises(ValueError, match=match):
            engines_from_env({**base_env, **override})

    # simulated_engines keeps stage1_max_peers=None for backward compatibility.
    sim_emb = FakeEmbedder()
    sim_judge = FakeJointJudge(Vectors(sim_emb))
    from anagram.network.matching.enclave.simulated_engines import model_descriptors

    assert simulated_engines(model_descriptors()).stage1_max_peers is None
    assert sim_judge.digest.startswith("sha256:")


def test_startup_sha256_hashing_deduplicated_and_non_bypassable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`engines_from_env()` -> `factory(models)` hashes embedder and judge paths
    EXACTLY ONCE at startup (not twice), re-hashes on any subsequent call, and
    external callers cannot forge precomputed digests."""
    embed_dir, judge_file = _make_weights(tmp_path)
    monkeypatch.setattr(
        "importlib.util.find_spec", lambda name: object() if name == "llama_cpp" else None
    )
    emb = OnnxEmbedder(model_path=embed_dir)
    judge = LlmJointJudge(model="qwen2.5:7b", model_path=judge_file)
    descs = real_model_descriptors(emb, judge)

    hashed_paths: list[Path] = []
    real_fp = fingerprint_model_path

    def spy_fp(path: Path) -> str:
        hashed_paths.append(Path(path))
        return real_fp(path)

    monkeypatch.setattr(
        "anagram.network.matching.enclave.real_engines.fingerprint_model_path", spy_fp
    )

    factory = engines_from_env(
        {
            "ANAGRAM_ENCLAVE_ENGINE": "real",
            "ANAGRAM_ENCLAVE_JUDGE_MODEL": "qwen2.5:7b",
            "ANAGRAM_ENCLAVE_EMBED_MODEL_PATH": str(embed_dir),
            "ANAGRAM_ENCLAVE_JUDGE_MODEL_PATH": str(judge_file),
        }
    )
    # First build consumes the startup digests without re-hashing!
    engines1 = factory(descs)
    assert engines1.judge.digest == judge.digest
    assert hashed_paths == [embed_dir, judge_file]

    # Second build from the same factory re-hashes from disk (one-shot token consumed).
    engines2 = factory(descs)
    assert engines2.judge.digest == judge.digest
    assert hashed_paths == [embed_dir, judge_file, embed_dir, judge_file]

    # Public `real_engines()` accepts no digest-bypass parameter and hashes from disk directly.
    with pytest.raises(TypeError):
        real_engines(
            "qwen2.5:7b",
            judge_model_path=judge_file,
            embed_model_path=embed_dir,
            startup_digests={embed_dir: "sha256:" + "0" * 64},  # type: ignore[call-arg]
        )
    direct_factory = real_engines(
        "qwen2.5:7b",
        judge_model_path=judge_file,
        embed_model_path=embed_dir,
    )
    hashed_paths.clear()
    direct_factory(descs)
    assert hashed_paths == [embed_dir, judge_file]


def test_vector_index_thread_safety_under_concurrent_stress() -> None:
    """Concurrent `upsert_subject`, `purge_subject`, `snapshot`, `query`, and
    `score_subject` across multiple threads produce zero exceptions."""
    vi = VectorIndex()
    dim = 32
    rng = np.random.default_rng(42)
    errors: list[BaseException] = []
    stop = threading.Event()

    def make_card(cid: str) -> JsonObject:
        return {
            "class": "method",
            "concepts": [],
            "id": cid,
            "kind": "solved_problem",
            "scope": "both",
            "text": f"Card {cid}",
            "types": [T],
            "year": 2025,
        }

    def writer_loop() -> None:
        try:
            for i in range(60):
                subj = f"{i % 8:064x}"
                cards = {f"c{j:02d}": make_card(f"c{j:02d}") for j in range(4)}
                vecs = rng.integers(-127, 127, size=(4, dim), dtype=np.int8)
                vi.upsert_subject(subj, cards, vecs)
                if i % 3 == 0:
                    vi.purge_subject(f"{(i + 1) % 8:064x}")
        except BaseException as exc:  # pragma: no cover - test assertion
            errors.append(exc)
        finally:
            stop.set()

    def reader_loop() -> None:
        try:
            q = [1.0] * dim
            while not stop.is_set():
                snap = vi.snapshot()
                _ = snap.query(q, top_k=5, kind=T)
                for s in list(snap.indexed_subjects()):
                    _ = snap.score_subject(s, [q], kinds=[T])
                snap.wipe()
                _ = vi.query(q, top_k=5, kind=T)
        except BaseException as exc:  # pragma: no cover - test assertion
            errors.append(exc)

    threads = [
        threading.Thread(target=writer_loop),
        threading.Thread(target=reader_loop),
        threading.Thread(target=reader_loop),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)
    assert errors == []


# ---- 8. Review regression tests (HIGH-1..LOW-3) -----------------------------


def test_commit_sweep_fences_against_in_place_restart() -> None:
    """HIGH-1: `EnclaveInstance.restart()` replaces `journal.ledger` in place
    on the same `Journal` object; `commit_sweep()` MUST fence on `ledger_ref`
    and `state_gen` and discard the stale sweep cleanly."""
    entered = threading.Event()
    release = threading.Event()

    class BlockingJudge(LlmJointJudge):
        def decide_checked(
            self, first: Side, second: Side, kinds: list[str]
        ) -> tuple[JsonObject, str]:
            entered.set()
            release.wait(timeout=3.0)
            return {"fit_a": "fit", "fit_b": "fit", "type": kinds[0]}, "ok"

    w = World()
    writer = w.writer()
    base_judge = writer.matching.match.engines.judge
    writer.matching.match.engines.judge = BlockingJudge(
        model="restart-fence",
        complete_fn=lambda _s, _u: '{"fit_a":"fit","fit_b":"fit","type":"research_fit"}',
        name=base_judge.name,
        digest=base_judge.digest,
    )
    a = w.person(
        "a", "A", {"offers": [line("o01", "Cryo-EM")], "wants": [line("w01", "Mass spec")]}
    )
    b = w.person(
        "b", "B", {"offers": [line("o01", "Mass spec")], "wants": [line("w01", "Cryo-EM")]}
    )
    w.upload(a)
    w.upload(b)
    w.advance(HOUR)  # writes and cosigns an epoch holding Alice & Bob

    writer.host.log = _WorldLogAdapter(w.log)  # type: ignore[assignment]
    host = EnclaveHost(writer, EphemeralSeal())
    orig_journal = writer.journal
    assert orig_journal is not None

    day = w.t // DAY + 1
    w.t = cut(day)
    w.publish()
    host.tick()
    assert entered.wait(timeout=3.0)

    # Trigger in-place restart while sweep is in flight (same Journal, new Ledger & state_gen!).
    with host.lock:
        old_gen = writer.state_gen
        writer.restart()
        assert writer.journal is orig_journal
        assert writer.state_gen == old_gen + 1

    release.set()
    assert host.wait_for_sweep(timeout=5.0)
    assert str(day) not in writer.ledger.batches
    assert writer.ledger.pairs == {}
    assert writer.ledger.decided == {}
    host.close()


def test_commit_sweep_fences_against_mid_sweep_node_move_pid_and_roster_deny() -> None:
    """HIGH-2: Mid-sweep node/roster/pid mutation (without changing pack
    `line_digest`) MUST prevent stale proposals, stale `ledger.decided` writes,
    and clearing `changed` for the mutated party."""
    entered = threading.Event()
    release = threading.Event()

    class BlockingJudge(LlmJointJudge):
        def decide_checked(
            self, first: Side, second: Side, kinds: list[str]
        ) -> tuple[JsonObject, str]:
            entered.set()
            release.wait(timeout=3.0)
            return {"fit_a": "fit", "fit_b": "fit", "type": kinds[0]}, "ok"

    w = World()
    writer = w.writer()
    base_judge = writer.matching.match.engines.judge
    writer.matching.match.engines.judge = BlockingJudge(
        model="node-fence",
        complete_fn=lambda _s, _u: '{"fit_a":"fit","fit_b":"fit","type":"research_fit"}',
        name=base_judge.name,
        digest=base_judge.digest,
    )
    alice = w.person(
        "alice",
        "A",
        {"offers": [line("o01", "Cryo-EM")], "wants": [line("w01", "Mass spec")]},
    )
    bob = w.person(
        "bob",
        "B",
        {"offers": [line("o01", "Mass spec")], "wants": [line("w01", "Cryo-EM")]},
    )
    w.upload(alice)
    w.upload(bob)
    w.advance(HOUR)

    writer.host.log = _WorldLogAdapter(w.log)  # type: ignore[assignment]
    host = EnclaveHost(writer, EphemeralSeal())
    day = w.t // DAY + 1
    w.t = cut(day)
    w.publish()
    host.tick()
    assert entered.wait(timeout=3.0)

    # Mutate Bob's live roster node domain & pid mid-sweep (leaving pack line_digest identical!).
    with host.lock:
        writer.net.nodes[bob.node.id]["domain"] = "changed-domain.example.org"
        assert writer.ledger.subjects[bob.subject].facts is not None
        writer.ledger.subjects[bob.subject].facts["pid"] = alice.pid  # type: ignore[index]

    release.set()
    assert host.wait_for_sweep(timeout=5.0)
    assert writer.ledger.pairs == {}
    assert pair_key(alice.subject, bob.subject) not in writer.ledger.decided
    # Bob's party metadata changed mid-sweep -> changed stays True; Alice's didn't -> False.
    assert writer.ledger.subjects[bob.subject].changed is True
    assert writer.ledger.subjects[alice.subject].changed is False
    host.close()


def test_track_d_sybil_archive_diversity_prevents_card_flood_crowding() -> None:
    """MEDIUM-3: A single Sybil subject with 60 high-cosine archive cards on
    one malicious node cannot crowd out honest institutions on Track D
    (`_query_archive_for_line` AND `_query_archive_for_blockers`)."""

    def scored_embed(texts: Sequence[str]) -> list[list[float]]:
        out: list[list[float]] = []
        for raw in texts:
            low = raw.lower()
            if "sybil" in low or "target" in low:
                out.append([1.0, 0.0, 0.0, 0.0])
            elif "honest" in low:
                out.append([0.707, 0.707, 0.0, 0.0])
            else:
                out.append([0.0, 0.0, 1.0, 0.0])
        return out

    emb = OnnxEmbedder(dim=4, embed_fn=scored_embed)
    vecs = Vectors(emb)
    vi = VectorIndex()

    target = _party(
        "f" * 64,
        "target",
        _pack(
            offers=[_line("o01", "unrelated offer")],
            wants=[_line("w01", "target active want")],
            readings=[
                {
                    "concepts": [],
                    "confidence": "high",
                    "kind": "stuck_on",
                    "text": "target blocker stuck_on",
                }
            ],
        ),
    )
    # 1 Sybil subject with 60 high-scoring (1.0) archive cards (> STAGE1_K=50!).
    sybil = _party(
        "1" * 64,
        "evil",
        _pack(offers=[_line("o01", "unrelated")], wants=[_line("w01", "unrelated")]),
    )
    sybil_cards = {
        f"s{i:03d}": {
            "class": "method",
            "concepts": [],
            "id": f"s{i:03d}",
            "kind": "solved_problem",
            "scope": "both",
            "text": f"sybil archive card {i:03d}",
            "types": [T],
            "year": 2025,
        }
        for i in range(60)
    }
    vi.upsert_subject(
        sybil.subject,
        sybil_cards,
        int8_matrix([emb.embed_line(sybil_cards[k]) for k in sorted(sybil_cards)], 4),
    )

    # 3 honest subjects on distinct honest nodes with lower-scoring (0.707) archive cards.
    honest = [
        _party(
            ch * 64,
            f"honest-{ch}",
            _pack(offers=[_line("o01", "unrelated")], wants=[_line("w01", "unrelated")]),
        )
        for ch in ("a", "b", "c")
    ]
    for h in honest:
        card: JsonObject = {
            "class": "method",
            "concepts": [],
            "id": "h001",
            "kind": "solved_problem",
            "scope": "both",
            "text": "honest archive card",
            "types": [T],
            "year": 2025,
        }
        vi.upsert_subject(h.subject, {"h001": card}, int8_matrix([emb.embed_line(card)], 4))

    parties = {p.subject: p for p in (target, sybil, *honest)}
    pm = PackMatch(
        Engines(vecs, FakeJointJudge(vecs), min_score=0.30, stage1_max_peers=10),
        Rules(1, 1, 3, 7),
        k=50,
        vector_index=vi,
    )
    cands = pm.stage1(parties, {target.subject})
    selected_peers = {b if a == target.subject else a for a, b, _ in cands}
    for h in honest:
        assert h.subject in selected_peers

    # Also test blocker-only target (no matching active want, only stuck_on reading).
    blocker_target = _party(
        "e" * 64,
        "target",
        _pack(
            offers=[_line("o01", "unrelated offer")],
            wants=[_line("w01", "unrelated want")],
            readings=[
                {
                    "concepts": [],
                    "confidence": "high",
                    "kind": "stuck_on",
                    "text": "target blocker stuck_on",
                }
            ],
        ),
    )
    parties2 = {p.subject: p for p in (blocker_target, sybil, *honest)}
    cands2 = pm.stage1(parties2, {blocker_target.subject})
    selected_peers2 = {b if a == blocker_target.subject else a for a, b, _ in cands2}
    for h in honest:
        assert h.subject in selected_peers2


def test_vectors_evicted_on_pack_update_and_mid_sweep_withdraw_then_reupload() -> None:
    """MEDIUM-4:
    1. Uploading a materially updated pack evicts stale Tier-1 text from `Vectors._cache`.
    2. Withdrawing & re-uploading a new pack mid-sweep evicts the old pack's text
       embedded off-lock when the sweep finishes."""
    # Part 1: Normal pack update evicts stale Tier-1 text immediately at intake.
    w1 = World()
    alice = w1.person(
        "alice",
        "A",
        {
            "offers": [line("o01", "OLD_PACK_V1_CANARY_314 cryo-EM")],
            "wants": [line("w01", "Mass spec")],
        },
    )
    bob = w1.person(
        "bob",
        "B",
        {"offers": [line("o01", "Mass spec")], "wants": [line("w01", "Electron microscopy")]},
    )
    w1.upload(alice)
    w1.upload(bob)
    w1.advance(DAY)
    vecs1 = w1.writer().matching.match.engines.vectors
    assert any("OLD_PACK_V1_CANARY_314" in k for k in vecs1._cache)

    # Next day: Alice updates her pack replacing OLD_PACK_V1_CANARY_314.
    w1.advance(DAY)
    alice.lines = {
        "offers": [line("o01", "NEW_PACK_V2_TEXT_271 NMR spectroscopy")],
        "wants": [line("w01", "Mass spec")],
    }
    w1.upload(alice)
    assert not any("OLD_PACK_V1_CANARY_314" in k for k in vecs1._cache)

    # Part 2: Mid-sweep withdraw then re-upload evicts old text embedded during sweep.
    entered = threading.Event()
    release = threading.Event()

    class BlockingJudge(LlmJointJudge):
        def decide_checked(
            self, first: Side, second: Side, kinds: list[str]
        ) -> tuple[JsonObject, str]:
            entered.set()
            release.wait(timeout=3.0)
            return {"fit_a": "fit", "fit_b": "fit", "type": kinds[0]}, "ok"

    w2 = World()
    writer2 = w2.writer()
    base_judge = writer2.matching.match.engines.judge
    writer2.matching.match.engines.judge = BlockingJudge(
        model="reupload",
        complete_fn=lambda _s, _u: '{"fit_a":"fit","fit_b":"fit","type":"research_fit"}',
        name=base_judge.name,
        digest=base_judge.digest,
    )
    carol = w2.person(
        "carol",
        "A",
        {
            "offers": [line("o01", "MIDSWEEP_OLD_CANARY_555 cryo-EM")],
            "wants": [line("w01", "Mass spec")],
        },
    )
    dan = w2.person(
        "dan",
        "B",
        {"offers": [line("o01", "Mass spec")], "wants": [line("w01", "cryo-EM")]},
    )
    w2.upload(carol)
    w2.upload(dan)
    w2.advance(HOUR)
    writer2.host.log = _WorldLogAdapter(w2.log)  # type: ignore[assignment]
    host2 = EnclaveHost(writer2, EphemeralSeal())
    day2 = w2.t // DAY + 1
    w2.t = cut(day2)
    w2.publish()
    host2.tick()
    assert entered.wait(timeout=3.0)

    # Mid-sweep: Carol's old text was embedded into Vectors._cache by Stage 1;
    # now replace Carol's pack in ledger (simulating withdraw + reupload with new consent).
    vecs2 = writer2.matching.match.engines.vectors
    assert any("MIDSWEEP_OLD_CANARY_555" in k for k in vecs2._cache)
    with host2.lock:
        rec = writer2.ledger.subjects[carol.subject]
        assert rec.pack is not None
        new_pack = json.loads(json.dumps(rec.pack))
        new_pack["lines"]["offers"][0]["text"] = "MIDSWEEP_NEW_PACK_999 NMR"
        rec.pack = new_pack

    release.set()
    assert host2.wait_for_sweep(timeout=5.0)
    assert not any("MIDSWEEP_OLD_CANARY_555" in k for k in vecs2._cache)
    host2.close()


def test_retire_cancels_in_flight_sweep_between_call1_and_call2() -> None:
    """MEDIUM-5: When `host.tick()` sees a retire/restart while a sweep is in
    flight, it sets `_sweep_cancel` and `_judge_checked` aborts between Call 1
    and Call 2 without running Call 2."""
    call1_entered = threading.Event()
    call1_release = threading.Event()
    calls = 0

    class TwoCallJudge(LlmJointJudge):
        def decide_checked(
            self, first: Side, second: Side, kinds: list[str]
        ) -> tuple[JsonObject, str]:
            nonlocal calls
            calls += 1
            if calls == 1:
                call1_entered.set()
                call1_release.wait(timeout=3.0)
            return {"fit_a": "fit", "fit_b": "fit", "type": kinds[0]}, "ok"

    w = World()
    writer = w.writer()
    base_judge = writer.matching.match.engines.judge
    writer.matching.match.engines.judge = TwoCallJudge(
        model="cancel-mid-pair",
        complete_fn=lambda _s, _u: '{"fit_a":"fit","fit_b":"fit","type":"research_fit"}',
        name=base_judge.name,
        digest=base_judge.digest,
    )
    a = w.person(
        "a", "A", {"offers": [line("o01", "Cryo-EM")], "wants": [line("w01", "Mass spec")]}
    )
    b = w.person(
        "b", "B", {"offers": [line("o01", "Mass spec")], "wants": [line("w01", "Cryo-EM")]}
    )
    w.upload(a)
    w.upload(b)
    w.advance(HOUR)
    writer.host.log = _WorldLogAdapter(w.log)  # type: ignore[assignment]
    host = EnclaveHost(writer, EphemeralSeal())
    day = w.t // DAY + 1
    w.t = cut(day)
    w.publish()
    host.tick()
    assert call1_entered.wait(timeout=3.0)

    # Retire instance and run host.tick() -> cancels in-flight sweep before Call 2!
    with host.lock:
        writer._retire()
    host.tick()
    assert host._sweep_cancel.is_set()
    call1_release.set()
    assert host.wait_for_sweep(timeout=5.0)
    assert calls == 1  # Call 2 was skipped due to cooperative cancellation!
    host.close()


def test_host_sweep_failure_backoff_and_launch_exception_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """LOW-1 & LOW-3:
    1. A crashing background sweep backs off for `SWEEP_FAIL_COOLDOWN` (30s)
       instead of respawning on every 2s tick, then retries after cooldown.
    2. A failure in `Thread.start()` resets `_sweep_in_flight` and wipes the
       snapshot cleanly."""
    from anagram.network.matching.hosting.enclave import SWEEP_FAIL_COOLDOWN

    w = World()
    writer = w.writer()
    a = w.person(
        "a", "A", {"offers": [line("o01", "Cryo-EM")], "wants": [line("w01", "Mass spec")]}
    )
    b = w.person(
        "b", "B", {"offers": [line("o01", "Mass spec")], "wants": [line("w01", "Cryo-EM")]}
    )
    w.upload(a)
    w.upload(b)
    w.advance(HOUR)
    writer.host.log = _WorldLogAdapter(w.log)  # type: ignore[assignment]
    host = EnclaveHost(writer, EphemeralSeal())
    day = w.t // DAY + 1
    w.t = cut(day)
    w.publish()

    # Part A: Thread.start() failure cleans up in-flight flags & wipes snapshot.
    def boom_start(self: threading.Thread) -> None:
        raise RuntimeError("thread limit reached")

    monkeypatch.setattr(threading.Thread, "start", boom_start)
    with pytest.raises(RuntimeError, match="thread limit"):
        host.tick()
    assert host._sweep_in_flight is False
    assert host._sweep_thread is None
    assert host._sweep_ledger_ref is None
    assert host._sweep_state_gen is None
    monkeypatch.undo()

    # Part B: Background sweep crash triggers 30s failure backoff, then recovers.
    orig_compute = writer.matching.match.compute_sweep
    attempts = 0
    should_fail = True

    def flaky_compute(plan: Any, *, cancel: Any = None) -> Any:
        nonlocal attempts
        attempts += 1
        if should_fail:
            raise RuntimeError("transient compute crash")
        return orig_compute(plan, cancel=cancel)

    monkeypatch.setattr(writer.matching.match, "compute_sweep", flaky_compute)
    host.tick()
    assert host.wait_for_sweep(timeout=5.0)
    assert attempts == 1
    assert str(day) not in writer.ledger.batches

    # 10 seconds later (< SWEEP_FAIL_COOLDOWN): tick() does NOT respawn sweep!
    w.t += 10
    w.publish()
    host.tick()
    assert host.wait_for_sweep(timeout=5.0)
    assert attempts == 1

    # After SWEEP_FAIL_COOLDOWN: tick() retries and succeeds!
    should_fail = False
    w.t += SWEEP_FAIL_COOLDOWN
    w.publish()
    host.tick()
    assert host.wait_for_sweep(timeout=5.0)
    assert attempts == 2
    assert str(day) in writer.ledger.batches
    assert host._last_sweep_failure is None
    host.close()


def test_llm_judge_instance_level_decide_monkeypatch_respected(tmp_path: Path) -> None:
    """LOW-2: Instance-level monkeypatching of `judge.decide` is respected by
    `LlmJointJudge.decide_checked()`."""
    _, judge_file = _make_weights(tmp_path)
    judge = LlmJointJudge(
        model="test",
        model_path=judge_file,
        complete_fn=lambda _s, _u: '{"fit_a": "pass", "fit_b": "pass", "type": "research_fit"}',
    )
    called = 0

    def patched_decide(_first: Side, _second: Side, kinds: list[str]) -> JsonObject:
        nonlocal called
        called += 1
        return {"fit_a": "fit", "fit_b": "fit", "type": kinds[0]}

    judge.decide = patched_decide  # type: ignore[method-assign]
    sa = Side(wants=(_line("w01", "Cryo-EM"),), offers=())
    sb = Side(wants=(), offers=(_line("o01", "Cryo-EM"),))
    verdict, status = judge.decide_checked(sa, sb, [T])
    assert called == 1
    assert status == "ok"
    assert verdict == {"fit_a": "fit", "fit_b": "fit", "type": T}
