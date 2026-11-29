"""Plan 3 tests: multi-track enclave Stage 1 (Tracks B & C), fail-closed
readings visibility, mandatory `slot_release.check_item()` anchor invariant,
and complementarity-aware order-swapped joint judge (`coffeehouse.v2`)."""

from __future__ import annotations

import copy
import secrets
from collections.abc import Sequence
from typing import cast

from anagram.network.formats.roster import Network
from anagram.network.formats.strict import DAY
from anagram.network.matching.enclave.funnel import (
    Engines,
    PackMatch,
    Party,
    Rules,
    Side,
    Vectors,
    line_digest,
    visible_readings,
)
from anagram.network.matching.enclave.ledger import Ledger, Subject
from anagram.network.matching.enclave.pairs import Matching
from anagram.network.matching.enclave.real_engines import (
    JUDGE_PROMPT_VERSION,
    JUDGE_SYSTEM_PROMPT,
    LlmJointJudge,
    OnnxEmbedder,
    build_judge_prompt,
)
from anagram.network.matching.enclave.slot_release import check_item

NOW = 1_795_608_000
T = "research_fit"


def _comp_embed(texts: Sequence[str]) -> list[list[float]]:
    """Deterministic 8-D semantic basis for offline complementarity tests."""
    out: list[list[float]] = []
    for raw in texts:
        low = raw.lower()
        v = [0.0] * 8
        # Axis 0: shared problem — phase-plate contrast restoration
        if any(w in low for w in ("phase-plate", "contrast", "deconvolution", "membrane complex")):
            v[0] += 1.0
        # Axis 1: method A — electron tomography
        if any(w in low for w in ("tomography", "tilt-series", "cryo-fib")):
            v[1] += 1.0
        # Axis 2: method B — Bayesian Fourier reconstruction
        if any(w in low for w in ("bayesian", "fourier", "probabilistic", "variational")):
            v[2] += 1.0
        # Axis 3: negative-result / bottleneck topic — DDM detergent tetramer solubilization
        if any(w in low for w in ("ddm", "detergent", "solubilization", "tetramer")):
            v[3] += 1.0
        # Axis 4: unrelated ecology
        if any(w in low for w in ("alpine", "pollinator", "beetle", "glacier")):
            v[4] += 1.0
        # Axis 5: unrelated materials
        if any(w in low for w in ("perovskite", "solar", "photovoltaic")):
            v[5] += 1.0
        if all(x == 0.0 for x in v):
            v[7] = 1.0
        out.append(v)
    return out


def _node(label: str) -> dict:
    return {
        "affiliation": f"Institute {label.upper()}",
        "domain": f"inst-{label}.example.org",
        "id": "node-" + label * 32,
        "ror": f"0abcde{label}12",
    }


def _line(
    lid: str,
    text: str,
    *,
    cls: str = "method",
    scope: str = "both",
    kinds: list[str] | None = None,
) -> dict:
    return {
        "class": cls,
        "concepts": [],
        "id": lid,
        "scope": scope,
        "text": text,
        "types": kinds or [T],
    }


def _pack(
    *,
    offers: list[dict],
    wants: list[dict],
    readings: list[dict] | None = None,
    topics: list[int] | None = None,
    hide: list[dict] | None = None,
) -> dict:
    return {
        "block": {"hide": hide or [], "people": []},
        "charter": {
            "disclosure": "d0",
            "protocols": [T],
            "rules": {T: "any"},
            "weekly_cap": 3,
        },
        "deny": {"domains": [], "nodes": [], "rors": []},
        "lines": {"offers": offers, "wants": wants},
        "readings": readings or [],
        "topics": topics or [],
        "version": 1,
    }


def _party(ch: str, node_label: str, pack: dict) -> Party:
    return Party(ch * 64, f"pid:{ch * 32}", _node(node_label), pack)


def _facts(p: Party) -> dict:
    return {
        "control_head": 0,
        "email_tags": [],
        "expires": NOW + 7 * DAY,
        "issued": NOW - DAY,
        "kind": "person",
        "node": p.node_id,
        "pid": p.pid,
        "token": "AA",
    }


class _StubNet:
    network = "net-" + "0" * 32

    def __init__(self, nodes: list[dict]) -> None:
        self.nodes = {n["id"]: n for n in nodes}

    def credential_usable(self, facts: object, raw: bytes) -> None:
        return None


def _ledger(*parties: Party) -> Ledger:
    led = Ledger()
    for p in parties:
        led.subjects[p.subject] = Subject(
            version=1,
            pack=p.pack,
            facts=_facts(p),
            changed=True,
            reply_key="11" * 32,
        )
    return led


def _run_sweep_and_check_release(
    parties: list[Party],
    judge: LlmJointJudge,
    *,
    min_score: float = 0.30,
) -> tuple[Ledger, list[tuple[str, dict]]]:
    vectors = Vectors(OnnxEmbedder(dim=8, embed_fn=_comp_embed))
    led = _ledger(*parties)
    net = _StubNet([p.node for p in parties])
    matching = Matching(
        cast(Network, net),
        PackMatch(Engines(vectors, judge, min_score=min_score), Rules(1, 1, 3, 7)),
        lambda: secrets.token_hex(16),
        lambda _: None,
    )
    matching.sweep(led, NOW)
    slots = led.take_slots(NOW // DAY + 1)
    assert slots is not None
    released: list[tuple[str, dict]] = []
    for slot in slots:
        if slot.item is not None:
            checked = check_item(led, slot.subject, slot.item)
            released.append((slot.subject, checked))
    return led, released


def test_track_b_complementary_subproblems_proposals_pass_slot_release():
    """Track B retrieves two parties working on the same concrete `problem`
    with divergent methods (zero Track A wants<->offers overlap), and produces
    proposals passing `slot_release.check_item()` with each side's own line IDs."""
    alice = _party(
        "a",
        "a",
        _pack(
            offers=[_line("o01", "Electron tomography tilt-series acquisition", cls="method")],
            wants=[
                _line(
                    "w01", "Phase-plate contrast restoration for membrane complexes", cls="problem"
                )
            ],
        ),
    )
    bob = _party(
        "b",
        "b",
        _pack(
            offers=[_line("o01", "Bayesian Fourier variational reconstruction", cls="method")],
            wants=[
                _line(
                    "w01", "Phase-plate contrast restoration for membrane complexes", cls="problem"
                )
            ],
        ),
    )
    # Clone uses the exact same method as Alice -> Track B must suppress redundant clone!
    clone = _party(
        "c",
        "c",
        _pack(
            offers=[_line("o01", "Electron tomography tilt-series acquisition", cls="method")],
            wants=[
                _line(
                    "w01", "Phase-plate contrast restoration for membrane complexes", cls="problem"
                )
            ],
        ),
    )
    unrelated = _party(
        "d",
        "d",
        _pack(
            offers=[_line("o01", "Perovskite photovoltaic fabrication", cls="method")],
            wants=[_line("w01", "Alpine pollinator glacier surveys", cls="problem")],
        ),
    )

    def judge_fn(_sys: str, user: str) -> str:
        low = user.lower()
        if "tomography" in low and "bayesian" in low and "phase-plate" in low:
            return '{"fit_a": "fit", "fit_b": "fit", "type": "research_fit"}'
        return '{"fit_a": "pass", "fit_b": "pass", "type": "research_fit"}'

    judge = LlmJointJudge(model="test", complete_fn=judge_fn)
    vectors = Vectors(OnnxEmbedder(dim=8, embed_fn=_comp_embed))
    pm = PackMatch(Engines(vectors, judge, min_score=0.30), Rules(1, 1, 3, 7))
    parties = {p.subject: p for p in (alice, bob, clone, unrelated)}

    cands = pm.stage1(parties, {alice.subject})
    assert (alice.subject, bob.subject, T) in cands
    assert (alice.subject, clone.subject, T) not in cands
    assert (alice.subject, unrelated.subject, T) not in cands

    led, released = _run_sweep_and_check_release([alice, bob, clone, unrelated], judge)
    pair_sets = {(p.a, p.b) for p in led.pairs.values()}
    assert (alice.subject, bob.subject) in pair_sets
    assert (alice.subject, clone.subject) not in pair_sets
    assert all(unrelated.subject not in pair for pair in pair_sets)
    assert released
    for subj, item in released:
        assert item["kind"] == "proposal"
        assert item["type"] == T
        assert item["reasons"] == ["w01"]
        # Zero peer text leaked in proposal!
        blob = repr(item)
        assert "tomography" not in blob and "Bayesian" not in blob and subj not in blob


def test_track_c_negative_result_bridge_and_slot_release_anchor_invariant():
    """Track C bridges Party A's `negative_result` reading to Party B's active
    want/problem, anchors both sides on visible own `line['id']`s, passes
    `slot_release.check_item()`, and never leaks reading or peer text."""
    canary_reading = "Detergent DDM solubilization failed to preserve channel tetramers"
    alice = _party(
        "a",
        "a",
        _pack(
            offers=[_line("o01", "Electron tomography tilt-series acquisition", cls="method")],
            wants=[],
            readings=[
                {
                    "concepts": [],
                    "confidence": "high",
                    "kind": "negative_result",
                    "text": canary_reading,
                }
            ],
        ),
    )
    bob = _party(
        "b",
        "b",
        _pack(
            offers=[_line("o01", "Perovskite photovoltaic fabrication", cls="method")],
            wants=[
                _line("w01", "Optimizing DDM detergent solubilization for tetramers", cls="problem")
            ],
        ),
    )

    seen_prompts: list[str] = []

    def judge_fn(_sys: str, user: str) -> str:
        seen_prompts.append(user)
        low = user.lower()
        if "ddm" in low and "negative_result" in low and "tetramer" in low:
            return '{"fit_a": "fit", "fit_b": "fit", "type": "research_fit"}'
        return '{"fit_a": "pass", "fit_b": "pass", "type": "research_fit"}'

    judge = LlmJointJudge(model="test", complete_fn=judge_fn)
    led, released = _run_sweep_and_check_release([alice, bob], judge)

    assert len(led.pairs) == 1
    assert len(seen_prompts) == 2  # order-swapped (A,B) and (B,A)
    assert any("Readings:" in p and "[negative_result]" in p for p in seen_prompts)

    by_subj = dict(released)
    assert by_subj[alice.subject]["reasons"] == ["o01"]  # Alice's visible anchor line!
    assert by_subj[bob.subject]["reasons"] == ["w01"]  # Bob's visible matched want line!
    # Proposal contains zero reading text and zero peer text.
    assert canary_reading not in repr(released)

    # Also verify reverse direction: when ONLY Bob changes, Track C still finds (A, B).
    vectors = Vectors(OnnxEmbedder(dim=8, embed_fn=_comp_embed))
    pm = PackMatch(Engines(vectors, judge, min_score=0.30), Rules(1, 1, 3, 7))
    cands_rev = pm.stage1({alice.subject: alice, bob.subject: bob}, {bob.subject})
    assert (alice.subject, bob.subject, T) in cands_rev


def test_fail_closed_readings_guard_on_block_hide_and_no_visible_lines():
    """Enclave-side fail-closed guard suppresses `me`'s readings in BOTH Stage 1
    (Tracks B/C) and `Side.readings` whenever `block.hide` hides ANY line of
    `me` from `peer.refs()`, or when `me` has zero visible lines for `peer`."""
    hidden_reading = "Detergent DDM solubilization failed on channel tetramers"
    bob = _party(
        "b",
        "b",
        _pack(
            offers=[_line("o01", "Perovskite photovoltaic fabrication", cls="method")],
            wants=[_line("w01", "DDM detergent solubilization for tetramers", cls="problem")],
        ),
    )
    carol = _party(
        "c",
        "c",
        _pack(
            offers=[_line("o01", "Perovskite photovoltaic fabrication", cls="method")],
            wants=[_line("w01", "DDM detergent solubilization for tetramers", cls="problem")],
        ),
    )
    # Alice hides her unrelated offer line `o02` from Bob (by pid) -> fail-closed suppresses ALL
    # of Alice's readings for Bob, while Carol (not in hide) still sees them!
    alice = _party(
        "a",
        "a",
        _pack(
            offers=[
                _line("o01", "Electron tomography tilt-series acquisition", cls="method"),
                _line("o02", "Private lab reagent stock", cls="material"),
            ],
            wants=[],
            readings=[
                {
                    "concepts": [],
                    "confidence": "high",
                    "kind": "negative_result",
                    "text": hidden_reading,
                }
            ],
            hide=[{"from": bob.pid, "line": "o02"}],
        ),
    )

    assert visible_readings(alice, bob, [T]) == ()
    assert len(visible_readings(alice, carol, [T])) == 1

    seen_for_bob: list[str] = []

    def capture_judge(_sys: str, user: str) -> str:
        seen_for_bob.append(user)
        return '{"fit_a": "fit", "fit_b": "fit", "type": "research_fit"}'

    judge = LlmJointJudge(model="test", complete_fn=capture_judge)
    vectors = Vectors(OnnxEmbedder(dim=8, embed_fn=_comp_embed))
    pm = PackMatch(Engines(vectors, judge, min_score=0.30), Rules(1, 1, 3, 7))
    parties = {p.subject: p for p in (alice, bob, carol)}

    # Track C must NOT retrieve (Alice, Bob), while (Alice, Carol) IS retrieved!
    cands = pm.stage1(parties, {alice.subject})
    assert (alice.subject, bob.subject, T) not in cands
    assert (alice.subject, carol.subject, T) in cands

    # Even if judge() is called directly for (Alice, Bob), Alice's readings never reach the prompt!
    pm.judge(alice, bob, [T])
    assert seen_for_bob
    assert all(hidden_reading not in prompt for prompt in seen_for_bob)
    assert all("Readings:" not in prompt for prompt in seen_for_bob)

    # Mandatory anchor invariant: if Alice's ONLY line is `inside`-scoped, outside peer Carol
    # has zero visible lines from Alice -> readings suppressed AND candidate dropped!
    alice_inside_only = _party(
        "a",
        "a",
        _pack(
            offers=[
                _line(
                    "o01",
                    "Electron tomography tilt-series acquisition",
                    cls="method",
                    scope="inside",
                )
            ],
            wants=[],
            readings=[
                {
                    "concepts": [],
                    "confidence": "high",
                    "kind": "negative_result",
                    "text": hidden_reading,
                }
            ],
        ),
    )
    assert visible_readings(alice_inside_only, carol, [T]) == ()
    assert (
        pm.stage1(
            {alice_inside_only.subject: alice_inside_only, carol.subject: carol},
            {alice_inside_only.subject},
        )
        == {}
    )


def test_line_digest_tracks_readings_and_topics_safely():
    minimal = {
        "block": {"hide": [], "people": []},
        "charter": {"protocols": [T], "rules": {T: "any"}, "weekly_cap": 3},
        "deny": {"domains": [], "nodes": [], "rors": []},
        "lines": {"offers": [_line("o01", "Cryo-EM")], "wants": []},
        "version": 1,
    }
    d0 = line_digest(minimal)  # no `readings` or `topics` keys -> must not crash
    with_reading = copy.deepcopy(minimal)
    with_reading["readings"] = [
        {"concepts": [], "confidence": "med", "kind": "negative_result", "text": "DDM failed"}
    ]
    assert line_digest(with_reading) != d0
    with_topic = copy.deepcopy(minimal)
    with_topic["topics"] = [10044]
    assert line_digest(with_topic) != d0


def test_judge_prompt_v2_and_order_swap_disagreement_drops_complementarity_pair():
    assert JUDGE_PROMPT_VERSION == "coffeehouse.v2"
    assert "vague topical overlap" in JUDGE_SYSTEM_PROMPT.lower()
    assert "complementary subproblems" in JUDGE_SYSTEM_PROMPT.lower()
    assert "negative-result bridge" in JUDGE_SYSTEM_PROMPT.lower()

    sa_empty = Side(wants=(_line("w01", "Need cryo-EM"),), offers=())
    sb_with_reading = Side(
        wants=(),
        offers=(_line("o01", "Offer cryo-EM"),),
        readings=(
            {"concepts": [], "confidence": "high", "kind": "negative_result", "text": "DDM failed"},
        ),
    )
    prompt_no_readings = build_judge_prompt(sa_empty, Side(wants=(), offers=()), [T])
    assert "Readings:" not in prompt_no_readings
    prompt_with = build_judge_prompt(sa_empty, sb_with_reading, [T])
    assert "Readings:" in prompt_with
    assert "[negative_result] DDM failed (confidence: high)" in prompt_with

    # Asymmetric judge replies across swapped orders must disagree and produce 0 proposals.
    calls = 0

    def disagree(_sys: str, _usr: str) -> str:
        nonlocal calls
        calls += 1
        if calls % 2 == 1:
            return '{"fit_a": "fit", "fit_b": "fit", "type": "research_fit"}'
        return '{"fit_a": "pass", "fit_b": "fit", "type": "research_fit"}'

    alice = _party(
        "a",
        "a",
        _pack(
            offers=[_line("o01", "Electron tomography tilt-series acquisition", cls="method")],
            wants=[
                _line(
                    "w01", "Phase-plate contrast restoration for membrane complexes", cls="problem"
                )
            ],
        ),
    )
    bob = _party(
        "b",
        "b",
        _pack(
            offers=[_line("o01", "Bayesian Fourier variational reconstruction", cls="method")],
            wants=[
                _line(
                    "w01", "Phase-plate contrast restoration for membrane complexes", cls="problem"
                )
            ],
        ),
    )
    judge = LlmJointJudge(model="test", complete_fn=disagree)
    vectors = Vectors(OnnxEmbedder(dim=8, embed_fn=_comp_embed))
    pm = PackMatch(Engines(vectors, judge, min_score=0.30), Rules(1, 1, 3, 7))
    out = pm.sweep(_ledger(alice, bob), {alice.subject: alice, bob.subject: bob}, NOW)
    assert out.proposals == []
    assert out.disagreements == 1
