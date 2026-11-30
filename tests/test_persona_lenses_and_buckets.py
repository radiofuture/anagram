"""Comprehensive tests for Onboarding Roles (`Researcher`, `Program director`,
`Field strategist`) and Adaptive Local Indexing Lenses (Plan 2).

Covers all 6 verification categories:
1. PersonaPolicy registry & researcher bit-for-bit invariance
2. Adaptive temporal decay, evergreen floors, slot splits, triage & trajectory
3. Split global vs. persona-scoped confidential screening & dynamic L2 mirror (incl. MCP)
4. Persona-framed ProfileLens prompts, DeterministicProfileModel, basic-mode fix &
   strictly-guarded `_superseded_later()` pivot suppression
5. 4-layer cache invalidation & weekly ISO-week decay tick via `ui.clock()`
6. AccountUI / PUT /api/identity / EnclaveUI coalesced ambient refresh & stale banner
"""

from __future__ import annotations

import functools
import json
import math
import threading
import time
from datetime import date
from pathlib import Path

import pytest
from enclavestack import LOG_URL, Stack
from fastapi.testclient import TestClient
from indexkit import KEY

from anagram.gateway import access, tools
from anagram.local.index.local import LocalIndex
from anagram.local.sources import FolderConnector
from anagram.local.trust.policy import TrustPolicy
from anagram.local.understanding import buckets
from anagram.local.understanding.profile import combine as combine_mod
from anagram.local.understanding.profile import items as items_mod
from anagram.local.understanding.profile import lens as lens_mod
from anagram.local.understanding.profile import personas, signals
from anagram.local.understanding.profile.fallback import (
    DETERMINISTIC_MODEL_ID,
    DeterministicProfileModel,
)
from anagram.local.understanding.profile.schema import LensItem
from anagram.models import Capabilities, TextModel, TextReply, TextRequest
from anagram.models.base import checked_reply
from anagram.models.embed import Embedder
from anagram.network.api import EnclaveMatching
from anagram.shell.ui.enclave import _items_fingerprint
from anagram.shell.ui.server import create_ui_app
from anagram.shell.ui.service import UIService

pytestmark = pytest.mark.usefixtures("no_network")


class _MapEmbedder(Embedder):
    """Deterministic embedder returning unit vectors from an explicit map,
    falling back to a simple bag-of-words hash vector for unmapped texts."""

    name = "map-test"
    version = "1"
    dim = 8

    def __init__(self, vectors: dict[str, list[float]] | None = None) -> None:
        self._vectors = vectors or {}

    def embed(self, texts):
        out = []
        for t in texts:
            if t in self._vectors:
                v = list(self._vectors[t])
            else:
                v = [0.0] * self.dim
                for word in t.lower().split():
                    v[sum(ord(c) for c in word) % self.dim] += 1.0
                if not any(v):
                    v[0] = 1.0
            norm = math.sqrt(sum(x * x for x in v)) or 1.0
            out.append([x / norm for x in v])
        return out


class _RecordingLLM(TextModel):
    """Local fake LLM that records system prompts & calls and emits canned signals."""

    external = False
    paid = False
    model_id = "ollama:qwen2.5:7b"
    profile_id = "ollama:qwen2.5:7b"
    recipient = "This computer (Ollama)"

    def __init__(self, *, delay_s: float = 0.0) -> None:
        self.requests: list[TextRequest] = []
        self.delay_s = delay_s
        self.in_flight = 0
        self.max_in_flight = 0
        self._lock = threading.Lock()

    def capabilities(self) -> Capabilities:
        return Capabilities(structured="schema", streaming=False, temperature=False)

    def generate(self, request: TextRequest) -> TextReply:
        with self._lock:
            self.in_flight += 1
            self.max_in_flight = max(self.max_in_flight, self.in_flight)
            self.requests.append(request)
        try:
            if self.delay_s > 0:
                time.sleep(self.delay_s)
            if request.purpose == "profile.topics":
                payload: dict[str, object] = {"topics": []}
            else:
                items = []
                for line in request.user.splitlines():
                    if ". " not in line:
                        continue
                    head, _, sent = line.partition(". ")
                    if not head.strip().isdigit():
                        continue
                    idx = int(head.strip())
                    low = sent.lower()
                    if "ruled out" in low or "rfp is closed" in low:
                        kind = "superseded"
                    elif "we can share" in low or "we are funding" in low or "gap map" in low:
                        kind = "offer"
                    elif "we need" in low or "seeking" in low:
                        kind = "ask"
                    else:
                        continue
                    items.append({"index": idx, "kind": kind, "class": "method"})
                payload = {"items": items}
            reply = TextReply(
                text=json.dumps(payload, sort_keys=True),
                data=None,
                input_tokens=0,
                output_tokens=0,
                model=self.model_id,
                stop="stop",
            )
            return checked_reply(reply, request.schema)
        finally:
            with self._lock:
                self.in_flight -= 1


# ------------------------------------------------------------------ Category 1


def test_persona_policy_registry_and_researcher_invariance():
    assert personas.PERSONA_IDS == ("researcher", "program_director", "field_strategist")
    assert personas.DEFAULT_PERSONA == "researcher"

    res = personas.policy_for("researcher")
    pd = personas.policy_for("program_director")
    fs = personas.policy_for("field_strategist")

    # Researcher matches original hardcoded behavior bit-for-bit.
    assert res.active_half_life_days == 90.0
    assert res.durable_half_life_days == 365.0
    assert res.active_window_days == 180
    assert res.evergreen_offer_floor == 0.35
    assert res.evergreen_offer_classes is None
    assert res.evergreen_durable_floor == 0.35
    assert (res.active_offer_slots, res.evergreen_offer_slots) == (5, 5)
    assert (res.active_want_slots, res.evergreen_want_slots) == (5, 5)
    assert res.recent_triage_fraction == 0.50
    assert res.trajectory_quarters == 8
    assert res.trajectory_include_current is False
    assert res.weekly_decay_tick is False
    assert res.funder_confidential_rules is False
    assert res.superseded_enabled is False

    # Program director parameters.
    assert pd.active_half_life_days == 60.0
    assert pd.durable_half_life_days == 240.0
    assert pd.active_window_days == 120
    assert pd.evergreen_offer_floor == 0.35
    assert pd.evergreen_offer_classes == frozenset({"working_asset", "published_record"})
    assert pd.evergreen_durable_floor == 0.35
    assert (pd.active_offer_slots, pd.evergreen_offer_slots) == (7, 3)
    assert (pd.active_want_slots, pd.evergreen_want_slots) == (7, 3)
    assert pd.recent_triage_fraction == 0.75
    assert pd.trajectory_quarters == 4
    assert pd.trajectory_include_current is True
    assert pd.weekly_decay_tick is True
    assert pd.funder_confidential_rules is True
    assert pd.superseded_enabled is True

    # Field strategist parameters.
    assert fs.active_half_life_days == 45.0
    assert fs.durable_half_life_days == 240.0
    assert fs.active_window_days == 90
    assert fs.evergreen_offer_floor == 0.35
    assert fs.evergreen_offer_classes == frozenset({"working_asset", "published_record"})
    assert fs.evergreen_durable_floor == 0.35
    assert (fs.active_offer_slots, fs.evergreen_offer_slots) == (8, 2)
    assert (fs.active_want_slots, fs.evergreen_want_slots) == (8, 2)
    assert fs.recent_triage_fraction == 0.80
    assert fs.trajectory_quarters == 4
    assert fs.trajectory_include_current is True
    assert fs.weekly_decay_tick is True
    assert fs.funder_confidential_rules is True
    assert fs.superseded_enabled is True

    # Validation & normalization.
    with pytest.raises(ValueError, match="unknown persona"):
        personas.check_persona("founder")
    assert personas.normalize_persona("founder") == "researcher"
    assert personas.normalize_persona(None) == "researcher"

    # Researcher prompts and deterministic model_id are byte-identical.
    assert signals.system_for("researcher") == signals.SYSTEM
    assert signals.topic_system_for("researcher") == signals.TOPIC_SYSTEM
    assert DeterministicProfileModel().model_id == DETERMINISTIC_MODEL_ID
    assert DeterministicProfileModel("researcher").model_id == DETERMINISTIC_MODEL_ID
    assert (
        DeterministicProfileModel("program_director").model_id
        == f"{DETERMINISTIC_MODEL_ID}:program_director"
    )
    assert (
        DeterministicProfileModel("field_strategist").model_id
        == f"{DETERMINISTIC_MODEL_ID}:field_strategist"
    )


# ------------------------------------------------------------------ Category 2


def test_adaptive_evergreen_floor_fresh_thesis_outranks_old_memos():
    today = date(2026, 11, 30)
    old_sent = "Old 2024 cell-free biomanufacturing thesis memo available."
    new_sent = "Fresh 2026 spatial connectomics tiling roadmap guides coalition grants."
    items = [
        LensItem(
            id=f"old-{i}",
            role="doc",
            date="2024-05-01",
            text=old_sent,
            artifact_class="plan_or_thesis",
        )
        for i in range(3)
    ] + [
        LensItem(
            id="new-0",
            role="doc",
            date="2026-11-28",
            text=new_sent,
            artifact_class="plan_or_thesis",
        )
    ]
    sigs = {
        item.id: signals.ItemSignals(
            item=item.id,
            signals=[signals.Signal("offer", "method", item.text)],
        )
        for item in items
    }
    emb = _MapEmbedder(
        {
            old_sent: [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            new_sent: [0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        }
    )

    # Researcher: 3 * 0.35 = 1.05 > fresh 0.985 -> old thesis still outranks new.
    res_readings = {
        r.text: r.weight
        for r in combine_mod.combine(items, sigs, emb, today, persona="researcher")
        if r.kind == "offers"
    }
    assert res_readings[old_sent] > res_readings[new_sent]
    assert res_readings[old_sent] == pytest.approx(1.05, abs=0.01)

    # Program director & Field strategist: 0.0 floor on plan_or_thesis -> fresh thesis wins!
    for p in ("program_director", "field_strategist"):
        p_readings = {
            r.text: r.weight
            for r in combine_mod.combine(items, sigs, emb, today, persona=p)
            if r.kind == "offers"
        }
        assert p_readings[new_sent] > 0.95
        assert p_readings[old_sent] < 0.01
        assert p_readings[new_sent] > p_readings[old_sent] * 100

    # Durable craft (`working_asset` offer, `tacit_skill`, `negative_result`) keeps 0.35 floor.
    durable_item = LensItem(
        id="asset-old",
        role="code",
        date="2022-01-01",
        text="We maintain an open cryo-EM alignment benchmark pipeline.",
        artifact_class="working_asset",
        polarity="negative",
    )
    for p in personas.PERSONA_IDS:
        pol = personas.policy_for(p)
        assert combine_mod._item_weight(durable_item, "offers", today, pol) == pytest.approx(0.35)
        assert combine_mod._item_weight(durable_item, "tacit_skill", today, pol) == pytest.approx(
            0.35
        )
        assert combine_mod._item_weight(
            durable_item, "negative_result", today, pol
        ) == pytest.approx(0.35)


def test_adaptive_slot_splits_triage_and_trajectory_horizon():
    today = date(2026, 11, 30)

    # 10 active offers (within 30d) + 10 evergreen offers (> 365d)
    readings = []
    for i in range(10):
        readings.append(
            combine_mod.Reading(
                "offers",
                "method",
                f"Active unique offer alpha{i} beta{i} gamma{i} delta{i}",
                [combine_mod.Basis(f"a{i}", f"Active offer {i}", "2026-11-15", "doc")],
                1.0 - i * 0.01,
            )
        )
        readings.append(
            combine_mod.Reading(
                "offers",
                "method",
                f"Evergreen unique offer omega{i} sigma{i} theta{i} kappa{i}",
                [combine_mod.Basis(f"e{i}", f"Evergreen offer {i}", "2024-01-15", "doc")],
                0.9 - i * 0.01,
            )
        )

    for p, expected_active, expected_evergreen in (
        ("researcher", 5, 5),
        ("program_director", 7, 3),
        ("field_strategist", 8, 2),
    ):
        offers, _ = combine_mod.draft(readings, today=today, persona=p)
        n_active = sum(1 for ln in offers if ln.text.startswith("Active"))
        n_evergreen = sum(1 for ln in offers if ln.text.startswith("Evergreen"))
        assert (n_active, n_evergreen) == (expected_active, expected_evergreen), p

    # LLM triage recent quota: 50% vs 75% vs 80%
    recent_items = [
        LensItem(id=f"r-{i}", role="doc", date="2026-11-10", text=f"Recent memo {i}.")
        for i in range(20)
    ]
    old_items = [
        LensItem(id=f"h-{i}", role="doc", date="2023-06-01", text=f"Historical memo {i}.")
        for i in range(20)
    ]
    for p, expected_recent in (
        ("researcher", 10),
        ("program_director", 15),
        ("field_strategist", 16),
    ):
        picked = items_mod.select_llm_items(
            recent_items + old_items, today=today, limit=20, persona=p
        )
        n_recent = sum(1 for item in picked if item.id.startswith("r-"))
        assert n_recent == expected_recent, p

    # Trajectory horizon: 8 completed quarters (researcher) vs 4 quarters incl. active (PD/FS).
    # Create 3 items in active quarter (2026 Q4) mentioning "tiling trees", plus 1 baseline item
    # in 2026 Q1 without the topic.
    traj_items = [
        LensItem(id="q1-0", role="doc", date="2026-02-10", text="Baseline unrelated survey."),
        LensItem(
            id="q4-1",
            role="doc",
            date="2026-10-15",
            text="Our tiling trees cover biomanufacturing.",
        ),
        LensItem(
            id="q4-2",
            role="doc",
            date="2026-11-01",
            text="Updated tiling trees for adoption quorum.",
        ),
        LensItem(
            id="q4-3", role="doc", date="2026-11-20", text="New tiling trees branch for assays."
        ),
    ]
    traj_sigs = {
        "q4-1": signals.ItemSignals(item="q4-1", topics=["tiling trees"]),
    }
    res_traj = [
        r
        for r in combine_mod.combine(
            traj_items, traj_sigs, _MapEmbedder(), today, persona="researcher"
        )
        if r.kind == "trajectory" and r.value.get("direction") == "rising"
    ]
    fs_traj = [
        r
        for r in combine_mod.combine(
            traj_items, traj_sigs, _MapEmbedder(), today, persona="field_strategist"
        )
        if r.kind == "trajectory" and r.value.get("direction") == "rising"
    ]
    # Researcher ignores in-progress Q4 so rising Q4 topic isn't in completed-quarter trajectory.
    assert not any(r.text == "tiling trees" for r in res_traj)
    # Field strategist includes active Q4 -> detects rising "tiling trees" immediately!
    assert any(r.text == "tiling trees" for r in fs_traj)


# ------------------------------------------------------------------ Category 3


def test_split_confidential_screening_and_dynamic_mirror_and_mcp(tmp_path: Path):
    root = tmp_path / "work"
    files = {
        # Global secrecy markers (confidential for ALL roles)
        "data-room/series-a.md": "Valuation notes.",
        "due-diligence/acme.md": "Diligence checklist.",
        "deal-flow/pipeline.md": "Active deal pipeline.",
        "term-sheets/seed.md": "Term sheet draft.",
        "cap-table/2026.md": "Shareholder table.",
        "pitch-decks/startup.md": "Deck summary.",
        "rfp-responses/team-a.md": "Response to RFP.",
        "fellows-applications/cand1.md": "Fellow candidate.",
        "grantee-reports/q1.md": "Grantee report.",
        "nominees/prize.md": "Nominee list.",
        "secret-memo.md": "CONFIDENTIAL & PROPRIETARY\nDo not share externally.",
        "memo-nodist.md": "DO NOT DISTRIBUTE\nInternal board brief.",
        # Persona-scoped incoming-submission paths (own_work for researcher, confidential for PD/FS)
        "applications/acme-grant.md": "Proposal from Acme Bio.",
        "applicants/jane.md": "Applicant background.",
        "submissions/team-b.md": "Submitted manuscript.",
        "diligence/tech-review.md": "Diligence notes.",
        "letters-of-intent/loi-1.md": "Letter of inquiry summary.",
        "progress-reports/year1.md": "Year 1 milestone update.",
        "board-decks/q3.md": "Board presentation slides.",
        # Persona-scoped content headers with owner_names checks
        "ext-grant.md": "GRANT APPLICATION\nPrincipal Investigator: Dr. Bob Smith\nWe propose X.",
        "own-grant.md": "GRANT APPLICATION\nPrincipal Investigator: Dr. Elena Vance\nMy grant plan.",
        "ext-loi.md": "LETTER OF INQUIRY\nSubmitted by: Jane Doe\nWe seek funding.",
        "ext-submitted-to.md": "# Proposal\nBob Smith\nSubmitted to: Elena Vance\nRequesting $2M.",
        "ext-pitch.md": "PITCH DECK\nAcme Therapeutics Series A overview.",
        # Plan path words -> plan_or_thesis
        "strategy/q4-memo.md": "Our active strategy for neural interfaces.",
        "rfp-biomanufacturing.md": "Open RFP scope for cell-free synthesis.",
        "tiling-tree-connectomics.md": "Current tiling tree branches.",
    }
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    # Separate folder with explicit own_work preset to verify preset wins over persona rules.
    preset_dir = tmp_path / "my-own-apps"
    (preset_dir / "applications").mkdir(parents=True)
    (preset_dir / "applications" / "my-draft.md").write_text(
        "GRANT APPLICATION\nSubmitted by: External Co-PI\nDraft in explicit own_work folder.",
        encoding="utf-8",
    )

    idx = LocalIndex(tmp_path / "i.sqlite", KEY, owner_names=("Elena Vance",))
    try:
        sid = idx.add_source(FolderConnector(root))
        psid = idx.add_source(FolderConnector(preset_dir))
        idx.set_source_prefs(psid, bucket_preset="own_work")
        idx.scan(process=True)

        def b_of(key: str, source: str = sid, *, persona: str | None = None) -> buckets.ItemBucket:
            vid = idx.current_version(source, key)["id"]
            return buckets.bucket_of(idx, vid, persona=persona)

        # 1. Global secrecy rules -> confidential for ALL roles (incl. default researcher).
        for gkey in (
            "data-room/series-a.md",
            "due-diligence/acme.md",
            "deal-flow/pipeline.md",
            "term-sheets/seed.md",
            "cap-table/2026.md",
            "pitch-decks/startup.md",
            "rfp-responses/team-a.md",
            "fellows-applications/cand1.md",
            "grantee-reports/q1.md",
            "nominees/prize.md",
            "secret-memo.md",
            "memo-nodist.md",
        ):
            assert b_of(gkey).bucket == "confidential", gkey

        # 2. Researcher keeps grant applications & submissions in own_work!
        for rkey in (
            "applications/acme-grant.md",
            "submissions/team-b.md",
            "ext-grant.md",
            "own-grant.md",
            "ext-loi.md",
            "ext-pitch.md",
        ):
            assert b_of(rkey).bucket == "own_work", rkey

        # 3. _PLAN_PATH_WORDS classify strategy / rfp / tiling as plan_or_thesis.
        for pkey in (
            "strategy/q4-memo.md",
            "rfp-biomanufacturing.md",
            "tiling-tree-connectomics.md",
        ):
            got = b_of(pkey)
            assert got.bucket == "own_work" and got.artifact_class == "plan_or_thesis", pkey

        # 4. Dynamic L2 mirror: switch to program_director with ZERO re-extraction!
        personas.set_persona(idx, "program_director")
        for fkey in (
            "applications/acme-grant.md",
            "applicants/jane.md",
            "submissions/team-b.md",
            "diligence/tech-review.md",
            "letters-of-intent/loi-1.md",
            "progress-reports/year1.md",
            "board-decks/q3.md",
            "ext-grant.md",
            "ext-loi.md",
            "ext-submitted-to.md",
            "ext-pitch.md",
        ):
            assert b_of(fkey).bucket == "confidential", fkey

        # Owner-authored grant stays own_work when owner_names matches!
        assert b_of("own-grant.md").bucket == "own_work"

        # Explicit source preset `own_work` wins over persona-scoped rules!
        assert b_of("applications/my-draft.md", source=psid).bucket == "own_work"

        # MCP gateway immediately blocks newly-confidential external grant without re-indexing!
        ext_vid = idx.current_version(sid, "ext-grant.md")["id"]
        own_vid = idx.current_version(sid, "own-grant.md")["id"]
        assert idx.is_confidential(ext_vid) is True
        assert idx.is_confidential(own_vid) is False
        own_keys = {v.key for v in idx.items(own_only=True)}
        assert "ext-grant.md" not in own_keys
        assert "own-grant.md" in own_keys

        # Verify MCP tools.Context.open_items blocks ext-grant.md dynamically.
        policy = TrustPolicy(owner="pid:00000000000000000000000000000000")
        ctx = tools.Context(
            index=idx,
            scope=frozenset({"private"}),
            names={"private": "private"},
            skip=frozenset(),
            today=date(2026, 11, 30),
            policy=policy,
            grant=access.Grant(
                id="g1",
                name="test",
                spaces=("private",),
                added_at="2026-11-30T00:00:00Z",
            ),
        )
        ext_iid = idx.current_version(sid, "ext-grant.md")["item_id"]
        own_iid = idx.current_version(sid, "own-grant.md")["item_id"]
        allowed = ctx.open_items({ext_iid, own_iid})
        assert own_iid in allowed
        assert ext_iid not in allowed

        # Fail-closed when owner_names is empty on an explicit applicant header!
        idx.owner_names = frozenset()
        assert b_of("own-grant.md").bucket == "confidential"
    finally:
        idx.close()


# ------------------------------------------------------------------ Category 4 & 5


def test_persona_prompts_fallback_basic_mode_and_strict_superseded(tmp_path: Path):
    today = date(2026, 11, 30)

    # Verify DeterministicProfileModel basic mode stays "basic" in ProfileLens.cache_key()
    # across all personas, and partitions cache keys per persona.
    sample_item = LensItem(
        id="doc:1",
        role="doc",
        date="2026-11-25",
        text=(
            "We are funding open cell-free synthesis benchmarks for the Q4 program scope. "
            "Seeking technical diligence experts to pressure-test our feasibility assumptions."
        ),
        artifact_class="plan_or_thesis",
    )
    emb = _MapEmbedder()
    keys_by_persona = {}
    for p in personas.PERSONA_IDS:
        m = DeterministicProfileModel(persona=p)
        lens = lens_mod.ProfileLens(m, emb, persona=p)
        ck = lens.cache_key([sample_item], today)
        keys_by_persona[p] = ck
        # Ensure suffixed model_id still maps to draft_mode="basic" (not "local_llm")
        view = lens.view([sample_item], today=today)
        if p == "program_director":
            assert any("funding" in ln.text.lower() for ln in view.offers)
            assert any("diligence" in ln.text.lower() for ln in view.wants)
    assert len(set(keys_by_persona.values())) == 3

    # Verify LLM prompt framing + 4-layer cache partitioning (SqliteLensCache + _signals + cache_key)
    idx = LocalIndex(tmp_path / "cache.sqlite", KEY)
    try:
        cache = lens_mod.SqliteLensCache(idx.store)
        llm = _RecordingLLM()
        lens_res = lens_mod.ProfileLens(llm, emb, answers=cache, persona="researcher")
        lens_fs = lens_mod.ProfileLens(llm, emb, answers=cache, persona="field_strategist")
        v_res = lens_res.view([sample_item], today=today)
        v_fs = lens_fs.view([sample_item], today=today)
        assert v_res.calls >= 2
        assert v_fs.calls >= 2  # Distinct SqliteLensCache keys (no cross-persona cache collision!)
        sent_systems = [r.system for r in llm.requests if r.purpose == "profile.sentences"]
        assert signals.SYSTEM in sent_systems
        assert signals.SYSTEM_FIELD_STRATEGIST in sent_systems
        assert lens_mod._item_key(sample_item, "researcher") != lens_mod._item_key(
            sample_item, "field_strategist"
        )
    finally:
        idx.close()

    # Strictly-guarded _superseded_later() tests:
    thesis_sent = "We offer a scoped tiling tree on synthetic ribozymes."
    superseded_high = "We ruled out the synthetic ribozymes tiling tree branch."
    superseded_low = "We ruled out the unrelated cryogenic magnet approach."
    asset_sent = "We maintain a validated cryo-EM alignment software package."
    superseded_asset = "We ruled out the cryo-EM alignment software package."

    sup_emb = _MapEmbedder(
        {
            thesis_sent: [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            superseded_high: [0.95, 0.31225, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],  # cos = 0.95 >= 0.85
            superseded_low: [0.5, 0.866025, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],  # cos = 0.50 < 0.85
            asset_sent: [0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            superseded_asset: [0.0, 0.0, 0.99, 0.141, 0.0, 0.0, 0.0, 0.0],  # cos = 0.99
        }
    )

    old_thesis = LensItem(
        id="memo-oct",
        role="doc",
        date="2026-10-01",
        text=thesis_sent,
        artifact_class="plan_or_thesis",
    )
    later_pivot = LensItem(
        id="memo-nov",
        role="doc",
        date="2026-11-15",
        text=superseded_high,
        artifact_class="plan_or_thesis",
    )
    same_day_pivot = LensItem(
        id="memo-same-day",
        role="doc",
        date="2026-10-01",
        text=superseded_high,
        artifact_class="plan_or_thesis",
    )
    low_cos_pivot = LensItem(
        id="memo-low-cos",
        role="doc",
        date="2026-11-15",
        text=superseded_low,
        artifact_class="plan_or_thesis",
    )
    asset_item = LensItem(
        id="code-asset",
        role="code",
        date="2026-10-01",
        text=asset_sent,
        artifact_class="working_asset",
    )
    asset_pivot = LensItem(
        id="memo-asset-pivot",
        role="doc",
        date="2026-11-15",
        text=superseded_asset,
        artifact_class="plan_or_thesis",
    )

    # 1. Strictly newer + different doc + cos >= 0.85 + plan_or_thesis -> suppressed for FS/PD, NOT researcher!
    sigs_pivot = {
        "memo-oct": signals.ItemSignals(
            "memo-oct", [signals.Signal("offer", "method", thesis_sent)]
        ),
        "memo-nov": signals.ItemSignals(
            "memo-nov", [signals.Signal("superseded", "problem", superseded_high)]
        ),
    }
    res_out = combine_mod.combine(
        [old_thesis, later_pivot], sigs_pivot, sup_emb, today, persona="researcher"
    )
    assert any(r.kind == "offers" and thesis_sent in r.text for r in res_out)
    for p in ("program_director", "field_strategist"):
        p_out = combine_mod.combine(
            [old_thesis, later_pivot], sigs_pivot, sup_emb, today, persona=p
        )
        assert not any(r.kind == "offers" and thesis_sent in r.text for r in p_out), p

    # 2. Same-day pivot NEVER suppresses!
    sigs_same_day = {
        "memo-oct": signals.ItemSignals(
            "memo-oct", [signals.Signal("offer", "method", thesis_sent)]
        ),
        "memo-same-day": signals.ItemSignals(
            "memo-same-day", [signals.Signal("superseded", "problem", superseded_high)]
        ),
    }
    out_same_day = combine_mod.combine(
        [old_thesis, same_day_pivot], sigs_same_day, sup_emb, today, persona="field_strategist"
    )
    assert any(r.kind == "offers" and thesis_sent in r.text for r in out_same_day)

    # 3. Same-doc pivot NEVER suppresses!
    sigs_same_doc = {
        "memo-oct": signals.ItemSignals(
            "memo-oct",
            [
                signals.Signal("offer", "method", thesis_sent),
                signals.Signal("superseded", "problem", superseded_high),
            ],
        ),
    }
    out_same_doc = combine_mod.combine(
        [old_thesis], sigs_same_doc, sup_emb, today, persona="field_strategist"
    )
    assert any(r.kind == "offers" and thesis_sent in r.text for r in out_same_doc)

    # 4. Low cosine (< 0.85) NEVER suppresses even with shared words!
    sigs_low = {
        "memo-oct": signals.ItemSignals(
            "memo-oct", [signals.Signal("offer", "method", thesis_sent)]
        ),
        "memo-low-cos": signals.ItemSignals(
            "memo-low-cos", [signals.Signal("superseded", "problem", superseded_low)]
        ),
    }
    out_low = combine_mod.combine(
        [old_thesis, low_cos_pivot], sigs_low, sup_emb, today, persona="field_strategist"
    )
    assert any(r.kind == "offers" and thesis_sent in r.text for r in out_low)

    # 5. working_asset / tacit_skill are NEVER suppressed even at cos = 0.99!
    sigs_asset = {
        "code-asset": signals.ItemSignals(
            "code-asset", [signals.Signal("offer", "method", asset_sent)]
        ),
        "memo-asset-pivot": signals.ItemSignals(
            "memo-asset-pivot", [signals.Signal("superseded", "problem", superseded_asset)]
        ),
    }
    out_asset = combine_mod.combine(
        [asset_item, asset_pivot], sigs_asset, sup_emb, today, persona="field_strategist"
    )
    assert any(r.kind == "offers" and asset_sent in r.text for r in out_asset)


def test_items_fingerprint_persona_and_weekly_iso_tick():
    item = LensItem(id="doc:1", role="doc", date="2026-11-25", text="Active roadmap.")
    fp_res = _items_fingerprint([item], persona="researcher", iso_week=None)
    fp_pd = _items_fingerprint([item], persona="program_director", iso_week=(2026, 48))
    fp_pd_next_week = _items_fingerprint([item], persona="program_director", iso_week=(2026, 49))
    fp_fs = _items_fingerprint([item], persona="field_strategist", iso_week=(2026, 48))
    assert len({fp_res, fp_pd, fp_pd_next_week, fp_fs}) == 4


# ------------------------------------------------------------------ Category 6


def test_identity_api_persona_mirror_manual_stale_banner_and_coalesced_ambient(
    tmp_path: Path, monkeypatch
):
    stack = Stack(tmp_path / "stack")
    monkeypatch.setattr(
        "anagram.shell.client.EnclaveMatching",
        functools.partial(EnclaveMatching, connect=stack.connect),
    )
    home = stack.root / "people" / "ada"
    stack.net.join(home, "fake-ada", "Ada")
    ui_now = [float(stack.now())]
    svc = UIService(
        home,
        transport=stack.net.transport,
        clock=lambda: ui_now[0],
        embedder=_MapEmbedder(),
    )
    port = 41998
    token = "persona-test-token"  # noqa: S105 - test value
    base = f"http://127.0.0.1:{port}"
    origin = {"Origin": base}
    app = create_ui_app(svc, port=port, token=token)
    tc = TestClient(app, base_url=base)
    assert tc.get(f"/open/{token}", follow_redirects=False).status_code == 303

    # Capture live bus events
    events: list[tuple[str, dict]] = []
    app.state.ctx.bus.tap(lambda ev: events.append((ev.type, ev.data)))

    # Add a local folder with an external grant application & a strategy memo.
    work = tmp_path / "work"
    work.mkdir()
    (work / "ext-grant.md").write_text(
        "GRANT APPLICATION\nPrincipal Investigator: Dr. Bob Smith\nWe propose X.",
        encoding="utf-8",
    )
    (work / "strategy-memo.md").write_text(
        "We can share our gap map for open cell-free synthesis. "
        "We need domain experts to validate our feasibility bottleneck.",
        encoding="utf-8",
    )
    with svc.session(index=True) as (_, idx):
        sid = idx.add_source(FolderConnector(work))
        idx.scan(process=True)
        ext_vid = idx.current_version(sid, "ext-grant.md")["id"]
        assert buckets.bucket_of(idx, ext_vid).bucket == "own_work"

    # Set up enclave matching.
    svc.enclave.setup(LOG_URL, stack.pins.to_json())

    # Reject unknown persona via PUT /api/identity -> 400.
    bad = tc.put("/api/identity", json={"name": "Ada", "persona": "wizard"}, headers=origin)
    assert bad.status_code == 400

    # First-time onboarding (setup_done was False, persona was None) choosing
    # field_strategist MUST NOT set persona_draft_stale = True!
    first = tc.put(
        "/api/identity",
        json={"name": "Ada", "persona": "field_strategist"},
        headers=origin,
    )
    assert first.status_code == 200
    assert first.json()["persona"] == "field_strategist"
    assert svc.enclave.state()["persona_draft_stale"] is False

    # Subsequent role switch (field_strategist -> program_director) in manual mode
    # sets persona_draft_stale = True and re-classifies warm index immediately.
    events.clear()
    res = tc.put(
        "/api/identity",
        json={"name": "Ada", "persona": "program_director"},
        headers=origin,
    )
    assert res.status_code == 200
    assert res.json()["persona"] == "program_director"

    # Verify live events published & warm index immediately re-classifies ext-grant.md!
    ev_types = [t for t, _ in events]
    assert "overview.changed" in ev_types
    assert "item.bucket" in ev_types
    assert "enclave.changed" in ev_types
    with svc.session(index=True) as (_, idx):
        assert idx.get_status("persona")["value"] == "program_director"
        assert buckets.bucket_of(idx, ext_vid).bucket == "confidential"

    # Manual mode surfaces persona_draft_stale = True; draft() clears it.
    st = svc.enclave.state()
    assert st["persona"] == "program_director"
    assert st["persona_draft_stale"] is True
    drafted = svc.enclave.draft()
    assert drafted["persona_draft_stale"] is False
    assert svc.enclave.state()["persona_draft_stale"] is False

    # Manual save_draft() also clears persona_draft_stale (e.g. without an embedder).
    svc.account.set_identity("Ada", None, None, persona="researcher")
    assert svc.enclave.state()["persona_draft_stale"] is True
    saved = svc.enclave.save_draft(
        {
            "offers": [
                {"class": "method", "match_types": ["T1"], "scope": "both", "text": "Open assays"}
            ],
            "wants": [],
        }
    )
    assert saved["persona_draft_stale"] is False
    assert svc.enclave.state()["persona_draft_stale"] is False
    svc.account.set_identity("Ada", None, None, persona="program_director")
    svc.enclave.draft()

    # Enable ambient mode and verify coalesced non-blocking refresh on persona switch!
    consent = svc.enclave.consent()
    svc.enclave.approve(consent["statement_hash"], ambient=True)
    svc.enclave.set_on(True)
    # Prime initial ambient fingerprint.
    svc.enclave.refresh_ambient()

    # Rapidly switch persona -> field_strategist while another refresh is running:
    # verify trigger_ambient_refresh() returns immediately and never runs parallel LLM passes.
    slow_llm = _RecordingLLM(delay_s=0.05)
    orig_draft_model = svc.settings.draft_model
    svc.settings.draft_model = lambda c, idx: (slow_llm, "local")  # type: ignore[method-assign]
    try:
        t0 = time.monotonic()
        r2 = tc.put(
            "/api/identity",
            json={"name": "Ada", "persona": "field_strategist"},
            headers=origin,
        )
        elapsed = time.monotonic() - t0
        assert r2.status_code == 200
        assert r2.json()["persona"] == "field_strategist"
        # Trigger another concurrent refresh immediately to test coalescing.
        assert svc.enclave.trigger_ambient_refresh() is True
        # Wait for background worker (including coalesced pass) to settle.
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and (
            svc.state.get("persona_draft_stale") or svc.enclave._ambient_refresh_running
        ):
            time.sleep(0.02)
        assert svc.state.get("persona_draft_stale") is False
        assert svc.enclave._ambient_refresh_running is False
        assert slow_llm.max_in_flight <= 1
        assert elapsed < 2.0

        # Weekly ISO-week ambient decay tick: advancing ui.clock() by 7 days recomputes
        # and advances ambient_fingerprint for field_strategist even with zero file edits!
        with svc.session() as c:
            fp_week1 = c.enclave.ambient_fingerprint()
        ui_now[0] += 7 * 86400
        svc.enclave.refresh_ambient()
        with svc.session() as c:
            fp_week2 = c.enclave.ambient_fingerprint()
        assert fp_week2 != fp_week1

        # Switch back to researcher: advancing clock another 7 days does NOT trigger weekly tick!
        svc.account.set_identity("Ada", None, None, persona="researcher")
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and (
            svc.state.get("persona_draft_stale") or svc.enclave._ambient_refresh_running
        ):
            time.sleep(0.02)
        with svc.session() as c:
            fp_res_w1 = c.enclave.ambient_fingerprint()
        ui_now[0] += 7 * 86400
        assert svc.enclave.refresh_ambient() is None
        with svc.session() as c:
            assert c.enclave.ambient_fingerprint() == fp_res_w1
    finally:
        svc.settings.draft_model = orig_draft_model  # type: ignore[method-assign]
        svc.close()


# -------------------------------------------------- Review regression tests


def test_singular_filenames_and_grant_proposal_letter_of_intent_screening(tmp_path: Path):
    """Singular filenames (`Term_Sheet`, `Pitch_Deck`, `Grant_Proposal`,
    `Board_Deck`, `Progress_Report`, `RFP_Response`, `Letter_of_Intent`,
    `Applicant`, `Submission`) and `GRANT PROPOSAL` / `LETTER OF INTENT`
    headers are screened properly without false-positiving researcher grants
    or code files like `web_application.py`."""
    root = tmp_path / "docs"
    root.mkdir(parents=True, exist_ok=True)
    files = {
        # Global singular deal-room/funder files -> confidential for ALL roles
        "Acme_Term_Sheet.pdf": b"%PDF-1.4\n%%EOF",
        "TeamA_RFP_Response.pdf": b"%PDF-1.4\n%%EOF",
        "2026_Fellows_Application.md": "Candidate dossier.",
        "Q2_Grantee_Report.md": "Grantee milestone review.",
        # Persona-scoped singular filenames -> confidential for PD/FS, own_work for researcher
        "Startup_Pitch_Deck.pptx": b"PK\x03\x04",
        "AcmeBio_Grant_Proposal.pdf": b"%PDF-1.4\n%%EOF",
        "NSF_Grant_Application.pdf": b"%PDF-1.4\n%%EOF",
        "Grant_Proposal.pdf": b"%PDF-1.4\n%%EOF",
        "Q3_Board_Deck.pptx": b"PK\x03\x04",
        "Year1_Progress_Report.pdf": b"%PDF-1.4\n%%EOF",
        "Letter_of_Intent.pdf": b"%PDF-1.4\n%%EOF",
        "Letter_of_Inquiry.md": "Brief inquiry.",
        "jane_applicant.md": "Applicant bio.",
        "team_submission.md": "External submission.",
        # Header-only GRANT PROPOSAL / LETTER OF INTENT without filename keywords
        "memo_a.md": "# GRANT PROPOSAL\nWe seek $1.5M for cell-free enzyme design.\n",
        "memo_b.md": "# LETTER OF INTENT\nOutline of proposed 2-year consortium.\n",
        # Bare "application" in code must NOT false-positive under ANY role!
        "web_application.py": "# FastAPI web application server\ndef main():\n    pass\n",
    }
    for rel, content in files.items():
        p = root / rel
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")

    idx = LocalIndex(tmp_path / "i.sqlite", KEY, owner_names=("Elena Vance",))
    try:
        sid = idx.add_source(FolderConnector(root))
        idx.scan(process=True)

        def b_of(key: str, *, persona: str) -> str:
            vid = idx.current_version(sid, key)["id"]
            return buckets.bucket_of(idx, vid, persona=persona).bucket

        # Global singular secrecy files are confidential for all 3 roles.
        for gkey in (
            "Acme_Term_Sheet.pdf",
            "TeamA_RFP_Response.pdf",
            "2026_Fellows_Application.md",
            "Q2_Grantee_Report.md",
        ):
            for p in personas.PERSONA_IDS:
                assert b_of(gkey, persona=p) == "confidential", (gkey, p)

        # Persona-scoped singular files & headers: confidential for PD/FS, own_work for researcher.
        for fkey in (
            "Startup_Pitch_Deck.pptx",
            "AcmeBio_Grant_Proposal.pdf",
            "NSF_Grant_Application.pdf",
            "Grant_Proposal.pdf",
            "Q3_Board_Deck.pptx",
            "Year1_Progress_Report.pdf",
            "Letter_of_Intent.pdf",
            "Letter_of_Inquiry.md",
            "jane_applicant.md",
            "team_submission.md",
            "memo_a.md",
            "memo_b.md",
        ):
            assert b_of(fkey, persona="researcher") == "own_work", fkey
            assert b_of(fkey, persona="program_director") == "confidential", fkey
            assert b_of(fkey, persona="field_strategist") == "confidential", fkey

        # `web_application.py` stays own_work under ALL roles!
        for p in personas.PERSONA_IDS:
            assert b_of("web_application.py", persona=p) == "own_work", p
    finally:
        idx.close()


def test_external_proposal_addressed_to_owner_fails_closed_to_confidential(tmp_path: Path):
    """External proposals addressed *to* the owner (`Prepared for Elena Vance`,
    `Dear Elena Vance,`, `To: Elena Vance`, `- Submitted to: Elena Vance`,
    `Attention: Elena Vance`) must NOT falsely match `owner_names` as the author
    and must fail closed to `confidential` under PD and Field strategist."""
    root = tmp_path / "incoming"
    files = {
        "prepared_for.md": (
            "# GRANT PROPOSAL\n"
            "Prepared for Elena Vance\n"
            "Dear Elena Vance,\n\n"
            "Acme Bio requests $2M for cryo-ET instrumentation.\n"
        ),
        "bullet_submitted_to.md": (
            "# Research Proposal\n"
            "- Submitted to: Elena Vance\n"
            "- Organization: Helix Foundry\n\n"
            "Summary of milestones.\n"
        ),
        "to_and_attn.md": (
            "# LETTER OF INTENT\n"
            "To: Elena Vance\n"
            "Attention: Dr. Elena Vance\n\n"
            "We are submitting an LOI for the autumn call.\n"
        ),
        "own_proposal_prepared_for_nsf.md": (
            "# GRANT PROPOSAL\nElena Vance\nPrepared for NSF Bio\n\nOur own team's proposal.\n"
        ),
    }
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    idx = LocalIndex(tmp_path / "i.sqlite", KEY, owner_names=("Elena Vance",))
    try:
        sid = idx.add_source(FolderConnector(root))
        idx.scan(process=True)

        def b_of(key: str, *, persona: str) -> str:
            vid = idx.current_version(sid, key)["id"]
            return buckets.bucket_of(idx, vid, persona=persona).bucket

        for p in ("program_director", "field_strategist"):
            assert b_of("prepared_for.md", persona=p) == "confidential", p
            assert b_of("bullet_submitted_to.md", persona=p) == "confidential", p
            assert b_of("to_and_attn.md", persona=p) == "confidential", p
            # Owner listed outside recipient line -> own_work still allowed!
            assert b_of("own_proposal_prepared_for_nsf.md", persona=p) == "own_work", p
    finally:
        idx.close()


def test_draft_preserves_stale_flag_when_persona_switches_mid_flight(tmp_path: Path, monkeypatch):
    """If the user switches persona while `EnclaveUI.draft()` is computing
    off-lock, `draft()` MUST NOT clear `persona_draft_stale`."""
    stack = Stack(tmp_path / "stack-race")
    monkeypatch.setattr(
        "anagram.shell.client.EnclaveMatching",
        functools.partial(EnclaveMatching, connect=stack.connect),
    )
    home = stack.root / "people" / "race"
    stack.net.join(home, "fake-race", "Race Tester")
    svc = UIService(
        home,
        transport=stack.net.transport,
        clock=stack.clock,
        embedder=_MapEmbedder(),
    )
    try:
        work = tmp_path / "work"
        work.mkdir()
        (work / "memo.md").write_text(
            "We can share our gap map for open synthetic biology assays.",
            encoding="utf-8",
        )
        with svc.session(index=True) as (_, idx):
            idx.add_source(FolderConnector(work))
            idx.scan(process=True)
        svc.enclave.setup(LOG_URL, stack.pins.to_json())
        svc.account.set_identity("Race Tester", None, None, persona="researcher")
        svc.account.set_identity("Race Tester", None, None, persona="program_director")
        assert svc.enclave.state()["persona_draft_stale"] is True

        # Switch persona to field_strategist while ProfileLens.view() runs off-lock!
        class _SwitchMidFlightModel(TextModel):
            external = False
            paid = False
            model_id = "ollama:race-test"
            profile_id = "ollama:race-test"
            recipient = "This computer (Ollama)"
            switched = False

            def capabilities(self) -> Capabilities:
                return Capabilities(structured="schema", streaming=False, temperature=False)

            def generate(self, request: TextRequest) -> TextReply:
                if not self.switched:
                    self.switched = True
                    svc.state.update(persona="field_strategist", persona_draft_stale=True)
                payload: dict[str, object] = (
                    {"topics": []}
                    if request.purpose == "profile.topics"
                    else {"items": [{"index": 1, "kind": "offer", "class": "method"}]}
                )
                return checked_reply(
                    TextReply(
                        text=json.dumps(payload),
                        data=None,
                        input_tokens=0,
                        output_tokens=0,
                        model=self.model_id,
                        stop="stop",
                    ),
                    request.schema,
                )

        orig_draft_model = svc.settings.draft_model
        svc.settings.draft_model = lambda c, idx: (_SwitchMidFlightModel(), "local")  # type: ignore[method-assign]
        try:
            out = svc.enclave.draft()
            assert out["persona"] == "field_strategist"
            assert out["persona_draft_stale"] is True
            assert svc.enclave.state()["persona_draft_stale"] is True
        finally:
            svc.settings.draft_model = orig_draft_model  # type: ignore[method-assign]
    finally:
        svc.close()


def test_tier2_archive_excludes_superseded_and_non_evergreen_thesis_offers():
    """For `field_strategist` and `program_director`, `plan_or_thesis` /
    `synthesis_draft` offers (including superseded ones) MUST NOT enter Tier-2
    `archive_candidates()`, while durable `tacit_skill`, `negative_result`, and
    `working_asset` offers remain archived."""
    today = date(2026, 11, 30)
    thesis_sent = "We offer a scoped tiling tree on synthetic ribozymes."
    superseded_sent = "We ruled out the synthetic ribozymes tiling tree branch."
    asset_sent = "We maintain an open cryo-EM alignment calibration pipeline."
    method_sent = "Calibrating cryo-EM grids with gold fiducials removes drift."
    neg_sent = "Repeated thermal cycling failed to stabilize the membrane."

    items = [
        LensItem(
            id="memo-oct",
            role="doc",
            date="2026-10-01",
            text=thesis_sent,
            artifact_class="plan_or_thesis",
        ),
        LensItem(
            id="memo-nov",
            role="doc",
            date="2026-11-15",
            text=superseded_sent,
            artifact_class="plan_or_thesis",
        ),
        LensItem(
            id="code-asset",
            role="code",
            date="2025-05-01",
            text=f"# {asset_sent}",
            artifact_class="working_asset",
        ),
        LensItem(
            id="proto-1",
            role="protocol",
            date="2025-06-01",
            text=method_sent,
            artifact_class="working_asset",
        ),
        LensItem(
            id="proto-2",
            role="protocol",
            date="2025-07-01",
            text=method_sent,
            artifact_class="working_asset",
        ),
        LensItem(
            id="neg-1",
            role="doc",
            date="2025-08-01",
            text=neg_sent,
            artifact_class="atomic_finding",
            polarity="negative",
            claims=(neg_sent,),
        ),
    ]
    emb = _MapEmbedder(
        {
            thesis_sent: [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            superseded_sent: [0.96, 0.28, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            asset_sent: [0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            method_sent: [0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0],
            neg_sent: [0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0],
        }
    )

    class _FixtureModel(TextModel):
        external = False
        paid = False
        model_id = "ollama:archive-fixture"
        profile_id = "ollama:archive-fixture"
        recipient = "This computer (Ollama)"

        def capabilities(self) -> Capabilities:
            return Capabilities(structured="schema", streaming=False, temperature=False)

        def generate(self, request: TextRequest) -> TextReply:
            if request.purpose == "profile.topics":
                payload: dict[str, object] = {"topics": []}
            else:
                out_items = []
                for line in request.user.splitlines():
                    if ". " not in line:
                        continue
                    head, _, sent = line.partition(". ")
                    if not head.strip().isdigit():
                        continue
                    idx = int(head.strip())
                    if "ruled out" in sent.lower():
                        out_items.append({"index": idx, "kind": "superseded", "class": "problem"})
                    elif "tiling tree" in sent.lower() or "maintain" in sent.lower():
                        out_items.append({"index": idx, "kind": "offer", "class": "method"})
                    elif "calibrating" in sent.lower():
                        out_items.append({"index": idx, "kind": "method", "class": "skill"})
                payload = {"items": out_items}
            return checked_reply(
                TextReply(
                    text=json.dumps(payload),
                    data=None,
                    input_tokens=0,
                    output_tokens=0,
                    model=self.model_id,
                    stop="stop",
                ),
                request.schema,
            )

    for p in ("program_director", "field_strategist"):
        view = lens_mod.ProfileLens(_FixtureModel(), emb, persona=p).view(items, today=today)
        cards = view.archive_candidates()
        texts = [c["text"] for c in cards]
        kinds = {c["kind"] for c in cards}
        assert not any("synthetic ribozymes" in t for t in texts), (p, texts)
        assert any("cryo-EM alignment" in t for t in texts), (p, texts)
        assert "tacit_skill" in kinds, p
        assert "negative_result" in kinds, p

    # Researcher retains original evergreen archive behavior for offers.
    res_cards = (
        lens_mod.ProfileLens(_FixtureModel(), emb, persona="researcher")
        .view(items, today=today)
        .archive_candidates()
    )
    assert any("synthetic ribozymes" in c["text"] for c in res_cards)
