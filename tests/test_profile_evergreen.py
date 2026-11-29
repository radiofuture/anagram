"""Plan A tests: deterministic pre-triage, evergreen weight floor, solved-problem
promotion, soft published-tacit down-weight, reserved tiers + MMR diversity, and
kind-balanced pack readings."""

from __future__ import annotations

from datetime import date, timedelta

import pytest

from anagram.local.understanding.profile import combine as comb
from anagram.local.understanding.profile.items import select_llm_items
from anagram.local.understanding.profile.lens import (
    POLICY_VERSION,
    ProfileLens,
    _format_pack_readings,
)
from anagram.local.understanding.profile.schema import (
    MAX_LINES,
    READINGS,
    Basis,
    LensItem,
    Reading,
)
from anagram.local.understanding.profile.signals import read_item
from anagram.models.embed import FakeEmbedder
from anagram.models.providers.fake import FakeTextModel
from anagram.network.matching.app.enclave_matching import normalize_pack_readings

TODAY = date(2026, 11, 20)


def _evergreen_rules(request):
    if "research topics" in request.system:
        return {"topics": []}
    lines = request.user.split("\n")[1:]
    out = []
    for idx, line in enumerate(lines, start=1):
        low = line.lower()
        if "we solved" in low or "fixed the" in low or "resolved the" in low:
            out.append({"index": idx, "kind": "solved", "class": "method"})
        elif "we can share" in low or "we can offer" in low:
            out.append({"index": idx, "kind": "offer", "class": "method"})
        elif "run calibration step" in low or "seed set" in low or "protocol step" in low:
            out.append({"index": idx, "kind": "method", "class": "method"})
        elif "still failing" in low or "blocked on" in low:
            out.append({"index": idx, "kind": "stuck", "class": "problem"})
        elif "could you" in low or "need help" in low:
            out.append({"index": idx, "kind": "ask", "class": "problem"})
    if len(lines) == 1:
        if out:
            return {"kind": out[0]["kind"], "class": out[0]["class"]}
        return {"kind": "other", "class": "problem"}
    return {"items": out}


def test_evergreen_project_y_survives_recent_project_x_flood():
    """20 recent emails on Project X + 3 solved-problem/method items from 4
    years ago on Project Y -> Project Y survives in both `offers` and `readings`,
    while fast-decaying `stuck_on`/`asks` from 4 years ago still decay."""
    assert POLICY_VERSION == "n5.c20.v2"
    items: list[LensItem] = []
    for i in range(20):
        day = (TODAY - timedelta(days=i + 1)).isoformat()
        items.append(
            LensItem(
                f"x_mail_{i:02d}",
                "sent",
                day,
                f"We can share Project X cryo-EM alignment batch {i} scripts with collaborators.",
                artifact_class="working_asset",
            )
        )
    # 3 evergreen solved-problem / method items from 4 years ago on Project Y.
    items.extend(
        [
            LensItem(
                "y_solved_1",
                "doc",
                "2022-05-10",
                "We solved Project Y lipid bilayer phase separation artifacts via salt titration.",
                artifact_class="atomic_finding",
            ),
            LensItem(
                "y_method_1",
                "code",
                "2022-06-12",
                "# Protocol step for Project Y nanopore conductance drift calibration.\nx = 1\n",
                artifact_class="working_asset",
            ),
            LensItem(
                "y_method_2",
                "notebook",
                "2022-07-01",
                "Protocol step for Project Y nanopore conductance drift calibration.",
                artifact_class="working_asset",
            ),
            # Fast-decaying 4-year-old stuck item should NOT receive the evergreen floor.
            LensItem(
                "old_stuck",
                "doc",
                "2022-04-01",
                "Legacy fluorescence polarizer mirror is still failing alignment.",
                artifact_class="atomic_finding",
            ),
        ]
    )

    model = FakeTextModel(_evergreen_rules)
    view = ProfileLens(model, FakeEmbedder()).view(items, today=TODAY)
    payload = view.pack_payload()

    assert len(view.offers) <= MAX_LINES
    offer_texts = [ln.text for ln in view.offers]
    reading_texts = [r["text"] for r in payload["readings"]]

    assert any("Project Y" in t for t in offer_texts)
    assert any("Project Y" in t for t in reading_texts)
    assert any("Project X" in t for t in offer_texts)

    # Evergreen durable kinds respect EVERGREEN_FLOOR, while stuck_on decays rapidly.
    y_readings = [r for r in view.readings if "Project Y" in r.text]
    assert y_readings
    assert all(r.weight >= comb.EVERGREEN_FLOOR for r in y_readings)

    old_stuck = next(r for r in view.readings if r.kind == "stuck_on")
    assert old_stuck.weight < 0.01


def test_solved_signal_promotes_to_valid_offers_with_provenance_and_publication_guards():
    """`solved` signals emit valid `pack.v1` `offers` readings and offer lines,
    while respecting `coauthored` and `publication` provenance guards."""
    items = [
        LensItem(
            "own_solved",
            "doc",
            "2022-08-15",
            "We solved graphene oxide grid charging with low-dose pre-irradiation.",
            origin="self",
            topics=("openalex:t10044",),
        ),
        LensItem(
            "coauthored_solved",
            "doc",
            "2026-10-01",
            "We solved synchrotron beamline monochromator thermal drift last month.",
            origin="coauthored",
            artifact_class="synthesis_draft",
        ),
        LensItem(
            "coauthored_plain",
            "doc",
            "2026-10-05",
            "We fixed the microfluidic polydimethylsiloxane valve clogging issue.",
            origin="coauthored",
            artifact_class="atomic_finding",
        ),
        LensItem(
            "pub_solved",
            "publication",
            "2024-03-01",
            "We resolved the published crystallography twinning ambiguity.",
            published=True,
            artifact_class="published_record",
        ),
    ]

    model = FakeTextModel(_evergreen_rules)
    view = ProfileLens(model, FakeEmbedder()).view(items, today=TODAY)
    payload = view.pack_payload()

    offer_readings = [r for r in view.readings if r.kind == "offers"]
    assert len(offer_readings) == 1
    assert "graphene oxide grid charging" in offer_readings[0].text
    assert offer_readings[0].weight == pytest.approx(comb.EVERGREEN_FLOOR, abs=0.05)
    assert offer_readings[0].value.get("source") == "solved"

    assert any("graphene oxide grid charging" in ln.text for ln in view.offers)
    all_texts = " ".join(r.text for r in offer_readings)
    assert "beamline monochromator" not in all_texts
    assert "microfluidic valve" not in all_texts
    assert "crystallography twinning" not in all_texts

    # Valid pack.v1 readings enum & normalizer compliance.
    assert all(r["kind"] in READINGS for r in payload["readings"])
    assert normalize_pack_readings(payload["readings"]) == payload["readings"]


def test_tacit_skill_overlapping_publication_is_downweighted_not_deleted():
    """A `tacit_skill` overlapping a `publication` method at cosine >= 0.85 is
    preserved with a 0.75x weight factor instead of being hard-deleted."""
    method_sentence = "Run calibration step for cryogenic piezo stage hysteresis compensation."
    work_items = [
        LensItem("c1", "code", "2026-09-01", f"# {method_sentence}\nx = 1\n"),
        LensItem("n1", "notebook", "2026-09-15", method_sentence),
    ]
    pub_item = LensItem(
        "p1",
        "publication",
        "2025-06-01",
        method_sentence,
        published=True,
        artifact_class="published_record",
    )

    model = FakeTextModel(_evergreen_rules)
    sig_no_pub = {i.id: read_item(model, i) for i in work_items}
    sig_with_pub = {i.id: read_item(model, i) for i in (*work_items, pub_item)}

    no_pub = [
        r
        for r in comb.combine(work_items, sig_no_pub, FakeEmbedder(), TODAY)
        if r.kind == "tacit_skill"
    ]
    with_pub = [
        r
        for r in comb.combine([*work_items, pub_item], sig_with_pub, FakeEmbedder(), TODAY)
        if r.kind == "tacit_skill"
    ]

    assert len(no_pub) == 1
    assert len(with_pub) == 1
    assert with_pub[0].weight == pytest.approx(
        no_pub[0].weight * comb.PUBLISHED_TACIT_FACTOR, rel=1e-6
    )


def test_large_index_pre_triage_bounds_llm_calls_and_samples_across_years():
    """5,000 synthetic `LensItem`s spanning 6 years -> deterministic pre-triage
    bounds LLM reads to `max_llm_items`, represents both recent (<=180d) and
    multi-year historical (>180d) items, keeps all OpenAlex topics, and
    includes `max_llm_items` in `cache_key()`."""
    items: list[LensItem] = []
    for i in range(5000):
        # Spread across 6 years (~2190 days).
        age_days = (i * 2190) // 5000
        day = (TODAY - timedelta(days=age_days)).isoformat()
        if i % 100 == 0:
            text = f"We solved historical calibration issue {i} on spectrometer pipeline."
            artifact = "working_asset"
        else:
            text = f"Routine lab log update number {i} recorded for weekly archive."
            artifact = "atomic_finding"
        topics = ("openalex:t10044",) if i == 4999 else ()
        items.append(
            LensItem(
                f"item_{i:04d}",
                "doc",
                day,
                text,
                artifact_class=artifact,
                topics=topics,
            )
        )
    # Include a reading item with an OpenAlex topic (must never invoke LLM, must enter topics).
    items.append(
        LensItem(
            "reading_ref",
            "reading",
            "2026-10-01",
            "",
            bucket="reading",
            topics=("openalex:t20088",),
        )
    )

    own_work = [i for i in items if i.bucket == "own_work"]
    limit = 60
    picked_a = select_llm_items(own_work, today=TODAY, limit=limit)
    picked_b = select_llm_items(own_work, today=TODAY, limit=limit)
    assert [i.id for i in picked_a] == [i.id for i in picked_b]  # strictly deterministic
    assert len(picked_a) == limit

    recent_count = sum(1 for i in picked_a if (TODAY - date.fromisoformat(i.date)).days <= 180)
    hist_years = {
        date.fromisoformat(i.date).year
        for i in picked_a
        if (TODAY - date.fromisoformat(i.date)).days > 180
    }
    assert recent_count > 0
    assert len(hist_years) >= 4  # multi-year historical coverage

    model = FakeTextModel(_evergreen_rules)
    lens_small = ProfileLens(model, FakeEmbedder(), max_llm_items=limit)
    lens_other = ProfileLens(model, FakeEmbedder(), max_llm_items=limit + 10)
    assert lens_small.cache_key(items, TODAY) != lens_other.cache_key(items, TODAY)

    view = lens_small.view(items, today=TODAY)
    assert view.read <= limit
    # Each read_item makes at most 2 model calls (1 sentence batch + 1 topics call).
    assert len(model.calls) <= limit * 2
    # Topics from both non-LLM-triaged own_work items and reading items are preserved.
    assert {10044, 20088} <= set(view.topics)


def test_draft_reserved_tiers_mmr_and_kind_balanced_pack_readings():
    """`draft()` reserves 5 active + 5 evergreen offer slots (backfilling up to
    10) and applies MMR diversity across wants; `_format_pack_readings()`
    interleaves kinds so a flood of recent asks cannot starve durable kinds."""
    # 1. Reserved offer tiers: 8 active + 8 evergreen -> 5 active + 5 evergreen.
    offer_readings = [
        Reading(
            "offers",
            "method",
            f"Active offering method alpha variant {i} for cryo imaging",
            [Basis(f"a{i}", f"Active {i}", (TODAY - timedelta(days=i + 1)).isoformat(), "doc")],
            weight=0.95 - i * 0.01,
        )
        for i in range(8)
    ] + [
        Reading(
            "offers",
            "method",
            f"Evergreen archival technique topic_{i} developed four years ago",
            [Basis(f"e{i}", f"Evergreen {i}", f"2022-0{(i % 8) + 1}-15", "code")],
            weight=0.35,
        )
        for i in range(8)
    ]
    offers, _ = comb.draft(offer_readings, today=TODAY)
    assert len(offers) == MAX_LINES
    active_chosen = [ln for ln in offers if ln.text.startswith("Active")]
    evergreen_chosen = [ln for ln in offers if ln.text.startswith("Evergreen")]
    assert len(active_chosen) == 5
    assert len(evergreen_chosen) == 5

    # 2. Backfill when only 2 active + 8 evergreen -> all 10 filled (2 + 8).
    offers_backfill, _ = comb.draft(offer_readings[:2] + offer_readings[8:], today=TODAY)
    assert len(offers_backfill) == MAX_LINES
    assert sum(1 for ln in offers_backfill if ln.text.startswith("Active")) == 2
    assert sum(1 for ln in offers_backfill if ln.text.startswith("Evergreen")) == 8

    # 3. MMR deduplication on wants: 12 near-duplicate asks + 2 distinct asks.
    want_readings = [
        Reading(
            "asks",
            "problem",
            f"Need help calibrating cryo electron microscope drift detector variant {i}",
            [Basis(f"w{i}", f"w{i}", "2026-11-15", "sent")],
            weight=0.95,
        )
        for i in range(12)
    ] + [
        Reading(
            "asks",
            "problem",
            "Looking for single-cell RNA sequencing library preparation protocol advice",
            [Basis("wb1", "wb1", "2026-11-01", "sent")],
            weight=0.82,
        ),
        Reading(
            "stuck_on",
            "problem",
            "Blocked on permafrost methane isotope mass spectrometry noise floor",
            [Basis("wb2", "wb2", "2026-10-25", "doc")],
            weight=0.80,
        ),
    ]
    _, wants = comb.draft(want_readings, today=TODAY)
    assert len(wants) == MAX_LINES
    want_texts = [ln.text for ln in wants]
    assert any("single-cell RNA" in t for t in want_texts)
    assert any("permafrost methane" in t for t in want_texts)

    # 4. Kind-balanced interleaving in `_format_pack_readings()` under the 40 cap.
    flood_readings = [
        Reading(
            "asks",
            "problem",
            f"Recent ask item number {i} about cryo tilt series alignment",
            [Basis(f"f{i}", f"f{i}", "2026-11-18", "sent")],
            weight=0.99 - i * 0.001,
        )
        for i in range(45)
    ] + [
        Reading(
            "tacit_skill",
            "skill",
            "Hands-on troubleshooting of cryo-FIB lamella curtaining artifacts",
            [Basis("t1", "t1", "2022-06-01", "code"), Basis("t2", "t2", "2022-07-01", "notebook")],
            weight=0.35,
        ),
        Reading(
            "negative_result",
            "problem",
            "DDM detergent solubilization failed to preserve tetramer stability",
            [Basis("n1", "n1", "2022-05-01", "doc")],
            weight=0.35,
        ),
        Reading(
            "offers",
            "method",
            "Solved graphene oxide grid charging with low-dose pre-irradiation",
            [Basis("o1", "o1", "2022-04-01", "doc")],
            weight=0.35,
        ),
    ]
    formatted = _format_pack_readings(flood_readings)
    assert len(formatted) == 40
    kinds_present = {r["kind"] for r in formatted}
    assert {"asks", "tacit_skill", "negative_result", "offers"} <= kinds_present
