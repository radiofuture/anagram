"""Plan 3 tests: richer local profile extraction, OpenAlex topics, pack.v1
budget enforcement, and app-side scope/hide scrubbing."""

from __future__ import annotations

import json
from datetime import date

import pytest
from enclavekit import NETWORK, World, line
from indexkit import KEY

from anagram.core.canonical import canonical_json
from anagram.local.index.local import LocalIndex
from anagram.local.index.store import dumps
from anagram.local.sources import FolderConnector, ZoteroFileConnector
from anagram.local.understanding.profile import combine as comb
from anagram.local.understanding.profile.items import from_index
from anagram.local.understanding.profile.lens import (
    POLICY_VERSION,
    ProfileLens,
    _item_key,
    extract_openalex_topics,
)
from anagram.local.understanding.profile.schema import (
    ACTIVE_HALF_LIFE_DAYS,
    DURABLE_HALF_LIFE_DAYS,
    LensItem,
)
from anagram.local.understanding.profile.signals import read_item
from anagram.models.embed import FakeEmbedder
from anagram.models.providers.fake import FakeTextModel
from anagram.network.formats import pack as packs
from anagram.network.matching.app.enclave_client import pack_doc
from anagram.network.matching.app.enclave_matching import (
    normalize_pack_facts,
    normalize_pack_readings,
    normalize_pack_topics,
    pack_lines,
    scrub_pack_readings,
)
from anagram.network.matching.trust import descriptor as dsc
from anagram.network.matching.trust.binding import descriptor_set_hash
from anagram.shell.ui.enclave import _items_fingerprint

TODAY = date(2026, 11, 20)


def _rules(request):
    if "research topics" in request.system:
        return {"topics": []}
    text = request.user.split("\n", 1)[1].lower()
    if "could you" in text or "need help" in text:
        return {"kind": "ask", "class": "method"}
    if "we can" in text or "happy to share" in text:
        return {"kind": "offer", "class": "method"}
    if "still failing" in text or "blocked on" in text:
        return {"kind": "stuck", "class": "problem"}
    if "run step" in text or "calibration protocol" in text:
        return {"kind": "method", "class": "method"}
    return {"kind": "other", "class": "problem"}


def test_non_gmail_asks_unblocked_for_own_work_only():
    """Ask signals are accepted from docs, notebooks, code, and protocols (not
    just sent Gmail), while publications and reading items do not emit asks."""
    items = [
        LensItem("d1", "doc", "2026-11-01", "We need help tuning Bayesian deconvolution priors."),
        LensItem("n1", "notebook", "2026-11-02", "Could you share a tilt-series alignment script?"),
        LensItem(
            "c1", "code", "2026-11-03", "# Could you check our CTF estimation kernel?\nx = 1\n"
        ),
        LensItem(
            "p1",
            "publication",
            "2025-05-01",
            "Could you replicate our published benchmark suite?",
            published=True,
            artifact_class="published_record",
        ),
        LensItem(
            "r1",
            "reading",
            "2026-11-01",
            "Could you send us proprietary cell lines?",
            bucket="reading",
            topics=("openalex:t10044",),
        ),
    ]
    model = FakeTextModel(_rules)
    view = ProfileLens(model, FakeEmbedder()).view(items, today=TODAY)
    ask_texts = {r.text for r in view.readings if r.kind == "asks"}
    assert "We need help tuning Bayesian deconvolution priors." in ask_texts
    assert "Could you share a tilt-series alignment script?" in ask_texts
    assert "Could you check our CTF estimation kernel?" in ask_texts
    assert all("published benchmark" not in t for t in ask_texts)
    assert all("proprietary cell lines" not in t for t in ask_texts)
    # Reading bucket item never invokes the LLM.
    assert all("proprietary cell lines" not in seen for seen in model.read)


def test_tacit_skill_broadened_to_doc_and_coauthored_draft_guarded():
    """`TACIT_ITEMS` remains 2, `doc` items can corroborate tacit skills for
    non-wet-lab researchers, and uncorroborated `coauthored` drafts are not
    auto-offered."""
    assert comb.TACIT_ITEMS == 2
    model = FakeTextModel(_rules)

    # Two own `doc` items -> emits tacit_skill.
    own_docs = [
        LensItem("d1", "doc", "2026-10-01", "Run step one of our Bayesian deconvolution workflow."),
        LensItem("d2", "doc", "2026-10-15", "Run step two of our Bayesian deconvolution workflow."),
    ]
    sig = {i.id: read_item(model, i) for i in own_docs}
    readings = comb.combine(own_docs, sig, FakeEmbedder(), TODAY)
    assert any(r.kind == "tacit_skill" for r in readings)

    # Two coauthored synthesis drafts without self corroboration -> neither tacit_skill nor offer.
    coauthored_docs = [
        LensItem(
            "ca1",
            "doc",
            "2026-10-01",
            "Run step one of our collaborator cryo-FIB milling workflow.",
            origin="coauthored",
            artifact_class="synthesis_draft",
        ),
        LensItem(
            "ca2",
            "doc",
            "2026-10-15",
            "Run step two of our collaborator cryo-FIB milling workflow.",
            origin="coauthored",
            artifact_class="synthesis_draft",
        ),
        LensItem(
            "ca3",
            "doc",
            "2026-10-20",
            "We can provide collaborator synchrotron beamtime slots.",
            origin="coauthored",
            artifact_class="synthesis_draft",
        ),
    ]
    sig_co = {i.id: read_item(model, i) for i in coauthored_docs}
    readings_co = comb.combine(coauthored_docs, sig_co, FakeEmbedder(), TODAY)
    assert not [r for r in readings_co if r.kind in ("tacit_skill", "offers")]


def test_lifecycle_aware_recency_decay():
    """Active findings/stuck_on decay ~90d while working assets/tacit skills
    decay ~365d."""
    assert ACTIVE_HALF_LIFE_DAYS == pytest.approx(90.0)
    assert DURABLE_HALF_LIFE_DAYS == pytest.approx(365.0)
    model = FakeTextModel(_rules)
    items = [
        LensItem(
            "stuck1",
            "doc",
            "2026-08-22",  # 90 days before 2026-11-20
            "Our grid ice thickness is still failing screening.",
            artifact_class="atomic_finding",
        ),
        LensItem(
            "asset1",
            "code",
            "2026-08-22",  # 90 days before 2026-11-20
            "# We can share our phase-plate alignment scripts.\nx = 1\n",
            artifact_class="working_asset",
        ),
    ]
    sig = {i.id: read_item(model, i) for i in items}
    readings = comb.combine(items, sig, FakeEmbedder(), TODAY)
    stuck = next(r for r in readings if r.kind == "stuck_on")
    offer = next(r for r in readings if r.kind == "offers")
    assert stuck.weight == pytest.approx(0.5, abs=0.02)
    assert offer.weight == pytest.approx(0.5 ** (90 / 365), abs=0.02)
    assert offer.weight > stuck.weight


def test_from_index_wires_negative_polarity_claims_and_reading_topics_only(tmp_path):
    """End-to-end `LocalIndex` -> `from_index()` -> `ProfileLens.view()`:
    - `understand` `polarity == 'negative'` + `claim` facts produce a
      `negative_result` reading and a backing `problem` want line;
    - `reading` bucket items with OpenAlex `topic` facts contribute ONLY to
      weighted `topics` (never `offers`/`wants`/`tacit_skill`/`negative_result`);
    - `confidential` and `clutter` items are excluded completely.
    """
    root = tmp_path / "lab"
    files = {
        "notes/neg.md": (
            "# DDM Solubilization Test\n\n"
            "Detergent DDM solubilization failed to preserve membrane channel tetramers.\n"
        ),
        "plans/roadmap.md": (
            "# Cryo-EM Roadmap\n\n"
            "Evaluating graphene oxide grids for low-concentration channel complexes.\n"
        ),
        "papers/smith_2025.md": (
            "# Literature Reference\n\n"
            "We can offer free synchrotron beamtime and run step calibration protocol.\n"
        ),
        "interviews/p1.md": "# Interview\n\nConfidential patient transcript.\n",
        "temp.tmp": "temporary clutter file",
    }
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    zpath = tmp_path / "zotero-export.json"
    zpath.write_text(json.dumps([{"id": "z1", "title": "Cryo-EM reference", "type": "article"}]))

    idx = LocalIndex(tmp_path / "i.sqlite", KEY)
    try:
        f_sid = idx.add_source(FolderConnector(root))
        z_sid = idx.add_source(ZoteroFileConnector(zpath))
        idx.scan(process=True)

        # Attach `understand` negative polarity + claim on notes/neg.md, and OpenAlex topic facts.
        neg_ver = idx.current_version(f_sid, "notes/neg.md")
        read_ver = idx.current_version(f_sid, "papers/smith_2025.md")
        zot_ver = idx.current_version(z_sid, "z1")
        assert neg_ver is not None and read_ver is not None and zot_ver is not None

        idx.store.x(
            "INSERT INTO fact (version_id, kind, value, score, data, enricher, enricher_version)"
            " VALUES (?, 'kind', 'result', 0.95, ?, 'understand', 'v1')",
            (neg_ver["id"], dumps({"by": "model", "polarity": "negative"})),
        )
        idx.store.x(
            "INSERT INTO fact (version_id, kind, value, score, data, enricher, enricher_version)"
            " VALUES (?, 'claim', ?, 0.95, ?, 'understand', 'v1')",
            (
                neg_ver["id"],
                "Detergent DDM solubilization failed to preserve membrane channel tetramers.",
                dumps({"status": "observed"}),
            ),
        )
        idx.store.x(
            "INSERT INTO fact (version_id, kind, value, score, data, enricher, enricher_version)"
            " VALUES (?, 'topic', 'openalex:t10044', 5.0, '{}', 'chips', '1')",
            (neg_ver["id"],),
        )
        idx.store.x(
            "INSERT INTO fact (version_id, kind, value, score, data, enricher, enricher_version)"
            " VALUES (?, 'topic', 'openalex:t20088', 4.0, '{}', 'chips', '1')",
            (read_ver["id"],),
        )
        idx.store.x(
            "INSERT INTO fact (version_id, kind, value, score, data, enricher, enricher_version)"
            " VALUES (?, 'topic', 'openalex:t30099', 3.0, '{}', 'chips', '1')",
            (zot_ver["id"],),
        )

        lens_items = from_index(idx)
        by_id = {i.id: i for i in lens_items}

        assert f"{f_sid}:notes/neg.md" in by_id
        assert f"{f_sid}:plans/roadmap.md" in by_id
        assert f"{f_sid}:papers/smith_2025.md" in by_id
        assert f"{z_sid}:z1" in by_id
        # Confidential and clutter are never included.
        assert f"{f_sid}:interviews/p1.md" not in by_id
        assert f"{f_sid}:temp.tmp" not in by_id

        neg_item = by_id[f"{f_sid}:notes/neg.md"]
        assert neg_item.polarity == "negative"
        assert "openalex:t10044" in neg_item.topics
        assert any("DDM solubilization failed" in c for c in neg_item.claims)

        read_item_obj = by_id[f"{f_sid}:papers/smith_2025.md"]
        assert read_item_obj.bucket == "reading"
        assert read_item_obj.role == "reading"
        assert read_item_obj.text == ""
        assert "openalex:t20088" in read_item_obj.topics

        model = FakeTextModel(_rules)
        view = ProfileLens(model, FakeEmbedder()).view(lens_items, today=TODAY)
        payload = view.pack_payload()

        assert set(payload) == {"facts", "offers", "readings", "topics", "wants"}
        # OpenAlex topic IDs converted to sorted unique integers from own_work + reading.
        assert {10044, 20088, 30099} <= set(payload["topics"])
        assert payload["topics"] == sorted(set(payload["topics"]))
        # Reading bucket text never produced offers or readings.
        blob = repr(payload)
        assert "synchrotron" not in blob
        assert "Confidential" not in blob
        # Negative result reading & active stage/trajectory readings are present.
        kinds = {r["kind"] for r in payload["readings"]}
        assert "negative_result" in kinds
        assert "stage" in kinds
        assert "trajectory" in kinds
        # Backing problem want line emitted for symmetric complementarity pairs.
        assert any(w["class"] == "problem" for w in payload["wants"])
        # Stage fact emitted.
        assert any(f["kind"] == "stage" for f in payload["facts"])
    finally:
        idx.close()


def test_openalex_topics_and_pack_doc_pass_pack_v1_budgets():
    """OpenAlex topic conversion and `pack_doc()` with readings/topics/facts
    strictly satisfy `spec/pack.md` validation (`packs.check_pack_bytes`) and
    count/byte budgets."""
    many_topics = tuple(f"openalex:t{100000 + i}" for i in range(90))
    own_item = LensItem(
        "o1",
        "doc",
        "2026-11-15",
        "Cryo-EM phase-plate contrast restoration.",
        bucket="own_work",
        topics=("openalex:t42", *many_topics),
    )
    reading_item = LensItem(
        "r1",
        "reading",
        "2026-11-15",
        "",
        bucket="reading",
        topics=("openalex:t999999", "not-openalex:123", "openalex:t42"),
    )
    topics = extract_openalex_topics([own_item, reading_item], today=TODAY)
    assert len(topics) <= 64
    assert topics == sorted(set(topics))
    assert 42 in topics
    assert len(canonical_json(topics)) <= 1_024

    # Stress-test readings/topics/facts normalizers beyond pack.v1 limits.
    oversized_readings = [
        {
            "concepts": [42, 100 + i],
            "confidence": "high",
            "kind": "negative_result",
            "text": f"Negative experiment #{i}: " + ("detergent screening note " * 8),
        }
        for i in range(60)
    ]
    bounded_readings = normalize_pack_readings(oversized_readings)
    assert len(bounded_readings) <= 40
    assert len(canonical_json(bounded_readings)) <= 11_264

    oversized_topics = list(range(100, 300))
    bounded_topics = normalize_pack_topics(oversized_topics)
    assert len(bounded_topics) == 64
    assert len(canonical_json(bounded_topics)) <= 1_024

    oversized_facts = [{"arg": 1000 + i, "kind": "has_method", "value": "yes"} for i in range(200)]
    bounded_facts = normalize_pack_facts(oversized_facts)
    assert len(bounded_facts) <= 150
    assert len(canonical_json(bounded_facts)) <= 9_216

    # Build a full signed pack_doc and validate with packs.check_pack_bytes!
    world = World()
    alice = world.person(
        "Alice Chen",
        "A",
        {
            "offers": [line("o01", "Cryo-EM single-particle reconstruction")],
            "wants": [line("w01", "Phase-plate deconvolution for membrane proteins")],
        },
    )
    target = alice.client.refresh()
    cred = world.credential(alice)
    charter = {
        "disclosure": "d0",
        "protocols": ["research_fit"],
        "rules": {"research_fit": "any"},
        "weekly_cap": 3,
    }
    doc = pack_doc(
        alice.key,
        alice.client.reply_key,
        cred,
        target,
        alice.lines,
        charter,
        1,
        world.t,
        alice.approved_at,
        readings=bounded_readings,
        topics=bounded_topics,
        facts=bounded_facts,
    )
    signed = packs.sign_pack(doc, alice.key)
    raw = canonical_json(signed)
    desc_set = descriptor_set_hash(
        [bytes.fromhex(h) for h in target.release["descriptor_hashes"]]
    ).hex()
    stmt = dsc.statement_hash(target.descriptors["matching"][0])
    import base64

    ckpt_lines = world.log.checkpoint().splitlines()
    ctx = packs.Context(
        now=world.t,
        network=NETWORK,
        node_keys={n.id: n.key.public_bytes().hex() for n in world.nodes.values()},
        log_roots={int(ckpt_lines[1]): base64.b64decode(ckpt_lines[2])},
        descriptor_set=desc_set,
        statement=stmt,
    )
    checked, _ = packs.check_pack_bytes(raw, ctx)
    assert checked["readings"] == bounded_readings
    assert checked["topics"] == bounded_topics
    assert checked["facts"] == bounded_facts


def test_app_side_scope_hide_and_excluded_scrubbing():
    """App-side `scrub_pack_readings` prevents private, scoped, hidden, or
    excluded content from leaking through pack-level `readings`."""
    readings = [
        {
            "concepts": [],
            "confidence": "high",
            "kind": "negative_result",
            "text": "DDM detergent failed on fragile GPCR tetramers.",
        },
        {
            "concepts": [],
            "confidence": "med",
            "kind": "stuck_on",
            "text": "Hidden project xenon calibration drift remains unsolved.",
        },
        {
            "concepts": [],
            "confidence": "med",
            "kind": "trajectory",
            "text": "Archived topic zirconium catalyst synthesis.",
        },
        {
            "concepts": [],
            "confidence": "high",
            "kind": "stage",
            "text": "Public cryo-EM tilt-series alignment pipeline is ongoing.",
        },
        {
            "concepts": [],
            "confidence": "med",
            "kind": "stage",
            "text": "Private basis derived readout with benign wording.",
        },
    ]

    # 1. All approved lines are `inside`-only while outside matching is allowed -> empty readings!
    all_inside = pack_lines(
        {
            "offers": [
                {
                    "class": "method",
                    "match_types": ["T1"],
                    "scope": "inside",
                    "text": "Public cryo-EM tilt-series alignment pipeline",
                }
            ],
            "wants": [],
        }
    )
    charter_any = {
        "disclosure": "d0",
        "protocols": ["research_fit"],
        "rules": {"research_fit": "any"},
        "weekly_cap": 3,
    }
    assert scrub_pack_readings(readings, all_inside, charter_any, {"hide": [], "people": []}) == []

    # 2. Mixed scopes + block.hide + excluded_lines + private basis scrubbing.
    mixed = pack_lines(
        {
            "offers": [
                {
                    "class": "method",
                    "match_types": ["T1"],
                    "scope": "both",
                    "text": "Public cryo-EM tilt-series alignment pipeline",
                },
                {
                    "class": "method",
                    "match_types": ["T1"],
                    "scope": "inside",
                    "text": "Internal fragile GPCR tetramer screening",
                },
            ],
            "wants": [
                {
                    "class": "problem",
                    "match_types": ["T1"],
                    "scope": "both",
                    "text": "Xenon calibration drift mitigation",
                }
            ],
        }
    )
    block = {"hide": [{"from": "pid:" + "11" * 16, "line": "w01"}], "people": []}
    reading_basis = {
        "stage\x1fPrivate basis derived readout with benign wording.": ["s1:secret.md"],
        "stage\x1fPublic cryo-EM tilt-series alignment pipeline is ongoing.": ["s1:public.md"],
    }
    kept = scrub_pack_readings(
        readings,
        mixed,
        charter_any,
        block,
        excluded_lines=["Zirconium catalyst synthesis"],
        reading_basis=reading_basis,
        private_items={"s1:secret.md"},
    )
    assert [r["text"] for r in kept] == [
        "Public cryo-EM tilt-series alignment pipeline is ongoing."
    ]


def test_policy_version_and_fingerprints_include_new_lens_item_fields():
    assert POLICY_VERSION == "n5.c20.v2"
    base = LensItem("id1", "doc", "2026-11-01", "Some research text.")
    variants = [
        LensItem("id1", "doc", "2026-11-01", "Some research text.", bucket="reading"),
        LensItem("id1", "doc", "2026-11-01", "Some research text.", origin="coauthored"),
        LensItem("id1", "doc", "2026-11-01", "Some research text.", artifact_class="working_asset"),
        LensItem("id1", "doc", "2026-11-01", "Some research text.", polarity="negative"),
        LensItem("id1", "doc", "2026-11-01", "Some research text.", topics=("openalex:t10044",)),
        LensItem("id1", "doc", "2026-11-01", "Some research text.", claims=("A negative claim.",)),
    ]
    base_key = _item_key(base)
    base_fp = _items_fingerprint([base])
    for v in variants:
        assert _item_key(v) != base_key
        assert _items_fingerprint([v]) != base_fp


def test_enclave_matching_uploads_pack_payload_with_scrubbed_readings(tmp_path, monkeypatch):
    """End-to-end `EnclaveMatching`: `set_draft(pack_payload)` -> `approve()` ->
    `turn_on()` uploads `readings`, `topics`, and `facts` into the enclave
    ledger pack while scrubbing readings tied to hidden or inside-only lines."""
    import functools

    from enclavestack import HOUR, LOG_URL, Stack

    from anagram.network.api import EnclaveMatching
    from anagram.shell.ui.service import UIService

    stack = Stack(tmp_path / "stack")
    monkeypatch.setattr(
        "anagram.shell.client.EnclaveMatching",
        functools.partial(EnclaveMatching, connect=stack.connect),
    )
    home = stack.root / "people" / "sara"
    stack.net.join(home, "fake-sara", "Sara")
    svc = UIService(home, transport=stack.net.transport, clock=stack.clock)

    payload = {
        "offers": [
            {
                "class": "method",
                "match_types": ["T1"],
                "scope": "both",
                "text": "Cryo-EM single-particle reconstruction pipeline",
            },
            {
                "class": "method",
                "match_types": ["T1"],
                "scope": "inside",
                "text": "Internal fragile GPCR tetramer screening",
            },
        ],
        "wants": [
            {
                "class": "problem",
                "match_types": ["T1"],
                "scope": "both",
                "text": "Bayesian deconvolution for low-dose micrographs",
            }
        ],
        "readings": [
            {
                "concepts": [10044],
                "confidence": "high",
                "kind": "negative_result",
                "text": "DDM detergent failed on fragile GPCR tetramers.",
            },
            {
                "concepts": [10044],
                "confidence": "high",
                "kind": "stage",
                "text": "Low-dose micrograph deconvolution benchmark is ongoing.",
            },
        ],
        "topics": [10044, 20088],
        "facts": [{"arg": None, "kind": "stage", "value": "ongoing"}],
    }

    with svc.session() as c:
        c.enclave.set_settings(LOG_URL, stack.pins.to_json())
        c.enclave.set_draft(
            payload,
            line_basis={"Internal fragile GPCR tetramer screening": ["s1:gpcr.md"]},
            reading_basis={
                "negative_result\x1fDDM detergent failed on fragile GPCR tetramers.": [
                    "s1:gpcr.md"
                ],
                "stage\x1fLow-dose micrograph deconvolution benchmark is ongoing.": [
                    "s1:deconv.md"
                ],
            },
        )
        consent = c.enclave.consent()
        c.enclave.approve(consent["statement_hash"])
        c.enclave.turn_on()
        subject = c.enclave.person_key().public_bytes().hex()

    stack.at(stack.now() + HOUR)
    uploaded = stack.hosts[0].instance.ledger.subjects[subject].pack
    assert uploaded is not None
    assert uploaded["topics"] == [10044, 20088]
    assert uploaded["facts"] == [{"arg": None, "kind": "stage", "value": "ongoing"}]
    # Reading tied to `inside`-only GPCR line was scrubbed; public reading survived!
    assert [r["text"] for r in uploaded["readings"]] == [
        "Low-dose micrograph deconvolution benchmark is ongoing."
    ]
