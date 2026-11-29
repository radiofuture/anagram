"""Vector, schema, and validation tests for `anagram.pack.v2` (spec/pack-v2.md)."""

from __future__ import annotations

import copy
import hashlib
import json
import random
from pathlib import Path

import jsonschema
import pytest

from anagram.core.canonical import canonical_json
from anagram.network.formats import enclave as m
from anagram.network.formats import pack as packs
from anagram.network.formats import pack_v2
from anagram.network.formats.strict import Refused, parse_time
from anagram.vectors import pack_v2 as pack_v2_vectors

ROOT = Path(__file__).resolve().parent.parent
VEC = ROOT / "spec" / "vectors"
SCHEMAS = ROOT / "spec" / "schemas"
PACK_V2 = json.loads((VEC / "pack-v2.json").read_text())
MSG = json.loads((VEC / "enclave-messages.json").read_text())


def _ctx(*, schemas: tuple[str, ...] | None = None) -> packs.Context:
    c = PACK_V2["context"]
    return packs.Context(
        now=parse_time(c["now"], "now"),
        network=c["network"],
        node_keys=c["node_keys"],
        log_roots={int(k): bytes.fromhex(v) for k, v in c["log_roots"].items()},
        descriptor_set=c["descriptor_set"],
        statement=c["statement"],
        teasers_allowed=c["teasers_allowed"],
        schemas=schemas if schemas is not None else tuple(c["schemas"]),
    )


def _validator(file: str, def_name: str | None = None) -> jsonschema.Draft202012Validator:
    schema = json.loads((SCHEMAS / file).read_text())
    if def_name is not None:
        schema = {
            "$schema": schema["$schema"],
            "$defs": schema["$defs"],
            "$ref": f"#/$defs/{def_name}",
        }
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def test_pack_v2_vectors_are_current() -> None:
    rebuilt = json.loads(pack_v2_vectors.dump(pack_v2_vectors.build_file(VEC)))
    assert PACK_V2 == rebuilt


def test_errors_enum_is_frozen_and_unchanged() -> None:
    assert list(m.ERRORS) == MSG["errors"]


def test_archive_roots_recompute_and_are_order_invariant() -> None:
    for name, case in PACK_V2["archive_roots"].items():
        cards = case["cards"]
        assert pack_v2.compute_archive_root(cards) == case["archive_root"], name
        by_id = {c["id"]: c for c in reversed(cards)}
        assert pack_v2.compute_archive_root(by_id) == case["archive_root"], name


@pytest.mark.parametrize(
    "name",
    [
        "person_null_delta",
        "person_initial_delta",
        "person_incremental_delta",
        "group_with_all_protocols",
    ],
)
def test_valid_pack_v2_vectors_pass(name: str) -> None:
    entry = PACK_V2[name]
    raw = canonical_json(entry["doc"])
    assert len(raw) == entry["size"] <= pack_v2.PACK_MAX_V2
    assert hashlib.sha256(raw).hexdigest() == entry["canonical_sha256"]

    doc, facts = pack_v2.check_pack_v2(raw, _ctx())
    assert doc == entry["doc"]
    assert facts.subject == doc["subject"]

    doc2, facts2 = pack_v2.check_any_pack_bytes(raw, _ctx())
    assert doc2 == doc and facts2 == facts

    assert m.upload_kind(raw) == "pack"
    assert m.upload_kind(raw, accepted_schemas=(packs.SCHEMA, pack_v2.SCHEMA_V2)) == "pack"
    with pytest.raises(Refused) as exc:
        m.upload_kind(raw, accepted_schemas=(packs.SCHEMA,))
    assert exc.value.code == "unsupported_schema"


def test_group_pack_v2_allows_all_six_match_types() -> None:
    doc = PACK_V2["group_with_all_protocols"]["doc"]
    assert doc["kind"] == "group"
    assert set(doc["charter"]["protocols"]) == set(packs.TYPES)
    assert {"method_help", "research_fit", "replication"} <= set(doc["charter"]["protocols"])


def test_pack_v2_json_schema_matches_all_valid_docs_and_refuses_extras() -> None:
    v = _validator("pack-v2.schema.json")
    for name in (
        "person_null_delta",
        "person_initial_delta",
        "person_incremental_delta",
        "group_with_all_protocols",
    ):
        errors = list(v.iter_errors(PACK_V2[name]["doc"]))
        assert not errors, (name, errors[:1])
    assert list(v.iter_errors({**PACK_V2["person_initial_delta"]["doc"], "extra": 1}))


def test_enclave_messages_schema_and_line_ref_accept_archive_card_ids() -> None:
    slot_validator = _validator("enclave-messages.schema.json", "slot")
    base_slot = copy.deepcopy(MSG["slots"]["proposal"]["doc"])
    card_id = pack_v2.make_card_id("schema-reason-check")
    base_slot["item"]["reasons"] = sorted([card_id, "o01"])
    assert not list(slot_validator.iter_errors(base_slot))
    m.check_item(base_slot["item"])

    for bad_reason in ("a123", "A0123456789abcdef", "a0123456789abcdeg", "x01", "o21"):
        bad_slot = copy.deepcopy(base_slot)
        bad_slot["item"]["reasons"] = [bad_reason]
        assert list(slot_validator.iter_errors(bad_slot)), bad_reason
        with pytest.raises(Refused) as exc:
            m.check_item(bad_slot["item"])
        assert exc.value.code == "bad_message"


@pytest.mark.parametrize("case", PACK_V2["refusals"], ids=lambda c: c["label"])
def test_pack_v2_refusals(case: dict) -> None:
    schemas = tuple(case["schemas"]) if "schemas" in case else None
    with pytest.raises(Refused) as exc:
        pack_v2.check_pack_v2(case["body"].encode("utf-8"), _ctx(schemas=schemas))
    assert exc.value.code == case["code"]


@pytest.mark.parametrize("case", PACK_V2["delta_cases"], ids=lambda c: c["label"])
def test_pack_v2_stateful_delta_cases(case: dict) -> None:
    base = {c["id"]: c for c in case["base_cards"]}
    if case["expect"] == "ok":
        cards, seq, root = pack_v2.apply_archive_delta(
            base, case["current_seq"], case["delta"], case["kind"]
        )
        assert seq == case["expected_seq"]
        assert root == case["expected_root"]
        assert pack_v2.compute_archive_root(cards) == root
    else:
        with pytest.raises(Refused) as exc:
            pack_v2.apply_archive_delta(base, case["current_seq"], case["delta"], case["kind"])
        assert exc.value.code == case["expect"]


@pytest.mark.parametrize(("kind", "cap"), [("person", 2_000), ("group", 5_000)])
def test_archive_cardinality_caps(kind: str, cap: int) -> None:
    existing = {}
    for i in range(cap):
        card = pack_v2_vectors.make_card(f"{kind}-cap-{i}", text=f"Card {i}")
        existing[card["id"]] = card

    # Updating an existing card at the exact cap succeeds.
    first_id = min(existing)
    updated = {**existing[first_id], "text": "Updated at cap"}
    at_cap = {**existing, first_id: updated}
    delta_ok = {
        "archive_root": pack_v2.compute_archive_root(at_cap),
        "base_seq": 1,
        "deletes": [],
        "seq": 2,
        "upserts": [updated],
    }
    cards, seq, root = pack_v2.apply_archive_delta(existing, 1, delta_ok, kind)
    assert len(cards) == cap and seq == 2 and root == delta_ok["archive_root"]

    # Adding 1 more card above the cap fails with `too_large`.
    extra = pack_v2_vectors.make_card(f"{kind}-cap-overflow", text="One too many")
    delta_over = {
        "archive_root": pack_v2.compute_archive_root({**existing, extra["id"]: extra}),
        "base_seq": 1,
        "deletes": [],
        "seq": 2,
        "upserts": [extra],
    }
    with pytest.raises(Refused) as exc:
        pack_v2.apply_archive_delta(existing, 1, delta_over, kind)
    assert exc.value.code == "too_large"


def test_fuzzed_pack_v2_raises_only_spec_refusals() -> None:
    rnd = random.Random(19)  # noqa: S110, S311 - fixed deterministic test seed
    base = PACK_V2["person_initial_delta"]["doc"]
    values = [None, True, -1, 2**53, "", "x" * 300, [], {}, [1, 1], "\u0000", 1.5]
    for _ in range(200):
        doc = copy.deepcopy(base)
        path: list[object] = []
        node: object = doc
        while isinstance(node, dict | list) and node and rnd.random() < 0.7:
            key = rnd.choice(list(node)) if isinstance(node, dict) else rnd.randrange(len(node))
            path.append(key)
            node = node[key]
        if not path:
            path = ["version"]
        cur: object = doc
        for k in path[:-1]:
            cur = cur[k]  # type: ignore[index]
        cur[path[-1]] = rnd.choice(values)  # type: ignore[index]
        try:
            body = canonical_json(doc)
        except ValueError:
            continue
        try:
            pack_v2.check_pack_v2(body, _ctx())
        except Refused as exc:
            assert exc.code in m.ERRORS
