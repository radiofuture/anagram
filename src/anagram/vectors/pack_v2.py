"""Vectors for spec/pack-v2.md (`spec/vectors/pack-v2.json`).

    uv run python -m anagram.vectors.pack_v2 spec/vectors

Random Biscuit tokens are preserved across runs via `Reuse` when they still
verify, matching `anagram.vectors.net.build`. Existing `spec/vectors/*` files
are never modified.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

from anagram.core.canonical import JsonObject, canonical_json
from anagram.network.formats import pack as packs
from anagram.network.formats import pack_v2
from anagram.network.formats.strict import DAY, fmt_time
from anagram.network.matching.trust import descriptor
from anagram.vectors.cli import output_dir
from anagram.vectors.net.build_pack import (
    NODE_A,
    base_pack,
    context_json,
    credential_for,
    member_facts,
)
from anagram.vectors.net.fixtures import (
    DESCRIPTORS as V1_DESCRIPTORS,
)
from anagram.vectors.net.fixtures import (
    NETWORK,
    STATEMENT,
    STATEMENT_HASH,
    T0,
    Reuse,
    ed,
    seed_labels,
)

FILE = "pack-v2.json"


def _v2_descriptors() -> list[JsonObject]:
    docs = copy.deepcopy(V1_DESCRIPTORS)
    docs[0]["body"]["accepted_schemas"] = [
        "anagram.known.v1",
        "anagram.pack.v1",
        "anagram.pack.v2",
    ]
    return docs


DESCRIPTORS_V2 = _v2_descriptors()
DESCRIPTOR_SET_V2 = descriptor.set_hash(DESCRIPTORS_V2).hex()


def make_card(
    seed_label: str,
    *,
    kind: str = "solved_problem",
    cls: str = "method",
    concepts: list[int] | None = None,
    scope: str = "both",
    text: str,
    types: list[str] | None = None,
    year: int = 2025,
) -> JsonObject:
    return {
        "class": cls,
        "concepts": sorted(concepts or [101, 2044]),
        "id": pack_v2.make_card_id(seed_label),
        "kind": kind,
        "scope": scope,
        "text": text,
        "types": sorted(types or ["method_help"]),
        "year": year,
    }


def _base_pack_v2(
    who: str,
    credential: JsonObject,
    *,
    kind: str = "person",
    version: int = 10,
    archive_delta: JsonObject | None = None,
) -> JsonObject:
    doc = base_pack(who, credential, kind=kind, version=version)
    doc["schema"] = pack_v2.SCHEMA_V2
    doc["consent"]["descriptor_set"] = DESCRIPTOR_SET_V2
    doc["archive_delta"] = archive_delta
    return doc


def _context(roots: dict[int, bytes], *, schemas: tuple[str, ...] | None = None) -> packs.Context:
    return packs.Context(
        now=T0,
        network=NETWORK,
        node_keys={NODE_A: ed("node A").public_bytes().hex()},
        log_roots=roots,
        descriptor_set=DESCRIPTOR_SET_V2,
        statement=STATEMENT_HASH,
        schemas=schemas or (packs.SCHEMA, pack_v2.SCHEMA_V2),
    )


def _sha(doc: JsonObject) -> str:
    return hashlib.sha256(canonical_json(doc)).hexdigest()


def _signed(doc: JsonObject, who: str) -> JsonObject:
    return pack_v2.sign_pack_v2(doc, ed(who))


def _refusals(initial_pack: JsonObject) -> list[JsonObject]:
    cases: list[dict[str, Any]] = []

    def resign(label: str, change: Any, code: str, *, schemas: list[str] | None = None) -> None:
        doc = copy.deepcopy(initial_pack)
        change(doc)
        entry: dict[str, Any] = {
            "body": canonical_json(_signed(doc, "alice")).decode("utf-8"),
            "code": code,
            "label": label,
        }
        if schemas is not None:
            entry["schemas"] = schemas
        cases.append(entry)

    # > 65,383 bytes
    big = copy.deepcopy(initial_pack)
    cards = sorted(
        (
            make_card(
                f"overflow-{i:04d}",
                text=f"Overflow archive card {i:04d} " + ("x" * 120),
                concepts=[101, 2044],
                types=["method_help", "research_fit"],
            )
            for i in range(280)
        ),
        key=lambda c: c["id"],
    )
    big["archive_delta"] = {
        "archive_root": pack_v2.compute_archive_root(cards),
        "base_seq": 0,
        "deletes": [],
        "seq": 1,
        "upserts": cards,
    }
    big_raw = canonical_json(_signed(big, "alice"))
    assert len(big_raw) > pack_v2.PACK_MAX_V2  # noqa: S101 - invariant for test vector
    cases.append({"body": big_raw.decode("utf-8"), "code": "too_large", "label": "over_size"})

    cases.append(
        {
            "body": canonical_json(initial_pack).decode("utf-8"),
            "code": "unsupported_schema",
            "label": "v1_only_release_refuses_v2",
            "schemas": [packs.SCHEMA],
        }
    )
    resign(
        "zero_tier1_lines",
        lambda d: d.update(lines={"offers": [], "wants": []}),
        "bad_message",
    )
    resign("extra_field", lambda d: d.update(extra=1), "bad_message")
    bad_sig = copy.deepcopy(initial_pack)
    bad_sig["signature"] = "00" * 64
    cases.append(
        {
            "body": canonical_json(bad_sig).decode("utf-8"),
            "code": "bad_signature",
            "label": "bad_signature",
        }
    )
    resign(
        "bad_card_id",
        lambda d: d["archive_delta"]["upserts"][0].update(id="o01"),
        "bad_message",
    )
    resign(
        "bad_card_kind",
        lambda d: d["archive_delta"]["upserts"][0].update(kind="unknown_kind"),
        "bad_message",
    )
    resign(
        "bad_card_year",
        lambda d: d["archive_delta"]["upserts"][0].update(year=1899),
        "bad_message",
    )
    resign(
        "too_many_concepts",
        lambda d: d["archive_delta"]["upserts"][0].update(concepts=[1, 2, 3, 4, 5]),
        "bad_message",
    )
    resign(
        "unsorted_upserts",
        lambda d: d["archive_delta"].update(upserts=list(reversed(d["archive_delta"]["upserts"]))),
        "bad_message",
    )
    resign(
        "deletes_on_base_seq_zero",
        lambda d: d["archive_delta"].update(deletes=[pack_v2.make_card_id("del-0")]),
        "bad_message",
    )
    resign(
        "overlap_delete_and_upsert",
        lambda d: d["archive_delta"].update(
            base_seq=1,
            seq=2,
            deletes=[d["archive_delta"]["upserts"][0]["id"]],
        ),
        "bad_message",
    )
    resign(
        "bad_seq_jump",
        lambda d: d["archive_delta"].update(base_seq=1, seq=3),
        "bad_message",
    )
    resign(
        "archive_root_mismatch_base_zero",
        lambda d: d["archive_delta"].update(archive_root="00" * 32),
        "bad_message",
    )
    cases.append(
        {
            "body": " " + canonical_json(initial_pack).decode("utf-8"),
            "code": "bad_message",
            "label": "not_canonical",
        }
    )
    return cases


def build(reuse: Reuse) -> JsonObject:
    alice = member_facts("alice")
    alice_cred, _, alice_root = credential_for(reuse, "pack-v2 alice credential", alice)
    roots = {alice_cred["log"]["tree_size"]: alice_root}

    grp = member_facts("group A", kind="group")
    grp_cred, grp_proof, grp_root = credential_for(
        reuse, "pack-v2 group credential", grp, 2**32 - 1
    )
    roots[grp_proof["tree_size"]] = grp_root

    card1 = make_card(
        "alice-card-1",
        kind="solved_problem",
        cls="method",
        concepts=[101, 2044],
        scope="both",
        text="Mitigated cryo-EM preferred orientation with graphene oxide support grids",
        types=["method_help", "research_fit"],
        year=2024,
    )
    card2 = make_card(
        "alice-card-2",
        kind="tacit_skill",
        cls="skill",
        concepts=[313],
        scope="outside",
        text="Bayesian polishing of thin membrane transporter micrographs",
        types=["method_help"],
        year=2025,
    )
    card3 = make_card(
        "alice-card-3",
        kind="negative_result",
        cls="problem",
        concepts=[313, 2044],
        scope="both",
        text="Detergent exchange to LMNG destabilized transporter dimer above pH 7.8",
        types=["replication", "research_fit"],
        year=2025,
    )
    card4 = make_card(
        "alice-card-4",
        kind="dataset",
        cls="data",
        concepts=[101],
        scope="both",
        text="Annotated 420k-particle cryo-EM benchmark stack for membrane transporters",
        types=["data_material_share", "replication"],
        year=2026,
    )
    card1_updated = {
        **card1,
        "text": "Mitigated cryo-EM preferred orientation with graphene oxide and tilt collection",
        "year": 2026,
    }

    init_cards = sorted([card1, card2, card3], key=lambda c: c["id"])
    init_root = pack_v2.compute_archive_root(init_cards)
    init_delta: JsonObject = {
        "archive_root": init_root,
        "base_seq": 0,
        "deletes": [],
        "seq": 1,
        "upserts": init_cards,
    }

    step2_cards = {c["id"]: c for c in init_cards}
    step2_cards.pop(card2["id"])
    step2_cards[card1_updated["id"]] = card1_updated
    step2_cards[card4["id"]] = card4
    step2_root = pack_v2.compute_archive_root(step2_cards)
    step2_delta: JsonObject = {
        "archive_root": step2_root,
        "base_seq": 1,
        "deletes": [card2["id"]],
        "seq": 2,
        "upserts": sorted([card1_updated, card4], key=lambda c: c["id"]),
    }

    person_null = _signed(
        _base_pack_v2("alice", alice_cred, version=10, archive_delta=None), "alice"
    )
    person_init = _signed(
        _base_pack_v2("alice", alice_cred, version=11, archive_delta=init_delta), "alice"
    )
    person_inc = _signed(
        _base_pack_v2("alice", alice_cred, version=12, archive_delta=step2_delta), "alice"
    )

    grp_card1 = make_card(
        "group-card-1",
        kind="instrument",
        cls="instrument",
        concepts=[101],
        scope="both",
        text="Titan Krios G4 with Falcon 4i direct detector available for shared runs",
        types=["instrument_access", "method_help"],
        year=2025,
    )
    grp_card2 = make_card(
        "group-card-2",
        kind="resource",
        cls="replication",
        concepts=[313, 2044],
        scope="both",
        text="Independent blind replication protocol for single-particle map validation",
        types=["replication", "research_fit"],
        year=2026,
    )
    grp_cards = sorted([grp_card1, grp_card2], key=lambda c: c["id"])
    grp_delta: JsonObject = {
        "archive_root": pack_v2.compute_archive_root(grp_cards),
        "base_seq": 0,
        "deletes": [],
        "seq": 1,
        "upserts": grp_cards,
    }
    grp_doc = _base_pack_v2("group A", grp_cred, kind="group", version=10, archive_delta=grp_delta)
    all_types = list(packs.TYPES)
    grp_doc["charter"] = {
        "disclosure": "d0",
        "protocols": all_types,
        "rules": dict.fromkeys(all_types, "any"),
        "weekly_cap": 3,
    }
    grp_doc["lines"]["offers"][0]["types"] = ["instrument_access", "method_help", "research_fit"]
    grp_doc["lines"]["wants"][0]["types"] = ["replication", "research_fit"]
    group_pack = _signed(grp_doc, "group A")

    # Verify every positive vector passes stateless check before locking.
    ctx = _context(roots)
    for doc in (person_null, person_init, person_inc, group_pack):
        pack_v2.check_pack_v2(canonical_json(doc), ctx)

    # Stateful delta application cases.
    reset_cards = [card4]
    reset_root = pack_v2.compute_archive_root(reset_cards)
    delta_cases = [
        {
            "base_cards": init_cards,
            "current_seq": 1,
            "delta": step2_delta,
            "expect": "ok",
            "expected_root": step2_root,
            "expected_seq": 2,
            "kind": "person",
            "label": "incremental_ok",
        },
        {
            "base_cards": init_cards,
            "current_seq": 2,
            "delta": step2_delta,
            "expect": "old_version",
            "kind": "person",
            "label": "stale_base_seq",
        },
        {
            "base_cards": init_cards,
            "current_seq": 5,
            "delta": {
                "archive_root": reset_root,
                "base_seq": 0,
                "deletes": [],
                "seq": 1,
                "upserts": reset_cards,
            },
            "expect": "ok",
            "expected_root": reset_root,
            "expected_seq": 1,
            "kind": "person",
            "label": "idempotent_reset",
        },
        {
            "base_cards": init_cards,
            "current_seq": 1,
            "delta": {**step2_delta, "archive_root": "ff" * 32},
            "expect": "bad_message",
            "kind": "person",
            "label": "root_mismatch",
        },
    ]

    return {
        "description": "anagram.pack.v2 wire format and archive delta vectors (spec/pack-v2.md). "
        "Keys come from SHA-256('anagram net vector seed: <label>'). Biscuit tokens are random; "
        "a verifier checks them and recomputes every other value.",
        "tags": [
            packs.TAG_SIGN,
            pack_v2.TAG_ARCHIVE_ROOT,
            pack_v2.TAG_ARCHIVE_CARD_ID,
            "anagram/v1/enclave/archive",
        ],
        "seed_labels": seed_labels(
            alice="alice",
            group_a="group A",
            node_a="node A",
            reply_alice="reply alice",
            reply_group_a="reply group A",
        ),
        "times": {"T0": fmt_time(T0), "max_life_days": 30, "day_seconds": DAY},
        "keys": {
            "alice": ed("alice").public_bytes().hex(),
            "group_a": ed("group A").public_bytes().hex(),
            "node_a": ed("node A").public_bytes().hex(),
        },
        "statement": STATEMENT,
        "statement_sha256": STATEMENT_HASH,
        "descriptors": {"documents": DESCRIPTORS_V2, "set_hash": DESCRIPTOR_SET_V2},
        "limits": {
            "pack_max_v2": pack_v2.PACK_MAX_V2,
            "archive_max_cards": pack_v2.ARCHIVE_MAX_CARDS,
            "budgets": {k: v.budgets for k, v in packs.LIMITS.items()},
            "counts": {
                k: {"lines": v.lines, "readings": v.readings} for k, v in packs.LIMITS.items()
            },
        },
        "context": context_json(ctx),
        "archive_roots": {
            "empty": {"cards": [], "archive_root": pack_v2.compute_archive_root([])},
            "initial": {"cards": init_cards, "archive_root": init_root},
            "after_step2": {
                "cards": [step2_cards[k] for k in sorted(step2_cards)],
                "archive_root": step2_root,
            },
        },
        "person_null_delta": {
            "canonical_sha256": _sha(person_null),
            "doc": person_null,
            "size": len(canonical_json(person_null)),
        },
        "person_initial_delta": {
            "canonical_sha256": _sha(person_init),
            "doc": person_init,
            "size": len(canonical_json(person_init)),
        },
        "person_incremental_delta": {
            "canonical_sha256": _sha(person_inc),
            "doc": person_inc,
            "size": len(canonical_json(person_inc)),
        },
        "group_with_all_protocols": {
            "canonical_sha256": _sha(group_pack),
            "doc": group_pack,
            "size": len(canonical_json(group_pack)),
        },
        "refusals": _refusals(person_init),
        "delta_cases": delta_cases,
    }


def dump(obj: JsonObject) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def build_file(directory: Path) -> JsonObject:
    path = directory / FILE
    previous = json.loads(path.read_text()).get("random", {}) if path.exists() else {}
    reuse = Reuse(previous)
    out = build(reuse)
    out["random"] = dict(sorted(reuse.used.items()))
    return out


def write(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / FILE).write_text(dump(build_file(directory)))


if __name__ == "__main__":  # pragma: no cover
    write(output_dir(None, prog="python -m anagram.vectors.pack_v2", description=__doc__))
