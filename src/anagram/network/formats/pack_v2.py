"""`anagram.pack.v2` wire format and archive delta rules (spec/pack-v2.md)."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from anagram.core.canonical import CanonicalError, JsonObject, canonical_json, loads_canonical
from anagram.core.crypto.hashing import tagged_hash
from anagram.core.crypto.signing import SigningKey
from anagram.network.formats import credential as cred
from anagram.network.formats import pack as packs
from anagram.network.formats.strict import (
    HEX32,
    MAX_SAFE,
    Refused,
    concepts,
    enum,
    exact,
    hexval,
    intval,
    need,
    sig_ok,
    sign,
    sorted_unique,
    text,
)

SCHEMA_V2 = "anagram.pack.v2"
SCHEMA = SCHEMA_V2
PACK_MAX_V2 = 65_383  # exact max unpadded body inside 65,536-byte 0x01 upload envelope
TAG_ARCHIVE_ROOT = "anagram/v1/enclave/archive-root"
TAG_ARCHIVE_CARD_ID = "anagram/v1/enclave/archive-card-id"

ARCHIVE_CARD_ID = re.compile(r"^a[0-9a-f]{16}$")
ARCHIVE_CARD_KINDS = (
    "dataset",
    "instrument",
    "negative_result",
    "resource",
    "solved_problem",
    "tacit_skill",
)
ARCHIVE_CARD_FIELDS = {"class", "concepts", "id", "kind", "scope", "text", "types", "year"}
ARCHIVE_DELTA_FIELDS = {"archive_root", "base_seq", "deletes", "seq", "upserts"}
ARCHIVE_MAX_CARDS: dict[str, int] = {"person": 2_000, "group": 5_000}
ARCHIVE_YEAR_MIN = 1900
ARCHIVE_YEAR_MAX = 2100
ARCHIVE_CARD_TEXT_MAX = 160
ARCHIVE_CARD_CONCEPTS_MAX = 4

FIELDS_V2 = packs.FIELDS | {"archive_delta"}


def make_card_id(seed: str | bytes) -> str:
    """Deterministic `^a[0-9a-f]{16}$` archive card ID from a caller seed."""
    raw = seed.encode("utf-8") if isinstance(seed, str) else seed
    return "a" + tagged_hash(TAG_ARCHIVE_CARD_ID, raw).hex()[:16]


def compute_archive_root(cards: Mapping[str, JsonObject] | Sequence[JsonObject]) -> str:
    """Canonical archive root (spec/pack-v2.md section 3.4)."""
    if isinstance(cards, Mapping):
        ordered = [cards[k] for k in sorted(cards)]
    else:
        ordered = sorted(cards, key=lambda c: str(c["id"]))
    return tagged_hash(TAG_ARCHIVE_ROOT, canonical_json(ordered)).hex()


def check_archive_card(obj: Any) -> str:
    """Validate one `ArchiveCard` object and return its card ID."""
    card = exact(obj, ARCHIVE_CARD_FIELDS, "archive card")
    cid = hexval(card["id"], ARCHIVE_CARD_ID, "archive card id")
    enum(card["kind"], ARCHIVE_CARD_KINDS, "archive card kind")
    enum(card["class"], packs.CLASSES, "archive card class")
    concepts(card["concepts"], ARCHIVE_CARD_CONCEPTS_MAX, "archive card concepts")
    enum(card["scope"], packs.SCOPES, "archive card scope")
    text(card["text"], ARCHIVE_CARD_TEXT_MAX, "archive card text")
    types = sorted_unique(card["types"], len(packs.TYPES), "archive card types")
    need(len(types) >= 1, "bad_message", "archive card types")
    for t in types:
        enum(t, packs.TYPES, "archive card type")
    intval(card["year"], ARCHIVE_YEAR_MIN, ARCHIVE_YEAR_MAX, "archive card year")
    return cid


def check_archive_delta(delta: Any, kind: str) -> JsonObject | None:
    """Stateless validation of `archive_delta` (spec/pack-v2.md section 3.2)."""
    if delta is None:
        return None
    d = exact(delta, ARCHIVE_DELTA_FIELDS, "archive_delta")
    hexval(d["archive_root"], HEX32, "archive_delta archive_root")
    base_seq = intval(d["base_seq"], 0, MAX_SAFE, "archive_delta base_seq")
    seq = intval(d["seq"], 1, MAX_SAFE, "archive_delta seq")
    if base_seq > 0:
        need(seq == base_seq + 1, "bad_message", "archive_delta seq")
    max_cards = ARCHIVE_MAX_CARDS[kind]

    deletes = d["deletes"]
    need(isinstance(deletes, list), "bad_message", "archive_delta deletes")
    need(len(deletes) <= max_cards, "too_large", "archive_delta deletes")
    del_ids = [hexval(cid, ARCHIVE_CARD_ID, "archive_delta delete id") for cid in deletes]
    need(del_ids == sorted(set(del_ids)), "bad_message", "archive_delta deletes order")
    if base_seq == 0:
        need(len(del_ids) == 0, "bad_message", "archive_delta deletes must be empty on base_seq 0")

    upserts = d["upserts"]
    need(isinstance(upserts, list), "bad_message", "archive_delta upserts")
    need(len(upserts) <= max_cards, "too_large", "archive_delta upserts")
    upsert_ids = [check_archive_card(c) for c in upserts]
    need(upsert_ids == sorted(set(upsert_ids)), "bad_message", "archive_delta upserts order")
    need(not (set(del_ids) & set(upsert_ids)), "bad_message", "archive_delta overlap")

    if base_seq == 0:
        expected = compute_archive_root({c["id"]: c for c in upserts})
        need(d["archive_root"] == expected, "bad_message", "archive_root mismatch")
    return d


def apply_archive_delta(
    current_cards: Mapping[str, JsonObject],
    current_seq: int,
    delta: JsonObject,
    kind: str,
) -> tuple[dict[str, JsonObject], int, str]:
    """Apply a validated `archive_delta` to `(current_cards, current_seq)`.

    - `base_seq == 0`: idempotent full replace.
    - `base_seq > 0`: requires `base_seq == current_seq` (`old_version`) and
      `seq == base_seq + 1` (`bad_message`).
    - Card-cap overflow raises `Refused("too_large")`.
    - `archive_root` mismatch raises `Refused("bad_message")`.
    """
    base_seq: int = delta["base_seq"]
    seq: int = delta["seq"]
    if base_seq == 0:
        next_cards: dict[str, JsonObject] = {}
    else:
        need(base_seq == current_seq, "old_version", "stale archive base_seq")
        need(seq == base_seq + 1, "bad_message", "archive_delta seq")
        next_cards = dict(current_cards)
    for cid in delta["deletes"]:
        next_cards.pop(cid, None)
    for card in delta["upserts"]:
        next_cards[card["id"]] = card
    max_cards = ARCHIVE_MAX_CARDS[kind]
    need(len(next_cards) <= max_cards, "too_large", "archive card cap exceeded")
    root = compute_archive_root(next_cards)
    need(root == delta["archive_root"], "bad_message", "archive_root mismatch")
    return next_cards, seq, root


def _line_v2(obj: Any, list_name: str) -> str:
    exact(obj, {"class", "concepts", "id", "scope", "text", "types"}, "line")
    enum(obj["class"], packs.CLASSES, "line class")
    concepts(obj["concepts"], 8, "line concepts")
    enum(obj["scope"], packs.SCOPES, "line scope")
    text(obj["text"], 140, "line text")
    types = sorted_unique(obj["types"], len(packs.TYPES), "line types")
    need(len(types) >= 1, "bad_message", "line types")
    for t in types:
        enum(t, packs.TYPES, "line type")
    return hexval(obj["id"], packs.LINE_ID[list_name], "line id")


def _lines_v2(doc: JsonObject, limits: packs.Limits) -> set[str]:
    lines = exact(doc["lines"], {"offers", "wants"}, "lines")
    ids: set[str] = set()
    for name in ("offers", "wants"):
        items = lines[name]
        need(isinstance(items, list) and len(items) <= limits.lines, "bad_message", name)
        got = [_line_v2(x, name) for x in items]
        need(got == sorted(set(got)), "bad_message", f"{name}: id order")
        ids |= set(got)
    need(len(ids) >= 1, "bad_message", "a pack has at least one line")
    return ids


def _charter_v2(doc: JsonObject) -> None:
    c = exact(doc["charter"], {"disclosure", "protocols", "rules", "weekly_cap"}, "charter")
    enum(c["disclosure"], ("d0",), "disclosure")
    protocols = sorted_unique(c["protocols"], len(packs.TYPES), "protocols")
    need(len(protocols) >= 1, "bad_message", "protocols")
    for p in protocols:
        enum(p, packs.TYPES, "protocol")
    rules = c["rules"]
    need(isinstance(rules, dict) and set(rules) == set(protocols), "bad_message", "rules")
    for r in rules.values():
        enum(r, packs.RULES, "rule")
    intval(c["weekly_cap"], 1, packs.WEEKLY_CAP_MAX, "weekly_cap")


def check_pack_v2(body: bytes, ctx: packs.Context) -> tuple[JsonObject, cred.MemberFacts]:
    """All stateless checks of spec/pack-v2.md section 4, in order."""
    need(len(body) <= PACK_MAX_V2, "too_large", "pack")
    try:
        doc = loads_canonical(body)
    except (CanonicalError, ValueError) as exc:
        raise Refused("bad_message", "not canonical JSON") from exc
    need(isinstance(doc, dict), "bad_message", "object")
    schema = doc.get("schema")
    need(schema == SCHEMA_V2 and schema in ctx.schemas, "unsupported_schema", str(schema))
    exact(doc, FIELDS_V2, "pack")
    packs.check_header(doc, ctx)
    limits = packs.LIMITS[doc["kind"]]
    line_ids = _lines_v2(doc, limits)
    packs.check_readings(doc, limits)
    packs.check_facts(doc)
    _charter_v2(doc)
    concepts(doc["topics"], 64, "topics")
    packs.check_deny(doc)
    packs.check_block(doc, line_ids)
    teasers = doc["teasers"]
    need(isinstance(teasers, list) and len(teasers) <= 3, "bad_message", "teasers")
    for t in teasers:
        text(t, 100, "teaser")
    need(ctx.teasers_allowed or not teasers, "bad_message", "teasers not allowed (E1 a)")
    check_archive_delta(doc["archive_delta"], doc["kind"])
    for name in limits.budgets:
        packs.check_budget(doc, name, limits)
    need(sig_ok(doc, packs.TAG_SIGN, doc["subject"]), "bad_signature", "pack")
    facts = packs.check_credential(doc, ctx)
    return doc, facts


def check_any_pack_bytes(body: bytes, ctx: packs.Context) -> tuple[JsonObject, cred.MemberFacts]:
    """Dispatch stateless pack validation for `anagram.pack.v1` and `anagram.pack.v2`."""
    need(len(body) <= PACK_MAX_V2, "too_large", "pack")
    try:
        doc = loads_canonical(body)
    except (CanonicalError, ValueError) as exc:
        raise Refused("bad_message", "not canonical JSON") from exc
    need(isinstance(doc, dict), "bad_message", "object")
    schema = doc.get("schema")
    if not isinstance(schema, str) or schema not in ctx.schemas:
        raise Refused("unsupported_schema", str(schema))
    if schema == packs.SCHEMA:
        return packs.check_pack_bytes(body, ctx)
    if schema == SCHEMA_V2:
        return check_pack_v2(body, ctx)
    raise Refused("unsupported_schema", schema)


def sign_pack_v2(doc: JsonObject, key: SigningKey) -> JsonObject:
    """Sign an `anagram.pack.v2` document with the subject key."""
    return sign(doc, packs.TAG_SIGN, key)
