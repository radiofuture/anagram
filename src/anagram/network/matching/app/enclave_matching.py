"""Matching through the network enclave, in the app (spec/pack.md 8,
spec/enclave-messages.md, spec/network.md 6.6).

`EnclaveMatching` is what the person does, on top of `EnclaveClient`:

1. **Draft.** The beacon draft of the `profile` lens (OFFERS and WANTS, own
   sentences) or lines that the person types or edits. Nothing leaves.
2. **Approve.** The person approves the lines and the consent statement of
   the release that the app checked. The approval time goes into the pack.
3. **Daily upload.** Each UTC day: a fresh member credential from the node
   (the request is signed by the person key; the proof comes from a
   cosigned checkpoint), then a new pack with matching on, or a cover with
   matching off (after the first upload), so the node sees the same
   traffic either way. Then the day's slot, the answers that are due, and
   the receipts.
4. **Cards.** A proposal shows its match type and the person's own lines
   that the decision used (card option (a)): no peer text, no score. A
   reveal shows the peer's card and the roster record of the peer's node.
5. **Answer.** Yes (with the person's reveal card), no, or not now. The
   person has 21 days (three times `answer_day`); the answer goes out at
   the next of three checkpoints, and a filler goes out at the others
   (enclave-messages.md 5.3).
6. **Weekly cap.** The person may ask for fewer proposals a week than the
   network allows (`weekly_cap_max`); the default is 3.
7. **Matching off.** A withdrawal; the enclave deletes the pack and keeps a
   tombstone. A new "on" needs a new approval.

State is in the vault key-value table (`enclave/...`, encrypted on disk):
settings, draft, approval, versions, open requests and their response
keys, items. The person key (`person-ed25519`) and the reply key are in the
keystore. The app reads the enclave log at the URL of the settings and
pins the keys of `pins.json`.
"""

from __future__ import annotations

import re
import secrets
import ssl
import unicodedata
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

import httpx

from anagram.core.canonical import JsonObject, canonical_json
from anagram.core.crypto import hpke
from anagram.core.crypto.hashing import tagged_hash
from anagram.core.crypto.signing import SigningKey
from anagram.core.errors import ClientError
from anagram.core.keyvalue import JsonKeys, KeyValue
from anagram.network.formats import enclave as m
from anagram.network.formats import pack as packs
from anagram.network.formats import pack_v2
from anagram.network.formats.roster import credential_request
from anagram.network.formats.strict import DAY, DOMAIN, MAX_U32, NODE_ID, ROR, Refused, fmt_time
from anagram.network.matching.app.archive_sync import (
    MAX_DELTA_BYTES,
    ArchiveSyncManager,
    ArchiveSyncState,
)
from anagram.network.matching.app.enclave_client import (
    RESEAL,
    EnclaveClient,
    Pending,
    pack_doc,
    pack_v2_doc,
    target_supports_pack_v2,
)
from anagram.network.matching.hosting.clients import (
    IDENTITY_HEADERS,
    HttpLog,
    read_bounded_response,
)
from anagram.network.matching.hosting.gce_config import parse_strict_json
from anagram.network.matching.trust import descriptor as dsc
from anagram.network.matching.trust.binding import descriptor_set_hash
from anagram.network.matching.trust.bundle import StaleView
from anagram.network.matching.trust.pins import Pins, is_loopback_host, validate_public_log_url

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    from anagram.identity.api import Device

PERSON_KEY = "person-ed25519"
REPLY_KEY = "enclave-reply-x25519"
JITTER_KEY = "enclave-jitter-secret"
LENS_TYPES = {  # lens match types -> pack match types (spec/pack.md 3.3)
    "T1": "research_fit",
    "T2": "method_help",
    "T3": "instrument_access",
    "T4": "data_material_share",
    "T5": "replication",
    "T6": "co_supervision",
}
MAX_LINES = 10  # spec/pack.md LIMITS["person"].lines: at most 10 offers and 10 wants
MAX_READINGS = packs.LIMITS["person"].readings  # 40
MAX_TOPICS = 64
MAX_FACTS = 150
READINGS_BUDGET = packs.LIMITS["person"].budgets["readings"]  # 11,264
TOPICS_BUDGET = packs.LIMITS["person"].budgets["topics"]  # 1,024
FACTS_BUDGET = packs.LIMITS["person"].budgets["facts"]  # 9,216
MAX_DENY = 32
MAX_BLOCK = 128
_PERSON_LINE_ID = re.compile(r"^[ow](0[1-9]|10)$")
_SCRUB_TOKEN = re.compile(r"[a-z0-9][a-z0-9-]*")
_SCRUB_STOP = frozenset(
    "the and for with from that this these those have has had been were will would could should"
    " into over under about more most less very much many some such only also just than then"
    " when where what which while still already using used need needs want wants offer offers"
    " share sharing help work working research study paper method protocol dataset analysis"
    " model system project approach experiment finding findings result results sample samples"
    " lab labs group team open active current".split()
)
CHOICES = ("yes", "no", "not_now")
DEFAULT_SCOPES = ("both", "inside")
TIMEOUT = 30.0
MAX_DISCOVER_BYTES = 64 * 1024
KEEP_DAYS = 30  # items and receipts on the screen (a proposal lives 22 days at most)
KNOWN_GAP = 6 * DAY  # spec/pack.md 9.3: at most one known upload per 6 days
KNOWN_MAX_TAGS = packs.KNOWN_MAX_ENTRIES  # 5,000
JITTER_MAX_MINUTES = 720  # 00:00..12:00 UTC daily offset (finishes well before 23:00 UTC cut)
TAG_DAILY_JITTER = "anagram/v1/enclave/daily-jitter"
_HEX32_RE = re.compile(r"^[0-9a-f]{64}$")
NOT_SET_UP = "Matching through the network enclave is not set up in this app."


def daily_jitter_minute(secret: bytes, day: int) -> int:
    """Deterministic per-device, per-UTC-day offset minute in `0..720`
    (spec/pack.md 8) keyed by a device-private 32-byte keystore secret so
    the untrusted relay node cannot predict scheduled upload times, while
    always finishing well before the 23:00 UTC cut."""
    digest = tagged_hash(TAG_DAILY_JITTER, secret + day.to_bytes(8, "big"))
    return int.from_bytes(digest[:4], "big") % (JITTER_MAX_MINUTES + 1)


class EnclaveNotSetUp(ClientError):
    def __init__(self) -> None:
        super().__init__(NOT_SET_UP)


def _clean_pack_text(raw: object, max_chars: int) -> str:
    if not isinstance(raw, str):
        return ""
    nfc = unicodedata.normalize("NFC", raw)
    cleaned = "".join(" " if unicodedata.category(ch) in ("Cc", "Cs") else ch for ch in nfc)
    joined = " ".join(cleaned.split())
    if not joined:
        return ""
    if len(joined) <= max_chars:
        return joined
    head = joined[: max_chars - 1].rsplit(" ", 1)[0].rstrip(",;:")
    return (head or joined[: max_chars - 1]) + "…"


def _valid_concepts(raw: object, limit: int) -> list[int]:
    if not isinstance(raw, list):
        return []
    out = sorted({v for v in raw if type(v) is int and 0 <= v <= MAX_U32})
    return out[:limit]


def normalize_pack_readings(raw: Iterable[object]) -> list[JsonObject]:
    """Validate and budget-bound `pack.v1` readings (<= 40, <= 11,264B)."""
    out: list[JsonObject] = []
    seen: set[tuple[str, str]] = set()
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        kind = entry.get("kind")
        conf = entry.get("confidence", "med")
        if kind not in packs.READING_KINDS or conf not in packs.CONFIDENCE:
            continue
        text = _clean_pack_text(entry.get("text"), 200)
        if not text:
            continue
        key = (str(kind), text)
        if key in seen:
            continue
        seen.add(key)
        item: JsonObject = {
            "concepts": _valid_concepts(entry.get("concepts"), 8),
            "confidence": str(conf),
            "kind": str(kind),
            "text": text,
        }
        candidate = [*out, item]
        if len(candidate) > MAX_READINGS or len(canonical_json(candidate)) > READINGS_BUDGET:
            continue
        out = candidate
    return out


def normalize_pack_topics(raw: Iterable[object]) -> list[int]:
    """Validate and budget-bound `pack.v1` topics (<= 64 sorted unique ints,
    <= 1,024B)."""
    # Preserve input preference order when trimming for count/budget, then sort ascending.
    ordered: list[int] = []
    seen: set[int] = set()
    for value in raw:
        if type(value) is int and 0 <= value <= MAX_U32 and value not in seen:
            seen.add(value)
            ordered.append(value)
            if len(ordered) >= MAX_TOPICS:
                break
    while ordered:
        candidate = sorted(ordered)
        if len(canonical_json(candidate)) <= TOPICS_BUDGET:
            return candidate
        ordered.pop()
    return []


def _fact_valid(entry: object) -> tuple[tuple[str, int, int, str], JsonObject] | None:
    if not isinstance(entry, dict):
        return None
    kind = entry.get("kind")
    if not isinstance(kind, str) or kind not in packs.FACTS:
        return None
    arg = entry.get("arg")
    val = entry.get("value")
    arg_type, val_type = packs.FACTS[kind]
    if arg_type == "concept":
        if type(arg) is not int or not 0 <= arg <= MAX_U32:
            return None
    elif arg_type is None:
        if arg is not None:
            return None
    elif not isinstance(arg, str) or arg not in arg_type:
        return None
    if isinstance(val_type, range):
        if type(val) is not int or val not in val_type:
            return None
    elif not isinstance(val, str) or val not in val_type:
        return None
    sort_key = (kind, -1 if arg is None else 0, arg if isinstance(arg, int) else 0, str(arg))
    return sort_key, {"arg": arg, "kind": kind, "value": val}


def normalize_pack_facts(raw: Iterable[object]) -> list[JsonObject]:
    """Validate, sort, and budget-bound `pack.v1` facts (<= 150, <= 9,216B)."""
    ordered: list[tuple[tuple[str, int, int, str], JsonObject]] = []
    seen: set[tuple[str, int, int, str]] = set()
    for entry in raw:
        checked = _fact_valid(entry)
        if checked is None:
            continue
        key, clean = checked
        if key in seen:
            continue
        seen.add(key)
        ordered.append((key, clean))
        if len(ordered) >= MAX_FACTS:
            break
    while ordered:
        candidate = [item for _, item in sorted(ordered, key=lambda pair: pair[0])]
        if len(canonical_json(candidate)) <= FACTS_BUDGET:
            return candidate
        ordered.pop()
    return []


def _scrub_tokens(text: str) -> list[str]:
    out: list[str] = []
    for raw in _SCRUB_TOKEN.findall(text.casefold()):
        tok = raw[:-1] if len(raw) > 4 and raw.endswith("s") else raw
        if len(tok) >= 4 and tok not in _SCRUB_STOP:
            out.append(tok)
    return out


def _scrub_bigrams(tokens: list[str]) -> set[str]:
    return {f"{tokens[i]} {tokens[i + 1]}" for i in range(len(tokens) - 1)}


def _norm_line(text: object) -> str:
    return " ".join(str(text).split())


def _matches_excluded(text: str, excluded_folds: Iterable[str]) -> bool:
    norm = _norm_line(text).casefold()
    if not norm:
        return False
    for target in excluded_folds:
        if not target:
            continue
        if (
            norm == target
            or (len(target) >= 12 and target in norm)
            or (len(norm) >= 12 and norm in target)
        ):
            return True
    return False


def _overlaps_restricted(reading_text: str, restricted_texts: list[str]) -> bool:
    r_norm = " ".join(reading_text.casefold().split())
    r_toks = _scrub_tokens(reading_text)
    r_set = set(r_toks)
    r_bigrams = _scrub_bigrams(r_toks)
    for target in restricted_texts:
        t_norm = " ".join(target.casefold().split())
        if not t_norm:
            continue
        if r_norm == t_norm or (len(t_norm) >= 12 and (t_norm in r_norm or r_norm in t_norm)):
            return True
        t_toks = _scrub_tokens(target)
        t_set = set(t_toks)
        if r_bigrams & _scrub_bigrams(t_toks):
            return True
        shared = r_set & t_set
        if len(shared) >= 2 or any(len(w) >= 6 for w in shared):
            return True
    return False


def scrub_pack_readings(
    readings: Iterable[JsonObject],
    lines: dict[str, list[JsonObject]],
    pack_charter: JsonObject,
    block: JsonObject,
    *,
    excluded_lines: Iterable[str] = (),
    line_basis: dict[str, list[str]] | None = None,
    reading_basis: dict[str, list[str]] | None = None,
    private_items: set[str] | None = None,
) -> list[JsonObject]:
    """App-side scope/hide/exclusion scrubbing for `pack.v1` readings.

    Because `pack.v1` readings carry no per-reading scope or hide rules:
    - If every approved line is `inside`-only while outside matching is allowed,
      emit no readings (`[]`).
    - Drop any reading whose basis overlaps `private_items` or any restricted
      line (`inside`-only when outside allowed, `outside`-only when inside
      allowed, any `block.hide`-targeted line, or any `excluded_lines` entry).
    - Drop any reading whose text shares rare content terms or bigrams with
      any restricted or excluded line.
    """
    clean = normalize_pack_readings(readings)
    if not clean:
        return []
    all_lines = [ln for side in ("offers", "wants") for ln in lines.get(side, ())]
    raw_rules = pack_charter.get("rules")
    rule_vals = set(raw_rules.values()) if isinstance(raw_rules, dict) else set()
    outside_allowed = bool(rule_vals & {"any", "outside"})
    inside_allowed = bool(rule_vals & {"any", "inside"})
    if all_lines and outside_allowed and all(ln.get("scope") == "inside" for ln in all_lines):
        return []
    hidden_ids = {
        str(h["line"])
        for h in (block.get("hide") or ())
        if isinstance(h, dict) and isinstance(h.get("line"), str)
    }
    restricted_texts: list[str] = [str(t) for t in excluded_lines if str(t).strip()]
    for ln in all_lines:
        scope = ln.get("scope")
        is_hidden = str(ln.get("id", "")) in hidden_ids
        if (
            is_hidden
            or (outside_allowed and scope == "inside")
            or (inside_allowed and scope == "outside")
        ):
            restricted_texts.append(str(ln.get("text", "")))
    restricted_items: set[str] = set(private_items or ())
    if line_basis:
        for txt in restricted_texts:
            key = " ".join(txt.split())
            restricted_items.update(line_basis.get(key, ()))
        if private_items:
            for ln in all_lines:
                ltxt = str(ln.get("text", ""))
                lkey = " ".join(ltxt.split())
                if set(line_basis.get(lkey, ())) & private_items:
                    restricted_texts.append(ltxt)
    kept: list[JsonObject] = []
    for r in clean:
        r_key = f"{r['kind']}\x1f{r['text']}"
        r_items = set((reading_basis or {}).get(r_key, ()))
        if r_items & restricted_items:
            continue
        if restricted_texts and _overlaps_restricted(str(r["text"]), restricted_texts):
            continue
        kept.append(r)
    return kept


def materialize_archive_cards(
    candidates: Iterable[Mapping[str, object]],
    *,
    excluded_lines: Iterable[str] = (),
    max_cards: int = pack_v2.ARCHIVE_MAX_CARDS["person"],
) -> tuple[list[JsonObject], dict[str, list[str]]]:
    """Materialize schema-agnostic L2 archive candidates into validated
    `anagram.pack.v2` `ArchiveCard`s and a local `card_id -> basis_ids` map.

    Maps `LENS_TYPES` (`T1..T6`) to wire `pack.v2` types, computes deterministic
    card IDs via `pack_v2.make_card_id()`, filters `excluded_lines`, validates
    every card with `pack_v2.check_archive_card()`, and caps at `max_cards`.
    """
    excluded_folds = [_norm_line(t).casefold() for t in excluded_lines if _norm_line(t)]
    cap = max(0, min(int(max_cards), pack_v2.ARCHIVE_MAX_CARDS["person"]))
    by_id: dict[str, JsonObject] = {}
    basis_by_id: dict[str, set[str]] = {}
    for cand in candidates:
        if not isinstance(cand, Mapping):
            continue
        kind = cand.get("kind")
        cls = cand.get("class")
        scope = cand.get("scope", "inside")
        year = cand.get("year")
        if (
            not isinstance(kind, str)
            or kind not in pack_v2.ARCHIVE_CARD_KINDS
            or not isinstance(cls, str)
            or cls not in packs.CLASSES
            or not isinstance(scope, str)
            or scope not in packs.SCOPES
            or isinstance(year, bool)
            or not isinstance(year, int)
            or not pack_v2.ARCHIVE_YEAR_MIN <= year <= pack_v2.ARCHIVE_YEAR_MAX
        ):
            continue
        text = _clean_pack_text(cand.get("text"), pack_v2.ARCHIVE_CARD_TEXT_MAX)
        if not text:
            continue
        if excluded_folds and _matches_excluded(text, excluded_folds):
            continue
        raw_types = cand.get("match_types") or cand.get("types") or ["T1"]
        mapped_types: set[str] = set()
        if isinstance(raw_types, Iterable) and not isinstance(raw_types, str | bytes):
            for mt in raw_types:
                if isinstance(mt, str):
                    if mt in LENS_TYPES:
                        mapped_types.add(LENS_TYPES[mt])
                    elif mt in packs.TYPES:
                        mapped_types.add(mt)
        types = sorted(mapped_types) or ["research_fit"]
        concepts = _valid_concepts(cand.get("concepts"), pack_v2.ARCHIVE_CARD_CONCEPTS_MAX)
        cid = pack_v2.make_card_id(f"{kind}\x1f{cls}\x1f{text.casefold()}")
        card: JsonObject = {
            "class": cls,
            "concepts": concepts,
            "id": cid,
            "kind": kind,
            "scope": scope,
            "text": text,
            "types": types,
            "year": year,
        }
        try:
            pack_v2.check_archive_card(card)
        except Refused:
            continue
        raw_basis = cand.get("basis_ids")
        basis_items = (
            {str(b) for b in raw_basis if isinstance(b, str) and b}
            if isinstance(raw_basis, Iterable) and not isinstance(raw_basis, str | bytes)
            else set()
        )
        if cid in by_id:
            basis_by_id[cid].update(basis_items)
            continue
        if len(by_id) >= cap:
            break
        by_id[cid] = card
        basis_by_id[cid] = basis_items
    ordered_ids = sorted(by_id)
    return (
        [by_id[cid] for cid in ordered_ids],
        {cid: sorted(basis_by_id[cid]) for cid in ordered_ids},
    )


def pack_lines(draft: JsonObject) -> dict[str, list[JsonObject]]:
    """The approved beacon lines as pack lines (pack.md 3.4): IDs o01.. and
    w01.., the lens match types as pack match types, no concepts."""
    out: dict[str, list[JsonObject]] = {"offers": [], "wants": []}
    for side, prefix in (("offers", "o"), ("wants", "w")):
        lines = draft.get(side) or []
        if not isinstance(lines, list) or len(lines) > MAX_LINES:
            raise ClientError(f"Keep at most {MAX_LINES} lines in {side}.")
        for n, line in enumerate(lines, start=1):
            text = " ".join(str(line.get("text", "")).split())
            types = sorted(
                {LENS_TYPES[t] for t in line.get("match_types") or ["T1"] if t in LENS_TYPES}
            )
            item = {
                "class": line.get("class", "method"),
                "concepts": [],
                "id": f"{prefix}{n:02d}",
                "scope": line.get("scope", "both"),
                "text": text,
                "types": types or ["research_fit"],
            }
            if item["class"] not in packs.CLASSES or item["scope"] not in packs.SCOPES:
                raise ClientError(f"Line {n} in {side} has an unknown class or scope.")
            if not 1 <= len(text) <= 140:
                raise ClientError(f"Line {n} in {side} must be 1 to 140 characters.")
            out[side].append(item)
    if not out["offers"] and not out["wants"]:
        raise ClientError("Approve at least one line before turning matching on.")
    return out


def typed_draft(offers: list[str], wants: list[str], *, default_scope: str = "both") -> JsonObject:
    """A beacon draft from typed texts (for example the lines that an
    assistant proposes): the default class, scope and match type of each
    line, with the checks of an approval."""
    if default_scope not in DEFAULT_SCOPES:
        raise ClientError("matching reach must be 'both' or 'inside'")
    draft: JsonObject = {
        "offers": [{"class": "method", "scope": default_scope, "text": t} for t in offers],
        "wants": [{"class": "skill", "scope": default_scope, "text": t} for t in wants],
    }
    pack_lines(draft)
    return draft


def charter(
    lines: dict[str, list[JsonObject]],
    weekly_cap: int,
    rules: dict[str, str] | None = None,
) -> JsonObject:
    """Every match type of the lines, with per-type inside/outside rules
    (defaulting to `any`), and the person's weekly cap (pack.md 3.3)."""
    types = sorted({t for side in lines.values() for line in side for t in line["types"]})
    rule_map: dict[str, str] = {}
    for t in types:
        rule = (rules or {}).get(t, "any")
        if rule not in packs.RULES:
            raise ClientError(f"charter rule for {t}: must be one of {packs.RULES}")
        rule_map[t] = rule
    return {
        "disclosure": "d0",
        "protocols": types,
        "rules": rule_map,
        "weekly_cap": weekly_cap,
    }


def _check_list(values: Iterable[str], pattern: re.Pattern[str], what: str) -> list[str]:
    clean: list[str] = []
    for raw in values:
        if not isinstance(raw, str) or not pattern.match(raw):
            raise ClientError(f"{what}: invalid entry {raw!r}")
        clean.append(raw)
    return sorted(set(clean))


def normalize_deny(
    domains: Iterable[str] = (),
    nodes: Iterable[str] = (),
    rors: Iterable[str] = (),
) -> JsonObject:
    """Validate and sort a `pack.v1` `deny` object (spec/pack.md 3.7)."""
    out: JsonObject = {
        "domains": _check_list(domains, DOMAIN, "deny domains"),
        "nodes": _check_list(nodes, NODE_ID, "deny nodes"),
        "rors": _check_list(rors, ROR, "deny rors"),
    }
    total = len(out["domains"]) + len(out["nodes"]) + len(out["rors"])
    if total > MAX_DENY:
        raise ClientError(f"deny: at most {MAX_DENY} entries")
    return out


def normalize_block(
    people: Iterable[str] = (),
    hide: Iterable[JsonObject] = (),
    *,
    line_ids: set[str] | None = None,
) -> JsonObject:
    """Validate and sort a `pack.v1` `block` object (spec/pack.md 3.8)."""
    clean_people = _check_list(people, packs.SUBJECT_REF, "block people")
    seen_hide: set[tuple[str, str]] = set()
    clean_hide: list[JsonObject] = []
    for entry in hide:
        if not isinstance(entry, dict):
            raise ClientError("block hide: expected an object")
        who = entry.get("from")
        lid = entry.get("line")
        if not isinstance(who, str) or not packs.SUBJECT_REF.match(who):
            raise ClientError(f"block hide: invalid subject ref {who!r}")
        if not isinstance(lid, str) or not _PERSON_LINE_ID.match(lid):
            raise ClientError(f"block hide: invalid line id {lid!r}")
        if line_ids is not None and lid not in line_ids:
            continue
        pair = (who, lid)
        if pair not in seen_hide:
            seen_hide.add(pair)
            clean_hide.append({"from": who, "line": lid})
    clean_hide.sort(key=lambda h: (str(h["from"]), str(h["line"])))
    if len(clean_people) + len(clean_hide) > MAX_BLOCK:
        raise ClientError(f"block: at most {MAX_BLOCK} entries")
    return {"hide": clean_hide, "people": clean_people}


def trust_policy_controls(deny_subjects: JsonObject) -> tuple[JsonObject, JsonObject]:
    """Map `TrustPolicy.subjects('deny')` to `pack.v1` `(deny, block)` entries."""
    domains: list[str] = []
    rors: list[str] = []
    people: list[str] = []
    for org in deny_subjects.get("orgs") or ():
        if isinstance(org, str) and org.startswith("domain:"):
            dom = org[len("domain:") :]
            if DOMAIN.match(dom):
                domains.append(dom)
        elif isinstance(org, str) and org.startswith("ror:"):
            ror = org[len("ror:") :]
            if ROR.match(ror):
                rors.append(ror)
    for person in deny_subjects.get("people") or ():
        if isinstance(person, str) and packs.SUBJECT_REF.match(person):
            people.append(person)
    deny: JsonObject = {
        "domains": sorted(set(domains)),
        "nodes": [],
        "rors": sorted(set(rors)),
    }
    block: JsonObject = {"hide": [], "people": sorted(set(people))}
    return deny, block


def _merge_deny(base: JsonObject, extra: JsonObject) -> JsonObject:
    domains = sorted(set(base.get("domains") or ()) | set(extra.get("domains") or ()))
    nodes = sorted(set(base.get("nodes") or ()) | set(extra.get("nodes") or ()))
    rors = sorted(set(base.get("rors") or ()) | set(extra.get("rors") or ()))
    total = len(domains) + len(nodes) + len(rors)
    if total > MAX_DENY:
        raise ClientError(
            f"Combined deny list has {total} entries, exceeding the network limit of {MAX_DENY}. "
            "Reduce deny entries before matching can upload."
        )
    return {"domains": domains, "nodes": nodes, "rors": rors}


def _merge_block(
    base: JsonObject, extra: JsonObject, line_ids: set[str] | None = None
) -> JsonObject:
    people = sorted(set(base.get("people") or ()) | set(extra.get("people") or ()))
    hide_raw = [*(base.get("hide") or ()), *(extra.get("hide") or ())]
    valid_hide = [
        {"from": str(h["from"]), "line": str(h["line"])}
        for h in hide_raw
        if isinstance(h, dict)
        and isinstance(h.get("from"), str)
        and isinstance(h.get("line"), str)
        and packs.SUBJECT_REF.match(h["from"])
        and (line_ids is None or h["line"] in line_ids)
    ]
    dedup_hide = list({(h["from"], h["line"]): h for h in valid_hide}.values())
    dedup_hide.sort(key=lambda h: (h["from"], h["line"]))
    total = len(people) + len(dedup_hide)
    if total > MAX_BLOCK:
        raise ClientError(
            f"Combined block list has {total} entries, exceeding the network limit of {MAX_BLOCK}. "
            "Reduce block entries before matching can upload."
        )
    return {"hide": dedup_hide, "people": people}


def _prune(st: JsonObject, today: int) -> None:
    """Keep `KEEP_DAYS` of items, receipts and packs (the lines of a card).
    A pack version is a time in milliseconds (pack.md 8).
    Evergreen `archive_cards` and `archive_sync` are intentionally NOT pruned."""
    since = today - KEEP_DAYS
    st["items"] = [i for i in st["items"] if i["day"] > since]
    live_reveals = {
        str(i["item"].get("proposal"))
        for i in st["items"]
        if isinstance(i.get("item"), dict)
        and i["item"].get("kind") == "reveal"
        and i["item"].get("proposal")
    }
    st["seen_reveals"] = sorted(
        pid
        for pid in (st.get("seen_reveals") or ())
        if isinstance(pid, str) and pid in live_reveals
    )
    st["receipts"] = {d: r for d, r in st["receipts"].items() if r["day"] > since}
    st["packs"] = {v: ln for v, ln in st["packs"].items() if int(v) // 1000 // DAY > since}
    st["pack_basis"] = {
        v: b for v, b in (st.get("pack_basis") or {}).items() if int(v) // 1000 // DAY > since
    }


def _sync_manager(st: JsonObject) -> ArchiveSyncManager:
    return ArchiveSyncManager(ArchiveSyncState.from_json(st.get("archive_sync")))


def _save_sync(st: JsonObject, mgr: ArchiveSyncManager) -> None:
    st["archive_sync"] = mgr.state.to_json()


def _filter_staged_archive(
    raw_staged: object,
    *,
    excluded_lines: Iterable[str],
    approved_scope: str,
) -> dict[str, JsonObject]:
    """Filter staged `draft_archive_cards` against `excluded_lines` and clamp
    scope to `'inside'` when the user approved institution-only matching."""
    if not isinstance(raw_staged, dict):
        return {}
    excluded_folds = [_norm_line(t).casefold() for t in excluded_lines if _norm_line(t)]
    promoted: dict[str, JsonObject] = {}
    for cid in sorted(raw_staged):
        entry = raw_staged[cid]
        if not isinstance(cid, str) or not isinstance(entry, dict):
            continue
        inner = entry.get("card")
        card_obj = inner if isinstance(inner, dict) else entry
        card_text = card_obj.get("text")
        if (
            excluded_folds
            and isinstance(card_text, str)
            and _matches_excluded(card_text, excluded_folds)
        ):
            continue
        final_card = (
            {**card_obj, "scope": "inside"} if approved_scope == "inside" else dict(card_obj)
        )
        try:
            pack_v2.check_archive_card(final_card)
        except Refused:
            continue
        raw_basis = entry.get("basis_ids")
        basis_ids = (
            sorted({str(b) for b in raw_basis if isinstance(b, str)})
            if isinstance(raw_basis, list)
            else []
        )
        promoted[cid] = {"basis_ids": basis_ids, "card": final_card}
    return promoted


def _validate_archive_cards(
    cards: Iterable[JsonObject],
    *,
    excluded_lines: Iterable[str],
    card_basis: Mapping[str, Iterable[str]] | None,
) -> tuple[dict[str, JsonObject], dict[str, JsonObject]]:
    clean: dict[str, JsonObject] = {}
    for card in cards:
        try:
            cid = pack_v2.check_archive_card(card)
        except Refused as exc:
            raise ClientError(f"invalid archive card: {exc.detail}") from exc
        clean[cid] = card
    cap = pack_v2.ARCHIVE_MAX_CARDS["person"]
    if len(clean) > cap:
        raise ClientError(f"archive has {len(clean)} cards, exceeding limit of {cap}")
    excluded_folds = [_norm_line(t).casefold() for t in excluded_lines if _norm_line(t)]
    if excluded_folds:
        clean = {
            cid: card
            for cid, card in clean.items()
            if not (
                isinstance(card.get("text"), str)
                and _matches_excluded(card["text"], excluded_folds)
            )
        }
    stored: dict[str, JsonObject] = {}
    for cid in sorted(clean):
        raw_b = (card_basis or {}).get(cid, ())
        stored[cid] = {
            "basis_ids": sorted({str(b) for b in raw_b}),
            "card": clean[cid],
        }
    return clean, stored


def _local_archive_map(st: JsonObject) -> dict[str, JsonObject]:
    raw = st.get("archive_cards")
    if not isinstance(raw, dict):
        return {}
    out: dict[str, JsonObject] = {}
    for cid, entry in raw.items():
        if not isinstance(cid, str) or not isinstance(entry, dict):
            continue
        inner = entry.get("card")
        out[cid] = inner if isinstance(inner, dict) else entry
    return out


def _archive_lookups(st: JsonObject) -> tuple[dict[str, str], dict[str, list[str]]]:
    raw = st.get("archive_cards")
    if not isinstance(raw, dict):
        return {}, {}
    texts: dict[str, str] = {}
    basis: dict[str, list[str]] = {}
    for cid, entry in raw.items():
        if not isinstance(cid, str) or not isinstance(entry, dict):
            continue
        inner = entry.get("card")
        card_obj: JsonObject = inner if isinstance(inner, dict) else entry
        card_text = card_obj.get("text")
        if isinstance(card_text, str):
            texts[cid] = card_text
        raw_basis = entry.get("basis_ids")
        if isinstance(raw_basis, list):
            basis[cid] = [str(b) for b in raw_basis]
    return texts, basis


def _parse_discovered_network(raw: bytes, node_base_url: str) -> JsonObject | None:
    try:
        doc = parse_strict_json(raw, "network discovery")
    except ValueError:
        return None
    if not isinstance(doc, dict) or set(doc) != {"log_url", "pins"}:
        return None
    raw_log_url = doc["log_url"]
    raw_pins = doc["pins"]
    if not isinstance(raw_log_url, str) or not isinstance(raw_pins, dict):
        return None
    try:
        pins = Pins.from_json(raw_pins)
        log_url = validate_public_log_url(
            raw_log_url,
            profile=pins.profile,
            origin=pins.origin,
        )
    except (KeyError, TypeError, ValueError):
        return None
    if pins.profile == "simulated" and not is_loopback_host(urlsplit(node_base_url).hostname):
        return None
    return {
        "fingerprint": pins.short_fingerprint(),
        "fingerprint_full": pins.fingerprint(),
        "independent_witnesses": sum(1 for w in pins.witnesses if w.independent),
        "log_url": log_url,
        "network": pins.network,
        "pins": pins.to_json(),
        "profile": pins.profile,
        "simulated": pins.profile == "simulated",
        "witness_count": len(pins.witnesses),
    }


def default_connect(base_url: str, token: str | None) -> httpx.Client:
    """An HTTP client of the node with the member session. The system trust
    store (and SSL_CERT_FILE) checks the node's certificate. Redirects are
    disabled so responses cannot steer authenticated or trust-sensitive fetches."""
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return httpx.Client(
        base_url=base_url,
        headers=headers,
        timeout=TIMEOUT,
        verify=ssl.create_default_context(),
        follow_redirects=False,
    )


STALE_VIEW_TEXT = (
    "Anagram sends nothing now: its view of the enclave log is more than an hour "
    "old, so it could miss a revoked release. It tries again soon."
)


def remote_fault(exc: Exception) -> ClientError:
    """What the person sees when the work with the node or the log stops."""
    if isinstance(exc, StaleView):
        return ClientError(STALE_VIEW_TEXT)
    return ClientError(
        "The matching enclave cannot be reached or verified right now. Try again shortly."
    )


@dataclass
class EnclaveMatching:
    device: Device  # keystore, http (node URL and session)
    kv: KeyValue
    clock: Callable[[], float]
    connect: Callable[[str, str | None], httpx.Client] = default_connect
    # The development clock (`ANAGRAM_DEV_CLOCK_FILE`): used only while the
    # settings pin a development network (a `dev_root`); see `now`.
    dev_clock: Callable[[], float] | None = None
    # Optional callback returning `TrustPolicy.subjects("deny")` to merge into uploads.
    trust_deny: Callable[[], JsonObject] | None = None
    # One HTTP client for each (URL, session) for the life of this object.
    _clients: dict[tuple[str, str | None], httpx.Client] = field(
        default_factory=dict, init=False, repr=False
    )

    @property
    def _keys(self) -> JsonKeys:
        return JsonKeys(self.kv, "enclave/", sort_keys=True)

    def _load(self) -> JsonObject:
        st = self._keys.load("state") or {}
        st.setdefault("on", False)
        st.setdefault("enrolled", False)
        for name in (
            "responses",
            "unconfirmed",
            "pending",
            "receipts",
            "packs",
            "pack_basis",
            "sent",
            "bodies",
        ):
            st.setdefault(name, {})
        st.setdefault("items", [])
        st.setdefault("version", 0)
        st.setdefault("weekly_cap", packs.WEEKLY_CAP_DEFAULT)
        st.setdefault("deny", {"domains": [], "nodes": [], "rors": []})
        st.setdefault("block", {"hide": [], "people": []})
        st.setdefault("rules", {})
        st.setdefault("default_scope", "both")
        st.setdefault("mode", "manual")
        st.setdefault("excluded_lines", [])
        st.setdefault("draft_readings", [])
        st.setdefault("draft_topics", [])
        st.setdefault("draft_facts", [])
        st.setdefault("draft_line_basis", {})
        st.setdefault("draft_reading_basis", {})
        st.setdefault("archive_cards", {})
        st.setdefault("draft_archive_cards", {})
        st.setdefault("draft_archive_staged", False)
        st.setdefault("archive_sync", {})
        st.setdefault("reapproval_needed", False)
        st.setdefault("known_tags", [])
        st.setdefault("known_version", 0)
        st.setdefault("last_known_at", 0)
        st.setdefault("last_known_day", None)
        st.setdefault("revealed_peers", [])
        st.setdefault("seen_reveals", [])
        return st

    def _save(self, st: JsonObject) -> None:
        self._keys.dump("state", st)

    def now(self) -> int:
        if self.dev_clock is not None and self._development_network():
            return int(self.dev_clock())
        return int(self.clock())

    def _development_network(self) -> bool:
        s = self.settings()
        pins = s.get("pins") if s else None
        return isinstance(pins, dict) and bool(pins.get("dev_root"))

    def _connect(self, url: str, token: str | None) -> httpx.Client:
        key = (url, token)
        if key not in self._clients:
            self._clients[key] = self.connect(url, token)
        return self._clients[key]

    def close(self) -> None:
        """Close the HTTP clients of the node and the log."""
        for client in self._clients.values():
            client.close()
        self._clients.clear()

    # ---- settings -------------------------------------------------------------

    def settings(self) -> JsonObject | None:
        doc: JsonObject | None = self._keys.load("settings")  # written by `set_settings`
        return doc

    def set_settings(
        self,
        log_url: str,
        pins: JsonObject,
        *,
        allow_remote_simulated: bool = True,
    ) -> JsonObject:
        """The enclave log URL and the pins of the network (`pins.json`)."""
        existing = self.settings()
        st = self._load() if existing is not None else None
        if st is not None and (st.get("enrolled") or st.get("on")):
            raise ClientError(
                "Matching network settings cannot be changed while enrolled or active."
            )
        try:
            parsed_pins = Pins.from_json(pins)
        except (KeyError, TypeError, ValueError) as exc:
            raise ClientError("These are not valid network pins.") from exc
        if (
            parsed_pins.profile == "simulated"
            and not allow_remote_simulated
            and not is_loopback_host(urlsplit(self.device.http.base_url).hostname)
        ):
            raise ClientError(
                "Simulated test networks are only allowed with a local community server."
            )
        try:
            clean_url = validate_public_log_url(
                str(log_url),
                profile=parsed_pins.profile,
                origin=parsed_pins.origin,
            )
        except ValueError as exc:
            raise ClientError(f"Invalid enclave log URL: {exc}") from exc
        doc = {"log_url": clean_url, "pins": parsed_pins.to_json()}
        if st is not None and existing != doc:
            st["approved"] = None
            st["mode"] = "manual"
            st["last_ambient_fp"] = None
            self._save(st)
        self._keys.dump("settings", doc)
        self.close()
        return doc

    def discover_network(self) -> JsonObject | None:
        """Fetch and validate network pins advertised by the community node at
        `GET /enclave/network`. Never auto-saves; returns None when already
        configured, unavailable, or invalid."""
        if self.settings() is not None:
            return None
        try:
            with self._node().stream("GET", "/enclave/network", headers=IDENTITY_HEADERS) as r:
                if r.status_code != 200:
                    return None
                raw = read_bounded_response(
                    r, max_bytes=MAX_DISCOVER_BYTES, label="network discovery"
                )
        except (httpx.HTTPError, ValueError):
            return None
        return _parse_discovered_network(raw, self.device.http.base_url)

    def _pins(self) -> tuple[Pins, str]:
        s = self.settings()
        if not s:
            raise EnclaveNotSetUp
        return Pins.from_json(s["pins"]), s["log_url"]

    # ---- keys and the client ---------------------------------------------------

    def person_key(self) -> SigningKey:
        """The person key (network.md 4), made at the first use."""
        ks = self.device.keystore
        return SigningKey.from_seed(ks.get_or_create(PERSON_KEY, lambda: secrets.token_bytes(32)))

    def _reply(self) -> X25519PrivateKey:
        ks = self.device.keystore
        raw = ks.get_or_create(REPLY_KEY, lambda: hpke.private_bytes(hpke.generate()))
        return hpke.private_from_bytes(raw)

    def _jitter_secret(self) -> bytes:
        """Device-private 32-byte secret for daily traffic jitter (never leaves keystore)."""
        ks = self.device.keystore
        return ks.get_or_create(JITTER_KEY, lambda: secrets.token_bytes(32))

    def _node(self) -> httpx.Client:
        http = self.device.http
        return self._connect(http.base_url, http.token)

    def _client(self, st: JsonObject) -> EnclaveClient:
        pins, log_url = self._pins()
        log = HttpLog(pins.origin, pins.roots, self._connect(log_url, None))
        return EnclaveClient(
            subject=self.person_key(),
            reply=self._reply(),
            node=self._node(),
            roots=pins.roots,
            log=log,
            clock=self.now,
            responses={
                d: hpke.private_from_bytes(bytes.fromhex(k)) for d, k in st["responses"].items()
            },
            pending={p: Pending(**v) for p, v in st["pending"].items()},
            unconfirmed={d: (r, bytes.fromhex(raw)) for d, (r, raw) in st["unconfirmed"].items()},
            bodies={d: (r, cls, bytes.fromhex(b)) for d, (r, cls, b) in st["bodies"].items()},
        )

    def _keep(self, st: JsonObject, c: EnclaveClient) -> None:
        st["unconfirmed"] = {d: [r, raw.hex()] for d, (r, raw) in c.unconfirmed.items()}
        st["responses"] = {
            d: hpke.private_bytes(k).hex() for d, k in c.responses.items() if d in c.unconfirmed
        }
        st["pending"] = {p: asdict(v) for p, v in c.pending.items()}
        st["bodies"] = {d: [r, cls, b.hex()] for d, (r, cls, b) in c.bodies.items()}
        today = self.now() // DAY
        st["sent"] = {d: st["sent"].get(d, today) for d in c.unconfirmed}

    # ---- draft and approval --------------------------------------------------

    def set_draft(
        self,
        draft: JsonObject,
        *,
        line_basis: dict[str, list[str]] | None = None,
        reading_basis: dict[str, list[str]] | None = None,
    ) -> JsonObject:
        """Keep the beacon draft (lens lines, edited or typed) and optional
        pack context (`readings`, `topics`, `facts`). Not sent.

        When `readings`, `topics`, `facts`, `line_basis`, or `reading_basis`
        are omitted (such as an inline `{offers, wants}` edit from the UI),
        existing inferred context and provenance for surviving lines are
        preserved rather than wiped."""
        pack_lines(draft)  # the same checks as at approval
        st = self._load()
        kept: JsonObject = {"offers": draft.get("offers") or [], "wants": draft.get("wants") or []}
        typed = {
            " ".join(str(ln.get("text", "")).split())
            for side in ("offers", "wants")
            for ln in kept[side]
        }
        typed_fold = {t.casefold() for t in typed}
        st["excluded_lines"] = sorted(
            t
            for t in (st.get("excluded_lines") or ())
            if _norm_line(t).casefold() not in typed_fold
        )
        st["draft"] = kept
        if "readings" in draft:
            st["draft_readings"] = normalize_pack_readings(draft.get("readings") or ())
        if "topics" in draft:
            st["draft_topics"] = normalize_pack_topics(draft.get("topics") or ())
        if "facts" in draft:
            st["draft_facts"] = normalize_pack_facts(draft.get("facts") or ())
        if line_basis is not None:
            st["draft_line_basis"] = dict(line_basis)
        else:
            existing_lb = st.get("draft_line_basis")
            if isinstance(existing_lb, dict):
                st["draft_line_basis"] = {
                    " ".join(str(k).split()): [str(b) for b in v if isinstance(b, str)]
                    for k, v in existing_lb.items()
                    if " ".join(str(k).split()) in typed and isinstance(v, list)
                }
            else:
                st["draft_line_basis"] = {}
        if reading_basis is not None:
            st["draft_reading_basis"] = dict(reading_basis)
        elif "readings" in draft:
            existing_rb = st.get("draft_reading_basis")
            valid_rkeys = {f"{r['kind']}\x1f{r['text']}" for r in st["draft_readings"]}
            if isinstance(existing_rb, dict):
                st["draft_reading_basis"] = {
                    k: [str(b) for b in v if isinstance(b, str)]
                    for k, v in existing_rb.items()
                    if k in valid_rkeys and isinstance(v, list)
                }
            else:
                st["draft_reading_basis"] = {}
        self._save(st)
        return kept

    def ambient_active(self) -> bool:
        """True only after explicit ambient consent AND matching is currently on."""
        st = self._load()
        approved = st.get("approved")
        return bool(
            st["on"]
            and st.get("mode") == "ambient"
            and isinstance(approved, dict)
            and approved.get("ambient") is True
        )

    def ambient_fingerprint(self) -> str | None:
        """Return the last processed indexed-items fingerprint to skip redundant runs."""
        st = self._load()
        last = st.get("last_ambient_fp")
        return last if isinstance(last, str) else None

    def update_ambient_lines(
        self,
        draft: JsonObject,
        *,
        fingerprint: str | None = None,
        line_basis: dict[str, list[str]] | None = None,
        reading_basis: dict[str, list[str]] | None = None,
        archive_candidates: Iterable[Mapping[str, object]] | None = None,
    ) -> JsonObject | None:
        """Background ambient update: once the person has given ambient consent
        and matching is on, update the active matching lines, pack context, and
        evergreen Tier-2 archive cards directly while respecting
        `excluded_lines`, `approved_scope`, and `MAX_LINES` without requiring
        a new approval click per index change."""
        st = self._load()
        approved = st.get("approved")
        if not (
            st["on"]
            and st.get("mode") == "ambient"
            and isinstance(approved, dict)
            and approved.get("ambient") is True
        ):
            return None
        approved_scope = "inside" if approved.get("default_scope", "both") == "inside" else "both"
        cur_scope = "inside" if st.get("default_scope") == "inside" else "both"
        # Never silently auto-widen from institution-only (`inside`) to network-wide
        # (`both`) without explicit user re-approval.
        if approved_scope == "inside" and cur_scope == "both":
            return None
        excluded_list = list(st.get("excluded_lines") or ())
        excluded_fold = {_norm_line(t).casefold() for t in excluded_list if t}
        filtered: JsonObject = {
            side: [
                ln
                for ln in (draft.get(side) or [])
                if _norm_line(ln.get("text", "")).casefold() not in excluded_fold
            ][:MAX_LINES]
            for side in ("offers", "wants")
        }
        if approved_scope == "inside" and any(
            ln.get("scope") != "inside" for side in ("offers", "wants") for ln in filtered[side]
        ):
            return None
        if fingerprint is not None:
            st["last_ambient_fp"] = fingerprint
        if not filtered["offers"] and not filtered["wants"]:
            self._save(st)
            return None
        try:
            packed = pack_lines(filtered)
        except ClientError:
            self._save(st)
            return None
        new_readings = normalize_pack_readings(draft.get("readings") or ())
        new_topics = normalize_pack_topics(draft.get("topics") or ())
        new_facts = normalize_pack_facts(draft.get("facts") or ())

        archive_changed = False
        new_archive_cards: list[JsonObject] = []
        new_card_basis: dict[str, list[str]] = {}
        if archive_candidates is not None:
            scoped_candidates = (
                [{**cand, "scope": "inside"} for cand in archive_candidates]
                if approved_scope == "inside"
                else list(archive_candidates)
            )
            new_archive_cards, new_card_basis = materialize_archive_cards(
                scoped_candidates,
                excluded_lines=excluded_list,
            )
            existing_archive = _local_archive_map(st)
            _, existing_basis = _archive_lookups(st)
            next_archive_map = {str(c["id"]): c for c in new_archive_cards}
            archive_changed = (
                next_archive_map != existing_archive or new_card_basis != existing_basis
            )

        tier1_changed = not (
            packed == approved.get("lines")
            and st.get("draft") == filtered
            and new_readings == (approved.get("readings") or [])
            and new_topics == (approved.get("topics") or [])
            and new_facts == (approved.get("facts") or [])
        )
        if not tier1_changed and not archive_changed:
            self._save(st)
            return None
        if tier1_changed:
            st["draft"] = filtered
            st["draft_readings"] = new_readings
            st["draft_topics"] = new_topics
            st["draft_facts"] = new_facts
            st["draft_line_basis"] = dict(line_basis or {})
            st["draft_reading_basis"] = dict(reading_basis or {})
            approved["lines"] = packed
            approved["readings"] = new_readings
            approved["topics"] = new_topics
            approved["facts"] = new_facts
            approved["line_basis"] = dict(line_basis or {})
            approved["reading_basis"] = dict(reading_basis or {})
        self._save(st)
        if archive_changed:
            self.set_archive_cards(new_archive_cards, card_basis=new_card_basis)
        return filtered

    def switch_to_manual(self) -> JsonObject:
        """Stop automatic background updates and switch back to manual lines."""
        st = self._load()
        st["mode"] = "manual"
        approved = st.get("approved")
        if isinstance(approved, dict):
            approved["ambient"] = False
        self._save(st)
        return self.status()

    def remove_draft_line(self, text: str) -> JsonObject:
        """Remove a line matching `text`, scrub matching Tier-2 `archive_cards`,
        and record a normalized exclusion so ambient indexing never silently
        re-adds it. Does not contact the enclave."""
        target = _norm_line(text)
        if not target:
            raise ClientError("give the line text to remove")
        target_fold = target.casefold()
        st = self._load()
        existing_excluded = [
            _norm_line(t) for t in (st.get("excluded_lines") or ()) if _norm_line(t)
        ]
        by_fold: dict[str, str] = {}
        for item in existing_excluded:
            by_fold.setdefault(item.casefold(), item)
        by_fold[target_fold] = target
        st["excluded_lines"] = sorted(by_fold.values())
        for field_name in ("archive_cards", "draft_archive_cards"):
            raw_archive = st.get(field_name)
            if isinstance(raw_archive, dict) and raw_archive:
                kept_archive: dict[str, JsonObject] = {}
                for cid, entry in raw_archive.items():
                    if not isinstance(cid, str) or not isinstance(entry, dict):
                        continue
                    inner = entry.get("card")
                    card_obj = inner if isinstance(inner, dict) else entry
                    card_text = card_obj.get("text")
                    if isinstance(card_text, str) and _matches_excluded(card_text, (target_fold,)):
                        continue
                    kept_archive[cid] = entry
                st[field_name] = kept_archive
        draft = st.get("draft")
        if not isinstance(draft, dict):
            self._save(st)
            return self.status()
        offers = [
            ln
            for ln in (draft.get("offers") or [])
            if _norm_line(ln.get("text", "")).casefold() != target_fold
        ]
        wants = [
            ln
            for ln in (draft.get("wants") or [])
            if _norm_line(ln.get("text", "")).casefold() != target_fold
        ]
        st["draft"] = {"offers": offers, "wants": wants}
        approved = st.get("approved")
        if (
            st.get("mode") == "ambient"
            and isinstance(approved, dict)
            and approved.get("ambient") is True
        ):
            if offers or wants:
                approved["lines"] = pack_lines(st["draft"])
            else:
                st["approved"] = None
        self._save(st)
        return self.status()

    # ---- pack.v1 controls: deny, block, charter rules, reach -----------------

    def default_scope(self) -> str:
        """User's preferred matching reach: `'both'` (across network, default)
        or `'inside'` (my institution only)."""
        st = self._load()
        return "inside" if st.get("default_scope") == "inside" else "both"

    def set_default_scope(self, scope: str) -> JsonObject:
        """Persist matching reach (`'both'` or `'inside'`) and update current
        draft lines. Only mutates `approved` in place when strictly narrowing
        to `'inside'` (no `'outside'` lines or charter rules); widening always
        leaves `approved` untouched until the user explicitly re-approves."""
        if scope not in DEFAULT_SCOPES:
            raise ClientError("matching reach must be 'both' or 'inside'")
        st = self._load()
        st["default_scope"] = scope
        draft = st.get("draft")
        if isinstance(draft, dict):
            for side in ("offers", "wants"):
                for ln in draft.get(side) or ():
                    if isinstance(ln, dict):
                        ln["scope"] = scope
        approved = st.get("approved")
        if (
            scope == "inside"
            and isinstance(approved, dict)
            and isinstance(approved.get("lines"), dict)
        ):
            approved_lines = [
                ln
                for side in ("offers", "wants")
                for ln in (approved["lines"].get(side) or ())
                if isinstance(ln, dict)
            ]
            has_outside_line = any(
                ln.get("scope") not in ("both", "inside") for ln in approved_lines
            )
            raw_rules = st.get("rules") or {}
            has_outside_rule = isinstance(raw_rules, dict) and any(
                v == "outside" for v in raw_rules.values()
            )
            if not has_outside_line and not has_outside_rule:
                for ln in approved_lines:
                    ln["scope"] = "inside"
                approved["default_scope"] = "inside"
        if scope == "inside":
            for field_name in ("archive_cards", "draft_archive_cards"):
                raw_map = st.get(field_name)
                if isinstance(raw_map, dict):
                    for entry in raw_map.values():
                        if isinstance(entry, dict):
                            card_obj = entry.get("card")
                            if isinstance(card_obj, dict):
                                card_obj["scope"] = "inside"
        st["last_ambient_fp"] = None
        self._save(st)
        return self.status()

    def _effective_rules(
        self, st: JsonObject, *, scope_override: str | None = None
    ) -> dict[str, str]:
        """Effective per-protocol charter rules. In institution-only mode
        (`scope == 'inside'`), synchronize every protocol rule to `'inside'`
        so `outside_allowed` is False and same-institution readings are
        preserved."""
        effective_scope = scope_override if scope_override is not None else st.get("default_scope")
        if effective_scope == "inside":
            return dict.fromkeys(packs.TYPES, "inside")
        return dict(st.get("rules") or {})

    def _validate_combined_controls(
        self,
        st: JsonObject,
        *,
        deny: JsonObject | None = None,
        block: JsonObject | None = None,
        policy_deny: JsonObject | None = None,
        policy_block: JsonObject | None = None,
    ) -> None:
        base_deny = deny if deny is not None else (st.get("deny") or {})
        base_block = block if block is not None else (st.get("block") or {})
        p_deny = policy_deny if policy_deny is not None else (st.get("policy_deny") or {})
        p_block = policy_block if policy_block is not None else (st.get("policy_block") or {})
        merged_deny = _merge_deny(base_deny, p_deny)
        merged_block = _merge_block(base_block, p_block, line_ids=None)
        if self.trust_deny is not None:
            live_deny, live_block = trust_policy_controls(self.trust_deny())
            _merge_deny(merged_deny, live_deny)
            _merge_block(merged_block, live_block, line_ids=None)

    def set_deny(
        self,
        *,
        domains: Iterable[str] = (),
        nodes: Iterable[str] = (),
        rors: Iterable[str] = (),
    ) -> JsonObject:
        """Set the `pack.v1` deny lists (domains, nodes, ROR IDs)."""
        st = self._load()
        clean = normalize_deny(domains=domains, nodes=nodes, rors=rors)
        self._validate_combined_controls(st, deny=clean)
        st["deny"] = clean
        self._save(st)
        return self.status()

    def set_block(
        self,
        *,
        people: Iterable[str] = (),
        hide: Iterable[JsonObject] = (),
    ) -> JsonObject:
        """Set the `pack.v1` block lists (people and per-line hides)."""
        st = self._load()
        clean = normalize_block(people=people, hide=hide)
        self._validate_combined_controls(st, block=clean)
        st["block"] = clean
        self._save(st)
        return self.status()

    def set_rules(self, rules: dict[str, str]) -> JsonObject:
        """Set per-match-type charter rules (`any`, `inside`, `outside`)."""
        clean: dict[str, str] = {}
        for kind, rule in rules.items():
            if kind not in packs.TYPES:
                raise ClientError(f"unknown match type: {kind!r}")
            if rule not in packs.RULES:
                raise ClientError(f"charter rule for {kind}: must be one of {packs.RULES}")
            clean[kind] = rule
        st = self._load()
        st["rules"] = clean
        self._save(st)
        return self.status()

    def sync_trust_policy(self, deny_subjects: JsonObject) -> JsonObject:
        """Persist `TrustPolicy` deny entries so future uploads include them,
        failing closed if combined deny or block lists exceed network limits."""
        deny, block = trust_policy_controls(deny_subjects)
        st = self._load()
        self._validate_combined_controls(st, policy_deny=deny, policy_block=block)
        st["policy_deny"] = deny
        st["policy_block"] = block
        self._save(st)
        return self.status()

    @contextmanager
    def _remote(self) -> Iterator[tuple[JsonObject, EnclaveClient]]:
        """The state and a client for work with the node and the log. The
        state is kept also when the work stops half way, so the response key
        of each sent request stays. Remote faults become `ClientError`."""
        st = self._load()
        c = self._client(st)
        try:
            yield st, c
        except (Refused, httpx.HTTPError) as exc:  # NotSealable is a refusal too
            raise remote_fault(exc) from exc
        finally:
            self._keep(st, c)
            self._save(st)

    def consent(self) -> JsonObject:
        """The consent statement of the release that the app checked."""
        with self._remote() as (_, c):
            target = c.refresh()
        step = target.matching["answer_day"]
        return {
            "answer_day": step,
            "answer_days": [step * k for k in range(1, m.CHECKPOINTS + 1)],
            "descriptor_set": descriptor_set_hash(
                [bytes.fromhex(h) for h in target.release["descriptor_hashes"]]
            ).hex(),
            "statement": target.matching["consent_statement"],
            "statement_hash": dsc.statement_hash(target.descriptors["matching"][0]),
            "weekly_cap_max": target.matching["weekly_cap_max"],
        }

    def set_weekly_cap(self, value: object) -> JsonObject:
        """The person's weekly cap: 1 to the network's `weekly_cap_max`.
        It goes out with the next pack; the enclave also applies the
        network maximum."""
        top = self.consent()["weekly_cap_max"]
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= top:
            raise ClientError(f"the weekly cap is 1 to {top} on this network")
        st = self._load()
        st["weekly_cap"] = value
        self._save(st)
        return self.status()

    def approve(self, statement_hash: str, *, ambient: bool = False) -> JsonObject:
        """The person approves the draft lines and the statement whose hash
        the UI showed. When `ambient=True`, the person consents once to keep
        the active matching lines updated in the background from indexed work.
        A changed release always needs a new approval."""
        st = self._load()
        if not st.get("draft"):
            raise ClientError("make or type a draft first")
        consent = self.consent()
        if statement_hash != consent["statement_hash"]:
            raise ClientError("The consent statement changed. Read it again before approving.")
        lines = pack_lines(st["draft"])
        st = self._load()
        approved_scope = "inside" if st.get("default_scope") == "inside" else "both"
        approved: JsonObject = {
            "ambient": bool(ambient),
            "at": self.now(),
            "default_scope": approved_scope,
            "descriptor_set": consent["descriptor_set"],
            "facts": normalize_pack_facts(st.get("draft_facts") or ()),
            "line_basis": dict(st.get("draft_line_basis") or {}),
            "lines": lines,
            "reading_basis": dict(st.get("draft_reading_basis") or {}),
            "readings": normalize_pack_readings(st.get("draft_readings") or ()),
            "statement_hash": statement_hash,
            "topics": normalize_pack_topics(st.get("draft_topics") or ()),
        }
        st["approved"] = approved
        st["mode"] = "ambient" if ambient else "manual"
        st["reapproval_needed"] = False
        if st.get("draft_archive_staged"):
            st["archive_cards"] = _filter_staged_archive(
                st.get("draft_archive_cards"),
                excluded_lines=st.get("excluded_lines") or (),
                approved_scope=approved_scope,
            )
            st["draft_archive_staged"] = False
        self._save(st)
        return approved

    # ---- on, off, and the day ------------------------------------------------

    def basis_item_ids(self) -> set[str]:
        """Return all `sid:key` item IDs referenced in approved `line_basis`,
        `reading_basis`, or `archive_cards` `basis_ids` so callers can compute
        live `private_items` without scanning the full local index."""
        st = self._load()
        out: set[str] = set()
        approved = st.get("approved")
        if isinstance(approved, dict):
            for field_name in ("line_basis", "reading_basis"):
                mapping = approved.get(field_name)
                if isinstance(mapping, dict):
                    for ids in mapping.values():
                        if isinstance(ids, list):
                            out.update(str(b) for b in ids if isinstance(b, str))
        _, archive_basis = _archive_lookups(st)
        for ids in archive_basis.values():
            out.update(ids)
        return out

    def turn_on(
        self,
        *,
        private_items: Iterable[str] | Callable[[], Iterable[str]] | None = None,
    ) -> JsonObject:
        """Matching on: a pack goes out now, also on a day with a cover."""
        st = self._load()
        if not st.get("approved"):
            raise ClientError("approve your lines and the consent first")
        st["on"], st["enrolled"], st["uploaded_day"] = True, True, None
        self._save(st)
        return self.run(private_items=private_items)

    def turn_off(self) -> JsonObject:
        """Matching off: a withdrawal (enclave-messages.md 7.1). The approval
        ends; a new "on" needs a new one. From the next day, a cover goes
        out in place of the pack."""
        with self._remote() as (st, c):
            if st["on"]:
                st["version"] = self._version(st)
                c.refresh()
                c.withdraw(st["version"])
                st["on"], st["approved"] = False, None
                mgr = _sync_manager(st)
                mgr.reset()
                _save_sync(st, mgr)
            st["reapproval_needed"] = False
        return self.status()

    # ---- evergreen archive cards (pack.v2) -----------------------------------

    def set_draft_archive_cards(
        self,
        cards: Iterable[JsonObject],
        *,
        card_basis: Mapping[str, Iterable[str]] | None = None,
    ) -> dict[str, JsonObject]:
        """Stage synthesized evergreen Tier-2 archive cards in `draft_archive_cards`
        without mutating live `archive_cards`. Promoted into live `archive_cards`
        only when the person explicitly calls `approve()`."""
        st = self._load()
        clean, stored = _validate_archive_cards(
            cards,
            excluded_lines=st.get("excluded_lines") or (),
            card_basis=card_basis,
        )
        st["draft_archive_cards"] = stored
        st["draft_archive_staged"] = True
        self._save(st)
        return clean

    def set_archive_cards(
        self,
        cards: Iterable[JsonObject],
        *,
        card_basis: Mapping[str, Iterable[str]] | None = None,
    ) -> dict[str, JsonObject]:
        """Persist the person's live evergreen Tier-2 archive cards (and optional
        local provenance `basis_ids`) without pruning at 30 days. Validated
        against `pack.v2` `ArchiveCard` rules."""
        st = self._load()
        clean, stored = _validate_archive_cards(
            cards,
            excluded_lines=st.get("excluded_lines") or (),
            card_basis=card_basis,
        )
        st["archive_cards"] = stored
        self._save(st)
        return clean

    def archive_cards(self) -> dict[str, JsonObject]:
        """Return the locally stored evergreen archive cards keyed by card ID."""
        return _local_archive_map(self._load())

    def reset_archive_sync(self) -> JsonObject:
        """Reset client archive sync state (`acked_seq = 0`), e.g. after `total_loss`."""
        st = self._load()
        mgr = _sync_manager(st)
        mgr.on_total_loss()
        _save_sync(st, mgr)
        self._save(st)
        return self.status()

    # ---- weekly known object (spec/pack.md 9.1-9.3) --------------------------

    def known_upload_due(self, *, assume_active: bool = False) -> bool:
        """Cheap vault-only check: True only when an active enrolled subject is
        due to upload a non-empty weekly `anagram.known.v1` object today."""
        st = self._load()
        if not assume_active and not (st["enrolled"] and st["on"]):
            return False
        now = self.now()
        today = now // DAY
        if today % 7 != packs.known_weekday(self.person_key().public_bytes()):
            return False
        if st.get("last_known_day") == today:
            return False
        last_known_at = int(st.get("last_known_at") or 0)
        return last_known_at <= 0 or now - last_known_at >= KNOWN_GAP

    def set_known_tags(self, tags: Iterable[bytes]) -> list[str]:
        """Store sorted, deduplicated 32-byte known tags (hex, capped at 5,000)
        for weekly `upload_known()` runs."""
        clean: set[str] = set()
        for tag in tags:
            if not isinstance(tag, bytes | bytearray) or len(tag) != 32:
                raise ClientError("known tag must be 32 bytes")
            clean.add(bytes(tag).hex())
        ordered = sorted(clean)[:KNOWN_MAX_TAGS]
        st = self._load()
        st["known_tags"] = ordered
        self._save(st)
        return ordered

    def revealed_peers(self) -> list[str]:
        """Return 64-hex person subject keys of peers already revealed to this user."""
        st = self._load()
        peers: set[str] = {
            p for p in (st.get("revealed_peers") or ()) if isinstance(p, str) and _HEX32_RE.match(p)
        }
        for entry in st.get("items") or ():
            item = entry.get("item") if isinstance(entry, dict) else None
            if isinstance(item, dict) and item.get("kind") == "reveal":
                peer = item.get("peer")
                if isinstance(peer, str) and _HEX32_RE.match(peer):
                    peers.add(peer)
        return sorted(peers)

    def _upload_known_if_due(self, st: JsonObject, c: EnclaveClient, today: int) -> None:
        """Upload one `anagram.known.v1` object strictly on the subject's fixed
        deterministic weekday whenever enrolled and at least `KNOWN_GAP` (6 days)
        has elapsed, even when matching is off (uniform cover cadence per
        `spec/pack.md` 9.1-9.3)."""
        if not st["enrolled"]:
            return
        if today % 7 != packs.known_weekday(c.subject.public_bytes()):
            return
        if st.get("last_known_day") == today:
            return
        now = self.now()
        last_known_at = int(st.get("last_known_at") or 0)
        if last_known_at > 0 and now - last_known_at < KNOWN_GAP:
            return
        if st["on"]:
            tag_hexes: set[str] = {
                t for t in (st.get("known_tags") or ()) if isinstance(t, str) and _HEX32_RE.match(t)
            }
            for peer in st.get("revealed_peers") or ():
                if isinstance(peer, str) and _HEX32_RE.match(peer):
                    tag_hexes.add(packs.known_tag(packs.person_id(peer)).hex())
            for entry in st.get("items") or ():
                item = entry.get("item") if isinstance(entry, dict) else None
                if isinstance(item, dict) and item.get("kind") == "reveal":
                    peer = item.get("peer")
                    if isinstance(peer, str) and _HEX32_RE.match(peer):
                        tag_hexes.add(packs.known_tag(packs.person_id(peer)).hex())
            tags = [bytes.fromhex(h) for h in sorted(tag_hexes)[:KNOWN_MAX_TAGS]]
        else:
            tags = []
        known_ver = max(int(st.get("known_version") or 0) + 1, now * 1000)
        c.upload_known(known_ver, tags)
        st["known_version"] = known_ver
        st["last_known_at"] = now
        st["last_known_day"] = today

    def _version(self, st: JsonObject) -> int:
        """pack.md 8: max(last + 1, Unix milliseconds of now)."""
        last: int = st["version"]
        return max(last + 1, self.now() * 1000)

    def _credential(self, c: EnclaveClient) -> JsonObject:
        """A fresh member credential with its log proof (network.md 6.6)."""
        node = c.node.get("/net/node")
        node.raise_for_status()
        device = self.device.device_key().public_bytes().hex()
        req = credential_request(
            c.subject, device, node.json()["id"], secrets.token_hex(16), self.now()
        )
        r = c.node.post("/net/credential", content=canonical_json(req))
        if r.status_code != 200:
            raise ClientError(f"the node gave no credential ({r.status_code})")
        got = r.json()
        proof = c.node.get(f"/net/credential/{got['hash']}/proof")
        if proof.status_code != 200:
            raise ClientError("the credential is not in a cosigned checkpoint yet; try again")
        return {**got["credential"], "log": proof.json()["log"]}

    def _effective_controls(
        self, st: JsonObject, lines: dict[str, list[JsonObject]]
    ) -> tuple[JsonObject, JsonObject]:
        line_ids = {str(ln["id"]) for side in lines.values() for ln in side}
        deny: JsonObject = st.get("deny") or {"domains": [], "nodes": [], "rors": []}
        block: JsonObject = st.get("block") or {"hide": [], "people": []}
        if st.get("policy_deny"):
            deny = _merge_deny(deny, st["policy_deny"])
        if st.get("policy_block"):
            block = _merge_block(block, st["policy_block"], line_ids)
        if self.trust_deny is not None:
            p_deny, p_block = trust_policy_controls(self.trust_deny())
            deny = _merge_deny(deny, p_deny)
            block = _merge_block(block, p_block, line_ids)
        else:
            block = _merge_block(block, {"hide": [], "people": []}, line_ids)
        return deny, block

    def _upload(
        self,
        st: JsonObject,
        c: EnclaveClient,
        *,
        private_items: Iterable[str] | Callable[[], Iterable[str]] | None = None,
    ) -> None:
        cred = self._credential(c)
        target = c.refresh()
        if not st["on"]:
            c.cover(cred)
            return
        approved = st["approved"]
        target_statement = dsc.statement_hash(target.descriptors["matching"][0])
        target_descriptors = descriptor_set_hash(
            [bytes.fromhex(h) for h in target.release["descriptor_hashes"]]
        ).hex()
        if (
            not isinstance(approved, dict)
            or approved.get("statement_hash") != target_statement
            or approved.get("descriptor_set") != target_descriptors
        ):
            st["on"], st["approved"] = False, None
            st["reapproval_needed"] = True
            c.cover(cred)
            return
        deny, block = self._effective_controls(st, approved["lines"])
        st["version"] = self._version(st)
        cap = min(st["weekly_cap"], target.matching["weekly_cap_max"])
        approved_scope = "inside" if approved.get("default_scope", "both") == "inside" else "both"
        pack_charter = charter(
            approved["lines"], cap, self._effective_rules(st, scope_override=approved_scope)
        )
        raw_private = private_items() if callable(private_items) else private_items
        live_private = set(raw_private) if raw_private is not None else None
        scrubbed_readings = scrub_pack_readings(
            approved.get("readings") or (),
            approved["lines"],
            pack_charter,
            block,
            excluded_lines=st.get("excluded_lines") or (),
            line_basis=approved.get("line_basis"),
            reading_basis=approved.get("reading_basis"),
            private_items=live_private,
        )
        topics = normalize_pack_topics(approved.get("topics") or ())
        facts = normalize_pack_facts(approved.get("facts") or ())
        approved_lb = approved.get("line_basis") or {}
        pack_basis: dict[str, list[str]] = {}
        if isinstance(approved_lb, dict):
            for side in ("offers", "wants"):
                for ln in approved["lines"].get(side) or ():
                    lid = ln.get("id")
                    text_key = " ".join(str(ln.get("text", "")).split())
                    basis = approved_lb.get(text_key)
                    if isinstance(lid, str) and isinstance(basis, list) and basis:
                        pack_basis[lid] = [str(b) for b in basis if isinstance(b, str)]
        st["packs"][str(st["version"])] = approved["lines"]
        st.setdefault("pack_basis", {})[str(st["version"])] = pack_basis
        local_cards = _local_archive_map(st)
        if live_private and local_cards:
            _, archive_basis = _archive_lookups(st)
            local_cards = {
                cid: card
                for cid, card in local_cards.items()
                if not (set(archive_basis.get(cid, ())) & live_private)
            }
        if approved_scope == "inside" and local_cards:
            local_cards = {cid: {**card, "scope": "inside"} for cid, card in local_cards.items()}
        mgr = _sync_manager(st)
        if target_supports_pack_v2(target) and (local_cards or mgr.state.acked_seq > 0):
            base_v2 = pack_v2_doc(
                c.subject,
                c.reply_key,
                cred,
                target,
                approved["lines"],
                pack_charter,
                st["version"],
                self.now(),
                approved["at"],
                deny=deny,
                block=block,
                readings=scrubbed_readings,
                topics=topics,
                facts=facts,
                archive_delta=None,
            )
            base_len = len(canonical_json(pack_v2.sign_pack_v2(base_v2, c.subject)))
            avail = pack_v2.PACK_MAX_V2 - base_len + len(b"null")
            delta, _ = mgr.plan_delta(
                local_cards, kind="person", max_bytes=min(MAX_DELTA_BYTES, avail)
            )
            doc = {**base_v2, "archive_delta": delta}
            digest = c.upload_pack_v2(doc)
            mgr.record_upload(digest, st["version"], delta)
            _save_sync(st, mgr)
            return
        doc = pack_doc(
            c.subject,
            c.reply_key,
            cred,
            target,
            approved["lines"],
            pack_charter,
            st["version"],
            self.now(),
            approved["at"],
            deny=deny,
            block=block,
            readings=scrubbed_readings,
            topics=topics,
            facts=facts,
        )
        c.upload_pack(doc)

    def _poll_receipts(
        self,
        st: JsonObject,
        c: EnclaveClient,
        today: int,
        digests: Iterable[str] | None = None,
    ) -> None:
        mgr = _sync_manager(st)
        targets = sorted(c.unconfirmed if digests is None else set(c.unconfirmed) & set(digests))
        for digest in targets:
            receipt = c.receipt(digest)
            if receipt is None:
                continue
            if receipt.get("reason") in RESEAL:
                new_digest = c.reseal(digest)
                mgr.on_reseal(digest, new_digest)
            else:
                st["receipts"][digest] = {
                    "day": today,
                    "reason": receipt.get("reason"),
                    "status": receipt["status"],
                }
                mgr.on_receipt(digest, str(receipt["status"]), receipt.get("reason"))
        _save_sync(st, mgr)

    def run(
        self,
        *,
        private_items: Iterable[str] | Callable[[], Iterable[str]] | None = None,
        use_jitter: bool = False,
    ) -> JsonObject:
        """The work of the day: the upload (once a UTC day), today's slot,
        the answers that are due, and the receipts of open requests.

        When `use_jitter=True`, defers automated daily sends until the
        subject's deterministic per-day offset minute (`0..720` after
        00:00 UTC, always finishing well before 23:00 UTC)."""
        now = self.now()
        today = now // DAY
        if use_jitter:
            offset_min = daily_jitter_minute(self._jitter_secret(), today)
            if now < today * DAY + offset_min * 60:
                return self.status()
        with self._remote() as (st, c):
            # When an archive delta upload is in flight, check its receipt before
            # planning today's next `base_seq` delta (or `old_version` resync).
            inflight_archive = set(_sync_manager(st).state.inflight) & set(c.unconfirmed)
            if inflight_archive:
                self._poll_receipts(st, c, today, inflight_archive)
            if st["enrolled"] and st.get("uploaded_day") != today:
                self._upload(st, c, private_items=private_items)
                st["uploaded_day"] = today
            self._upload_known_if_due(st, c, today)
            if st["enrolled"] and not any(i["day"] == today for i in st["items"]):
                item = c.slot(today)
                if item is not None:
                    st["items"].append({"day": today, "item": item})
                    if (
                        item.get("kind") == "reveal"
                        and isinstance(item.get("peer"), str)
                        and _HEX32_RE.match(item["peer"])
                    ):
                        known_peers = set(st.get("revealed_peers") or ())
                        known_peers.add(item["peer"])
                        st["revealed_peers"] = sorted(known_peers)
            c.send_due()
            # A request with no receipt since an earlier day was lost in a
            # restart of the writer: the same bytes again (4.4).
            c.resend(d for d, day in st["sent"].items() if day < today)
            self._poll_receipts(st, c, today)
            _prune(st, today)
        return self.status()

    # ---- cards and answers -----------------------------------------------------

    def answer(self, proposal: str, choice: str, card: JsonObject | None = None) -> JsonObject:
        """Record the choice; it goes out at the next checkpoint (5.3)."""
        if choice not in CHOICES:
            raise ClientError(f"choice must be one of {CHOICES}")
        st = self._load()
        if proposal not in st["pending"]:
            raise ClientError("no open proposal with this ID")
        if choice == "yes":
            try:
                m.check_card(card)
            except Refused as exc:
                raise ClientError(
                    "The reveal card is missing a required field or has an invalid value."
                ) from exc
        p = st["pending"][proposal]
        if p["answered"]:
            raise ClientError("your answer to this proposal went out already")
        p["choice"], p["card"] = choice, card if choice == "yes" else None
        self._save(st)
        return self.status()

    def cards(self, st: JsonObject) -> list[JsonObject]:
        out = []
        archive_text, archive_basis = _archive_lookups(st)
        for entry in st["items"]:
            item = entry["item"]
            card: JsonObject = {"day": entry["day"], "kind": item["kind"]}
            if item["kind"] == "proposal":
                pack_ver = str(item["pack_version"])
                lines = st["packs"].get(pack_ver) or {}
                basis_by_id = (st.get("pack_basis") or {}).get(pack_ver) or {}
                by_id: dict[str, tuple[str, str]] = {}
                for side_name, side_label in (("offers", "offer"), ("wants", "want")):
                    for ln in lines.get(side_name) or ():
                        by_id[ln["id"]] = (side_label, ln["text"])
                reasons: list[str] = []
                reason_items: list[JsonObject] = []
                for r in item["reasons"]:
                    raw_basis = basis_by_id.get(r) if isinstance(basis_by_id, dict) else None
                    basis_ids = (
                        [str(b) for b in raw_basis if isinstance(b, str)]
                        if isinstance(raw_basis, list)
                        else []
                    )
                    if r in by_id:
                        side_label, line_text = by_id[r]
                        reasons.append(line_text)
                        reason_items.append(
                            {"basis_ids": basis_ids, "side": side_label, "text": line_text}
                        )
                    elif r in archive_text:
                        card_text = archive_text[r]
                        card_basis = archive_basis.get(r) or basis_ids
                        reasons.append(card_text)
                        reason_items.append(
                            {"basis_ids": list(card_basis), "side": "other", "text": card_text}
                        )
                    else:
                        reasons.append(r)
                        reason_items.append({"basis_ids": basis_ids, "side": "other", "text": r})
                pending = st["pending"].get(item["id"])
                basis = {r: archive_basis[r] for r in item["reasons"] if archive_basis.get(r)}
                card.update(
                    expires=item["expires"],
                    id=item["id"],
                    reasons=reasons,
                    reason_items=reason_items,
                    type=item["type"],
                    choice=_choice(pending),
                    answer_by=item["checkpoints"][-1],
                    next_checkpoint=_next_checkpoint(pending),
                )
                if basis:
                    card["reason_basis"] = basis
            elif item["kind"] == "reveal":
                card.update(
                    card_of_peer=item["card"],
                    id=item.get("proposal"),  # the proposal that led here: one ID per reveal
                    node=item["node"],
                    type=item["type"],
                )
            if item["kind"] != "empty":
                out.append(card)
        return out

    def status(self) -> JsonObject:
        st = self._load()
        approved, draft = st.get("approved"), st.get("draft")
        cur_scope = "inside" if st.get("default_scope") == "inside" else "both"
        approved_scope = (
            ("inside" if approved.get("default_scope", "both") == "inside" else "both")
            if isinstance(approved, dict)
            else None
        )
        return {
            "approved": bool(approved),
            "block": st["block"],
            # The draft is the approved text and reach: an edit or scope
            # widening after approval needs a new approval before it goes out.
            "draft_approved": bool(
                approved and draft and _same_lines(draft, approved) and approved_scope == cur_scope
            ),
            "cards": self.cards(st),
            "default_scope": cur_scope,
            "deny": st["deny"],
            "draft": st.get("draft"),
            "effective_rules": self._effective_rules(st, scope_override=cur_scope),
            "enrolled": st["enrolled"],
            "excluded_lines": list(st.get("excluded_lines") or []),
            "mode": st.get("mode", "manual"),
            "on": st["on"],
            "open_requests": len(st["unconfirmed"]),
            "readings": list(
                (approved.get("readings") if approved else None) or st.get("draft_readings") or ()
            ),
            "reapproval_needed": bool(st.get("reapproval_needed", False)),
            "receipts": sorted(
                st["receipts"].values(), key=lambda r: (r["status"], r["reason"] or "")
            ),
            "rules": st["rules"],
            "set_up": self.settings() is not None,
            "uploaded_day": st.get("uploaded_day"),
            "weekly_cap": st["weekly_cap"],
        }

    def mark_reveals_seen(self) -> JsonObject:
        """Mark all current reveal items as seen so `summary().unread_reveals`
        clears after the person opens Network matching."""
        st = self._load()
        seen = {str(p) for p in (st.get("seen_reveals") or ()) if isinstance(p, str)}
        changed = False
        for entry in st.get("items") or ():
            item = entry.get("item") if isinstance(entry, dict) else None
            if isinstance(item, dict) and item.get("kind") == "reveal":
                rid = item.get("proposal")
                if isinstance(rid, str) and rid and rid not in seen:
                    seen.add(rid)
                    changed = True
        if changed:
            st["seen_reveals"] = sorted(seen)
            self._save(st)
        return self.summary()

    def summary(self) -> JsonObject:
        """Lightweight vault-only summary for Home and nav alerts (zero index scans)."""
        st = self._load()
        pending = st.get("pending") or {}
        seen_reveals = {str(p) for p in (st.get("seen_reveals") or ()) if isinstance(p, str)}
        open_proposals = 0
        unread_reveals = 0
        for entry in st.get("items") or ():
            item = entry.get("item") if isinstance(entry, dict) else None
            if not isinstance(item, dict):
                continue
            kind = item.get("kind")
            if kind == "proposal":
                pid = item.get("id")
                p = pending.get(pid) if isinstance(pid, str) else None
                if _choice(p) == "unset":
                    open_proposals += 1
            elif kind == "reveal":
                rid = item.get("proposal")
                if not isinstance(rid, str) or rid not in seen_reveals:
                    unread_reveals += 1
        return {
            "enrolled": bool(st.get("enrolled", False)),
            "on": bool(st.get("on", False)),
            "open_proposals": open_proposals,
            "reapproval_needed": bool(st.get("reapproval_needed", False)),
            "unread_reveals": unread_reveals,
        }


def _same_lines(draft: JsonObject, approved: JsonObject) -> bool:
    try:
        return bool(pack_lines(draft) == approved["lines"])
    except (ClientError, KeyError, TypeError, ValueError):
        return False


def _choice(pending: JsonObject | None) -> str:
    """`sent` after the answer went out; `unset` before the person chose."""
    if pending is None or pending["answered"]:
        return "sent"
    return pending["choice"] or "unset"


def _next_checkpoint(pending: JsonObject | None) -> str | None:
    if pending is None or pending["done"] >= len(pending["checkpoints"]):
        return None
    return fmt_time(pending["checkpoints"][pending["done"]] * DAY)
