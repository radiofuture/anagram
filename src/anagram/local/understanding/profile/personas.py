"""Local indexing & profile-lens persona policies (`Researcher` · `Program director` · `Field strategist`).

Every policy knob lives strictly on the user's computer (layer L2) and never
changes the sealed network wire format (`anagram.pack.v2`), identity record
(`anagram.identity_record.v2`), or anonymity sets.

Why three local lenses instead of one:

1. **Temporal decay & slot balance**
   - `researcher` (default; bit-for-bit identical to the original indexing
     policy): methods, assays, instruments, and negative results stay durable
     for years (`365d` durable half-life, `90d` active half-life, `180d` active
     window, `0.35` evergreen floor on *all* offers, `5` active / `5` evergreen
     offer & want slots, `50%` recent LLM triage quota, `8` completed quarters
     trajectory, weekly decay tick off).
   - `program_director`: funding theses, open RFPs, and active program scopes
     shift over months (`60d` active half-life, `240d` durable half-life, `120d`
     active window, `0.0` evergreen floor on `plan_or_thesis` / `synthesis_draft`
     offers while keeping `0.35` on `working_asset` / `published_record` and on
     durable `tacit_skill` / `negative_result`, `7` active / `3` evergreen
     slots, `75%` recent LLM triage quota, `4` quarters including the active
     quarter, weekly ISO-week decay tick on).
   - `field_strategist`: gap maps, tiling-tree branches, feasibility hypotheses,
     and adoption-quorum priorities shift continuously as discovery evolves
     (`45d` active half-life, `240d` durable half-life, `90d` active window,
     `0.0` evergreen floor on `plan_or_thesis` / `synthesis_draft` offers while
     keeping `0.35` on `working_asset` / `published_record` and on durable
     `tacit_skill` / `negative_result`, `8` active / `2` evergreen slots, `80%`
     recent LLM triage quota, `4` quarters including the active quarter, weekly
     ISO-week decay tick on).

2. **Asymmetric confidentiality boundary**
   - For a `researcher`, a downloaded `NSF_Grant_Application.pdf` or
     `submissions/paper.pdf` is typically their own work (`own_work`).
   - For a `program_director` or `field_strategist`, incoming grant
     applications, letters of inquiry, pitch decks, and diligence folders are
     third-party confidential submissions and are routed to `confidential`
     unless explicitly authored by the owner or overridden via folder preset /
     per-item bucket override.

3. **Persistence mirror**
   - Canonical persona lives in encrypted `UIState` (`ui.sealed`).
   - `set_persona(index, persona)` mirrors it into `IndexStore` `status["persona"]`
     so `buckets_of(index, vids)` reads it dynamically across `LocalIndex`, MCP
     gateway tools, search, ask, pipelines, and warm `UIService` indexes with
     zero re-extraction.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from anagram.local.index.local import LocalIndex

DEFAULT_PERSONA = "researcher"
PERSONA_IDS = ("researcher", "program_director", "field_strategist")
PERSONA_STATUS_KEY = "persona"

_DURABLE_OFFER_CLASSES = frozenset({"working_asset", "published_record"})


@dataclass(frozen=True)
class PersonaPolicy:
    """Adaptive local indexing, triage, decay, and confidentiality policy."""

    id: str
    # Half-life (days) for active signals (`asks`, `stuck_on`, `negative_result`,
    # `plan_or_thesis`, `synthesis_draft`, `atomic_finding`).
    active_half_life_days: float
    # Half-life (days) for durable craft (`tacit_skill`, `working_asset`,
    # `published_record`).
    durable_half_life_days: float
    # Recency window (days) separating active from evergreen draft slots and
    # bounding recent LLM pre-triage and active-work stage readings.
    active_window_days: int
    # Minimum per-item recency weight for durable offers (applies to every
    # artifact class when `evergreen_offer_classes is None`, otherwise ONLY to
    # classes listed in `evergreen_offer_classes`, giving `plan_or_thesis` and
    # `synthesis_draft` offers a 0.0 floor so superseded memos fade naturally).
    evergreen_offer_floor: float
    evergreen_offer_classes: frozenset[str] | None
    # Minimum per-item recency weight for durable readings (`tacit_skill`,
    # `negative_result`) so proven feasibility dead-ends and craft stay
    # searchable in background memory and Tier-2 archive.
    evergreen_durable_floor: float
    # Active vs. evergreen slot split (sum <= MAX_LINES = 10) for offers/wants.
    active_offer_slots: int
    evergreen_offer_slots: int
    active_want_slots: int
    evergreen_want_slots: int
    # Fraction of the `select_llm_items()` pre-triage budget reserved for recent
    # items (within `active_window_days`); the remainder samples historical years.
    recent_triage_fraction: float
    # Quarterly trajectory window length and whether to include the current
    # in-progress quarter.
    trajectory_quarters: int
    trajectory_include_current: bool
    # Include the current ISO week in ambient `_items_fingerprint()` so old
    # theses/RFPs fade weekly even when no files are edited.
    weekly_decay_tick: bool
    # Enable persona-scoped incoming-application / diligence confidential rules
    # inside `buckets._classify_rules()` (evaluated AFTER folder presets).
    funder_confidential_rules: bool
    # Enable strictly-guarded `_superseded_later()` pivot suppression for
    # `plan_or_thesis` / `synthesis_draft` readings backed by a strictly newer
    # `superseded` signal with high embedding cosine (>= 0.85).
    superseded_enabled: bool


PERSONAS: dict[str, PersonaPolicy] = {
    "researcher": PersonaPolicy(
        id="researcher",
        active_half_life_days=90.0,
        durable_half_life_days=365.0,
        active_window_days=180,
        evergreen_offer_floor=0.35,
        evergreen_offer_classes=None,  # 0.35 floor on ALL offers (original behavior)
        evergreen_durable_floor=0.35,
        active_offer_slots=5,
        evergreen_offer_slots=5,
        active_want_slots=5,
        evergreen_want_slots=5,
        recent_triage_fraction=0.50,
        trajectory_quarters=8,
        trajectory_include_current=False,
        weekly_decay_tick=False,
        funder_confidential_rules=False,
        superseded_enabled=False,
    ),
    "program_director": PersonaPolicy(
        id="program_director",
        active_half_life_days=60.0,
        durable_half_life_days=240.0,
        active_window_days=120,
        evergreen_offer_floor=0.35,
        evergreen_offer_classes=_DURABLE_OFFER_CLASSES,  # 0.0 on plan_or_thesis/synthesis_draft
        evergreen_durable_floor=0.35,
        active_offer_slots=7,
        evergreen_offer_slots=3,
        active_want_slots=7,
        evergreen_want_slots=3,
        recent_triage_fraction=0.75,
        trajectory_quarters=4,
        trajectory_include_current=True,
        weekly_decay_tick=True,
        funder_confidential_rules=True,
        superseded_enabled=True,
    ),
    "field_strategist": PersonaPolicy(
        id="field_strategist",
        active_half_life_days=45.0,
        durable_half_life_days=240.0,
        active_window_days=90,
        evergreen_offer_floor=0.35,
        evergreen_offer_classes=_DURABLE_OFFER_CLASSES,  # 0.0 on plan_or_thesis/synthesis_draft
        evergreen_durable_floor=0.35,
        active_offer_slots=8,
        evergreen_offer_slots=2,
        active_want_slots=8,
        evergreen_want_slots=2,
        recent_triage_fraction=0.80,
        trajectory_quarters=4,
        trajectory_include_current=True,
        weekly_decay_tick=True,
        funder_confidential_rules=True,
        superseded_enabled=True,
    ),
}


def check_persona(persona: object) -> str:
    """Validate `persona` against `PERSONA_IDS`, raising `ValueError` if unknown."""
    if not isinstance(persona, str) or persona not in PERSONAS:
        raise ValueError(f"unknown persona {persona!r}; expected one of {', '.join(PERSONA_IDS)}")
    return persona


def normalize_persona(persona: object) -> str:
    """Return `persona` when valid, else `DEFAULT_PERSONA` (`"researcher"`)."""
    if isinstance(persona, str) and persona in PERSONAS:
        return persona
    return DEFAULT_PERSONA


def policy_for(persona: str | None = None) -> PersonaPolicy:
    """Return the `PersonaPolicy` for `persona` (defaults to `"researcher"`)."""
    if persona is None:
        return PERSONAS[DEFAULT_PERSONA]
    return PERSONAS[check_persona(persona)]


def persona_of(index: LocalIndex) -> str:
    """Read the mirrored persona dynamically from `index.get_status("persona")`.

    Never cached on `LocalIndex` so role switches immediately take effect
    across warm UI indexes, MCP gateway calls, search, ask, and Library counts
    with zero re-extraction.
    """
    st = index.get_status(PERSONA_STATUS_KEY)
    if not isinstance(st, dict):
        return DEFAULT_PERSONA
    return normalize_persona(st.get("value"))


def set_persona(index: LocalIndex, persona: str) -> str:
    """Validate and mirror `persona` into `index.set_status("persona", ...)`."""
    clean = check_persona(persona)
    index.set_status(PERSONA_STATUS_KEY, {"value": clean})
    return clean
