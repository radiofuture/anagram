"""Zero-setup offline deterministic fallback model for `ProfileLens` (layer L2).

Implements the local `TextModel` interface (`external = False`,
`model_id = "builtin:deterministic-profile-v1"`) with zero network calls and
zero external dependencies. Classifies numbered candidate sentences into
`ProfileLens` signal kinds (`offer`, `ask`, `stuck`, `method`, `solved`) and
classes (`problem`, `method`, `skill`, `instrument`, `data`, `material`,
`replication`, `supervision`) and extracts verbatim research topic phrases
using Anagram's deterministic cue rules and heuristics.

When the researcher later connects a real local LLM (Ollama, LM Studio,
`llama-server`, `mlx_lm`, vLLM), `ProfileLens.cache_key()` and
`EnclaveUI.refresh_ambient()` include `(draft_mode, model.model_id)` so the
profile upgrades automatically even if zero files were edited.
"""

from __future__ import annotations

import json
import re
from collections import Counter

from anagram.local.understanding import extractive, kind_rules
from anagram.local.understanding.profile.schema import LINE_CHARS, cut
from anagram.models import Capabilities, TextModel, TextReply, TextRequest
from anagram.models.base import checked_reply

DETERMINISTIC_MODEL_ID = "builtin:deterministic-profile-v1"

_NUMBERED_LINE = re.compile(r"^\s*(\d+)\.\s+(.+?)\s*$")
_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]{2,}")

_UNSOLVED_RE = re.compile(
    r"\b(?:not|n't|never|cannot|can't|unable to|yet to|still not|haven't|hasn't|didn't)\s+"
    r"(?:yet\s+|been\s+)?(?:solved|fixed|resolved|overcome|eliminated|remedied)\b"
    r"|\bun(?:solved|fixed|resolved)\b",
    re.IGNORECASE,
)

_SOLVED_PATTERNS = (
    re.compile(
        r"\b(?:we|i)\s+(?:have\s+|just\s+|finally\s+|recently\s+)?"
        r"(?:solved|fixed|resolved|overcame|eliminated|remedied)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:is|are|was|were) now (?:fixed|solved|resolved|working|stable)\b", re.I),
    re.compile(r"\bworkaround (?:for|that fixes|eliminates|resolves)\b", re.IGNORECASE),
    re.compile(r"\bno longer (?:fails?|drifts?|breaks?|crashes?)\b", re.IGNORECASE),
)

_OFFER_PATTERNS = (
    re.compile(
        r"\bwe (?:can |could |are able to |are happy to |are ready to )?"
        r"(?:offer|share|provide|supply|give|send|lend|teach|host|contribute)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bwe (?:can|could|are able to|are happy to|are ready to) run\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:available|happy|able|ready|willing) to "
        r"(?:share|offer|provide|send|lend|run|collaborate|help|teach|advise|co-?supervise)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:our (?:lab|group|team)|we) (?:has|have|built|developed|maintain|operate) "
        r"(?:a |an |spare |established |validated |open[- ]source )?"
        r"(?:pipeline|protocol|dataset|microscope|rig|sequencer|spectrometer|tool|assay|"
        r"reagent|strain|cell line|platform|facility|capacity|workflow|package|codebase)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bcan (?:share|provide|run|offer|send|lend|replicate|reproduce|co-?supervise|advise)\b",
        re.IGNORECASE,
    ),
)

_ASK_PATTERNS = (
    re.compile(
        r"\b(?:we |i )?(?:need|needs|looking for|seeking|want|would like|hoping to find|"
        r"searching for|request(?:ing)?|could use|require)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:anyone|anybody|someone|groups?|labs?|collaborators?) "
        r"(?:have|has|with|who can|willing to|interested in)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bhelp (?:with|us|calibrating|optimizing|debugging|reproducing|replicating)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:access|beamtime|time) (?:to|on) (?:a |an )?"
        r"(?:microscope|scope|rig|sequencer|spectrometer|facility|cluster|cohort|dataset|samples?)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bdoes anyone\b|\bcan anyone\b|\bcould someone\b", re.IGNORECASE),
)

_STUCK_PATTERNS = (
    re.compile(
        r"\b(?:stuck on|blocked by|bottleneck|still failing|keeps? failing|"
        r"fails? (?:to|on|at|with|under|when)|does not work|doesn't work|"
        r"cannot (?:reproduce|replicate|resolve|converge|stabilize|detect|measure)|"
        r"struggling (?:with|to)|unresolved|open problem|still unknown|"
        r"persistent (?:drift|artifact|error|noise)|degrad(?:es|ation)|contamination)\b",
        re.IGNORECASE,
    ),
)

_METHOD_PATTERNS = tuple(re.compile(pat, re.IGNORECASE) for pat in kind_rules.CUES["method"]) + (
    re.compile(
        r"\b(?:calibrat(?:e|ed|ing|ion)|vitrif(?:y|ied|ication)|passivat(?:e|ed|ing|ion)|"
        r"pre-?irradiat(?:e|ed|ing|ion)|reconstruct(?:ed|ing|ion)|align(?:ed|ing|ment)|"
        r"normaliz(?:e|ed|ing|ation)|purif(?:y|ied|ying|ication)|pipelin(?:e|es)|workflow|"
        r"assay|stain(?:ed|ing)|sequenc(?:ed|ing)|benchmark(?:ed|ing))\b",
        re.IGNORECASE,
    ),
)

_CLASS_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "supervision",
        re.compile(
            r"\b(?:co-?supervis\w*|advise|advisor|mentor\w*|phd student|doctoral student|"
            r"postdoc|thesis committee)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "replication",
        re.compile(
            r"\b(?:replicat\w*|reproduc\w*|independent (?:group|lab|validation|verification))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "instrument",
        re.compile(
            r"\b(?:microscope|cryo-?em|cryo-?et|scope|rig|sequencer|spectrometer|"
            r"mass spec\w*|nmr|beamtime|beamline|synchrotron|cytometer|fmri|mri|"
            r"telescope|facility|equipment|scanner|diffractometer|stage)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "data",
        re.compile(
            r"\b(?:datasets?|data sets?|recordings?|measurements?|time ?series|corpus|"
            r"cohorts?|catalogs?|atlas|maps?|spectra|traces?|benchmarks?|annotations?|"
            r"transcriptomics|proteomics|genomics)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "material",
        re.compile(
            r"\b(?:samples?|strains?|isolates?|cells?|cell lines?|reagents?|viruses?|"
            r"plasmids?|vectors?|antibodies|organoids?|tissues?|animals?|mice|specimens?|"
            r"catalysts?|compounds?|ligands?|standards?|grids?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "skill",
        re.compile(
            r"\b(?:expertise|experience|training|skills?|advice|consulting|troubleshooting|"
            r"debugging|coaching)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "method",
        re.compile(
            r"\b(?:methods?|protocols?|pipelines?|algorithms?|workflows?|assays?|techniques?|"
            r"procedures?|analysis|calibration|models?|simulations?|reconstruction|"
            r"passivation|vitrification|synthesis|alignment|screening)\b",
            re.IGNORECASE,
        ),
    ),
)

_TOPIC_STOP = frozenset(
    "the and for with from that this these those our your their into over under about "
    "have has had can could would will shall should may might must are was were been being "
    "not also only very more most less all any some each every other others such than then "
    "when where which while who whom whose why how still yet now here there paper note notes "
    "draft update meeting group lab work result results finding findings method methods "
    "protocol protocols step steps using used need needs want wants offer offers share "
    "sharing help solved fixed failed fails problem problems open still".split()
)


def _any_match(patterns: tuple[re.Pattern[str], ...], text: str) -> bool:
    return any(pat.search(text) is not None for pat in patterns)


def _classify_class(sentence: str, kind: str) -> str:
    for cls, pattern in _CLASS_RULES:
        if pattern.search(sentence) is not None:
            return cls
    return "problem" if kind in ("stuck", "ask") else "method"


def _classify_sentence(sentence: str) -> tuple[str, str] | None:
    if (
        _UNSOLVED_RE.search(sentence) is not None
        or kind_rules.null_outcome(sentence)
        or _any_match(_STUCK_PATTERNS, sentence)
    ):
        return "stuck", _classify_class(sentence, "stuck")
    if _any_match(_SOLVED_PATTERNS, sentence):
        return "solved", _classify_class(sentence, "solved")
    if _any_match(_OFFER_PATTERNS, sentence):
        return "offer", _classify_class(sentence, "offer")
    if _any_match(_ASK_PATTERNS, sentence):
        return "ask", _classify_class(sentence, "ask")
    if _any_match(_METHOD_PATTERNS, sentence):
        return "method", _classify_class(sentence, "method")
    return None


def _classify_batch(user_text: str) -> dict[str, list[dict[str, object]]]:
    items: list[dict[str, object]] = []
    for line in user_text.splitlines():
        match = _NUMBERED_LINE.match(line)
        if match is None:
            continue
        idx = int(match.group(1))
        if idx < 1:
            continue
        sentence = match.group(2)
        hit = _classify_sentence(sentence)
        if hit is None:
            continue
        kind, cls = hit
        items.append(
            {
                "class": cls,
                "index": idx,
                "kind": kind,
                "summary": cut(sentence, LINE_CHARS),
            }
        )
    return {"items": items}


def _extract_topics(text: str, limit: int = 3) -> list[str]:
    counts: Counter[str] = Counter()
    original: dict[str, str] = {}
    for line in text.splitlines():
        tokens = [m for m in _WORD_RE.finditer(line)]
        for i in range(len(tokens) - 1):
            a, b = tokens[i], tokens[i + 1]
            # Require adjacent words separated only by a single space so the
            # phrase occurs verbatim in the source text (`extractive.occurs`).
            if line[a.end() : b.start()] != " ":
                continue
            w1, w2 = a.group(0).casefold(), b.group(0).casefold()
            if w1 in _TOPIC_STOP or w2 in _TOPIC_STOP:
                continue
            if len(w1) < 4 or len(w2) < 4:
                continue
            phrase = line[a.start() : b.end()]
            key = phrase.casefold()
            counts[key] += 1
            original.setdefault(key, phrase)
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], -len(kv[0]), kv[0]))
    topics: list[str] = []
    for key, _ in ranked:
        candidate = original[key]
        if extractive.occurs(candidate, text):
            topics.append(candidate)
        if len(topics) >= limit:
            break
    return topics


class DeterministicProfileModel(TextModel):
    """Offline deterministic `TextModel` used by `ProfileLens` when no local
    LLM is configured yet (`draft_mode == "basic"`)."""

    external = False
    paid = False
    model_id = DETERMINISTIC_MODEL_ID
    profile_id = DETERMINISTIC_MODEL_ID
    recipient = "This computer (built-in rules)"

    def capabilities(self) -> Capabilities:
        return Capabilities(
            structured="schema",
            streaming=False,
            temperature=False,
            max_input_chars=24_000,
        )

    def generate(self, request: TextRequest) -> TextReply:
        if request.purpose == "profile.topics" or "research topics" in request.system.lower():
            payload: dict[str, object] = {"topics": _extract_topics(request.user)}
        elif (
            request.purpose == "profile.sentences" or "numbered sentences" in request.system.lower()
        ):
            payload = _classify_batch(request.user)
        elif request.schema is not None and "ok" in (request.schema.get("properties") or {}):
            payload = {"ok": True}
        else:
            payload = {}
        raw = json.dumps(payload, sort_keys=True)
        reply = TextReply(
            text=raw,
            data=None,
            input_tokens=0,
            output_tokens=0,
            model=self.model_id,
            stop="stop",
        )
        return checked_reply(reply, request.schema)
