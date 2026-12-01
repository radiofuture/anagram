"""Local 4-bucket provenance and lifecycle classification.

Every indexed item version belongs to exactly one of four buckets:

- `own_work`: the person's own work (self, agent-directed, or coauthored).
  Eligible for priority proofs, matching/profile lens, and assistant access.
- `reading`: published literature and reference material (Zotero, papers/,
  DOI/arXiv papers, cloned third-party repositories). Searchable locally;
  excluded from priority proofs and matching drafts.
- `confidential`: private material that must never leave the device (received
  mail, other-owner Drive files, AI web-research dumps, sensitive folders like
  interviews/IRB/HIPAA/NDA/reviews, or user-marked confidential items). Hard
  wall against MCP, external converters/enrichers, external models, matching,
  and priority proofs.
- `clutter`: explicit noise files, admin items, or user-marked clutter.

Classification works synchronously right after `scan(process=False)` (before
`document` or `fact` rows exist) and refines once conversion and enrichment
populate `document` and `kind` facts.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING

from anagram.core.timefmt import iso_seconds
from anagram.local.index.store import loads, placeholders
from anagram.local.sources.git import git_env
from anagram.local.understanding import kind_rules, kinds, third_party, understand_schema
from anagram.local.understanding.profile import personas

if TYPE_CHECKING:
    from anagram.local.index.convert.base import Blob
    from anagram.local.index.convert.document import Document
    from anagram.local.index.local import LocalIndex

BUCKET_IDS = ("own_work", "reading", "confidential", "clutter")
BUCKETS: dict[str, tuple[str, str]] = {
    "own_work": (
        "Own work",
        "Your own notes, code, data, drafts, and coauthored or agent-directed work.",
    ),
    "reading": (
        "Reading",
        "Papers, references, Zotero items, and third-party repositories you read.",
    ),
    "confidential": (
        "Confidential",
        "Private notes, interviews, reviews, received correspondence, and web-scraped dumps.",
    ),
    "clutter": (
        "Clutter",
        "System noise, temporary files, and administrative logistics.",
    ),
}
BUCKET_PRESETS = ("auto", "own_work", "reading", "confidential")

ORIGIN_IDS = (
    "self",
    "agent_directed",
    "coauthored",
    "literature",
    "agent_external",
    "received",
    "confidential_notes",
    "utility",
)

ARTIFACT_CLASSES = (
    "atomic_finding",
    "working_asset",
    "synthesis_draft",
    "published_record",
    "plan_or_thesis",
)

SENSITIVE_DIRS = frozenset(
    {
        "interviews",
        "interview",
        "irb",
        "clinical",
        "hipaa",
        "nda",
        "ndas",
        "reviews",
        "peer-review",
        "peer_review",
        "peer-reviews",
        "peer_reviews",
        "grants-under-review",
        "grants_under_review",
        "grant-review",
        "grant_review",
        "confidential",
        "private-notes",
        "private_notes",
        "1on1",
        "1-on-1",
        "patient-data",
        "patient_data",
        "hr",
        "hr-records",
        "hr_records",
        "human-resources",
        "human_resources",
        "salary",
        "salaries",
        "compensation",
        "legal",
        "patent",
        "patents",
        "finance",
        "medical-records",
        "medical_records",
        "phi",
        "phi-data",
        "phi_data",
        "offer-letter",
        "offer_letter",
        "tax",
        "taxes",
        "passport",
        "ssn",
        # Unambiguous deal-room, diligence, and third-party submission folders (all roles)
        "data-room",
        "data_room",
        "dataroom",
        "due-diligence",
        "due_diligence",
        "deal-flow",
        "deal_flow",
        "dealflow",
        "term-sheets",
        "term_sheets",
        "cap-table",
        "cap_table",
        "pitch-decks",
        "pitch_decks",
        "rfp-responses",
        "rfp_responses",
        "fellows-applications",
        "fellows_applications",
        "grantee-reports",
        "grantee_reports",
        "nominees",
    }
)
SENSITIVE_FILE_TOKENS = frozenset(
    {
        "irb",
        "hipaa",
        "nda",
        "confidential",
        "peer-review",
        "peer_review",
        "grants-under-review",
        "grants_under_review",
        "1on1",
        "1-on-1",
        "salary",
        "salaries",
        "compensation",
        "legal",
        "patent",
        "patents",
        "finance",
        "tax",
        "taxes",
        "passport",
        "ssn",
        "dataroom",
        "dealflow",
        "nominees",
    }
)
SENSITIVE_FILE_PHRASES = (
    "peer-review",
    "peer_review",
    "grants-under-review",
    "grants_under_review",
    "grant-review",
    "grant_review",
    "interview-transcript",
    "interview_transcript",
    "medical-records",
    "medical_records",
    "offer-letter",
    "offer_letter",
    "hr-records",
    "hr_records",
    "human-resources",
    "human_resources",
    "phi-data",
    "phi_data",
    "data-room",
    "data_room",
    "due-diligence",
    "due_diligence",
    "deal-flow",
    "deal_flow",
    "term-sheets",
    "term_sheets",
    "term-sheet",
    "term_sheet",
    "cap-table",
    "cap_table",
    "pitch-decks",
    "pitch_decks",
    "rfp-responses",
    "rfp_responses",
    "rfp-response",
    "rfp_response",
    "fellows-applications",
    "fellows_applications",
    "fellows-application",
    "fellows_application",
    "grantee-reports",
    "grantee_reports",
    "grantee-report",
    "grantee_report",
)

# Persona-scoped incoming-application / diligence screening for Program directors
# and Field strategists ONLY (evaluated inside `_classify_rules()` AFTER source
# presets so explicit user `own_work` folder overrides still apply, and never
# applied to `researcher` so researchers' own grant applications stay `own_work`).
FUNDER_SENSITIVE_DIRS = frozenset(
    {
        "applications",
        "applicants",
        "submissions",
        "diligence",
        "letters-of-intent",
        "letters_of_intent",
        "progress-reports",
        "progress_reports",
        "board-decks",
        "board_decks",
    }
)
FUNDER_SENSITIVE_FILE_TOKENS = frozenset(
    {
        "applications",
        "applicants",
        "applicant",
        "submissions",
        "submission",
        "diligence",
    }
)
FUNDER_SENSITIVE_FILE_PHRASES = (
    "letters-of-intent",
    "letters_of_intent",
    "letter-of-intent",
    "letter_of_intent",
    "letter-of-inquiry",
    "letter_of_inquiry",
    "progress-reports",
    "progress_reports",
    "progress-report",
    "progress_report",
    "board-decks",
    "board_decks",
    "board-deck",
    "board_deck",
    "pitch-deck",
    "pitch_deck",
    "grant-application",
    "grant_application",
    "grant-proposal",
    "grant_proposal",
)

# Strictly anchored, low-false-positive secret and confidential-document content screens.
_SECRET_CONTENT_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----"
    r"|\bsk-(?:proj|ant)-[A-Za-z0-9_-]{20,}\b"
    r"|\bsk-[A-Za-z0-9]{20,}\b"
    r"|\bghp_[A-Za-z0-9]{36}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{22,}\b"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bxox[baprs]-[0-9A-Za-z-]{10,}\b"
)
_CONFIDENTIAL_HEADER_RE = re.compile(
    r"\b(?:NON-DISCLOSURE AGREEMENT|MUTUAL NDA|STRICTLY CONFIDENTIAL"
    r"|ATTORNEY-CLIENT PRIVILEGED|PEER REVIEW REPORT"
    r"|CONFIDENTIAL\s*&\s*PROPRIETARY|PROPRIETARY\s+AND\s+CONFIDENTIAL"
    r"|DO\s+NOT\s+DISTRIBUTE|NOT\s+FOR\s+DISTRIBUTION"
    r"|PRIVATE\s+AND\s+CONFIDENTIAL|CONFIDENTIAL\s+MEMORANDUM)\b",
    re.IGNORECASE,
)
_FUNDER_SUBMISSION_HEADER_RE = re.compile(
    r"\b(?:GRANT\s+APPLICATION|GRANT\s+PROPOSAL|LETTER\s+OF\s+INQUIRY"
    r"|LETTER\s+OF\s+INTENT|PITCH\s+DECK)\b",
    re.IGNORECASE,
)
_FUNDER_APPLICANT_FIELD_RE = re.compile(
    r"(?im)^\s*(?:[-*+]\s+)?(?:\*{1,2})?(APPLICANT|SUBMITTED\s+BY|PRINCIPAL\s+INVESTIGATOR"
    r"|SUBMITTED\s+TO)(?:\*{1,2})?\s*:\s*(.+?)\s*$"
)
_FUNDER_RECIPIENT_LINE_RE = re.compile(
    r"(?i)^\s*(?:[-*+]\s+)?(?:\*{1,2})?"
    r"(?:(?:SUBMITTED\s+TO|PREPARED\s+FOR|ATTENTION|ATTN|TO)(?:\*{1,2})?\s*:"
    r"|PREPARED\s+FOR\b"
    r"|DEAR\b)"
)

READING_DIRS = frozenset(
    {
        "papers",
        "literature",
        "reading",
        "references",
        "bibliography",
    }
)

_AGENT_PATH_RE = re.compile(
    r"(?:^|[/\\_\-\s])(deep[\s_-]?research|perplexity|chatgpt[\s_-]?research"
    r"|claude[\s_-]?research|gemini[\s_-]?research|web[\s_-]?scrape|agent[\s_-]?dump)"
    r"(?:$|[/\\_\-\s.])",
    re.IGNORECASE,
)
_AGENT_BODY_RE = re.compile(
    r"(?:generated by perplexity|perplexity deep research|gemini deep research"
    r"|openai deep research|chatgpt deep research|claude deep research"
    r"|perplexity\.ai/|vertexaisearch\.cloud\.google\.com/grounding-api-redirect"
    r"|^\s*(?:generator|source|origin)\s*:\s*(?:perplexity|deep[_ -]?research|agent_external)\b)",
    re.IGNORECASE | re.MULTILINE,
)
_AGENT_SCRAPE_RE = re.compile(
    r"\b(?:deep research|perplexity|web search results|search queries)\b",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s<>)\"']+")

_ARXIV_NAME_RE = re.compile(r"(?:^|[_\-\s])(?:arxiv[_\-\s]?)?\d{4}\.\d{4,5}(?:v\d+)?\b", re.I)
_ARXIV_HEADER_RE = re.compile(r"\barxiv\s*:\s*\d{4}\.\d{4,5}(?:v\d+)?\b", re.IGNORECASE)
_DOI_HEADER_RE = re.compile(
    r"(?:\bdoi\s*[:=]\s*|\bhttps?://(?:dx\.)?doi\.org/)10\.\d{4,9}/\S+", re.I
)
_DOI_VALUE_RE = re.compile(
    r"(?:\bdoi\s*[:=]\s*|\bhttps?://(?:dx\.)?doi\.org/)(10\.\d{4,9}/[^\s,;)\]>\"']+)",
    re.IGNORECASE,
)
_PAPER_HEADER_RE = re.compile(
    r"\b(?:abstract|preprint|published in|proceedings of|journal of|issn|copyright|©)\b",
    re.IGNORECASE,
)
_ABSTRACT_RE = re.compile(r"\babstract\b", re.IGNORECASE)
_BIBLIOGRAPHY_HEADING_RE = re.compile(
    r"(?im)^\s*(?:#{1,6}\s*|\*{1,2})?"
    r"(?:references|bibliography|works\s+cited|literature\s+cited)"
    r"(?:\*{1,2})?\s*:?\s*$"
)
_NAME_TITLES = frozenset({"dr", "prof", "professor", "mr", "ms", "mrs"})
_NAME_TOKEN_RE = re.compile(r"[^\W\d_]{2,}", re.UNICODE)
_PLAN_PATH_WORDS = frozenset(
    {"plan", "plans", "proposal", "grant", "aims", "roadmap", "thesis", "strategy", "rfp", "tiling"}
)
_DRAFT_EXT = frozenset({"pptx", "ppt", "odp", "tex"})


@dataclass(frozen=True)
class ItemBucket:
    """Bucket and provenance classification of one item version."""

    bucket: str  # one of BUCKET_IDS
    origin: str  # one of ORIGIN_IDS
    artifact_class: str  # one of ARTIFACT_CLASSES
    reason: str
    by: str  # "person" | "source" | "connector" | "rules"


def check_bucket(bucket: object) -> str:
    if bucket not in BUCKETS:
        raise ValueError(f"unknown bucket {bucket!r}; expected one of {', '.join(BUCKET_IDS)}")
    return str(bucket)


def check_bucket_preset(preset: object) -> str:
    if preset not in BUCKET_PRESETS:
        raise ValueError(
            f"unknown bucket_preset {preset!r}; expected one of {', '.join(BUCKET_PRESETS)}"
        )
    return str(preset)


def _split_path(
    ref: str | None, name: str | None, path: str | None = None
) -> tuple[list[str], str]:
    """Return `(lower_dir_segments, lower_filename)` from item path/ref/name."""
    raw = (ref or path or name or "").replace("\\", "/")
    # Strip URI scheme prefixes such as "gdrive:" or "git:".
    if ":" in raw and not raw.startswith("/") and "://" not in raw:
        head, _, tail = raw.partition(":")
        if head.isalpha():
            raw = tail
    parts = [p.lower() for p in PurePosixPath(raw).parts if p not in ("", "/", ".")]
    fname = (name or (parts[-1] if parts else "")).lower()
    dirs = parts[:-1] if len(parts) > 1 else []
    if path and not dirs:
        pparts = [
            p.lower()
            for p in PurePosixPath(path.replace("\\", "/")).parts
            if p not in ("", "/", ".")
        ]
        dirs = pparts[:-1] if len(pparts) > 1 else []
    return dirs, fname


def _file_ext(name: str) -> str:
    suffix = PurePosixPath(name).suffix.lower()
    return suffix[1:] if suffix else ""


def _is_noise_name(fname: str, ext: str) -> bool:
    return (
        fname in kind_rules.NOISE_NAMES
        or ext in kind_rules.NOISE_EXT
        or fname.startswith(("~$", ".~lock", "._"))
    )


def _dir_variants(segment: str) -> tuple[str, ...]:
    """Return exact, hyphen-normalized, and underscore-normalized forms so
    space-separated cloud folder names like `Due Diligence` match
    `due-diligence` / `due_diligence`."""
    if " " not in segment and "\t" not in segment:
        return (segment,)
    return (segment, re.sub(r"\s+", "-", segment), re.sub(r"\s+", "_", segment))


def _is_sensitive_path(dirs: list[str], fname: str) -> bool:
    if any(v in SENSITIVE_DIRS for d in dirs for v in _dir_variants(d)):
        return True
    stem = PurePosixPath(fname).stem.lower()
    if any(phrase in stem for phrase in SENSITIVE_FILE_PHRASES):
        return True
    tokens = {t for t in re.split(r"[^a-z0-9]+", stem) if t}
    return bool(tokens & SENSITIVE_FILE_TOKENS)


def _is_funder_sensitive_path(dirs: list[str], fname: str) -> bool:
    """Persona-scoped incoming-application / diligence path check (Program
    director and Field strategist only)."""
    if any(v in FUNDER_SENSITIVE_DIRS for d in dirs for v in _dir_variants(d)):
        return True
    stem = PurePosixPath(fname).stem.lower()
    if any(phrase in stem for phrase in FUNDER_SENSITIVE_FILE_PHRASES):
        return True
    tokens = {t for t in re.split(r"[^a-z0-9]+", stem) if t}
    return bool(tokens & FUNDER_SENSITIVE_FILE_TOKENS)


def _name_matches_applicant_value(name: str, value: str) -> bool:
    """True when `name` matches an explicit Applicant/PI/Submitted-by field."""
    tokens = [t for t in _NAME_TOKEN_RE.findall(name) if t.casefold() not in _NAME_TITLES]
    if len(tokens) < 2:
        return False
    first, last = tokens[0], tokens[-1]
    first_re, last_re = re.escape(first), re.escape(last)
    full_patterns = (
        rf"\b{first_re}\b[^.\n]{{0,25}}\b{last_re}\b",
        rf"\b{last_re}\b,\s*\b{first_re}\b",
    )
    if any(re.search(pat, value, re.IGNORECASE) is not None for pat in full_patterns):
        return True
    initial_upper = re.escape(first[0].upper())
    last_cap = f"(?:{re.escape(last[0].upper() + last[1:])}|{re.escape(last.upper())})"
    initial_patterns = (
        rf"\b{initial_upper}\.\s*(?:[^\W\d_]\.\s*)?{last_cap}\b",
        rf"\b{last_cap}\b,\s*{initial_upper}\.",
    )
    return any(re.search(pat, value) is not None for pat in initial_patterns)


def _strip_funder_recipient_lines(block: str) -> str:
    """Remove recipient/salutation lines (`Submitted to:`, `Prepared for`,
    `Attention:`, `Attn:`, `To:`, `Dear ...`) so an external proposal addressed
    *to* the owner never matches `owner_names` as the author."""
    return "\n".join(ln for ln in block.splitlines() if _FUNDER_RECIPIENT_LINE_RE.match(ln) is None)


def _is_funder_incoming_content(
    markdown: str,
    title: str | None,
    *,
    owner_names: frozenset[str],
) -> bool:
    """Persona-scoped screen for incoming grant applications/proposals, letters
    of inquiry/intent, pitch decks, and explicit Applicant/PI/Submitted-by/
    Submitted-to headers.

    - If an explicit applicant/author field (`APPLICANT:`, `SUBMITTED BY:`,
      `PRINCIPAL INVESTIGATOR:`) matches `owner_names`, allow `own_work`.
    - Otherwise (names someone else, or `owner_names` is empty), fail closed to
      `confidential`.
    - On `SUBMITTED TO:` or submission-header documents without an explicit
      applicant line, strip recipient and salutation lines (`Submitted to:`,
      `Prepared for`, `Attention:`, `Attn:`, `To:`, `Dear ...`) before checking
      `owner_names` against the author header so an external proposal addressed
      *to* the owner always fails closed to `confidential`.
    """
    if not markdown and not title:
        return False
    head = markdown[:4000]
    header = f"{title or ''}\n{head}"
    author_values: list[str] = []
    has_submitted_to = False
    for match in _FUNDER_APPLICANT_FIELD_RE.finditer(head):
        label = " ".join(match.group(1).upper().split())
        val = match.group(2).strip()
        if label == "SUBMITTED TO":
            has_submitted_to = True
        else:
            author_values.append(val)
    if author_values:
        if owner_names and any(
            _name_matches_applicant_value(name, val)
            for name in owner_names
            for val in author_values
        ):
            return False
        return True
    if has_submitted_to or _FUNDER_SUBMISSION_HEADER_RE.search(header) is not None:
        if owner_names and markdown:
            block = _strip_funder_recipient_lines(_author_block(_strip_bibliography(markdown)))
            if any(_name_matches_author_block(name, block) for name in owner_names):
                return False
        return True
    return False


def has_sensitive_content(markdown: str, title: str | None = None) -> bool:
    """True when text contains an anchored secret credential/private key or
    a confidential document header (NDA, attorney-client, peer review report)."""
    if not markdown and not title:
        return False
    if markdown and _SECRET_CONTENT_RE.search(markdown):
        return True
    if title and _SECRET_CONTENT_RE.search(title):
        return True
    header = f"{title or ''}\n{markdown[:4000]}"
    return _CONFIDENTIAL_HEADER_RE.search(header) is not None


def _is_reading_path(dirs: list[str], fname: str) -> bool:
    if any(v in READING_DIRS for d in dirs for v in _dir_variants(d)):
        return True
    return _ARXIV_NAME_RE.search(fname) is not None


def _strip_bibliography(markdown: str) -> str:
    """Strip any `References` / `Bibliography` / `Works Cited` section so
    cited DOIs in bibliographies are never mistaken for the document's own DOI."""
    m = _BIBLIOGRAPHY_HEADING_RE.search(markdown)
    return markdown[: m.start()] if m is not None else markdown


def _paper_edges(markdown: str) -> str:
    """First 2,000 chars (excluding any bibliography section) plus a
    non-bibliography footer tail (last 1,500 chars only when no bibliography
    heading precedes it and at most 2 DOIs appear in the tail)."""
    body = _strip_bibliography(markdown)
    head = body[:2000]
    if len(markdown) <= 2000 or _BIBLIOGRAPHY_HEADING_RE.search(markdown) is not None:
        return head
    tail = markdown[-1500:]
    if len(_extract_dois(tail)) > 2:
        return head
    return f"{head}\n{tail}"


def _is_paper_header(markdown: str) -> bool:
    """True when the opening or non-bibliography footer of a document looks
    like a published paper / preprint."""
    if not markdown:
        return False
    edges = _paper_edges(markdown)
    if _ARXIV_HEADER_RE.search(edges):
        return True
    return bool(_DOI_HEADER_RE.search(edges) and _PAPER_HEADER_RE.search(edges))


def _normalize_doi(raw: str) -> str:
    cleaned = raw.strip().lower()
    for prefix in (
        "https://doi.org/",
        "http://doi.org/",
        "https://dx.doi.org/",
        "http://dx.doi.org/",
        "doi:",
    ):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :].strip()
    return cleaned.rstrip(".,;)]>\"'")


def _extract_dois(text: str) -> set[str]:
    return {_normalize_doi(m.group(1)) for m in _DOI_VALUE_RE.finditer(text) if m.group(1)}


def _owner_orcid_dois(index: LocalIndex) -> frozenset[str]:
    """Collect normalized DOIs from the researcher's own indexed `orcid_work` items."""
    rows = index.store.q(
        "SELECT v.blob FROM version v JOIN item i ON i.id = v.item_id"
        " WHERE i.kind = 'orcid_work' AND i.present = 1 AND v.blob IS NOT NULL"
        " AND v.n = (SELECT max(n) FROM version WHERE item_id = i.id)"
    )
    dois: set[str] = set()
    for r in rows:
        raw = r["blob"]
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except (TypeError, ValueError):
            continue
        rec = obj.get("record") if isinstance(obj, dict) else None
        if not isinstance(rec, dict):
            continue
        for ext in rec.get("external_ids") or ():
            if isinstance(ext, dict) and str(ext.get("type", "")).lower() == "doi":
                val = ext.get("value")
                if isinstance(val, str) and val.strip():
                    norm = _normalize_doi(val)
                    if norm:
                        dois.add(norm)
    return frozenset(dois)


def _author_block(markdown: str) -> str:
    """Header region where paper authors appear (before Abstract, never References)."""
    head = markdown[:2000]
    m = _ABSTRACT_RE.search(head)
    return head[: m.start()] if m is not None else head[:1200]


def _name_matches_author_block(name: str, block: str) -> bool:
    tokens = [t for t in _NAME_TOKEN_RE.findall(name) if t.casefold() not in _NAME_TITLES]
    if len(tokens) < 2:
        return False
    first, last = tokens[0], tokens[-1]
    first_re, last_re = re.escape(first), re.escape(last)
    full_patterns = (
        rf"\b{first_re}\b[^.\n]{{0,25}}\b{last_re}\b",
        rf"\b{last_re}\b,\s*\b{first_re}\b",
    )
    if any(re.search(pat, block, re.IGNORECASE) is not None for pat in full_patterns):
        return True
    # Initial-only matches skip line 1 (title) and require a case-sensitive
    # uppercase initial with a trailing period plus a capitalized/uppercase
    # surname so phrases like "a white noise model" or "# A Smith-Waterman"
    # never false-positive.
    non_empty = [ln for ln in block.splitlines() if ln.strip()]
    after_title = "\n".join(non_empty[1:]) if len(non_empty) > 1 else ""
    if not after_title:
        return False
    initial_upper = re.escape(first[0].upper())
    last_cap = f"(?:{re.escape(last[0].upper() + last[1:])}|{re.escape(last.upper())})"
    initial_patterns = (
        rf"\b{initial_upper}\.\s*(?:[^\W\d_]\.\s*)?{last_cap}\b",
        rf"\b{last_cap}\b,\s*{initial_upper}\.",
    )
    return any(re.search(pat, after_title) is not None for pat in initial_patterns)


def _is_own_publication(
    markdown: str,
    *,
    owner_names: frozenset[str],
    orcid_dois: frozenset[str],
    doc_meta: dict | None = None,
) -> bool:
    """True when a paper's header/metadata/non-bibliography footer DOI matches
    the researcher's ORCID works or its author header matches `owner_names`."""
    if not markdown:
        return False
    if orcid_dois:
        doc_dois = _extract_dois(_paper_edges(markdown))
        meta_doi = (doc_meta or {}).get("doi")
        if isinstance(meta_doi, str) and meta_doi.strip():
            doc_dois.add(_normalize_doi(meta_doi))
        if doc_dois & orcid_dois:
            return True
    if owner_names:
        block = _author_block(_strip_bibliography(markdown))
        if any(_name_matches_author_block(name, block) for name in owner_names):
            return True
    return False


def _agent_external_path(
    name: str | None,
    ref: str | None = None,
    path: str | None = None,
    folder_path: str | None = None,
) -> bool:
    joined = "/".join(p for p in (folder_path or "", ref or "", path or "", name or "") if p)
    return bool(joined and _AGENT_PATH_RE.search(joined))


def _agent_external_text(markdown: str, title: str | None = None) -> bool:
    head = f"{title or ''}\n{markdown[:3000]}"
    if _AGENT_BODY_RE.search(head):
        return True
    if _AGENT_SCRAPE_RE.search(head) and len(_URL_RE.findall(markdown[:12000])) >= 5:
        return True
    return False


def is_agent_external(blob: Blob | None, doc: Document | None) -> bool:
    """True if the blob or converted document is a Deep Research / Perplexity /
    web-scraped AI agent dump rather than the user's own prose."""
    if blob is not None:
        extra = blob.extra or {}
        if extra.get("origin") == "agent_external":
            return True
        path_str = str(blob.path) if blob.path is not None else None
        fp = extra.get("folder_path") if not third_party.marked(extra) else None
        if _agent_external_path(
            blob.name, path=path_str, folder_path=fp if isinstance(fp, str) else None
        ):
            return True
    if doc is not None:
        if (doc.meta or {}).get("origin") == "agent_external":
            return True
        if _agent_external_text(doc.markdown, doc.title):
            return True
    return False


def repo_is_foreign(index: LocalIndex, source_id: str) -> bool:
    """True when `index.owner_emails` is non-empty and a git/github source has
    commit author emails with zero matches against the owner."""
    if not index.owner_emails:
        return False
    rows = index.store.q(
        "SELECT DISTINCT lower(json_extract(extra, '$.author_email')) FROM version"
        " WHERE source_id = ? AND json_extract(extra, '$.author_email') IS NOT NULL",
        (source_id,),
    )
    emails = {r[0] for r in rows if r[0]}
    if not emails:
        return False
    return not bool(emails & index.owner_emails)


def _git_sources_by_repo(index: LocalIndex) -> dict[str, str]:
    """Map resolved repo path -> source_id for indexed local `git` sources."""
    rows = index.store.q("SELECT id, config FROM source WHERE kind = 'git'")
    out: dict[str, str] = {}
    for r in rows:
        cfg = loads(r["config"]) or {}
        repo = cfg.get("repo")
        if isinstance(repo, str) and repo:
            try:
                norm = str(Path(repo).resolve())
            except OSError:
                norm = repo
            out[norm] = r["id"]
    return out


def _git_dir_is_foreign(repo_path: str, owner_emails: frozenset[str]) -> bool:
    """Safely check whether a local `.git` directory on disk has commits with
    zero matches against `owner_emails` (using hardened `git_env()`)."""
    if not owner_emails:
        return False
    repo = Path(repo_path)
    if not repo.is_dir() or not (repo / ".git").exists():
        return False
    git = shutil.which("git")
    if git is None:
        return False
    try:
        res = subprocess.run(  # noqa: S603 - fixed binary and args, hardened git_env
            [git, "-C", str(repo), "log", "-n", "200", "--no-show-signature", "--format=%ae"],
            env=git_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if res.returncode != 0:
        return False
    emails = {line.strip().lower() for line in res.stdout.splitlines() if line.strip()}
    if not emails:
        return False
    return not bool(emails & owner_emails)


def _enclosing_git_repo(path_str: str | None) -> str | None:
    if not path_str:
        return None
    try:
        cur = Path(path_str).resolve().parent
    except OSError:
        return None
    for candidate in (cur, *cur.parents):
        if (candidate / ".git").exists():
            return str(candidate)
    return None


def _folder_in_foreign_repo(
    row: dict,
    *,
    index: LocalIndex,
    foreign_cache: dict[str, bool],
    git_sources_by_repo: dict[str, str],
    foreign_path_cache: dict[str, bool],
) -> bool:
    """True when a folder item lives inside a foreign Git repository (identified
    via its `same_project` `project:git:...` relation or enclosing `.git` dir)."""
    if row["skind"] != "folder" or not index.owner_emails:
        return False
    project = row.get("project") or ""
    if project.startswith("project:git:"):
        raw_repo = project[len("project:git:") :]
    else:
        raw_repo = _enclosing_git_repo(row.get("path")) or ""
    if not raw_repo:
        return False
    try:
        norm_repo = str(Path(raw_repo).resolve())
    except OSError:
        norm_repo = raw_repo
    if norm_repo in foreign_path_cache:
        return foreign_path_cache[norm_repo]
    git_sid = git_sources_by_repo.get(norm_repo)
    if git_sid is not None:
        if git_sid not in foreign_cache:
            foreign_cache[git_sid] = repo_is_foreign(index, git_sid)
        is_foreign = foreign_cache[git_sid]
    else:
        is_foreign = _git_dir_is_foreign(norm_repo, index.owner_emails)
    foreign_path_cache[norm_repo] = is_foreign
    return is_foreign


def _artifact_class(
    *,
    origin: str,
    item_kind: str,
    doc_kind: str | None,
    rule_kind: str | None,
    dirs: list[str],
    fname: str,
    ext: str,
) -> str:
    if (
        origin == "literature"
        or item_kind in ("zotero_item", "orcid_work")
        or doc_kind == "bibliography"
        or rule_kind == "reference"
    ):
        return "published_record"
    if rule_kind in ("finding", "result"):
        return "atomic_finding"
    if rule_kind == "draft" or doc_kind == "slides" or ext in _DRAFT_EXT:
        return "synthesis_draft"
    if rule_kind == "plan":
        return "plan_or_thesis"
    words = set(dirs) | {t for t in re.split(r"[^a-z0-9]+", PurePosixPath(fname).stem) if t}
    if words & _PLAN_PATH_WORDS:
        return "plan_or_thesis"
    return "working_asset"


def _origin_for_override(bucket: str, inferred: ItemBucket) -> str:
    if bucket == inferred.bucket:
        return inferred.origin
    if bucket == "confidential":
        return "confidential_notes"
    if bucket == "reading":
        return "literature"
    if bucket == "clutter":
        return "utility"
    return "self"


def _classify_git(
    *,
    source_id: str,
    extra: dict,
    index: LocalIndex,
    foreign_cache: dict[str, bool],
) -> tuple[str, str, str, str]:
    if source_id not in foreign_cache:
        foreign_cache[source_id] = repo_is_foreign(index, source_id)
    if foreign_cache[source_id]:
        return ("reading", "literature", "cloned repository with no commits by owner", "connector")
    if extra.get("origin") == "agent_directed":
        return ("own_work", "agent_directed", "commit with AI co-author trailer", "connector")
    author_email = str(extra.get("author_email") or "").lower()
    if index.owner_emails and author_email and author_email not in index.owner_emails:
        return ("own_work", "coauthored", "collaborator commit in owner repository", "connector")
    return ("own_work", "self", "own repository commit", "connector")


def _classify_preset(row: dict) -> tuple[str, str, str, str] | None:
    preset = (row["prefs"] or {}).get("bucket_preset")
    if preset == "confidential":
        return ("confidential", "confidential_notes", "source preset: confidential", "source")
    if preset == "reading":
        return ("reading", "literature", "source preset: reading", "source")
    if preset == "own_work":
        extra_origin = row["extra"].get("origin")
        origin = extra_origin if extra_origin in ("coauthored", "agent_directed") else "self"
        return ("own_work", origin, "source preset: own_work", "source")
    return None


def _classify_connector(
    row: dict,
    *,
    index: LocalIndex,
    foreign_cache: dict[str, bool],
) -> tuple[str, str, str, str] | None:
    skind = row["skind"]
    ikind = row["ikind"]
    doc_kind = row["doc_kind"]
    fname = row["fname"]
    extra = row["extra"]
    if not index.is_own(row["source_id"]):
        return ("reading", "coauthored", "shared non-own source", "connector")
    if ikind in ("zotero_note", "zotero_annotation"):
        return ("own_work", "self", "Zotero note or annotation", "connector")
    if (
        skind in ("zotero_file", "zotero_web")
        or ikind == "zotero_item"
        or extra.get("origin") == "literature"
        or doc_kind == "bibliography"
        or fname == "zotero-export.json"
        or fname.endswith(".csl.json")
    ):
        return ("reading", "literature", "bibliography or Zotero reference", "connector")
    if skind == "orcid_works" or ikind == "orcid_work":
        return ("own_work", "self", "published ORCID record", "connector")
    if skind in ("git", "github") or ikind in ("git_commit", "github_commit"):
        return _classify_git(
            source_id=row["source_id"],
            extra=extra,
            index=index,
            foreign_cache=foreign_cache,
        )
    return None


def _classify_base(
    row: dict,
    *,
    index: LocalIndex,
    foreign_cache: dict[str, bool],
    git_sources_by_repo: dict[str, str],
    foreign_path_cache: dict[str, bool],
    orcid_dois: frozenset[str],
    funder_rules: bool = False,
) -> tuple[str, str, str, str]:
    """Return `(bucket, origin, reason, by)` before applying user overrides."""
    extra = row["extra"]
    doc_meta = row["doc_meta"]
    markdown = row["markdown"]
    fp = extra.get("folder_path") if not third_party.marked(extra) else None
    if (
        extra.get("origin") == "agent_external"
        or doc_meta.get("origin") == "agent_external"
        or _agent_external_path(
            row["name"], row["ref"], row["path"], folder_path=fp if isinstance(fp, str) else None
        )
        or (markdown and _agent_external_text(markdown, row["doc_title"]))
    ):
        return ("confidential", "agent_external", "web-scraped AI research dump", "rules")
    if third_party.marked(extra) or third_party.marked(doc_meta):
        return ("confidential", "received", "third-party text", "connector")
    if has_sensitive_content(markdown, row["doc_title"]):
        return (
            "confidential",
            "confidential_notes",
            "sensitive credential or confidential header",
            "rules",
        )
    preset_hit = _classify_preset(row)
    if preset_hit is not None:
        return preset_hit
    conn_hit = _classify_connector(row, index=index, foreign_cache=foreign_cache)
    if conn_hit is not None:
        return conn_hit
    return _classify_rules(
        row,
        dirs=row["dirs"],
        fname=row["fname"],
        ext=row["ext"],
        index=index,
        foreign_cache=foreign_cache,
        git_sources_by_repo=git_sources_by_repo,
        foreign_path_cache=foreign_path_cache,
        orcid_dois=orcid_dois,
        funder_rules=funder_rules,
    )


TRANSCRIPT_MEDIA_TYPES = frozenset({"text/vtt", "application/x-subrip"})


def _is_transcript_row(row: dict) -> bool:
    return (
        row["media_type"] in TRANSCRIPT_MEDIA_TYPES
        or row["doc_kind"] == "transcript"
        or row["ext"] in ("vtt", "srt")
    )


def _classify_paper_or_reading(
    row: dict,
    *,
    dirs: list[str],
    fname: str,
    owner_names: frozenset[str],
    orcid_dois: frozenset[str],
) -> tuple[str, str, str, str] | None:
    if any(v in READING_DIRS for d in dirs for v in _dir_variants(d)):
        return ("reading", "literature", "reading folder or paper identifier", "rules")
    is_arxiv_name = _ARXIV_NAME_RE.search(fname) is not None
    if is_arxiv_name or (row["markdown"] and _is_paper_header(row["markdown"])):
        if row["markdown"] and _is_own_publication(
            row["markdown"],
            owner_names=owner_names,
            orcid_dois=orcid_dois,
            doc_meta=row["doc_meta"],
        ):
            return ("own_work", "self", "own published paper", "rules")
        reason = (
            "reading folder or paper identifier" if is_arxiv_name else "paper DOI or arXiv header"
        )
        return ("reading", "literature", reason, "rules")
    return None


def _classify_funder_rules(
    row: dict,
    *,
    dirs: list[str],
    fname: str,
    owner_names: frozenset[str],
) -> tuple[str, str, str, str] | None:
    if _is_funder_sensitive_path(dirs, fname):
        return (
            "confidential",
            "confidential_notes",
            "incoming application or diligence folder",
            "rules",
        )
    if _is_funder_incoming_content(row["markdown"], row["doc_title"], owner_names=owner_names):
        return (
            "confidential",
            "received",
            "incoming external application or pitch deck",
            "rules",
        )
    return None


def _classify_rules(
    row: dict,
    *,
    dirs: list[str],
    fname: str,
    ext: str,
    index: LocalIndex,
    foreign_cache: dict[str, bool],
    git_sources_by_repo: dict[str, str],
    foreign_path_cache: dict[str, bool],
    orcid_dois: frozenset[str],
    funder_rules: bool = False,
) -> tuple[str, str, str, str]:
    """Path, filename, and post-enrich heuristics (when connectors did not decide)."""
    if _is_noise_name(fname, ext):
        return ("clutter", "utility", "system or temporary file", "rules")
    if _is_transcript_row(row) or _is_sensitive_path(dirs, fname):
        reason = (
            "audio or meeting transcript"
            if _is_transcript_row(row)
            else "sensitive folder or file name"
        )
        return ("confidential", "confidential_notes", reason, "rules")
    if funder_rules:
        funder_hit = _classify_funder_rules(
            row, dirs=dirs, fname=fname, owner_names=index.owner_names
        )
        if funder_hit is not None:
            return funder_hit
    if _folder_in_foreign_repo(
        row,
        index=index,
        foreign_cache=foreign_cache,
        git_sources_by_repo=git_sources_by_repo,
        foreign_path_cache=foreign_path_cache,
    ):
        return ("reading", "literature", "cloned repository file", "rules")
    paper_hit = _classify_paper_or_reading(
        row, dirs=dirs, fname=fname, owner_names=index.owner_names, orcid_dois=orcid_dois
    )
    if paper_hit is not None:
        return paper_hit
    if row["rule_kind"] == "admin":
        return ("clutter", "utility", "administrative item", "rules")
    extra_origin = row["extra"].get("origin")
    if extra_origin in ("coauthored", "agent_directed"):
        return ("own_work", extra_origin, f"connector origin: {extra_origin}", "connector")
    return ("own_work", "self", "own work", "rules")


def _load_batch(index: LocalIndex, part: list[int]) -> list[dict]:
    marks = placeholders(len(part))
    rows = index.store.q(
        "SELECT v.id AS vid, v.item_id, v.source_id, v.extra, v.media_type,"  # noqa: S608
        " i.kind AS ikind, i.name, i.ref, i.path,"
        " s.kind AS skind, s.prefs,"
        " d.kind AS doc_kind, d.title AS doc_title, d.markdown, d.meta AS doc_meta,"
        " bo.bucket AS override_bucket"
        " FROM version v"
        " JOIN item i ON i.id = v.item_id"
        " JOIN source s ON s.id = v.source_id"
        " LEFT JOIN document d ON d.version_id = v.id"
        " LEFT JOIN bucket_override bo ON bo.item_id = v.item_id"
        f" WHERE v.id IN ({marks})",
        part,
    )
    kind_map = kinds.kinds_of(index, part)
    item_srcs = sorted({f"item:{r['item_id']}" for r in rows})
    project_map: dict[int, str] = {}
    if item_srcs:
        pmarks = placeholders(len(item_srcs))
        prows = index.store.q(
            f"SELECT src, dst FROM relation WHERE kind = 'same_project' AND src IN ({pmarks})"  # noqa: S608
            " ORDER BY id",
            item_srcs,
        )
        for pr in prows:
            src_str = str(pr["src"])
            if src_str.startswith("item:"):
                try:
                    iid = int(src_str[5:])
                except ValueError:
                    continue
                project_map[iid] = str(pr["dst"])
    out = []
    for r in rows:
        extra = loads(r["extra"]) or {}
        dirs, fname = _split_path(r["ref"], r["name"], r["path"])
        folder_path = extra.get("folder_path")
        if isinstance(folder_path, str) and folder_path.strip() and not third_party.marked(extra):
            fp_dirs = [
                p.strip().lower()
                for p in PurePosixPath(folder_path.replace("\\", "/")).parts
                if p.strip() not in ("", "/", ".")
            ]
            if fp_dirs:
                dirs = fp_dirs + dirs
        ik = kind_map.get(r["vid"])
        rule_kind = ik.kind if ik and ik.by != "none" else None
        out.append(
            {
                "dirs": dirs,
                "doc_kind": r["doc_kind"],
                "doc_meta": loads(r["doc_meta"]) or {},
                "doc_title": r["doc_title"],
                "ext": _file_ext(fname),
                "extra": extra,
                "fname": fname,
                "ikind": r["ikind"] or "",
                "item_id": r["item_id"],
                "markdown": r["markdown"] or "",
                "media_type": r["media_type"] or "",
                "name": r["name"] or "",
                "override_bucket": r["override_bucket"],
                "path": r["path"],
                "prefs": loads(r["prefs"]) or {},
                "project": project_map.get(r["item_id"], ""),
                "ref": r["ref"] or "",
                "rule_kind": rule_kind,
                "skind": r["skind"] or "",
                "source_id": r["source_id"],
                "vid": r["vid"],
            }
        )
    return out


def buckets_of(
    index: LocalIndex,
    vids: Iterable[int],
    *,
    persona: str | None = None,
) -> dict[int, ItemBucket]:
    """Classify each version in `vids` into its bucket, origin, and artifact
    class. Works synchronously before conversion/enrichment and refines once
    document/kind rows exist.

    When `persona` is omitted, reads the active persona dynamically from
    `index.get_status("persona")` so role switches take effect immediately
    across warm indexes and MCP tools with zero re-extraction.
    """
    unique = list(dict.fromkeys(vids))
    if not unique:
        return {}
    understand_schema.ensure(index.store)
    effective_persona = (
        personas.check_persona(persona) if persona is not None else personas.persona_of(index)
    )
    funder_rules = personas.policy_for(effective_persona).funder_confidential_rules
    out: dict[int, ItemBucket] = {}
    foreign_cache: dict[str, bool] = {}
    git_sources_by_repo = _git_sources_by_repo(index) if index.owner_emails else {}
    foreign_path_cache: dict[str, bool] = {}
    orcid_dois = _owner_orcid_dois(index)
    for start in range(0, len(unique), 500):
        part = unique[start : start + 500]
        for row in _load_batch(index, part):
            bucket, origin, reason, by = _classify_base(
                row,
                index=index,
                foreign_cache=foreign_cache,
                git_sources_by_repo=git_sources_by_repo,
                foreign_path_cache=foreign_path_cache,
                orcid_dois=orcid_dois,
                funder_rules=funder_rules,
            )
            ac = _artifact_class(
                origin=origin,
                item_kind=row["ikind"],
                doc_kind=row["doc_kind"],
                rule_kind=row["rule_kind"],
                dirs=row["dirs"],
                fname=row["fname"],
                ext=row["ext"],
            )
            base = ItemBucket(bucket, origin, ac, reason, by)
            ov = row["override_bucket"]
            if ov in BUCKETS:
                ov_origin = _origin_for_override(ov, base)
                ov_ac = _artifact_class(
                    origin=ov_origin,
                    item_kind=row["ikind"],
                    doc_kind=row["doc_kind"],
                    rule_kind=row["rule_kind"],
                    dirs=row["dirs"],
                    fname=row["fname"],
                    ext=row["ext"],
                )
                out[row["vid"]] = ItemBucket(ov, ov_origin, ov_ac, "set by user", "person")
            else:
                out[row["vid"]] = base
        for vid in part:
            if vid not in out:
                out[vid] = ItemBucket("own_work", "self", "working_asset", "default", "rules")
    return out


def bucket_of(index: LocalIndex, vid: int, *, persona: str | None = None) -> ItemBucket:
    """The bucket classification of one version."""
    return buckets_of(index, [vid], persona=persona)[vid]


def set_bucket_override(
    index: LocalIndex,
    item_id: int,
    bucket: str,
    *,
    publish: Callable[[str, dict], None] | None = None,
) -> ItemBucket:
    """Persist the user's explicit bucket choice for `item_id`. Survives new
    versions and re-indexing."""
    check_bucket(bucket)
    understand_schema.ensure(index.store)
    at = iso_seconds(index.clock())
    index.store.x(
        "INSERT INTO bucket_override (item_id, bucket, at) VALUES (?, ?, ?)"
        " ON CONFLICT (item_id) DO UPDATE SET bucket = excluded.bucket, at = excluded.at",
        (item_id, bucket, at),
    )
    row = index.store.one(
        "SELECT id FROM version WHERE item_id = ? ORDER BY n DESC LIMIT 1", (item_id,)
    )
    if row is not None:
        got = bucket_of(index, row[0])
    else:
        origin = _origin_for_override(
            bucket, ItemBucket("own_work", "self", "working_asset", "default", "rules")
        )
        got = ItemBucket(bucket, origin, "working_asset", "set by user", "person")
    if publish is not None:
        publish(
            "item.bucket",
            {
                "artifact_class": got.artifact_class,
                "bucket": got.bucket,
                "by": got.by,
                "origin": got.origin,
                "reason": got.reason,
                "ref": f"item:{item_id}",
            },
        )
    return got


def bucket_counts(index: LocalIndex, vids: Iterable[int]) -> dict[str, int]:
    """Count versions per bucket across `vids`."""
    counts = dict.fromkeys(BUCKET_IDS, 0)
    for ib in buckets_of(index, vids).values():
        counts[ib.bucket] = counts.get(ib.bucket, 0) + 1
    return counts
