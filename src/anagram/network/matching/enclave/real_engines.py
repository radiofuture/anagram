"""Real matching engines for the enclave (`anagram_pack_match.v1`):

- `fingerprint_model_path`: deterministic SHA-256 over a local model weight file
  or directory manifest inside the sealed image (rejecting missing/empty paths
  and symlinks escaping the root). Matches `spec/enclave-trust.md` section 3.6
  (`model.digest` is the `sha256:` of the weights).
- `check_local_judge_url`: strictly enforces loopback-only `http://127.0.0.1`,
  `http://[::1]`, or `http://localhost` (no external hosts, no `https://`, no
  URL credentials) so enclave lines can never leave the sealed machine.
- `OnnxEmbedder`: semantic stage-1 embeddings via offline `FastEmbedder`
  (`local_files_only=True`, `HF_HUB_OFFLINE=1`), always loading from the exact
  fingerprinted `model_path` directory, incorporating `[line["class"]]` context
  and peak-normalized `int8` quantization (`-127..127`).
- `LlmJointJudge`: stage-2 binary `"20-minute coffeehouse"` joint judge running
  either in-process (injectable `complete_fn` or local `llama_cpp` directly
  loading the fingerprinted `model_path` — failing fast at startup if
  `llama_cpp` is not installed) or against a loopback-only local
  OpenAI-compatible daemon inside the same attested confidential VM
  (`follow_redirects=False`, `trust_env=False`, no API keys), with greedy
  decoding (`temperature=0`), strict enum-only JSON parsing, fail-closed error
  handling, and privacy-safe failure counters/warnings (`stats()`).
- `real_engines(...)`: `EngineFactory` returning `(Vectors(OnnxEmbedder), LlmJointJudge)`
  with stage-1 `min_score` noise filtering and strict release descriptor checks.
- `engines_from_env(...)`: host helper that keeps `simulated_engines` as the
  default and opts into `real_engines` when `ANAGRAM_ENCLAVE_ENGINE=real`.
"""

from __future__ import annotations

import hashlib
import importlib
import importlib.util
import json
import logging
import math
import os
import re
import threading
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from anagram.core.canonical import JsonObject, canonical_json
from anagram.models.embed import DEFAULT_DIM as FASTEMBED_DIM
from anagram.models.embed import DEFAULT_MODEL as FASTEMBED_MODEL
from anagram.models.embed import EmbedderError, FastEmbedder
from anagram.models.rerank import DEFAULT_MODEL as FAST_RERANK_MODEL
from anagram.models.rerank import FastReranker, RerankerError
from anagram.network.matching.enclave.funnel import (
    DEFAULT_SCREEN_TOP_K,
    Embedder,
    EngineFactory,
    Engines,
    JointJudge,
    Reranker,
    Side,
    Vectors,
)
from anagram.network.matching.enclave.simulated_engines import simulated_engines
from anagram.network.matching.trust import descriptor as dsc

log = logging.getLogger(__name__)

DEFAULT_EMBED_MODEL = FASTEMBED_MODEL
DEFAULT_EMBED_DIM = FASTEMBED_DIM
MIN_EMBED_DIM = 1
MAX_EMBED_DIM = 16_384
MAX_EMBED_MODEL_NAME = 128
DEFAULT_SCREEN_MODEL = FAST_RERANK_MODEL
MAX_SCREEN_MODEL_NAME = 128
MIN_SCREEN_TOP_K = 1
MAX_SCREEN_TOP_K = 200
DEFAULT_MIN_SCORE = 0.30
DEFAULT_STAGE1_MAX_PEERS = 30
MIN_STAGE1_MAX_PEERS = 1
MAX_STAGE1_MAX_PEERS = 500
DEFAULT_TIMEOUT = 60.0
MIN_TIMEOUT = 1.0
MAX_TIMEOUT = 600.0
DEFAULT_JUDGE_GPU_LAYERS = 0
MAX_JUDGE_GPU_LAYERS = 1024
DEFAULT_JUDGE_CTX = 8192
MIN_JUDGE_CTX = 512
MAX_JUDGE_CTX = 131_072
MAX_JUDGE_THREADS = 1024
MAX_JUDGE_TOKENS = 224
MAX_JUDGE_BRIDGE_CHARS = 160
MIN_JUDGE_SCORE = 1
MAX_JUDGE_SCORE = 5
JUDGE_DESCRIPTOR_PREFIX = "anagram-llm-judge-v1:"
MAX_JUDGE_DESCRIPTOR_NAME = 128
JUDGE_PROMPT_VERSION = "coffeehouse.v3"

JUDGE_SYSTEM_PROMPT = (
    "You are the sealed matching judge for a scientific research network.\n"
    "Decide whether Person A and Person B have a specific, concrete, two-way"
    " reason to spend 20 minutes talking over coffee.\n"
    "Rules:\n"
    "- Each person lists what they OFFER and what they WANT, tagged with line class"
    " and allowed match types, and may include inferred READINGS (negative results,"
    " bottlenecks, trajectories, stages, or tacit skills) and top matched evergreen"
    " ARCHIVE cards (past solved problems, tacit skills, negative results, datasets,"
    " instruments, or resources).\n"
    "- Recognize three concrete complementarity mechanisms:\n"
    "  1. Capability / resource bridge: one person's offer or tacit skill directly"
    " unblocks the other's concrete need, bottleneck, method, dataset, material,"
    " instrument, replication, or supervision request.\n"
    "  2. Complementary subproblems: both people work on the same concrete scientific"
    " problem from different angles, methods, or subsystems where combining approaches"
    " advances both.\n"
    "  3. Negative-result bridge: one person's negative/null result reading directly"
    " informs or prevents wasted effort on the other's active problem, want, or bottleneck.\n"
    "- First, write concise internal scratchpad strings (<= 160 chars each; discarded inside"
    " the enclave and never released):\n"
    '  * `bridge_a`: the specific concrete benefit Person B provides to Person A, or "" if none.\n'
    '  * `bridge_b`: the specific concrete benefit Person A provides to Person B, or "" if none.\n'
    '- Set `fit_a` to "fit" ONLY if Person B\'s offers, wants, readings, or archive cards provide a'
    " concrete benefit to Person A via one of the three mechanisms above.\n"
    '- Set `fit_b` to "fit" ONLY if Person A\'s offers, wants, readings, or archive cards provide a'
    " concrete benefit to Person B via one of the three mechanisms above.\n"
    '- REJECT vague topical overlap: return "pass" if both people merely work in'
    " the same broad area (for example, both study cancer, both use machine learning,"
    " or both work in genomics) without a concrete complementary bridge.\n"
    '- If only one side benefits, return "pass" for the side that does not.\n'
    "- Set `score` to an integer 1..5 rating complementarity strength"
    " (1 = no concrete bridge / vague overlap, 3 = moderate concrete bridge,"
    " 5 = strong specific mutual complementarity).\n"
    "- Choose `type` strictly from the allowed match types listed in the user message.\n"
    "- Return ONLY a single JSON object with exact keys:"
    ' {"bridge_a": "<concise bridge or empty>", "bridge_b": "<concise bridge or empty>",'
    ' "fit_a": "fit"|"pass", "fit_b": "fit"|"pass", "score": 1..5, "type": "<allowed type>"}.'
    " Output no prose outside the JSON object and no extra keys."
)

_FENCE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.DOTALL | re.IGNORECASE)
_ENV_INT = re.compile(r"\A[+-]?[0-9]{1,9}\Z")
_ENV_FLOAT = re.compile(r"\A[+-]?[0-9]{1,9}(?:\.[0-9]{1,9})?\Z")
_FIT_VALUES = frozenset({"fit", "pass"})
_LEGACY_JUDGE_KEYS = frozenset({"fit_a", "fit_b", "type"})
_V3_JUDGE_KEYS = frozenset({"bridge_a", "bridge_b", "fit_a", "fit_b", "score", "type"})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_LOOPBACK_ERR = "judge must run inside the enclave on loopback only (127.0.0.1 / ::1 / localhost)"
_CHUNK_BYTES = 65536
# Thread-local one-shot startup digest cache scoped strictly to `engines_from_env()`
# so external callers cannot pass precomputed digests to bypass disk verification.
_STARTUP_DIGESTS = threading.local()


@contextmanager
def _with_startup_digests(digests: dict[Path, str]) -> Iterator[None]:
    prev = getattr(_STARTUP_DIGESTS, "map", None)
    _STARTUP_DIGESTS.map = dict(digests)
    try:
        yield
    finally:
        _STARTUP_DIGESTS.map = prev


def _fingerprint_or_startup_cached(path: Path) -> str:
    cached: dict[Path, str] | None = getattr(_STARTUP_DIGESTS, "map", None)
    if cached is not None and path in cached:
        return cached.pop(path)
    return fingerprint_model_path(path)


type EmbedFn = Callable[[Sequence[str]], list[list[float]]]
type CompleteFn = Callable[[str, str], str]
type RerankFn = Callable[[Sequence[tuple[str, str]]], list[float]]


def check_local_judge_url(url: str) -> str:
    """Validate that a local inference daemon URL points strictly to loopback
    HTTP (`http://127.0.0.1[:port]`, `http://[::1][:port]`, or
    `http://localhost[:port]`) with no userinfo, query, or fragment."""
    raw = url.strip()
    if not raw:
        raise ValueError(_LOOPBACK_ERR)
    parsed = urlsplit(raw)
    if parsed.scheme.lower() != "http":
        raise ValueError(_LOOPBACK_ERR)
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(_LOOPBACK_ERR)
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(_LOOPBACK_ERR) from exc
    host = (parsed.hostname or "").lower()
    if host not in _LOOPBACK_HOSTS:
        raise ValueError(_LOOPBACK_ERR)
    return raw.rstrip("/")


def _sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while chunk := fh.read(_CHUNK_BYTES):
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total


def _walk_model_dir(root: Path) -> list[tuple[str, str, int]]:
    entries: list[tuple[str, str, int]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        for name in dirnames:
            candidate = base / name
            if candidate.is_symlink():
                try:
                    resolved = candidate.resolve(strict=True)
                except OSError as exc:
                    raise ValueError(f"broken symlink in model directory: {candidate}") from exc
                if not resolved.is_relative_to(root):
                    raise ValueError(f"model directory symlink escapes root: {candidate}")
        for name in filenames:
            candidate = base / name
            if candidate.is_symlink():
                try:
                    resolved = candidate.resolve(strict=True)
                except OSError as exc:
                    raise ValueError(f"broken symlink in model directory: {candidate}") from exc
                if not resolved.is_relative_to(root):
                    raise ValueError(f"model directory symlink escapes root: {candidate}")
                target = resolved
            else:
                target = candidate
            if not target.is_file():
                continue
            file_hash, size = _sha256_file(target)
            rel = candidate.relative_to(root).as_posix()
            entries.append((rel, file_hash, size))
    entries.sort(key=lambda item: item[0])
    return entries


def fingerprint_model_path(path: Path) -> str:
    """Compute a deterministic canonical `sha256:<hex>` fingerprint over a
    local model weight file or directory inside the sealed image."""
    target = Path(path)
    if not target.exists():
        raise ValueError(f"model path does not exist: {target}")
    if target.is_file():
        file_hash, size = _sha256_file(target)
        if size == 0:
            raise ValueError(f"model weight file is empty: {target}")
        return f"sha256:{file_hash}"
    if target.is_dir():
        root = target.resolve(strict=True)
        entries = _walk_model_dir(root)
        if not entries or sum(size for _, _, size in entries) == 0:
            raise ValueError(f"model directory contains no non-empty weight files: {target}")
        manifest = canonical_json(
            {"files": [{"path": rel, "sha256": file_hash} for rel, file_hash, _ in entries]}
        )
        return "sha256:" + hashlib.sha256(manifest).hexdigest()
    raise ValueError(f"model path must be a regular file or directory: {target}")


def quantize_int8(vec: Sequence[float]) -> list[int]:
    """L2-normalize a float vector and quantize to `int8` (`-127..127`) using
    per-vector peak scaling so cosine similarity preserves full 8-bit dynamic
    range."""
    if not vec:
        return []
    clean = [float(x) if math.isfinite(x) else 0.0 for x in vec]
    norm = math.sqrt(sum(x * x for x in clean))
    if norm == 0.0:
        return [0] * len(clean)
    unit = [x / norm for x in clean]
    peak = max(abs(x) for x in unit)
    if peak == 0.0:
        return [0] * len(clean)
    scale = 127.0 / peak
    return [max(-127, min(127, round(x * scale))) for x in unit]


def format_line_for_embedding(line: JsonObject) -> str:
    """Include `[line["class"]]` context when present so embeddings distinguish
    instruments, datasets, materials, methods, and problems."""
    cls = line.get("class")
    text = str(line["text"])
    return f"[{cls}] {text}" if isinstance(cls, str) and cls else text


def _check_embed_dim(embed_dim: int) -> None:
    if type(embed_dim) is not int or not MIN_EMBED_DIM <= embed_dim <= MAX_EMBED_DIM:
        raise ValueError(f"embed_dim must be an integer in {MIN_EMBED_DIM}..{MAX_EMBED_DIM}")


def _check_embed_model(model: str) -> None:
    if (
        not isinstance(model, str)
        or not model
        or model != model.strip()
        or len(model) > MAX_EMBED_MODEL_NAME
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in model)
    ):
        raise ValueError(
            f"embed_model must be a non-empty trimmed string (<= {MAX_EMBED_MODEL_NAME} chars) "
            "without control chars"
        )


def _check_timeout(timeout: float) -> None:
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, int | float)
        or not math.isfinite(timeout)
        or not MIN_TIMEOUT <= float(timeout) <= MAX_TIMEOUT
    ):
        raise ValueError(f"timeout must be a finite number in {MIN_TIMEOUT}..{MAX_TIMEOUT}")


def _check_min_score(min_score: float) -> None:
    if (
        isinstance(min_score, bool)
        or not isinstance(min_score, int | float)
        or not math.isfinite(min_score)
        or not 0.0 <= float(min_score) <= 1.0
    ):
        raise ValueError("min_score must be a finite float in 0.0..1.0")


def _check_stage1_max_peers(stage1_max_peers: int | None) -> None:
    if stage1_max_peers is None:
        return
    if (
        type(stage1_max_peers) is not int
        or not MIN_STAGE1_MAX_PEERS <= stage1_max_peers <= MAX_STAGE1_MAX_PEERS
    ):
        raise ValueError(
            f"stage1_max_peers must be an integer in "
            f"{MIN_STAGE1_MAX_PEERS}..{MAX_STAGE1_MAX_PEERS} when set"
        )


def check_screen_model(model: str) -> None:
    if (
        not isinstance(model, str)
        or not model
        or model != model.strip()
        or len(model) > MAX_SCREEN_MODEL_NAME
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in model)
    ):
        raise ValueError(
            f"screen_model must be a non-empty trimmed string (<= {MAX_SCREEN_MODEL_NAME} chars) "
            "without control chars"
        )


_check_screen_model = check_screen_model


def _check_screen_top_k(screen_top_k: int | None) -> None:
    if screen_top_k is None:
        return
    if type(screen_top_k) is not int or not MIN_SCREEN_TOP_K <= screen_top_k <= MAX_SCREEN_TOP_K:
        raise ValueError(
            f"screen_top_k must be an integer in {MIN_SCREEN_TOP_K}..{MAX_SCREEN_TOP_K} when set"
        )


@dataclass
class OnnxReranker(Reranker):
    """Optional Stage-1.5 CPU ONNX cross-encoder reranker backed by offline
    `FastReranker` (`local_files_only=True`, `HF_HUB_OFFLINE=1`) or an
    injectable `rerank_fn` for offline tests.

    Always loads weights from the exact `model_path` directory that was
    fingerprinted (`digest == weights_sha256` per `spec/enclave-trust.md`
    section 3.6). Thread-safe for off-lock sweeps, with privacy-safe error
    handling and counters (`stats()`) that never log input texts or raw
    exception messages.
    """

    model: str = DEFAULT_SCREEN_MODEL
    model_path: Path | None = None
    rerank_fn: RerankFn | None = None
    name: str = field(init=False)
    weights_sha256: str | None = field(init=False)
    digest: str = field(init=False)
    batches: int = field(default=0, init=False)
    errors: int = field(default=0, init=False)
    _backend: FastReranker | None = field(default=None, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def __post_init__(self) -> None:
        check_screen_model(self.model)
        if self.rerank_fn is None:
            if self.model_path is None:
                raise ValueError(
                    "OnnxReranker requires model_path pointing to a local model directory"
                )
            if not self.model_path.is_dir():
                raise ValueError(
                    "OnnxReranker requires model_path to be a directory so the fingerprinted "
                    "and loaded model directories are identical"
                )
        self.name = self.model
        self.weights_sha256 = (
            _fingerprint_or_startup_cached(self.model_path) if self.model_path is not None else None
        )
        if self.weights_sha256 is not None:
            self.digest = self.weights_sha256
        else:
            meta = canonical_json({"model": self.model, "role": "screen"})
            self.digest = "sha256:" + hashlib.sha256(meta).hexdigest()

    def stats(self) -> dict[str, int]:
        """Privacy-safe health counters for the Stage-1.5 reranker."""
        with self._lock:
            return {"batches": self.batches, "errors": self.errors}

    def _record_error_locked(self, err_kind: str) -> ValueError:
        self.errors += 1
        log.warning(
            "enclave reranker failed (%s, model=%s; %d/%d errors)",
            err_kind,
            self.model,
            self.errors,
            self.batches,
        )
        return ValueError(f"reranker {self.model!r} failed ({err_kind})")

    def _ensure_backend_locked(self) -> FastReranker:
        if self._backend is None:
            offline_flag = os.environ.get("HF_HUB_OFFLINE", "").strip().lower()
            if offline_flag and offline_flag not in ("1", "true", "yes"):
                raise ValueError(
                    "enclave reranker requires offline mode (HF_HUB_OFFLINE=1); downloads disabled"
                )
            os.environ.setdefault("HF_HUB_OFFLINE", "1")
            if self.model_path is None or not self.model_path.is_dir():
                raise ValueError(
                    "OnnxReranker requires model_path pointing to a local model directory"
                )
            self._backend = FastReranker(
                model=self.model,
                cache_dir=self.model_path,
                local_files_only=True,
            )
        return self._backend

    def score_pairs(self, pairs: Sequence[tuple[str, str]]) -> list[float]:
        if not pairs:
            return []
        with self._lock:
            self.batches += 1
            try:
                if self.rerank_fn is not None:
                    raw = self.rerank_fn(pairs)
                else:
                    backend = self._ensure_backend_locked()
                    raw = backend.rerank_pairs(pairs)
            except (RerankerError, ValueError, RuntimeError, OSError, TypeError) as exc:
                raise self._record_error_locked(type(exc).__name__) from None
            if len(raw) != len(pairs):
                raise self._record_error_locked("length_mismatch") from None
            out: list[float] = []
            for s in raw:
                if isinstance(s, bool) or not isinstance(s, int | float) or not math.isfinite(s):
                    raise self._record_error_locked("non_finite_score") from None
                out.append(float(s))
            return out


@dataclass
class OnnxEmbedder(Embedder):
    """Semantic stage-1 embedder backed by offline `FastEmbedder` (ONNX Runtime)
    or an injectable `embed_fn` for offline tests.

    Always loads weights from the exact `model_path` directory that was
    fingerprinted (`digest == weights_sha256` per `spec/enclave-trust.md`
    section 3.6). Thread-safe for concurrent archive uploads and off-lock sweeps.
    """

    model: str = DEFAULT_EMBED_MODEL
    dim: int = DEFAULT_EMBED_DIM
    model_path: Path | None = None
    embed_fn: EmbedFn | None = None
    name: str = field(init=False)
    weights_sha256: str | None = field(init=False)
    digest: str = field(init=False)
    _backend: FastEmbedder | None = field(default=None, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def __post_init__(self) -> None:
        _check_embed_model(self.model)
        _check_embed_dim(self.dim)
        if self.embed_fn is None:
            if self.model_path is None:
                raise ValueError(
                    "OnnxEmbedder requires model_path pointing to a local model directory"
                )
            if not self.model_path.is_dir():
                raise ValueError(
                    "OnnxEmbedder requires model_path to be a directory so the fingerprinted "
                    "and loaded model directories are identical"
                )
        self.name = self.model
        self.weights_sha256 = (
            _fingerprint_or_startup_cached(self.model_path) if self.model_path is not None else None
        )
        if self.weights_sha256 is not None:
            self.digest = self.weights_sha256
        else:
            meta = canonical_json({"dim": self.dim, "model": self.model, "quant": "int8-peak"})
            self.digest = "sha256:" + hashlib.sha256(meta).hexdigest()

    def _raw_embed(self, texts: Sequence[str]) -> list[list[float]]:
        with self._lock:
            if self.embed_fn is not None:
                return self.embed_fn(texts)
            if self._backend is None:
                offline_flag = os.environ.get("HF_HUB_OFFLINE", "").strip().lower()
                if offline_flag and offline_flag not in ("1", "true", "yes"):
                    raise ValueError(
                        "enclave embedder requires offline mode (HF_HUB_OFFLINE=1); "
                        "downloads disabled"
                    )
                os.environ.setdefault("HF_HUB_OFFLINE", "1")
                if self.model_path is None or not self.model_path.is_dir():
                    raise ValueError(
                        "OnnxEmbedder requires model_path pointing to a local model directory"
                    )
                self._backend = FastEmbedder(
                    model=self.model,
                    dim=self.dim,
                    cache_dir=self.model_path,
                    local_files_only=True,
                )
            try:
                return self._backend.embed(texts)
            except EmbedderError as exc:
                raise ValueError(
                    f"embedder {self.model!r} failed (configured dim={self.dim}; "
                    f"check ANAGRAM_ENCLAVE_EMBED_DIM): {exc}"
                ) from exc

    def _quantize_checked(self, vec: Sequence[float]) -> list[int]:
        if len(vec) != self.dim:
            raise ValueError(
                f"embedder {self.model!r} returned {len(vec)}-dim vector, expected {self.dim}; "
                f"set ANAGRAM_ENCLAVE_EMBED_DIM={len(vec)}"
            )
        return quantize_int8(vec)

    def embed(self, text: str) -> list[int]:
        vectors = self._raw_embed([text])
        if len(vectors) != 1:
            raise ValueError(f"embedder {self.model!r} returned {len(vectors)} vectors for 1 input")
        return self._quantize_checked(vectors[0])

    def embed_line(self, line: JsonObject) -> list[int]:
        return self.embed(format_line_for_embedding(line))

    def embed_lines(self, lines: Sequence[JsonObject]) -> list[list[int]]:
        if not lines:
            return []
        texts = [format_line_for_embedding(line) for line in lines]
        vectors = self._raw_embed(texts)
        if len(vectors) != len(texts):
            raise ValueError(
                f"embedder {self.model!r} returned {len(vectors)} vectors for {len(texts)} inputs"
            )
        return [self._quantize_checked(v) for v in vectors]


def _format_archive_cards(cards: Sequence[JsonObject]) -> list[str]:
    lines = ["  Archive:"]
    for card in cards:
        kind = card.get("kind")
        cls = card.get("class")
        year = card.get("year")
        types = ", ".join(str(t) for t in (card.get("types") or ()))
        tag_parts = [p for p in (kind, cls) if isinstance(p, str) and p]
        tag = f"[{'/'.join(tag_parts)}] " if tag_parts else ""
        yr = f" ({year})" if type(year) is int else ""
        lines.append(f"  - {tag}{card['text']}{yr} (types: {types})")
    return lines


def _format_side(label: str, side: Side) -> str:
    lines = [f"{label}:"]
    lines.append("  Offers:")
    if side.offers:
        for ln in side.offers:
            cls = ln.get("class")
            prefix = f"[{cls}] " if isinstance(cls, str) and cls else ""
            types = ", ".join(str(t) for t in (ln.get("types") or ()))
            lines.append(f"  - {prefix}{ln['text']} (types: {types})")
    else:
        lines.append("  - (none)")
    lines.append("  Wants:")
    if side.wants:
        for ln in side.wants:
            cls = ln.get("class")
            prefix = f"[{cls}] " if isinstance(cls, str) and cls else ""
            types = ", ".join(str(t) for t in (ln.get("types") or ()))
            lines.append(f"  - {prefix}{ln['text']} (types: {types})")
    else:
        lines.append("  - (none)")
    if side.readings:
        lines.append("  Readings:")
        for reading in side.readings:
            rkind = reading.get("kind")
            conf = reading.get("confidence")
            tag = f"[{rkind}] " if isinstance(rkind, str) and rkind else ""
            suffix = f" (confidence: {conf})" if isinstance(conf, str) and conf else ""
            lines.append(f"  - {tag}{reading['text']}{suffix}")
    if side.archive_cards:
        lines.extend(_format_archive_cards(side.archive_cards))
    return "\n".join(lines)


def _format_side_bounded(label: str, side: Side, budget: int) -> str:
    """Deterministically fit one `Side` within `budget` chars, dropping tail
    (lowest-ranked) readings first, then tail archive cards, then slicing."""
    rendered = _format_side(label, side)
    if len(rendered) <= budget:
        return rendered
    readings = list(side.readings)
    cards = list(side.archive_cards)
    while readings and len(rendered) > budget:
        readings.pop()
        rendered = _format_side(label, Side(side.wants, side.offers, tuple(readings), tuple(cards)))
    while cards and len(rendered) > budget:
        cards.pop()
        rendered = _format_side(label, Side(side.wants, side.offers, tuple(readings), tuple(cards)))
    if len(rendered) > budget:
        return rendered[: max(0, budget)]
    return rendered


def build_judge_prompt(
    first: Side,
    second: Side,
    kinds: Sequence[str],
    *,
    max_chars: int | None = None,
) -> str:
    """Build the deterministic user message for the joint judge.

    When `max_chars` is provided and the full prompt exceeds it, both sides are
    symmetrically bounded to stay strictly within `max_chars`.
    """
    allowed = ", ".join(sorted(kinds))
    header = f"Allowed match types: {allowed}\n\n"
    full = f"{header}{_format_side('Person A', first)}\n\n{_format_side('Person B', second)}"
    if max_chars is None or len(full) <= max_chars:
        return full
    if max_chars <= len(header) + 2:
        return full[: max(0, max_chars)]
    side_budget = (max_chars - len(header) - 2) // 2
    side_a = _format_side_bounded("Person A", first, side_budget)
    side_b = _format_side_bounded("Person B", second, side_budget)
    return f"{header}{side_a}\n\n{side_b}"


def judge_json_schema(kinds: Sequence[str]) -> JsonObject:
    """Raw JSON Schema for the `coffeehouse.v3` judge verdict, using an
    explicit integer enum `[1, 2, 3, 4, 5]` for universal GBNF compatibility."""
    allowed = sorted(set(kinds)) if kinds else ["research_fit"]
    return {
        "additionalProperties": False,
        "properties": {
            "bridge_a": {"maxLength": MAX_JUDGE_BRIDGE_CHARS, "type": "string"},
            "bridge_b": {"maxLength": MAX_JUDGE_BRIDGE_CHARS, "type": "string"},
            "fit_a": {"enum": ["fit", "pass"], "type": "string"},
            "fit_b": {"enum": ["fit", "pass"], "type": "string"},
            "score": {"enum": [1, 2, 3, 4, 5], "type": "integer"},
            "type": {"enum": allowed, "type": "string"},
        },
        "required": ["bridge_a", "bridge_b", "fit_a", "fit_b", "score", "type"],
        "type": "object",
    }


def judge_response_format(kinds: Sequence[str]) -> JsonObject:
    """OpenAI-compatible `json_schema` `response_format` for loopback HTTP
    `/v1/chat/completions` servers."""
    return {
        "json_schema": {
            "name": "anagram_judge_verdict",
            "schema": judge_json_schema(kinds),
            "strict": True,
        },
        "type": "json_schema",
    }


def judge_llama_cpp_response_format(kinds: Sequence[str]) -> JsonObject:
    """`llama-cpp-python` `create_chat_completion` `response_format` that
    compiles `judge_json_schema(kinds)` into a strict GBNF grammar."""
    return {"schema": judge_json_schema(kinds), "type": "json_object"}


def _fail_closed(kinds: Sequence[str]) -> JsonObject:
    fallback = kinds[0] if kinds else "research_fit"
    return {"fit_a": "pass", "fit_b": "pass", "type": fallback}


def _parse_judge_reply_checked(content: object, kinds: Sequence[str]) -> tuple[JsonObject, bool]:
    """Parse and validate judge JSON output. Returns `(result, ok)` where
    `ok=False` means the reply was malformed and failed closed.

    Accepts either:
    - v3 6-key schema (`bridge_a`, `bridge_b`, `fit_a`, `fit_b`, `score`, `type`):
      validates `bridge_a`/`bridge_b` (`str`, `<= 160` chars) and strict `int`
      `score` (`1..5`), immediately discards `bridge_a`/`bridge_b` (hard
      privacy wall: never returned, logged, or stored), and returns
      `{"fit_a", "fit_b", "score", "type"}`; or
    - legacy 3-key schema (`fit_a`, `fit_b`, `type`): returns
      `{"fit_a", "fit_b", "type"}` (omitting `"score"`).

    Any extra keys (e.g., `"reason"`) or malformed fields fail closed.
    """
    if not isinstance(content, str):
        return _fail_closed(kinds), False
    text = content.strip()
    fence = _FENCE.match(text)
    if fence is not None:
        text = fence.group(1).strip()
    try:
        parsed = json.loads(text)
    except ValueError:
        return _fail_closed(kinds), False
    if not isinstance(parsed, dict):
        return _fail_closed(kinds), False
    keys = frozenset(parsed.keys())
    if keys not in (_LEGACY_JUDGE_KEYS, _V3_JUDGE_KEYS):
        return _fail_closed(kinds), False
    fit_a, fit_b, kind = parsed["fit_a"], parsed["fit_b"], parsed["type"]
    if (
        not isinstance(fit_a, str)
        or not isinstance(fit_b, str)
        or not isinstance(kind, str)
        or fit_a not in _FIT_VALUES
        or fit_b not in _FIT_VALUES
        or kind not in kinds
    ):
        return _fail_closed(kinds), False
    if keys == _LEGACY_JUDGE_KEYS:
        return {"fit_a": fit_a, "fit_b": fit_b, "type": kind}, True
    bridge_a, bridge_b, score = parsed["bridge_a"], parsed["bridge_b"], parsed["score"]
    if (
        not isinstance(bridge_a, str)
        or not isinstance(bridge_b, str)
        or len(bridge_a) > MAX_JUDGE_BRIDGE_CHARS
        or len(bridge_b) > MAX_JUDGE_BRIDGE_CHARS
        or type(score) is not int
        or not MIN_JUDGE_SCORE <= score <= MAX_JUDGE_SCORE
    ):
        return _fail_closed(kinds), False
    # Hard privacy wall: discard `bridge_a` and `bridge_b` immediately.
    return {"fit_a": fit_a, "fit_b": fit_b, "score": score, "type": kind}, True


def parse_judge_reply(content: object, kinds: Sequence[str]) -> JsonObject:
    """Strictly parse and validate judge JSON output; fail closed on any error."""
    result, _ = _parse_judge_reply_checked(content, kinds)
    return result


def _extract_choice_content(body: object) -> object:
    choices = body.get("choices") if isinstance(body, dict) else None
    if not isinstance(choices, list) or not choices:
        return None
    first_choice = choices[0]
    message = first_choice.get("message") if isinstance(first_choice, dict) else None
    return message.get("content") if isinstance(message, dict) else None


def judge_descriptor_name(model: str) -> str:
    """Canonical release descriptor name for an `LlmJointJudge` model."""
    if (
        not isinstance(model, str)
        or not model
        or model != model.strip()
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in model)
    ):
        raise ValueError(
            "judge model name must be a non-empty trimmed string without control chars"
        )
    if model.startswith(JUDGE_DESCRIPTOR_PREFIX):
        raise ValueError(f"judge model name must not repeat prefix {JUDGE_DESCRIPTOR_PREFIX!r}")
    name = f"{JUDGE_DESCRIPTOR_PREFIX}{model}"
    if len(name) > MAX_JUDGE_DESCRIPTOR_NAME:
        raise ValueError(f"judge descriptor name exceeds {MAX_JUDGE_DESCRIPTOR_NAME} characters")
    return name


def _check_judge_runtime_opts(
    n_gpu_layers: int,
    n_ctx: int,
    n_threads: int | None,
) -> None:
    if type(n_gpu_layers) is not int or not -1 <= n_gpu_layers <= MAX_JUDGE_GPU_LAYERS:
        raise ValueError(
            f"n_gpu_layers must be an integer in -1..{MAX_JUDGE_GPU_LAYERS} "
            "(0 for CPU, -1 for all GPU layers)"
        )
    if type(n_ctx) is not int or not MIN_JUDGE_CTX <= n_ctx <= MAX_JUDGE_CTX:
        raise ValueError(f"n_ctx must be an integer in {MIN_JUDGE_CTX}..{MAX_JUDGE_CTX}")
    if n_threads is not None and (
        type(n_threads) is not int or not 1 <= n_threads <= MAX_JUDGE_THREADS
    ):
        raise ValueError(f"n_threads must be an integer in 1..{MAX_JUDGE_THREADS} when set")


def _require_in_process_runtime(model_path: Path | None) -> None:
    if model_path is None or not model_path.is_file():
        raise ValueError("in-process judge requires model_path pointing to a local GGUF model file")
    if importlib.util.find_spec("llama_cpp") is None:
        raise RuntimeError(
            "in-process judge requires llama_cpp (llama-cpp-python); install it in the "
            "enclave image or configure loopback ANAGRAM_ENCLAVE_JUDGE_URL"
        )


@dataclass
class LlmJointJudge(JointJudge):
    """Deterministic in-enclave joint judge.

    Runs either in-process (via `complete_fn` for tests, or `llama_cpp` loading
    the fingerprinted `model_path` GGUF directly — failing fast at startup if
    `llama_cpp` is not installed) or against a loopback-only local
    OpenAI-compatible daemon inside the same attested confidential VM
    (`http://127.0.0.1`, `http://[::1]`, or `http://localhost`, with
    `follow_redirects=False`, `trust_env=False`, and zero external API keys;
    sound when the measured image launches the local daemon from the same
    `model_path`).

    `digest` equals `weights_sha256` (`spec/enclave-trust.md` section 3.6)
    whenever `model_path` is provided. Every fail-closed error increments
    `errors` / `error_reasons` and logs a privacy-safe warning so a broken
    judge never looks silently like "no matches".
    """

    model: str
    model_path: Path | None = None
    base_url: str | None = None
    complete_fn: CompleteFn | None = None
    timeout: float = DEFAULT_TIMEOUT
    transport: httpx.BaseTransport | None = None
    n_gpu_layers: int = DEFAULT_JUDGE_GPU_LAYERS
    n_ctx: int = DEFAULT_JUDGE_CTX
    n_threads: int | None = None
    name: str = ""
    weights_sha256: str | None = field(default=None, init=False)
    digest: str = ""
    decisions: int = field(default=0, init=False)
    errors: int = field(default=0, init=False)
    error_reasons: dict[str, int] = field(default_factory=dict, init=False)
    _client: httpx.Client | None = field(default=None, init=False, repr=False)
    _local_llm: object | None = field(default=None, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def __post_init__(self) -> None:
        _check_judge_runtime_opts(self.n_gpu_layers, self.n_ctx, self.n_threads)
        _check_timeout(self.timeout)
        if self.base_url is not None and self.complete_fn is not None:
            raise ValueError("specify either base_url or complete_fn, not both")
        if self.base_url is not None:
            self.base_url = check_local_judge_url(self.base_url)
        if self.model_path is None and self.complete_fn is None and self.transport is None:
            raise ValueError("LlmJointJudge requires model_path pointing to local model weights")
        if self.base_url is None and self.complete_fn is None:
            _require_in_process_runtime(self.model_path)
        if self.model_path is not None:
            self.weights_sha256 = _fingerprint_or_startup_cached(self.model_path)
        if not self.name:
            self.name = judge_descriptor_name(self.model)
        if not self.digest:
            if self.weights_sha256 is not None:
                self.digest = self.weights_sha256
            else:
                meta = canonical_json(
                    {
                        "model": self.model,
                        "name": self.name,
                        "prompt_version": JUDGE_PROMPT_VERSION,
                    }
                )
                self.digest = "sha256:" + hashlib.sha256(meta).hexdigest()

    def stats(self) -> dict[str, object]:
        """Privacy-safe health counters distinguishing broken judge from no matches."""
        with self._lock:
            return {
                "decisions": self.decisions,
                "error_reasons": dict(self.error_reasons),
                "errors": self.errors,
            }

    def _record_error(self, reason: str, kinds: Sequence[str]) -> JsonObject:
        self.errors += 1
        self.error_reasons[reason] = self.error_reasons.get(reason, 0) + 1
        log.warning(
            "enclave judge failed closed (%s; %d/%d errors)",
            reason,
            self.errors,
            self.decisions,
        )
        return _fail_closed(kinds)

    def _prompt_char_budget(self) -> int:
        """Derive a conservative user-prompt character cap from `self.n_ctx`
        leaving headroom for `JUDGE_SYSTEM_PROMPT`, chat template tokens, and
        the bounded `MAX_JUDGE_TOKENS` JSON reply."""
        sys_tokens = math.ceil(len(JUDGE_SYSTEM_PROMPT) / 3.0)
        remaining_tokens = self.n_ctx - sys_tokens - MAX_JUDGE_TOKENS - 128
        return max(256, int(remaining_tokens * 2.5))

    def _endpoint(self) -> str:
        if self.base_url is None:
            raise ValueError("base_url is not configured")
        base = self.base_url.rstrip("/")
        return f"{base}/chat/completions" if base.endswith("/v1") else f"{base}/v1/chat/completions"

    def _http(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(
                headers={"Content-Type": "application/json"},
                timeout=self.timeout,
                transport=self.transport,
                follow_redirects=False,
                trust_env=False,
            )
        return self._client

    def close(self) -> None:
        with self._lock:
            if self._client is not None:
                self._client.close()
                self._client = None
            self._local_llm = None

    def _decide_local_runtime(self, user_prompt: str, kinds: Sequence[str]) -> object:
        if self.model_path is None or not self.model_path.is_file():
            raise ValueError("in-process judge runtime requires a local GGUF model file")
        if self._local_llm is None:
            llama_mod = importlib.import_module("llama_cpp")
            kwargs: dict[str, object] = {
                "model_path": str(self.model_path),
                "n_ctx": self.n_ctx,
                "n_gpu_layers": self.n_gpu_layers,
                "verbose": False,
            }
            if self.n_threads is not None:
                kwargs["n_threads"] = self.n_threads
            self._local_llm = llama_mod.Llama(**kwargs)
        completion_fn = getattr(self._local_llm, "create_chat_completion", None)
        if not callable(completion_fn):
            raise TypeError("local judge runtime lacks create_chat_completion")
        body = completion_fn(
            max_tokens=MAX_JUDGE_TOKENS,
            messages=[
                {"content": JUDGE_SYSTEM_PROMPT, "role": "system"},
                {"content": user_prompt, "role": "user"},
            ],
            response_format=judge_llama_cpp_response_format(kinds),
            temperature=0.0,
        )
        return _extract_choice_content(body)

    def _invoke_backend(self, user_prompt: str, kinds: Sequence[str]) -> tuple[object, str | None]:
        """Run the configured inference backend. Returns `(content, error_reason)`."""
        if self.complete_fn is not None:
            try:
                return self.complete_fn(JUDGE_SYSTEM_PROMPT, user_prompt), None
            except (RuntimeError, ValueError, OSError, TypeError, KeyError):
                return None, "runtime_error"
        if self.base_url is None:
            try:
                return self._decide_local_runtime(user_prompt, kinds), None
            except (RuntimeError, ValueError, OSError, TypeError, KeyError):
                return None, "runtime_error"
        payload: JsonObject = {
            "max_tokens": MAX_JUDGE_TOKENS,
            "messages": [
                {"content": JUDGE_SYSTEM_PROMPT, "role": "system"},
                {"content": user_prompt, "role": "user"},
            ],
            "model": self.model,
            "response_format": judge_response_format(kinds),
            "temperature": 0,
        }
        try:
            response = self._http().post(self._endpoint(), json=payload)
            response.raise_for_status()
            return _extract_choice_content(response.json()), None
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            return None, "http_error"

    def decide_checked(self, first: Side, second: Side, kinds: list[str]) -> tuple[JsonObject, str]:
        """Run one judge call and return `(verdict, status)` where `status` is:
        - `"ok"`: valid enum-only verdict parsed cleanly;
        - `"invalid_reply"`: deterministic malformed/non-JSON model output;
        - `"transient_error"`: runtime exception or loopback HTTP/timeout failure.
        """
        overridden_decide = (
            type(self).decide is not LlmJointJudge.decide or "decide" in self.__dict__
        )
        overridden_checked = (
            type(self).decide_checked is not LlmJointJudge.decide_checked
            or "decide_checked" in self.__dict__
        )
        if overridden_decide and not overridden_checked:
            return self.decide(first, second, kinds), "ok"
        with self._lock:
            self.decisions += 1
            if not kinds:
                return self._record_error("empty_kinds", kinds), "invalid_reply"
            user_prompt = build_judge_prompt(
                first, second, kinds, max_chars=self._prompt_char_budget()
            )
            content, err_reason = self._invoke_backend(user_prompt, kinds)
            if err_reason is not None:
                return self._record_error(err_reason, kinds), "transient_error"
            result, ok = _parse_judge_reply_checked(content, kinds)
            if ok:
                return result, "ok"
            return self._record_error("invalid_reply", kinds), "invalid_reply"

    def decide(self, first: Side, second: Side, kinds: list[str]) -> JsonObject:
        result, _ = self.decide_checked(first, second, kinds)
        return result


def real_model_descriptors(
    embedder: OnnxEmbedder,
    judge: LlmJointJudge,
    screen: OnnxReranker | None = None,
) -> list[JsonObject]:
    """The `model` descriptors of a release that runs `embedder`, `judge`,
    and optional `screen` cross-encoder reranker."""
    docs: list[JsonObject] = [
        {
            "body": {"digest": embedder.digest, "name": embedder.name, "role": "embed"},
            "kind": "model",
            "schema": dsc.SCHEMA,
        },
        {
            "body": {"digest": judge.digest, "name": judge.name, "role": "judge"},
            "kind": "model",
            "schema": dsc.SCHEMA,
        },
    ]
    if screen is not None:
        docs.append(
            {
                "body": {"digest": screen.digest, "name": screen.name, "role": "screen"},
                "kind": "model",
                "schema": dsc.SCHEMA,
            }
        )
    return docs


def _resolve_screen_config(
    screen_model: str | None,
    screen_model_path: Path | None,
    screen_fn: RerankFn | None,
    screen_top_k: int | None,
) -> tuple[str | None, int | None]:
    _check_screen_top_k(screen_top_k)
    if screen_model is None and screen_model_path is None and screen_fn is None:
        return None, None
    resolved_model = screen_model if screen_model is not None else DEFAULT_SCREEN_MODEL
    _check_screen_model(resolved_model)
    if screen_fn is None:
        if screen_model_path is None:
            raise ValueError(
                "real_engines requires screen_model_path pointing to a local model directory"
            )
        if not screen_model_path.is_dir():
            raise ValueError(
                "real_engines requires screen_model_path to be a directory so the "
                "fingerprinted and loaded model directories are identical"
            )
    return resolved_model, DEFAULT_SCREEN_TOP_K if screen_top_k is None else screen_top_k


def _check_strict_model_descriptors(
    models: Iterable[JsonObject],
    embedder: OnnxEmbedder,
    judge: LlmJointJudge,
    screen: OnnxReranker | None,
) -> None:
    model_list = list(models)
    by_role = {d["body"]["role"]: d["body"] for d in model_list}
    embed_body = by_role.get("embed")
    if embed_body is None or embed_body["name"] != embedder.name:
        raise ValueError("the release names no embedding model that this build runs")
    if embed_body["digest"] != embedder.digest:
        raise ValueError("embedding model digest differs from the descriptor")
    judge_body = by_role.get("judge")
    if judge_body is None or judge_body["name"] != judge.name:
        raise ValueError("the release names no judge that this build runs")
    if judge_body["digest"] != judge.digest:
        raise ValueError("judge digest differs from the descriptor")
    screen_descs = [d["body"] for d in model_list if d["body"]["role"] == "screen"]
    if screen is not None:
        if len(screen_descs) != 1 or screen_descs[0]["name"] != screen.name:
            raise ValueError("the release names no screen reranker that this build runs")
        if screen_descs[0]["digest"] != screen.digest:
            raise ValueError("screen reranker digest differs from the descriptor")
    elif screen_descs:
        raise ValueError("the release declares a screen reranker that this build does not run")


def _build_real_engines(  # noqa: PLR0913 - internal shared factory builder
    judge_model: str,
    *,
    judge_url: str | None = None,
    judge_model_path: Path | None = None,
    judge_complete_fn: CompleteFn | None = None,
    embed_model: str = DEFAULT_EMBED_MODEL,
    embed_dim: int = DEFAULT_EMBED_DIM,
    embed_model_path: Path | None = None,
    embed_fn: EmbedFn | None = None,
    screen_model: str | None = None,
    screen_model_path: Path | None = None,
    screen_fn: RerankFn | None = None,
    screen_top_k: int | None = None,
    judge_transport: httpx.BaseTransport | None = None,
    judge_timeout: float = DEFAULT_TIMEOUT,
    min_score: float = DEFAULT_MIN_SCORE,
    stage1_max_peers: int | None = DEFAULT_STAGE1_MAX_PEERS,
    strict_descriptors: bool = True,
    n_gpu_layers: int = DEFAULT_JUDGE_GPU_LAYERS,
    n_ctx: int = DEFAULT_JUDGE_CTX,
    n_threads: int | None = None,
    startup_digests: dict[Path, str] | None = None,
) -> EngineFactory:
    _check_embed_model(embed_model)
    _check_embed_dim(embed_dim)
    judge_descriptor_name(judge_model)
    _check_timeout(judge_timeout)
    _check_judge_runtime_opts(n_gpu_layers, n_ctx, n_threads)
    _check_min_score(min_score)
    _check_stage1_max_peers(stage1_max_peers)
    resolved_screen_model, resolved_screen_top_k = _resolve_screen_config(
        screen_model, screen_model_path, screen_fn, screen_top_k
    )
    validated_url = check_local_judge_url(judge_url) if judge_url is not None else None
    if embed_fn is None:
        if embed_model_path is None:
            raise ValueError(
                "real_engines requires embed_model_path pointing to a local model directory"
            )
        if not embed_model_path.is_dir():
            raise ValueError(
                "real_engines requires embed_model_path to be a directory so the fingerprinted "
                "and loaded model directories are identical"
            )
    if judge_complete_fn is None and judge_transport is None and judge_model_path is None:
        raise ValueError("real_engines requires judge_model_path pointing to local model weights")
    if validated_url is None and judge_complete_fn is None:
        _require_in_process_runtime(judge_model_path)

    # Consume startup-fingerprinted digests at most once; subsequent calls re-hash from disk.
    pending_digests = dict(startup_digests) if startup_digests else None

    def _construct() -> tuple[OnnxEmbedder, LlmJointJudge, OnnxReranker | None]:
        embedder = OnnxEmbedder(
            model=embed_model,
            dim=embed_dim,
            model_path=embed_model_path,
            embed_fn=embed_fn,
        )
        judge = LlmJointJudge(
            model=judge_model,
            model_path=judge_model_path,
            base_url=validated_url,
            complete_fn=judge_complete_fn,
            timeout=judge_timeout,
            transport=judge_transport,
            n_gpu_layers=n_gpu_layers,
            n_ctx=n_ctx,
            n_threads=n_threads,
        )
        screen = (
            OnnxReranker(
                model=resolved_screen_model,
                model_path=screen_model_path,
                rerank_fn=screen_fn,
            )
            if resolved_screen_model is not None
            else None
        )
        return embedder, judge, screen

    def factory(models: Iterable[JsonObject]) -> Engines:
        nonlocal pending_digests
        digests_for_call = pending_digests
        pending_digests = None
        if digests_for_call:
            with _with_startup_digests(digests_for_call):
                embedder, judge, screen = _construct()
        else:
            embedder, judge, screen = _construct()
        if strict_descriptors:
            _check_strict_model_descriptors(models, embedder, judge, screen)
        return Engines(
            Vectors(embedder),
            judge,
            min_score=min_score,
            stage1_max_peers=stage1_max_peers,
            screen=screen,
            screen_top_k=resolved_screen_top_k,
        )

    return factory


def real_engines(  # noqa: PLR0913 - explicit configuration of real embedder, reranker, and judge
    judge_model: str,
    *,
    judge_url: str | None = None,
    judge_model_path: Path | None = None,
    judge_complete_fn: CompleteFn | None = None,
    embed_model: str = DEFAULT_EMBED_MODEL,
    embed_dim: int = DEFAULT_EMBED_DIM,
    embed_model_path: Path | None = None,
    embed_fn: EmbedFn | None = None,
    screen_model: str | None = None,
    screen_model_path: Path | None = None,
    screen_fn: RerankFn | None = None,
    screen_top_k: int | None = None,
    judge_transport: httpx.BaseTransport | None = None,
    judge_timeout: float = DEFAULT_TIMEOUT,
    min_score: float = DEFAULT_MIN_SCORE,
    stage1_max_peers: int | None = DEFAULT_STAGE1_MAX_PEERS,
    strict_descriptors: bool = True,
    n_gpu_layers: int = DEFAULT_JUDGE_GPU_LAYERS,
    n_ctx: int = DEFAULT_JUDGE_CTX,
    n_threads: int | None = None,
) -> EngineFactory:
    """Build an `EngineFactory` backed by `OnnxEmbedder`, optional `OnnxReranker`,
    and `LlmJointJudge`."""
    return _build_real_engines(
        judge_model,
        judge_url=judge_url,
        judge_model_path=judge_model_path,
        judge_complete_fn=judge_complete_fn,
        embed_model=embed_model,
        embed_dim=embed_dim,
        embed_model_path=embed_model_path,
        embed_fn=embed_fn,
        screen_model=screen_model,
        screen_model_path=screen_model_path,
        screen_fn=screen_fn,
        screen_top_k=screen_top_k,
        judge_transport=judge_transport,
        judge_timeout=judge_timeout,
        min_score=min_score,
        stage1_max_peers=stage1_max_peers,
        strict_descriptors=strict_descriptors,
        n_gpu_layers=n_gpu_layers,
        n_ctx=n_ctx,
        n_threads=n_threads,
    )


def _parse_env_int(source: Mapping[str, str], name: str, default: int) -> int:
    raw = source.get(name, "").strip()
    if not raw:
        return default
    if not _ENV_INT.match(raw):
        raise ValueError(f"{name} must be an ASCII integer, got {raw!r}")
    return int(raw)


def _parse_optional_env_int(source: Mapping[str, str], name: str) -> int | None:
    raw = source.get(name, "").strip()
    if not raw:
        return None
    if not _ENV_INT.match(raw):
        raise ValueError(f"{name} must be an ASCII integer, got {raw!r}")
    return int(raw)


def _parse_env_float(source: Mapping[str, str], name: str, default: float) -> float:
    raw = source.get(name, "").strip()
    if not raw:
        return default
    if not _ENV_FLOAT.match(raw):
        raise ValueError(f"{name} must be an ASCII decimal number, got {raw!r}")
    return float(raw)


def engines_from_env(env: Mapping[str, str] | None = None) -> EngineFactory:
    """Choose the enclave engine factory from environment variables.

    Defaults to `simulated_engines`. Opt in to real in-enclave semantic/LLM
    engines with `ANAGRAM_ENCLAVE_ENGINE=real`, `ANAGRAM_ENCLAVE_JUDGE_MODEL`,
    `ANAGRAM_ENCLAVE_EMBED_MODEL_PATH` (directory fingerprinted and loaded by
    `FastEmbedder`), and `ANAGRAM_ENCLAVE_JUDGE_MODEL_PATH` (plus optional
    loopback-only `ANAGRAM_ENCLAVE_JUDGE_URL`; omit to run the local GGUF
    weights directly in-process via `llama_cpp`, which refuses to start if
    `llama_cpp` is not installed). Optional Stage-1.5 cross-encoder reranker:
    `ANAGRAM_ENCLAVE_SCREEN_MODEL`, `ANAGRAM_ENCLAVE_SCREEN_MODEL_PATH`
    (directory fingerprinted and loaded by `FastReranker`), and
    `ANAGRAM_ENCLAVE_SCREEN_TOP_K` (default `12`, integer in `1..200`).
    Optional embedder & Stage-1 tuning:
    `ANAGRAM_ENCLAVE_EMBED_MODEL` (default `BAAI/bge-small-en-v1.5`),
    `ANAGRAM_ENCLAVE_EMBED_DIM` (default `384`; must match the model's vector
    dimension), `ANAGRAM_ENCLAVE_MIN_SCORE` (default `0.30`), and
    `ANAGRAM_ENCLAVE_STAGE1_MAX_PEERS` (default `30`, integer in `1..500`).
    Optional llama.cpp / judge tuning: `ANAGRAM_ENCLAVE_JUDGE_GPU_LAYERS`
    (default 0 for CPU, -1 for full GPU), `ANAGRAM_ENCLAVE_JUDGE_CTX` (default
    8192), `ANAGRAM_ENCLAVE_JUDGE_THREADS` (positive integer when set), and
    `ANAGRAM_ENCLAVE_JUDGE_TIMEOUT` (default `60.0`, finite float in
    `1.0..600.0`).
    """
    source = os.environ if env is None else env
    mode = source.get("ANAGRAM_ENCLAVE_ENGINE", "simulated").strip().lower()
    if mode in ("", "simulated"):
        return simulated_engines
    if mode != "real":
        raise ValueError(f"unknown ANAGRAM_ENCLAVE_ENGINE mode: {mode!r}")
    judge_model = source.get("ANAGRAM_ENCLAVE_JUDGE_MODEL", "").strip()
    embed_path_raw = source.get("ANAGRAM_ENCLAVE_EMBED_MODEL_PATH", "").strip()
    judge_path_raw = source.get("ANAGRAM_ENCLAVE_JUDGE_MODEL_PATH", "").strip()
    if not judge_model or not embed_path_raw or not judge_path_raw:
        raise ValueError(
            "ANAGRAM_ENCLAVE_ENGINE=real requires ANAGRAM_ENCLAVE_JUDGE_MODEL, "
            "ANAGRAM_ENCLAVE_EMBED_MODEL_PATH, and ANAGRAM_ENCLAVE_JUDGE_MODEL_PATH"
        )
    embed_model_path = Path(embed_path_raw)
    judge_model_path = Path(judge_path_raw)
    # Fail closed immediately on missing/empty/escaping model weight files,
    # and reuse the freshly computed startup digests once in `_build_real_engines`.
    embed_digest = fingerprint_model_path(embed_model_path)
    judge_digest = fingerprint_model_path(judge_model_path)
    startup_digests: dict[Path, str] = {
        embed_model_path: embed_digest,
        judge_model_path: judge_digest,
    }
    screen_model_raw = source.get("ANAGRAM_ENCLAVE_SCREEN_MODEL", "").strip()
    screen_path_raw = source.get("ANAGRAM_ENCLAVE_SCREEN_MODEL_PATH", "").strip()
    screen_top_k = _parse_optional_env_int(source, "ANAGRAM_ENCLAVE_SCREEN_TOP_K")
    _check_screen_top_k(screen_top_k)
    screen_model: str | None = None
    screen_model_path: Path | None = None
    if screen_model_raw or screen_path_raw:
        if not screen_model_raw or not screen_path_raw:
            raise ValueError(
                "ANAGRAM_ENCLAVE_SCREEN_MODEL and ANAGRAM_ENCLAVE_SCREEN_MODEL_PATH "
                "must both be set when configuring a screen reranker"
            )
        screen_model = screen_model_raw
        screen_model_path = Path(screen_path_raw)
        startup_digests[screen_model_path] = fingerprint_model_path(screen_model_path)
    judge_url_raw = source.get("ANAGRAM_ENCLAVE_JUDGE_URL", "").strip()
    judge_url = check_local_judge_url(judge_url_raw) if judge_url_raw else None
    embed_model = source.get("ANAGRAM_ENCLAVE_EMBED_MODEL", DEFAULT_EMBED_MODEL).strip()
    embed_dim = _parse_env_int(source, "ANAGRAM_ENCLAVE_EMBED_DIM", DEFAULT_EMBED_DIM)
    min_score = _parse_env_float(source, "ANAGRAM_ENCLAVE_MIN_SCORE", DEFAULT_MIN_SCORE)
    stage1_max_peers = _parse_env_int(
        source, "ANAGRAM_ENCLAVE_STAGE1_MAX_PEERS", DEFAULT_STAGE1_MAX_PEERS
    )
    judge_timeout = _parse_env_float(source, "ANAGRAM_ENCLAVE_JUDGE_TIMEOUT", DEFAULT_TIMEOUT)
    n_gpu_layers = _parse_env_int(
        source, "ANAGRAM_ENCLAVE_JUDGE_GPU_LAYERS", DEFAULT_JUDGE_GPU_LAYERS
    )
    n_ctx = _parse_env_int(source, "ANAGRAM_ENCLAVE_JUDGE_CTX", DEFAULT_JUDGE_CTX)
    n_threads = _parse_optional_env_int(source, "ANAGRAM_ENCLAVE_JUDGE_THREADS")
    return _build_real_engines(
        judge_model=judge_model,
        judge_url=judge_url,
        judge_model_path=judge_model_path,
        embed_model=embed_model or DEFAULT_EMBED_MODEL,
        embed_dim=embed_dim,
        embed_model_path=embed_model_path,
        screen_model=screen_model,
        screen_model_path=screen_model_path,
        screen_top_k=screen_top_k,
        judge_timeout=judge_timeout,
        min_score=min_score,
        stage1_max_peers=stage1_max_peers,
        n_gpu_layers=n_gpu_layers,
        n_ctx=n_ctx,
        n_threads=n_threads,
        startup_digests=startup_digests,
    )
