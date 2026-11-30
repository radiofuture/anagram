"""Local CPU ONNX cross-encoder reranker for enclave Stage-1.5 screening.

`FastReranker` wraps `fastembed.rerank.cross_encoder.TextCrossEncoder` (ONNX
Runtime, no PyTorch) with `cache_dir` and `local_files_only=True` support so
the enclave loads only the exact fingerprinted model directory baked into the
sealed image with zero network access.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from pathlib import Path
from typing import Any

DEFAULT_MODEL = "Xenova/ms-marco-MiniLM-L-6-v2"


class RerankerError(Exception):
    pass


class FastReranker:
    """fastembed `TextCrossEncoder`, loaded lazily on first use."""

    name = "fastembed-rerank"

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        cache_dir: Path | None = None,
        *,
        local_files_only: bool = False,
    ) -> None:
        self.model = model
        self.cache_dir = cache_dir
        self.local_files_only = local_files_only
        self._engine: Any = None

    @property
    def model_id(self) -> str:
        return self.model

    def _load(self) -> Any:
        if self._engine is None:
            try:
                from fastembed.rerank.cross_encoder import TextCrossEncoder
            except ImportError as exc:
                raise RerankerError("fastembed is not installed") from exc
            kw: dict[str, Any] = {}
            if self.cache_dir is not None:
                kw["cache_dir"] = str(self.cache_dir)
            if self.local_files_only:
                kw["local_files_only"] = True
            try:
                self._engine = TextCrossEncoder(model_name=self.model, **kw)
            except Exception as exc:
                raise RerankerError(f"cannot load {self.model} ({type(exc).__name__})") from None
        return self._engine

    def rerank_pairs(
        self, pairs: Sequence[tuple[str, str]], *, batch_size: int = 32
    ) -> list[float]:
        """Score each `(query, document)` pair; fail closed on load/inference errors."""
        if not pairs:
            return []
        engine = self._load()
        try:
            raw_scores = list(engine.rerank_pairs(list(pairs), batch_size=batch_size))
        except Exception as exc:
            raise RerankerError(f"rerank failed for {self.model} ({type(exc).__name__})") from None
        if len(raw_scores) != len(pairs):
            raise RerankerError(
                f"{self.model} returned {len(raw_scores)} scores for {len(pairs)} pairs"
            )
        out: list[float] = []
        for s in raw_scores:
            val = float(s)
            if not math.isfinite(val):
                raise RerankerError(f"{self.model} returned non-finite rerank score")
            out.append(val)
        return out
