"""Model context resolution and token-to-character budget helpers.

Context windows are expressed in tokens, while OASIS chunk sizes are expressed
in characters. Keep the conversion here so backends and orchestration never
conflate the two units again.
"""

from __future__ import annotations

import math
from typing import Any, Optional

from .. import config


def coerce_positive_int(value: Any) -> Optional[int]:
    """Return a positive integer from server metadata, or ``None`` when unusable."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return None
        number = int(value)
        return number if number > 0 else None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            number = float(text)
        except (ValueError, OverflowError):
            return None
        if not math.isfinite(number):
            return None
        number_int = int(number)
        return number_int if number_int > 0 else None
    return None


def resolve_declared_context_tokens(model: str) -> Optional[int]:
    """Per-model override from ``OASIS_MODEL_CTX_TOKENS`` (exact, then case-insensitive)."""
    overrides: dict[str, Any] = getattr(config, "MODEL_CTX_TOKENS", {}) or {}
    if not model:
        return None
    if model in overrides:
        return coerce_positive_int(overrides[model])
    lowered = model.strip().lower()
    for name, tokens in overrides.items():
        if str(name).strip().lower() == lowered:
            return coerce_positive_int(tokens)
    return None


def embedding_chunk_chars(
    tokens: Optional[int],
    *,
    chars_per_token: Optional[float] = None,
    usage: Optional[float] = None,
    max_chars: Optional[int] = None,
) -> int:
    """
    Convert an embedding context window (tokens) into a safe chunk size (characters).

    ``usage`` keeps headroom for tokenizer variance, ``chars_per_token`` converts
    tokens to characters, and ``max_chars`` caps retrieval cost/granularity.
    """
    context_tokens = coerce_positive_int(tokens)
    if context_tokens is None:
        return int(config.MAX_CHUNK_SIZE)

    cpt = float(chars_per_token if chars_per_token is not None else config.EMBED_CHARS_PER_TOKEN)
    ratio = float(usage if usage is not None else config.EMBED_CTX_USAGE)
    cap = int(max_chars if max_chars is not None else config.EMBEDDING_MAX_CHUNK_CHARS)
    floor = int(config.EMBEDDING_DETECTED_CHUNK_SIZE_MIN)

    computed = int(context_tokens * ratio * cpt)
    return max(floor, min(computed, max(floor, cap)))


__all__ = [
    "coerce_positive_int",
    "embedding_chunk_chars",
    "resolve_declared_context_tokens",
]
