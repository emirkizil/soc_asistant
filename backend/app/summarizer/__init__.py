"""Sonuç özetleme katmanı (v3 Bölüm 9)."""
from app.summarizer.summarizer import (
    CARDINALITY_CEILING,
    RARE_FIELD_ALLOWLIST,
    RARE_FREQ_THRESHOLD,
    Summary,
    summarize_result,
)

__all__ = [
    "CARDINALITY_CEILING",
    "RARE_FIELD_ALLOWLIST",
    "RARE_FREQ_THRESHOLD",
    "Summary",
    "summarize_result",
]
