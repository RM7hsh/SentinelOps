"""Tests for ContextBudgetManager log deduplication and token savings."""

from sentinelops.llm.context_budget import ContextBudgetManager


def test_log_compression_collapses_repeated_storms() -> None:
    storm = "\n".join(
        [f"2026-12-14T00:50:{i:02d}Z app[{1000+i}]: ERROR timeout connecting to db" for i in range(50)]
    )
    compressed, stats = ContextBudgetManager.compress_logs(storm, max_chars=800)
    assert stats.collapsed_duplicates >= 40
    assert stats.compressed_tokens < stats.original_tokens
    assert "occurrences" in compressed


def test_domain_scoping_achieves_high_token_savings() -> None:
    savings = ContextBudgetManager.calculate_domain_savings(active_tool_count=4, total_prompt_tokens=2100)
    assert savings["reduction_pct"] >= 95
    assert savings["tokens_saved"] > 50000
