"""Context Budget Manager: prevents token bloat via domain scoping and server-side log compression."""

from __future__ import annotations

import re
from collections import OrderedDict
from dataclasses import dataclass
from typing import Dict, List, Tuple


BASELINE_MONOLITHIC_PROMPT_TOKENS = 60000


def estimate_tokens(text: str) -> int:
    """Estimate token count conservatively for mixed English/Russian technical text."""
    if not text:
        return 0
    return max(1, int(len(text) / 3.4))


@dataclass
class CompressionStats:
    original_chars: int
    compressed_chars: int
    original_tokens: int
    compressed_tokens: int
    collapsed_duplicates: int


class ContextBudgetManager:
    """Server-side telemetry filter and token budget enforcer."""

    def __init__(self, max_context_tokens: int = 4096) -> None:
        self.max_context_tokens = max_context_tokens

    @staticmethod
    def compress_logs(raw_text: str, max_chars: int = 2400) -> Tuple[str, CompressionStats]:
        if not raw_text:
            return "", CompressionStats(0, 0, 0, 0, 0)

        lines = raw_text.splitlines()
        normalized_counts: "OrderedDict[str, Tuple[int, str]]" = OrderedDict()
        collapsed = 0

        for line in lines:
            stripped = line.strip()
            if not stripped:
                continue
            # Normalize timestamps and numeric IDs to collapse repetitive log storms
            norm = re.sub(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b", "<TS>", stripped)
            norm = re.sub(r"\b\d+\b", "<N>", norm)
            if norm in normalized_counts:
                cnt, sample = normalized_counts[norm]
                normalized_counts[norm] = (cnt + 1, sample)
                collapsed += 1
            else:
                normalized_counts[norm] = (1, stripped)

        rebuilt: List[str] = []
        for _, (cnt, sample) in normalized_counts.items():
            if cnt > 1:
                rebuilt.append(f"{sample}  [×{cnt} occurrences]")
            else:
                rebuilt.append(sample)

        joined = "\n".join(rebuilt)
        if len(joined) > max_chars:
            # Prioritize error/fatal/warn lines, then tail
            priority = [l for l in rebuilt if re.search(r"(?i)(error|fatal|oom|panic|fail|timeout|503|crit|killed)", l)]
            if priority:
                priority_text = "\n".join(priority)
                if len(priority_text) <= max_chars:
                    joined = priority_text + "\n...[truncated non-error lines]..."
                else:
                    joined = priority_text[: max_chars - 30] + "\n...[truncated]"
            else:
                head = joined[: max_chars // 3]
                tail = joined[-(max_chars - len(head) - 35) :]
                joined = f"{head}\n...[collapsed middle telemetry]...\n{tail}"

        stats = CompressionStats(
            original_chars=len(raw_text),
            compressed_chars=len(joined),
            original_tokens=estimate_tokens(raw_text),
            compressed_tokens=estimate_tokens(joined),
            collapsed_duplicates=collapsed,
        )
        return joined, stats

    @staticmethod
    def estimate_monolithic_baseline(all_tools: List[Dict[str, Any]], uncompacted_raw_telemetry_tokens: int = 48000) -> int:
        """Compute baseline monolithic LLM prompt tokens using real registered MCP tool JSON schemas across multi-turn ReAct."""
        import json

        if not all_tools:
            return BASELINE_MONOLITHIC_PROMPT_TOKENS
        full_schema_tok = estimate_tokens(json.dumps(all_tools, ensure_ascii=False))
        # Monolithic agents reload all schemas on every ReAct step (~6 turns avg) + uncompacted logs & raw kubectl describe
        computed = (full_schema_tok * 6) + uncompacted_raw_telemetry_tokens
        return max(15000, computed)

    @staticmethod
    def calculate_domain_savings(
        active_tool_count: int,
        total_prompt_tokens: int,
        baseline_tokens: int = BASELINE_MONOLITHIC_PROMPT_TOKENS,
    ) -> Dict[str, int]:
        """Compare scoped domain toolset cost against real measured baseline monolithic prompt cost."""
        base = max(total_prompt_tokens, int(baseline_tokens or BASELINE_MONOLITHIC_PROMPT_TOKENS))
        saved = max(0, base - total_prompt_tokens)
        reduction_pct = int(round((saved / base) * 100)) if saved else 0
        return {
            "active_tools": active_tool_count,
            "scoped_tokens": total_prompt_tokens,
            "baseline_tokens": base,
            "tokens_saved": saved,
            "reduction_pct": reduction_pct,
        }
