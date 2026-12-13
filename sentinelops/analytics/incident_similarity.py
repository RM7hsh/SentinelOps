"""Historical Incident Similarity Engine: matches new incidents against past resolved RCAs."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any, Dict, List, Tuple


class IncidentSimilarityMatcher:
    """Computes cosine similarity over historical SQLite incident records to accelerate triage."""

    @staticmethod
    def _tokens(text: str) -> List[str]:
        return re.findall(r"[a-zа-яё0-9_.-]{2,}", (text or "").lower())

    @classmethod
    def _vec(cls, text: str) -> Tuple[Dict[str, float], float]:
        toks = cls._tokens(text)
        if not toks:
            return {}, 1.0
        tf = Counter(toks)
        total = float(len(toks))
        vec = {k: v / total for k, v in tf.items()}
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        return vec, norm

    @classmethod
    def find_similar(
        cls,
        query_title: str,
        query_description: str,
        history: List[Dict[str, Any]],
        top_k: int = 3,
        min_score: float = 0.15,
    ) -> List[Dict[str, Any]]:
        q_vec, q_norm = cls._vec(f"{query_title} {query_description}")
        if not q_vec:
            return []

        matches: List[Tuple[float, Dict[str, Any]]] = []
        for inc in history:
            if inc.get("status") != "resolved":
                continue
            blob = f"{inc.get('title', '')} {inc.get('description', '')} {inc.get('target_host', '')}"
            d_vec, d_norm = cls._vec(blob)
            dot = sum(q_vec[k] * d_vec.get(k, 0.0) for k in q_vec)
            score = round(dot / (q_norm * d_norm), 4)
            if score >= min_score:
                matches.append(
                    (
                        score,
                        {
                            "incident_id": inc.get("id"),
                            "title": inc.get("title"),
                            "target_host": inc.get("target_host"),
                            "similarity": score,
                            "mttr_seconds": inc.get("mttr_seconds", 0),
                        },
                    )
                )

        matches.sort(key=lambda x: x[0], reverse=True)
        return [m for _, m in matches[:top_k]]
