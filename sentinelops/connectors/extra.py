"""NetBox DCIM/IPAM, Grafana Tempo Tracing, and TF-IDF Runbook Search connectors."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any, Dict, List, Tuple

import httpx


class NetBoxConnector:
    """Read-only DCIM/IPAM lookup against NetBox REST API."""

    def __init__(self, base_url: str, token: str = "", timeout: float = 5.0) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.token = (token or "").strip()
        self.timeout = timeout

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.token)

    def lookup(self, query: str) -> Dict[str, Any]:
        if not self.configured:
            return {"ok": False, "error": "NetBox URL or token not configured"}
        headers = {"Authorization": self.token if self.token.startswith("Token ") or self.token.startswith("Bearer ") else f"Token {self.token}"}
        try:
            with httpx.Client(timeout=self.timeout, verify=False) as client:
                devs = client.get(f"{self.base_url}/dcim/devices/", params={"q": query, "limit": 5}, headers=headers).json()
                ips = client.get(f"{self.base_url}/ipam/ip-addresses/", params={"q": query, "limit": 5}, headers=headers).json()
            return {
                "ok": True,
                "devices": [
                    {"name": d.get("name"), "role": (d.get("role") or {}).get("name"), "site": (d.get("site") or {}).get("name")}
                    for d in devs.get("results", [])
                ],
                "ip_addresses": [
                    {"address": i.get("address"), "dns_name": i.get("dns_name"), "description": i.get("description")}
                    for i in ips.get("results", [])
                ],
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}


class TempoConnector:
    """Read-only distributed trace search against Grafana Tempo API."""

    def __init__(self, base_url: str, timeout: float = 5.0) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.timeout = timeout

    @property
    def configured(self) -> bool:
        return bool(self.base_url)

    def search_traces(self, service_name: str = "", min_duration_ms: int = 200, limit: int = 10) -> Dict[str, Any]:
        if not self.configured:
            return {"ok": False, "error": "Tempo URL not configured"}
        params: Dict[str, Any] = {"limit": limit}
        if min_duration_ms > 0:
            params["minDuration"] = f"{min_duration_ms}ms"
        if service_name:
            params["tags"] = f"service.name={service_name}"
        try:
            with httpx.Client(timeout=self.timeout, verify=False) as client:
                r = client.get(f"{self.base_url}/api/search", params=params)
                r.raise_for_status()
                traces = r.json().get("traces", [])
            return {"ok": True, "count": len(traces), "traces": traces[:limit]}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}


class RunbookSearchEngine:
    """Pure-Python TF-IDF cosine similarity matcher over Markdown SRE Runbooks."""

    def __init__(self, docs: List[Dict[str, Any]]) -> None:
        self.docs = docs
        self._idf: Dict[str, float] = {}
        self._vectors: List[Dict[str, float]] = []
        self._build_index()

    @staticmethod
    def _tokenize(text: str) -> List[str]:
        return re.findall(r"[a-zа-яё0-9_.-]{2,}", (text or "").lower())

    def _build_index(self) -> None:
        n = max(1, len(self.docs))
        df: Counter[str] = Counter()
        doc_tokens: List[List[str]] = []
        for d in self.docs:
            blob = " ".join(
                [
                    str(d.get("id", "")),
                    str(d.get("title", "")),
                    " ".join(d.get("keywords", [])),
                    " ".join(d.get("steps", [])),
                ]
            )
            toks = self._tokenize(blob)
            doc_tokens.append(toks)
            for t in set(toks):
                df[t] += 1

        self._idf = {term: math.log((n + 1) / (freq + 1)) + 1.0 for term, freq in df.items()}
        self._vectors = []
        for toks in doc_tokens:
            tf = Counter(toks)
            total = max(1, len(toks))
            vec = {t: (cnt / total) * self._idf.get(t, 1.0) for t, cnt in tf.items()}
            self._vectors.append(vec)

    def search(self, query: str, top_k: int = 3) -> List[Dict[str, Any]]:
        q_toks = self._tokenize(query)
        if not q_toks:
            return self.docs[:top_k]
        q_tf = Counter(q_toks)
        q_total = len(q_toks)
        q_vec = {t: (cnt / q_total) * self._idf.get(t, 1.0) for t, cnt in q_tf.items()}
        q_norm = math.sqrt(sum(v * v for v in q_vec.values())) or 1.0

        scored: List[Tuple[float, Dict[str, Any]]] = []
        for doc, d_vec in zip(self.docs, self._vectors):
            dot = sum(q_vec[t] * d_vec.get(t, 0.0) for t in q_vec)
            d_norm = math.sqrt(sum(v * v for v in d_vec.values())) or 1.0
            cos = dot / (q_norm * d_norm)
            scored.append((round(cos, 4), doc))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [{"score": sc, **d} for sc, d in scored[:top_k]]
