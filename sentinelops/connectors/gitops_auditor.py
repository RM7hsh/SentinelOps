"""GitOps Change-Correlation Connector: answers 'What changed recently before this incident?'"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List

import httpx


@dataclass(frozen=True)
class RecentChange:
    repo: str
    commit_sha: str
    author: str
    message: str
    timestamp: str
    suspicion_score: int


class GitOpsChangeCorrelator:
    """Correlates recent Gitea/GitHub commits with active incident components."""

    def __init__(self, gitea_url: str = "", token: str = "") -> None:
        self.gitea_url = (gitea_url or "").rstrip("/")
        self.token = (token or "").strip()

    @staticmethod
    def rank_commits_against_incident(
        commits: List[Dict[str, Any]],
        incident_text: str,
    ) -> List[RecentChange]:
        low_inc = (incident_text or "").lower()
        keywords = [w for w in low_inc.replace("/", " ").replace("-", " ").split() if len(w) >= 3]
        ranked: List[RecentChange] = []

        for c in commits:
            msg = str(c.get("message") or "")
            repo = str(c.get("repo") or "")
            sha = str(c.get("sha") or "")[:8]
            author = str(c.get("author") or "unknown")
            ts = str(c.get("timestamp") or "")

            score = sum(2 for kw in keywords if kw in msg.lower() or kw in repo.lower())
            if any(w in msg.lower() for w in ("deploy", "config", "helm", "ingress", "cilium", "valkey", "db", "env")):
                score += 1
            ranked.append(RecentChange(repo, sha, author, msg[:180], ts, score))

        ranked.sort(key=lambda r: r.suspicion_score, reverse=True)
        return ranked[:10]

    def fetch_gitea_commits(self, owner: str, repo: str, limit: int = 10) -> Dict[str, Any]:
        if not self.gitea_url:
            return {"ok": False, "error": "Gitea URL not configured"}
        headers = {"Authorization": f"token {self.token}"} if self.token else {}
        try:
            with httpx.Client(timeout=5.0, verify=False) as client:
                r = client.get(f"{self.gitea_url}/api/v1/repos/{owner}/{repo}/commits", params={"limit": limit}, headers=headers)
                r.raise_for_status()
                raw = r.json()
            simplified = [
                {
                    "repo": f"{owner}/{repo}",
                    "sha": item.get("sha", ""),
                    "author": ((item.get("commit") or {}).get("author") or {}).get("name", ""),
                    "message": ((item.get("commit") or {}).get("message") or "").splitlines()[0],
                    "timestamp": ((item.get("commit") or {}).get("author") or {}).get("date", ""),
                }
                for item in raw
            ]
            return {"ok": True, "commits": simplified}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
