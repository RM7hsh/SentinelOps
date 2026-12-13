"""Pluggable Multi-LLM Router: supports OpenAI-compatible HTTP, OpenCode free CLI, and deterministic Replay."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import httpx

from sentinelops.config import Settings
from sentinelops.llm.context_budget import estimate_tokens


@dataclass
class LLMResponse:
    content: str
    model: str
    provider: str
    tokens_used: int
    raw_json: Optional[Dict[str, Any]] = None


def extract_json_object(text: str) -> Optional[Dict[str, Any]]:
    """Robustly extract the first JSON object from an LLM response."""
    if not text:
        return None
    cleaned = text.strip()
    # Strip markdown code fences if present
    fence_match = re.search(r"```(?:json)?\s*(\{[\s\S]*?\})\s*```", cleaned)
    if fence_match:
        cleaned = fence_match.group(1)
    else:
        brace_start = cleaned.find("{")
        brace_end = cleaned.rfind("}")
        if brace_start != -1 and brace_end > brace_start:
            cleaned = cleaned[brace_start : brace_end + 1]
    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


class MultiLLMRouter:
    """Unified interface for OpenAI-compatible APIs, OpenCode CLI (free DeepSeek), and offline replay."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def complete_json(
        self,
        system_prompt: str,
        user_prompt: str,
        fallback_payload: Optional[Dict[str, Any]] = None,
        timeout_sec: int = 45,
    ) -> LLMResponse:
        provider = (self.settings.llm_provider or "replay").lower()
        if provider == "replay":
            payload = fallback_payload or {"action": "finish", "summary": "Replay step"}
            raw = json.dumps(payload, ensure_ascii=False)
            return LLMResponse(
                content=raw,
                model="deterministic-replay",
                provider="replay",
                tokens_used=estimate_tokens(system_prompt + user_prompt + raw),
                raw_json=payload,
            )

        if provider == "opencode":
            try:
                return self._call_opencode_cli(system_prompt, user_prompt, timeout_sec=timeout_sec)
            except Exception as exc:
                if fallback_payload is not None:
                    raw = json.dumps(fallback_payload, ensure_ascii=False)
                    return LLMResponse(
                        content=raw,
                        model=f"{self.settings.llm_model} (fallback)",
                        provider="opencode-fallback",
                        tokens_used=estimate_tokens(system_prompt + user_prompt + raw),
                        raw_json=fallback_payload,
                    )
                raise RuntimeError(f"OpenCode CLI failed: {exc}") from exc

        if provider == "openai_compat":
            try:
                return self._call_openai_compat(system_prompt, user_prompt, timeout_sec=timeout_sec)
            except Exception as exc:
                if fallback_payload is not None:
                    raw = json.dumps(fallback_payload, ensure_ascii=False)
                    return LLMResponse(
                        content=raw,
                        model=f"{self.settings.llm_model} (fallback)",
                        provider="openai_compat-fallback",
                        tokens_used=estimate_tokens(system_prompt + user_prompt + raw),
                        raw_json=fallback_payload,
                    )
                raise RuntimeError(f"OpenAI-compatible endpoint failed: {exc}") from exc

        raise ValueError(f"Unsupported LLM provider: {provider}")

    def _call_openai_compat(self, system_prompt: str, user_prompt: str, timeout_sec: int) -> LLMResponse:
        base_url = self.settings.llm_base_url.rstrip("/")
        url = f"{base_url}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self.settings.llm_api_key:
            headers["Authorization"] = f"Bearer {self.settings.llm_api_key}"

        body: Dict[str, Any] = {
            "model": self.settings.llm_model,
            "temperature": 0.1,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        with httpx.Client(timeout=timeout_sec, verify=False) as client:
            resp = client.post(url, headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()

        content = data["choices"][0]["message"]["content"]
        usage = data.get("usage", {})
        tokens = int(usage.get("total_tokens") or estimate_tokens(system_prompt + user_prompt + content))
        return LLMResponse(
            content=content,
            model=self.settings.llm_model,
            provider="openai_compat",
            tokens_used=tokens,
            raw_json=extract_json_object(content),
        )

    def _call_opencode_cli(self, system_prompt: str, user_prompt: str, timeout_sec: int) -> LLMResponse:
        combined = (
            f"{system_prompt}\n\n"
            "CRITICAL OUTPUT RULE: Respond ONLY with a single valid JSON object. "
            "Do not run local workspace tools and do not output prose outside JSON.\n\n"
            f"TASK:\n{user_prompt}"
        )
        opencode_bin = shutil.which("opencode")
        base_cmd = [opencode_bin] if opencode_bin else ["npx", "--yes", "opencode-ai"]
        cmd = [
            *base_cmd,
            "run",
            "-m",
            self.settings.llm_model or "opencode/deepseek-v4.1-flash-free",
            "--format",
            "json",
            combined,
        ]
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout_sec)
        if proc.returncode != 0 and not proc.stdout.strip():
            raise RuntimeError(proc.stderr.strip() or f"exit code {proc.returncode}")

        text_chunks: List[str] = []
        tokens_total = 0
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                evt = json.loads(line)
            except json.JSONDecodeError:
                continue
            if evt.get("type") == "text":
                chunk = evt.get("part", {}).get("text", "")
                if chunk:
                    text_chunks.append(chunk)
            elif evt.get("type") == "step_finish":
                tokens_total += int(evt.get("part", {}).get("tokens", {}).get("output", 0) or 0)

        full_text = "".join(text_chunks).strip()
        if not full_text:
            raise RuntimeError(f"Empty output from OpenCode CLI: {proc.stderr[:300]}")

        est = tokens_total + estimate_tokens(system_prompt + user_prompt)
        return LLMResponse(
            content=full_text,
            model=self.settings.llm_model,
            provider="opencode",
            tokens_used=est,
            raw_json=extract_json_object(full_text),
        )
