"""Centralized typed configuration for SentinelOps."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List


def load_env_file(env_path: str | Path | None = None) -> None:
    """Load key=value pairs from .env without external dependencies."""
    candidates: List[Path] = []
    if env_path:
        candidates.append(Path(env_path))
    candidates.extend([Path.cwd() / ".env", Path(__file__).resolve().parent.parent / ".env"])
    for candidate in candidates:
        if candidate.is_file():
            for raw_line in candidate.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip()
                val = val.strip().strip("'\"")
                if key and key not in os.environ:
                    os.environ[key] = val
            break


load_env_file()


@dataclass
class Settings:
    """Runtime settings loaded from environment variables."""

    llm_provider: str = field(default_factory=lambda: os.getenv("SENTINEL_LLM_PROVIDER", "opencode"))
    llm_model: str = field(default_factory=lambda: os.getenv("SENTINEL_LLM_MODEL", "opencode/deepseek-v4.1-flash-free"))
    llm_base_url: str = field(default_factory=lambda: os.getenv("SENTINEL_LLM_BASE_URL", "http://127.0.0.1:11434/v1"))
    llm_api_key: str = field(default_factory=lambda: os.getenv("SENTINEL_LLM_API_KEY", ""))
    context_token_budget: int = field(default_factory=lambda: int(os.getenv("SENTINEL_CONTEXT_TOKEN_BUDGET", "4096")))
    session_context_limit: int = field(default_factory=lambda: int(os.getenv("SENTINEL_SESSION_CONTEXT_LIMIT", "131072")))

    vm_url: str = field(default_factory=lambda: os.getenv("SENTINEL_VM_URL", "").rstrip("/"))
    vlogs_url: str = field(default_factory=lambda: os.getenv("SENTINEL_VLOGS_URL", "").rstrip("/"))
    alertmanager_url: str = field(default_factory=lambda: os.getenv("SENTINEL_ALERTMANAGER_URL", "").rstrip("/"))
    grafana_url: str = field(default_factory=lambda: os.getenv("SENTINEL_GRAFANA_URL", "").rstrip("/"))
    tempo_url: str = field(default_factory=lambda: os.getenv("SENTINEL_TEMPO_URL", "").rstrip("/"))
    netbox_url: str = field(default_factory=lambda: os.getenv("SENTINEL_NETBOX_URL", "").rstrip("/"))
    netbox_token: str = field(default_factory=lambda: os.getenv("SENTINEL_NETBOX_TOKEN", ""))
    zabbix_url: str = field(default_factory=lambda: os.getenv("SENTINEL_ZABBIX_URL", "").rstrip("/"))
    zabbix_token: str = field(default_factory=lambda: os.getenv("SENTINEL_ZABBIX_TOKEN", ""))

    ssh_user: str = field(default_factory=lambda: os.getenv("SENTINEL_SSH_USER", "sentinel-ro"))
    ssh_key_path: str = field(default_factory=lambda: os.getenv("SENTINEL_SSH_KEY_PATH", ""))
    ssh_allowed_hosts: List[str] = field(
        default_factory=lambda: [
            h.strip() for h in os.getenv("SENTINEL_SSH_ALLOWED_HOSTS", "").split(",") if h.strip()
        ]
    )
    ssh_timeout: int = field(default_factory=lambda: int(os.getenv("SENTINEL_SSH_TIMEOUT", "6")))

    kubeconfig: str = field(default_factory=lambda: os.getenv("SENTINEL_KUBECONFIG", ""))
    k8s_api_url: str = field(default_factory=lambda: os.getenv("SENTINEL_K8S_API_URL", "").rstrip("/"))
    k8s_token_file: str = field(default_factory=lambda: os.getenv("SENTINEL_K8S_TOKEN_FILE", ""))
    k8s_ca_file: str = field(default_factory=lambda: os.getenv("SENTINEL_K8S_CA_FILE", ""))

    telegram_bot_token: str = field(default_factory=lambda: os.getenv("SENTINEL_TELEGRAM_BOT_TOKEN", ""))
    telegram_chat_id: str = field(default_factory=lambda: os.getenv("SENTINEL_TELEGRAM_CHAT_ID", ""))
    telegram_api_base: str = field(default_factory=lambda: os.getenv("SENTINEL_TELEGRAM_API_BASE", "https://api.telegram.org"))
    telegram_proxy: str = field(default_factory=lambda: os.getenv("SENTINEL_TELEGRAM_PROXY", ""))
    telegram_connect_ip: str = field(default_factory=lambda: os.getenv("SENTINEL_TELEGRAM_CONNECT_IP", ""))
    nextcloud_talk_webhook: str = field(default_factory=lambda: os.getenv("SENTINEL_NEXTCLOUD_TALK_WEBHOOK", ""))
    read_only_strict: bool = field(
        default_factory=lambda: os.getenv("SENTINEL_READ_ONLY_STRICT", "true").lower() in ("1", "true", "yes")
    )

    db_path: str = field(default_factory=lambda: os.getenv("SENTINEL_DB_PATH", "./data/sentinelops.db"))
    host: str = field(default_factory=lambda: os.getenv("SENTINEL_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(os.getenv("SENTINEL_PORT", "8088")))

    def as_safe_summary(self) -> Dict[str, object]:
        """Return non-sensitive settings summary for diagnostics/UI."""
        return {
            "llm_provider": self.llm_provider,
            "llm_model": self.llm_model,
            "context_token_budget": self.context_token_budget,
            "session_context_limit": self.session_context_limit,
            "vm_configured": bool(self.vm_url),
            "vlogs_configured": bool(self.vlogs_url),
            "alertmanager_configured": bool(self.alertmanager_url),
            "zabbix_configured": bool(self.zabbix_url),
            "kubeconfig_configured": bool(self.kubeconfig or (self.k8s_api_url and self.k8s_token_file)),
            "ssh_user": self.ssh_user,
            "ssh_hosts_count": len(self.ssh_allowed_hosts),
            "telegram_configured": bool(self.telegram_bot_token),
            "telegram_chat_bound": bool(self.telegram_chat_id),
            "nextcloud_talk_configured": bool(self.nextcloud_talk_webhook),
            "netbox_configured": bool(self.netbox_url and self.netbox_token),
            "tempo_configured": bool(self.tempo_url),
            "read_only_strict": self.read_only_strict,
        }
