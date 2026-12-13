"""Zero-Trust Guardrail Policy Engine: enforces strict Read-Only diagnostics and safe HITL remediation."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from typing import List, Sequence, Tuple


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str
    risk_level: str = "low"  # low | medium | high | critical
    matched_rule: str = ""


_SHELL_META_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("shell_subshell", re.compile(r"\$\(|`")),
    ("shell_redirect", re.compile(r"(?:^|\s)\d*>{1,2}")),
    ("shell_chain", re.compile(r"(?:;|&&|\|\|)")),
    ("pipe_to_interpreter", re.compile(r"\|\s*(?:sh|bash|zsh|dash|python3?|perl|ruby|tee)\b")),
)

_DESTRUCTIVE_RE = re.compile(
    r"(?i)\b(?:rm\s+-rf\s+/|mkfs|dd\s+if=|shutdown|poweroff|reboot|init\s+0|"
    r"drop\s+database|drop\s+table|truncate\s+table|chmod\s+-R\s+777\s+/|:\(\)\{)\b"
)

_MUTATING_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("file_delete", re.compile(r"(?i)\b(?:rm|unlink|shred|rmdir)\b")),
    ("file_modify", re.compile(r"(?i)\b(?:mv|cp|touch|truncate|dd|tee|chmod|chown|chgrp|ln|mkdir)\b")),
    ("inline_edit", re.compile(r"(?i)\b(?:sed\s+-i|perl\s+-i|ed|vi|vim|nano)\b")),
    ("service_mutate", re.compile(r"(?i)\bsystemctl\s+(?:restart|stop|start|reload|enable|disable|mask|kill)\b")),
    ("process_kill", re.compile(r"(?i)\b(?:kill|pkill|killall)\b")),
    ("docker_mutate", re.compile(r"(?i)\bdocker(?:\s+compose)?\s+(?:run|exec|rm|rmi|stop|kill|restart|pause|up|down|build|pull|push)\b")),
    ("pkg_mutate", re.compile(r"(?i)\b(?:apt|apt-get|dnf|yum|pacman|zypper|pip|pip3|npm)\s+(?:install|remove|purge|upgrade|update|uninstall)\b")),
    ("system_power", re.compile(r"(?i)\b(?:reboot|shutdown|poweroff|halt|init\s+[06])\b")),
    ("network_mutate", re.compile(r"(?i)\b(?:iptables|nft|ufw|firewall-cmd)\b|\bip\s+(?:route|addr|link)\s+(?:add|del|set|flush)\b")),
    ("user_mutate", re.compile(r"(?i)\b(?:useradd|usermod|userdel|groupadd|passwd|visudo|crontab\s+-[er])\b")),
    ("code_exec", re.compile(r"(?i)\b(?:python3?|bash|sh|perl|ruby|awk)\s+-[ce]\b")),
)

# Strict whitelist of read-only Linux diagnostic base commands (with optional safe pipe to grep/head/tail/wc/sort/jq)
_ALLOWED_READONLY_PREFIXES: Tuple[str, ...] = (
    "free",
    "df",
    "du",
    "uptime",
    "uname",
    "hostname",
    "date",
    "vmstat",
    "iostat",
    "mpstat",
    "sar",
    "ps",
    "top",
    "pgrep",
    "ss",
    "netstat",
    "ip",
    "lscpu",
    "lsblk",
    "mount",
    "findmnt",
    "systemctl status",
    "systemctl is-active",
    "systemctl is-failed",
    "systemctl list-units",
    "journalctl",
    "dmesg",
    "docker ps",
    "docker logs",
    "docker inspect",
    "docker stats",
    "docker top",
    "tail",
    "head",
    "cat /proc/",
    "cat /etc/os-release",
    "wc",
)

_ALLOWED_PIPE_FILTERS = {"grep", "egrep", "fgrep", "head", "tail", "wc", "sort", "uniq", "cut", "tr"}

_KUBECTL_READONLY_VERBS = {"get", "describe", "logs", "top", "events", "cluster-info", "version", "api-resources"}
_KUBECTL_BLOCKED_RESOURCES = {"secret", "secrets"}

_ALLOWED_HITL_REMEDIATIONS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("systemd_restart", re.compile(r"^systemctl\s+(?:restart|reload)\s+[A-Za-z0-9_.@-]+$")),
    ("k8s_rollout_restart", re.compile(r"^kubectl\s+rollout\s+restart\s+(?:deployment|statefulset|daemonset)/[A-Za-z0-9_.-]+(?:\s+-n\s+[A-Za-z0-9_.-]+)?$")),
    ("k8s_scale", re.compile(r"^kubectl\s+scale\s+deployment/[A-Za-z0-9_.-]+\s+--replicas=[0-9]{1,2}(?:\s+-n\s+[A-Za-z0-9_.-]+)?$")),
    ("docker_restart", re.compile(r"^docker\s+restart\s+[A-Za-z0-9_.-]+$")),
    ("journal_vacuum", re.compile(r"^journalctl\s+--vacuum-(?:size|time)=[0-9]+[KMGTdhms]$")),
)


class SecurityPolicyEngine:
    """Validates commands against Zero-Trust Read-Only and HITL Remediation policies."""

    @staticmethod
    def validate_ssh_command(command: str) -> PolicyDecision:
        cmd = (command or "").strip()
        if not cmd:
            return PolicyDecision(False, "Empty command rejected", "high", "empty_command")

        if _DESTRUCTIVE_RE.search(cmd):
            return PolicyDecision(False, f"Catastrophic pattern blocked: {cmd}", "critical", "destructive_block")

        for rule_name, pattern in _SHELL_META_PATTERNS:
            if pattern.search(cmd):
                return PolicyDecision(
                    False,
                    f"Unsafe shell construct ({rule_name}) blocked by Read-Only policy",
                    "high",
                    rule_name,
                )

        for rule_name, pattern in _MUTATING_PATTERNS:
            if pattern.search(cmd):
                return PolicyDecision(
                    False,
                    f"Mutating operation ({rule_name}) blocked — requires Human-in-the-Loop approval",
                    "high",
                    rule_name,
                )

        # Split safe single-level pipes (e.g. `ps aux | head -n 15`)
        segments = [seg.strip() for seg in cmd.split("|")]
        first = segments[0]
        if first.startswith("sudo -n "):
            first = first[len("sudo -n ") :].strip()
        elif first.startswith("sudo "):
            return PolicyDecision(False, "Interactive sudo without -n is blocked", "high", "sudo_interactive")

        if not any(first == pref or first.startswith(pref + " ") or first.startswith(pref) for pref in _ALLOWED_READONLY_PREFIXES):
            return PolicyDecision(
                False,
                f"Command '{first}' is outside the strict Read-Only diagnostic whitelist",
                "medium",
                "whitelist_miss",
            )

        # Validate ip subcommands specifically
        if first.startswith("ip ") and not re.match(r"^ip\s+(?:-br\s+)?(?:addr|a|route|r|link)\s*(?:show|list)?", first):
            return PolicyDecision(False, "Only read-only 'ip addr/route/link show' is permitted", "high", "ip_mutate")

        # Validate filter stages after pipe
        for seg in segments[1:]:
            try:
                tokens = shlex.split(seg)
            except ValueError:
                return PolicyDecision(False, "Malformed pipe segment", "high", "parse_error")
            if not tokens or tokens[0] not in _ALLOWED_PIPE_FILTERS:
                return PolicyDecision(
                    False,
                    f"Pipe target '{tokens[0] if tokens else ''}' is not an allowed read-only filter",
                    "high",
                    "pipe_filter_block",
                )

        return PolicyDecision(True, "Read-Only diagnostic command allowed", "low", "readonly_whitelist")

    @staticmethod
    def validate_kubectl_args(args: Sequence[str]) -> PolicyDecision:
        cleaned = [a.strip() for a in args if a.strip()]
        if not cleaned:
            return PolicyDecision(False, "Empty kubectl args", "medium", "empty_args")

        verb = cleaned[0].lower()
        if verb not in _KUBECTL_READONLY_VERBS:
            return PolicyDecision(
                False,
                f"kubectl verb '{verb}' is blocked by Read-Only policy (only {sorted(_KUBECTL_READONLY_VERBS)} allowed)",
                "high",
                "kubectl_verb_block",
            )

        lowered = [c.lower().split("/")[0] for c in cleaned[1:]]
        if any(tok in _KUBECTL_BLOCKED_RESOURCES for tok in lowered):
            return PolicyDecision(
                False,
                "Reading Kubernetes Secrets is blocked by Zero-Trust secret protection policy",
                "critical",
                "kubectl_secret_block",
            )

        return PolicyDecision(True, "Read-Only kubectl inspection allowed", "low", "kubectl_readonly")

    @staticmethod
    def validate_hitl_remediation(command: str) -> PolicyDecision:
        cmd = (command or "").strip()
        if not cmd:
            return PolicyDecision(False, "Empty remediation command", "high", "empty_remediation")
        if _DESTRUCTIVE_RE.search(cmd):
            return PolicyDecision(False, "Catastrophic command cannot even be queued for HITL", "critical", "destructive_block")
        for rule_name, pattern in _SHELL_META_PATTERNS:
            if pattern.search(cmd):
                return PolicyDecision(False, f"Shell metacharacters ({rule_name}) forbidden in HITL actions", "high", rule_name)

        for rule_name, pattern in _ALLOWED_HITL_REMEDIATIONS:
            if pattern.match(cmd):
                return PolicyDecision(True, f"Safe HITL remediation matched ({rule_name})", "medium", rule_name)

        return PolicyDecision(
            False,
            "Remediation command is not in the safe HITL template catalog — emit manual instructions instead",
            "high",
            "hitl_catalog_miss",
        )

    @staticmethod
    def validate_promql_or_logsql(query: str) -> PolicyDecision:
        q = (query or "").strip()
        if not q or len(q) > 1000:
            return PolicyDecision(False, "Query empty or exceeds 1000 chars", "medium", "query_bounds")
        return PolicyDecision(True, "Telemetry query valid", "low", "telemetry_query")
