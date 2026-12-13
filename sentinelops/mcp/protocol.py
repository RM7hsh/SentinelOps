"""MCP JSON-RPC 2.0 protocol handler and domain-scoped tool registry."""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from sentinelops.db import Database
from sentinelops.llm.context_budget import ContextBudgetManager
from sentinelops.security.redactor import SecretRedactor


@dataclass
class MCPTool:
    name: str
    domain: str  # observability | linux_host | kubernetes | runbooks | remediation
    description: str
    input_schema: Dict[str, Any]
    handler: Callable[[Dict[str, Any]], Dict[str, Any]]
    read_only: bool = True


class MCPRegistry:
    """Manages domain-scoped MCP tools and executes them with redaction, compression, and auditing."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self.tools: Dict[str, MCPTool] = {}

    def register(self, tool: MCPTool) -> None:
        self.tools[tool.name] = tool

    def list_tools(self, domains: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        selected = []
        for tool in self.tools.values():
            if domains and tool.domain not in domains and tool.domain != "runbooks":
                continue
            selected.append(
                {
                    "name": tool.name,
                    "domain": tool.domain,
                    "read_only": tool.read_only,
                    "description": tool.description,
                    "inputSchema": tool.input_schema,
                }
            )
        return selected

    def call_tool(
        self,
        name: str,
        arguments: Dict[str, Any],
        incident_id: str = "",
        actor: str = "InvestigatorAgent",
    ) -> Dict[str, Any]:
        tool = self.tools.get(name)
        if not tool:
            self.db.log_audit(actor, f"mcp:{name}", "BLOCK", "Unknown tool name", incident_id=incident_id)
            return {"ok": False, "blocked": True, "error": f"Unknown tool: {name}", "redacted_count": 0}

        raw_result = tool.handler(arguments or {})
        raw_text = json.dumps(raw_result, ensure_ascii=False)
        cleaned_text, redacted_count = SecretRedactor.redact(raw_text)
        compressed_text, comp_stats = ContextBudgetManager.compress_logs(cleaned_text, max_chars=2600)

        if redacted_count > 0:
            self.db.log_audit(
                "SecretRedactor",
                f"mcp:{name}",
                "REDACT",
                f"Redacted {redacted_count} credential/token pattern(s) before LLM context",
                incident_id=incident_id,
            )

        decision = "BLOCK" if raw_result.get("blocked") else "ALLOW"
        self.db.log_audit(
            actor,
            f"mcp:{name}",
            decision,
            str(raw_result.get("error") or f"ok (compressed {comp_stats.original_tokens}->{comp_stats.compressed_tokens} tok)"),
            incident_id=incident_id,
        )

        try:
            sanitized_obj = json.loads(cleaned_text)
        except json.JSONDecodeError:
            sanitized_obj = {"output": compressed_text}

        return {
            "ok": bool(sanitized_obj.get("ok", True)) and not bool(sanitized_obj.get("blocked")),
            "blocked": bool(sanitized_obj.get("blocked", False)),
            "data": sanitized_obj,
            "summary_for_llm": compressed_text,
            "redacted_count": redacted_count,
            "original_tokens": comp_stats.original_tokens,
            "compressed_tokens": comp_stats.compressed_tokens,
        }

    def handle_jsonrpc(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        req_id = request.get("id")
        method = request.get("method", "")
        params = request.get("params") or {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "sentinelops-mcp", "version": "1.0.0"},
                },
            }
        if method == "notifications/initialized":
            return None
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.list_tools()}}
        if method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments") or {}
            res = self.call_tool(name, args, actor="MCPClient")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res["data"], ensure_ascii=False, indent=2)}],
                    "isError": not res["ok"],
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(self) -> None:
        """Run standalone JSON-RPC 2.0 stdio loop for external MCP clients."""
        for line in sys.stdin:
            raw = line.strip()
            if not raw:
                continue
            try:
                req = json.loads(raw)
                resp = self.handle_jsonrpc(req)
                if resp is not None:
                    sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                    sys.stdout.flush()
            except Exception as exc:
                sys.stdout.write(
                    json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n"
                )
                sys.stdout.flush()
