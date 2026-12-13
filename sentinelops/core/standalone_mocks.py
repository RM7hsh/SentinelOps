"""Lightweight standalone mock HTTP servers for Zabbix 7.0 JSON-RPC and Observability CI testing."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Tuple


class _MockObservabilityHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, code: int, data: Any) -> None:
        raw = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/health") or self.path.startswith("/-/ready"):
            self._send_json(200, {"status": "ok"})
            return
        if self.path.startswith("/api/v1/query"):
            self._send_json(200, {"status": "success", "data": {"resultType": "vector", "result": [{"metric": {"job": "node"}, "value": [1797200000, "1"]}]}})
            return
        if self.path.startswith("/select/logsql/query"):
            body = b'{"_time":"2026-12-14T01:00:00Z","_msg":"ERROR mock connection timeout","level":"error"}\n'
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/api/v2/alerts"):
            self._send_json(200, [{"labels": {"alertname": "MockHighMemory", "severity": "critical", "instance": "mock-01"}, "annotations": {"summary": "RAM > 94%"}, "status": {"state": "active"}}])
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        req = json.loads(raw.decode("utf-8"))
        method = req.get("method", "")
        if method == "problem.get":
            self._send_json(200, {"jsonrpc": "2.0", "id": req.get("id"), "result": [{"eventid": "9001", "name": "Mock: MySQL max_connections > 90%", "severity": "4"}]})
            return
        if method == "host.get":
            self._send_json(200, {"jsonrpc": "2.0", "id": req.get("id"), "result": [{"hostid": "101", "host": "mock-db-01", "interfaces": [{"ip": "10.0.0.17"}]}]})
            return
        self._send_json(200, {"jsonrpc": "2.0", "id": req.get("id"), "result": []})


def start_mock_server() -> Tuple[ThreadingHTTPServer, str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockObservabilityHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"
