"""Read-Only Proxmox VE hypervisor diagnostics connector (strictly GET endpoints)."""

from __future__ import annotations

from typing import Any, Dict, List

import httpx


class ProxmoxReadOnlyConnector:
    """Queries Proxmox VE cluster status, node saturation, and QEMU VM states strictly via GET."""

    def __init__(self, endpoint: str, api_token: str = "", timeout: float = 6.0) -> None:
        self.endpoint = (endpoint or "").rstrip("/")
        self.api_token = (api_token or "").strip()
        self.timeout = timeout

    @property
    def configured(self) -> bool:
        return bool(self.endpoint and self.api_token)

    def _get(self, path: str) -> Any:
        headers = {"Authorization": f"PVEAPIToken={self.api_token}"}
        with httpx.Client(timeout=self.timeout, verify=False) as client:
            r = client.get(f"{self.endpoint}/api2/json{path}", headers=headers)
            r.raise_for_status()
            return r.json().get("data")

    def get_node_summary(self, node: str) -> Dict[str, Any]:
        if not self.configured:
            return {"ok": False, "error": "Proxmox endpoint or API token not configured"}
        try:
            st = self._get(f"/nodes/{node}/status")
            vms = self._get(f"/nodes/{node}/qemu") or []
            mem = st.get("memory") or {}
            total_gb = round(mem.get("total", 0) / 1024**3, 2)
            used_gb = round(mem.get("used", 0) / 1024**3, 2)
            running_vms = [
                {"vmid": v["vmid"], "name": v.get("name"), "cpu_pct": round(v.get("cpu", 0) * 100, 1)}
                for v in vms
                if v.get("status") == "running"
            ]
            return {
                "ok": True,
                "node": node,
                "cpu_pct": round(float(st.get("cpu", 0)) * 100, 2),
                "mem_used_gb": used_gb,
                "mem_total_gb": total_gb,
                "running_vms_count": len(running_vms),
                "running_vms": running_vms[:30],
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
