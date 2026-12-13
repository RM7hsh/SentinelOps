"""Kubernetes NetworkPolicy & Firewall Segmentation Zero-Trust Auditor."""

from __future__ import annotations

from typing import Any, Dict, List


class NetworkSegmentationAuditor:
    """Detects overly permissive NetworkPolicies and exposed database/admin ports."""

    SENSITIVE_PORTS = {3306, 5432, 6379, 2379, 8200, 9092, 9200, 10050, 10051}

    @classmethod
    def audit_k8s_network_policies(
        cls,
        namespaces: List[str],
        policies_json: Dict[str, Any],
        services_json: Dict[str, Any] | None = None,
    ) -> Dict[str, Any]:
        items = policies_json.get("items") or []
        ns_covered = {str((p.get("metadata") or {}).get("namespace") or "default") for p in items}
        uncovered = [ns for ns in namespaces if ns not in ns_covered and ns not in ("kube-system", "kube-public")]

        wildcard_ingress: List[Dict[str, str]] = []
        for pol in items:
            meta = pol.get("metadata") or {}
            spec = pol.get("spec") or {}
            for rule in spec.get("ingress") or []:
                from_list = rule.get("from")
                # Empty 'from' or 0.0.0.0/0 ipBlock exposes ingress broadly
                if from_list is None:
                    wildcard_ingress.append({"namespace": meta.get("namespace", ""), "policy": meta.get("name", ""), "reason": "Ingress rule omits 'from' selector (allows all sources)"})
                    continue
                for peer in from_list:
                    cidr = ((peer.get("ipBlock") or {}).get("cidr")) or ""
                    if cidr == "0.0.0.0/0":
                        wildcard_ingress.append({"namespace": meta.get("namespace", ""), "policy": meta.get("name", ""), "reason": "Allows 0.0.0.0/0 CIDR"})

        exposed_dbs: List[Dict[str, Any]] = []
        for svc in (services_json or {}).get("items") or []:
            meta = svc.get("metadata") or {}
            spec = svc.get("spec") or {}
            stype = str(spec.get("type") or "ClusterIP")
            if stype in ("NodePort", "LoadBalancer"):
                for port in spec.get("ports") or []:
                    pnum = int(port.get("port") or 0)
                    if pnum in cls.SENSITIVE_PORTS:
                        exposed_dbs.append({"namespace": meta.get("namespace", ""), "service": meta.get("name", ""), "type": stype, "port": pnum})

        return {
            "policies_audited": len(items),
            "uncovered_namespaces": uncovered,
            "wildcard_ingress_policies": wildcard_ingress,
            "exposed_sensitive_services": exposed_dbs,
            "compliant": len(uncovered) == 0 and len(wildcard_ingress) == 0 and len(exposed_dbs) == 0,
        }
