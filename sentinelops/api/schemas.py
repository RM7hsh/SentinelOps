"""Typed Pydantic v2 OpenAPI schemas for SentinelOps REST and SSE endpoints."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class CreateIncidentSchema(BaseModel):
    title: str = Field(..., min_length=3, max_length=240, description="Incident title or SRE question")
    description: str = Field("", max_length=4000, description="Alert payload, symptoms, or context")
    target_host: str = Field("", max_length=128, description="Target Linux host, IP, or K8s node")
    severity: str = Field("high", pattern="^(info|warning|medium|high|critical)$")
    auto_investigate: bool = Field(True, description="Immediately run 4-agent RCA pipeline")


class ChaosInjectSchema(BaseModel):
    scenario: str = Field(..., description="Chaos scenario identifier from /api/health")


class ApprovalDecisionSchema(BaseModel):
    approved: bool = Field(..., description="True to approve remediation, False to reject")
    decided_by: str = Field("web-operator", min_length=1, max_length=64)


class TelemetryQuerySchema(BaseModel):
    query: str = Field(..., min_length=1, max_length=1000)
    target_host: str = Field("", max_length=128)
    limit: int = Field(25, ge=1, le=200)


class AnomalySeriesSchema(BaseModel):
    values: List[float] = Field(..., min_length=3, max_length=2000)


class SLORequestSchema(BaseModel):
    service: str = Field("telemetry-api", min_length=1, max_length=128)
    error_rate_5m: float = Field(..., ge=0.0, le=1.0)
    error_rate_1h: float = Field(..., ge=0.0, le=1.0)
    slo_target: float = Field(0.999, gt=0.5, lt=1.0)


class CorrelateRequestSchema(BaseModel):
    alerts: List[Dict[str, Any]] = Field(default_factory=list)


class SecurityControlSchema(BaseModel):
    id: str
    framework: str
    title: str
    status: str
    evidence: str


class PostureResponseSchema(BaseModel):
    score_pct: int
    passed_controls: int
    total_controls: int
    controls: List[SecurityControlSchema]


class HealthResponseSchema(BaseModel):
    status: str
    config: Dict[str, Any]
    probes: Dict[str, bool]
    active_chaos_faults: Dict[str, str]
    available_scenarios: List[Dict[str, Any]]
