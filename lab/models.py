"""Laboratuvar veri modelleri ve ortak sabitler."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List


@dataclass(frozen=True)
class StrategyProfile:
    id: str
    name: str
    short_name: str
    routing_model: str
    security_score: float
    visibility_score: float
    bandwidth_score: float
    dns_leak_risk: str
    avg_saas_latency_ms: float
    avg_internal_latency_ms: float
    vpn_gateway_load_pct: float
    access_control_enforcement: str
    strengths: List[str] = field(default_factory=list)
    weaknesses: List[str] = field(default_factory=list)
    best_for: List[str] = field(default_factory=list)


@dataclass
class DnsQueryResult:
    domain: str
    category: str  # "internal", "saas", "public", "malicious"
    resolver_used: str  # "corporate_vpn_dns", "isp_local_dns", "cloud_doh_dns"
    via_tunnel: bool
    is_leak: bool
    risk_level: str  # "none", "low", "medium", "high", "critical"
    notes: str


@dataclass
class DnsAnalysisReport:
    strategy_id: str
    strategy_name: str
    total_queries: int
    leaked_queries: int
    leak_rate_pct: float
    internal_domain_leaks: int
    security_verdict: str
    mitigations: List[str]
    queries: List[DnsQueryResult]


@dataclass
class LatencyProfileResult:
    strategy_id: str
    strategy_name: str
    protocol: str
    concurrent_users: int
    internal_rtt_ms: float
    saas_rtt_ms: float
    public_web_rtt_ms: float
    jitter_ms: float
    vpn_gateway_utilization_pct: float
    estimated_throughput_mbps: float
    bottleneck_warning: bool
    performance_verdict: str


@dataclass
class AccessPolicyEvent:
    destination: str
    traffic_type: str  # "internal_erp", "trusted_saas", "malicious_c2", "local_lan", "shadow_it"
    routed_via: str  # "vpn_ngfw", "direct_isp", "cloud_swg_ztna", "local_interface"
    inspected_by_soc: bool
    action: str  # "ALLOW_INSPECTED", "BLOCKED_BY_FW", "BYPASSED_UNINSPECTED", "ALLOW_LOCAL"
    risk_score: int  # 0-10


@dataclass
class AccessControlReport:
    strategy_id: str
    strategy_name: str
    visibility_coverage_pct: float
    threat_block_rate_pct: float
    lateral_movement_risk: str
    events: List[AccessPolicyEvent]


@dataclass
class MatrixEvaluationItem:
    strategy_id: str
    strategy_name: str
    security_score: float
    visibility_score: float
    bandwidth_score: float
    weighted_total: float
    rank: int


@dataclass
class MatrixDecisionReport:
    scenario_name: str
    weights: Dict[str, float]
    rankings: List[MatrixEvaluationItem]
    recommended_strategy_id: str
    recommended_strategy_name: str
    justification: str
