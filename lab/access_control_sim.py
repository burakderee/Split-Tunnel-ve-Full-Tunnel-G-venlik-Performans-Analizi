"""Erişim Kontrolü (Access Control) ve Görünürlük Simülasyon Modülü.

İç ağ ERP, güvenilir SaaS, zararlı C2 trafiği, Shadow IT ve yerel LAN erişimlerinin
farklı tünel stratejilerinde nasıl denetlendiğini ve SOC görünürlüğünü ölçer.
"""

from __future__ import annotations

from typing import List, Tuple

from .models import AccessControlReport, AccessPolicyEvent

TRAFFIC_SCENARIOS: List[Tuple[str, str]] = [
    ("10.10.5.20 (Kurumsal ERP)", "internal_erp"),
    ("10.10.8.15 (Finans Veritabanı)", "internal_erp"),
    ("teams.microsoft.com (M365 / Video)", "trusted_saas"),
    ("zoom.us (Video Konferans)", "trusted_saas"),
    ("185.220.x.x (Zararlı C2 Sunucusu)", "malicious_c2"),
    ("paste-exfil.example (Shadow IT / DLP Riski)", "shadow_it"),
    ("192.168.1.50 (Yerel Ağ Yazıcısı / LAN)", "local_lan"),
]

STRATEGY_NAMES = {
    "full_tunnel": "Full Tunnel (Tam Tünel)",
    "split_include": "Split Tunnel — Split-Include",
    "split_exclude": "Split Tunnel — Split-Exclude",
    "hybrid_ztna": "Hibrit Dinamik Tünel (ZTNA / SASE)",
}


def simulate_access_control(strategy_id: str) -> AccessControlReport:
    """Seçilen tünel stratejisi için erişim kontrolü ve SOC görünürlük analizi yapar."""
    if strategy_id not in STRATEGY_NAMES:
        raise ValueError(f"Bilinmeyen strateji: {strategy_id}")

    events: List[AccessPolicyEvent] = []

    for dest, ttype in TRAFFIC_SCENARIOS:
        if strategy_id == "full_tunnel":
            if ttype == "local_lan":
                events.append(
                    AccessPolicyEvent(
                        destination=dest,
                        traffic_type=ttype,
                        routed_via="vpn_ngfw",
                        inspected_by_soc=True,
                        action="BLOCKED_BY_FW",
                        risk_score=1,
                    )
                )
            elif ttype in ("malicious_c2", "shadow_it"):
                events.append(
                    AccessPolicyEvent(
                        destination=dest,
                        traffic_type=ttype,
                        routed_via="vpn_ngfw",
                        inspected_by_soc=True,
                        action="BLOCKED_BY_FW",
                        risk_score=1,
                    )
                )
            else:
                events.append(
                    AccessPolicyEvent(
                        destination=dest,
                        traffic_type=ttype,
                        routed_via="vpn_ngfw",
                        inspected_by_soc=True,
                        action="ALLOW_INSPECTED",
                        risk_score=1,
                    )
                )

        elif strategy_id == "split_include":
            if ttype == "internal_erp":
                events.append(
                    AccessPolicyEvent(
                        destination=dest,
                        traffic_type=ttype,
                        routed_via="vpn_ngfw",
                        inspected_by_soc=True,
                        action="ALLOW_INSPECTED",
                        risk_score=2,
                    )
                )
            elif ttype == "local_lan":
                events.append(
                    AccessPolicyEvent(
                        destination=dest,
                        traffic_type=ttype,
                        routed_via="local_interface",
                        inspected_by_soc=False,
                        action="ALLOW_LOCAL",
                        risk_score=6,
                    )
                )
            elif ttype in ("malicious_c2", "shadow_it"):
                events.append(
                    AccessPolicyEvent(
                        destination=dest,
                        traffic_type=ttype,
                        routed_via="direct_isp",
                        inspected_by_soc=False,
                        action="BYPASSED_UNINSPECTED",
                        risk_score=9,
                    )
                )
            else:
                events.append(
                    AccessPolicyEvent(
                        destination=dest,
                        traffic_type=ttype,
                        routed_via="direct_isp",
                        inspected_by_soc=False,
                        action="BYPASSED_UNINSPECTED",
                        risk_score=4,
                    )
                )

        elif strategy_id == "split_exclude":
            if ttype == "trusted_saas":
                events.append(
                    AccessPolicyEvent(
                        destination=dest,
                        traffic_type=ttype,
                        routed_via="direct_isp",
                        inspected_by_soc=False,
                        action="ALLOW_LOCAL",
                        risk_score=3,
                    )
                )
            elif ttype == "local_lan":
                events.append(
                    AccessPolicyEvent(
                        destination=dest,
                        traffic_type=ttype,
                        routed_via="local_interface",
                        inspected_by_soc=False,
                        action="ALLOW_LOCAL",
                        risk_score=4,
                    )
                )
            elif ttype in ("malicious_c2", "shadow_it"):
                events.append(
                    AccessPolicyEvent(
                        destination=dest,
                        traffic_type=ttype,
                        routed_via="vpn_ngfw",
                        inspected_by_soc=True,
                        action="BLOCKED_BY_FW",
                        risk_score=2,
                    )
                )
            else:
                events.append(
                    AccessPolicyEvent(
                        destination=dest,
                        traffic_type=ttype,
                        routed_via="vpn_ngfw",
                        inspected_by_soc=True,
                        action="ALLOW_INSPECTED",
                        risk_score=1,
                    )
                )

        else:  # hybrid_ztna
            if ttype == "internal_erp":
                events.append(
                    AccessPolicyEvent(
                        destination=dest,
                        traffic_type=ttype,
                        routed_via="cloud_swg_ztna",
                        inspected_by_soc=True,
                        action="ALLOW_INSPECTED",
                        risk_score=1,
                    )
                )
            elif ttype == "local_lan":
                events.append(
                    AccessPolicyEvent(
                        destination=dest,
                        traffic_type=ttype,
                        routed_via="local_interface",
                        inspected_by_soc=False,
                        action="ALLOW_LOCAL",
                        risk_score=3,
                    )
                )
            elif ttype in ("malicious_c2", "shadow_it"):
                events.append(
                    AccessPolicyEvent(
                        destination=dest,
                        traffic_type=ttype,
                        routed_via="cloud_swg_ztna",
                        inspected_by_soc=True,
                        action="BLOCKED_BY_FW",
                        risk_score=1,
                    )
                )
            else:
                events.append(
                    AccessPolicyEvent(
                        destination=dest,
                        traffic_type=ttype,
                        routed_via="cloud_swg_ztna",
                        inspected_by_soc=True,
                        action="ALLOW_INSPECTED",
                        risk_score=1,
                    )
                )

    total = len(events)
    inspected = sum(1 for e in events if e.inspected_by_soc)
    threats = [e for e in events if e.traffic_type in ("malicious_c2", "shadow_it")]
    blocked_threats = sum(1 for e in threats if e.action == "BLOCKED_BY_FW")

    visibility_pct = round((inspected / total) * 100.0, 1) if total else 0.0
    threat_block_pct = round((blocked_threats / len(threats)) * 100.0, 1) if threats else 100.0

    lateral_risk_map = {
        "full_tunnel": "Çok Düşük (Yerel ağ izolasyonu aktif)",
        "split_include": "Yüksek (Dual-homed köprü / pivot riski)",
        "split_exclude": "Orta (İç ağ dışındaki trafik kısmen izole)",
        "hybrid_ztna": "Düşük (Uygulama bazlı mikro-segmentasyon)",
    }

    return AccessControlReport(
        strategy_id=strategy_id,
        strategy_name=STRATEGY_NAMES[strategy_id],
        visibility_coverage_pct=visibility_pct,
        threat_block_rate_pct=threat_block_pct,
        lateral_movement_risk=lateral_risk_map[strategy_id],
        events=events,
    )


def run_all_access_control_sims() -> List[AccessControlReport]:
    """Dört temel strateji için erişim kontrolü simülasyonunu yürütür."""
    return [
        simulate_access_control(sid)
        for sid in ("full_tunnel", "split_include", "split_exclude", "hybrid_ztna")
    ]
