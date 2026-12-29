"""Gecikme (Latency), Hairpinning ve Bant Genişliği Benzetim Modülü.

Farklı kullanıcı sayıları ve VPN protokolleri (WireGuard, OpenVPN, IPSec) altında
Full Tunnel ve Split Tunnel stratejilerinin RTT, jitter, ağ geçidi yükü ve
tahmini bant genişliği verimliliğini modeller.
"""

from __future__ import annotations

from typing import List

from .models import LatencyProfileResult

PROTOCOL_OVERHEAD_MS = {
    "wireguard": {"encap_ms": 2.5, "throughput_factor": 0.92},
    "ipsec": {"encap_ms": 5.5, "throughput_factor": 0.84},
    "openvpn": {"encap_ms": 9.0, "throughput_factor": 0.72},
}

STRATEGY_NAMES = {
    "full_tunnel": "Full Tunnel (Tam Tünel)",
    "split_include": "Split Tunnel — Split-Include",
    "split_exclude": "Split Tunnel — Split-Exclude",
    "hybrid_ztna": "Hibrit Dinamik Tünel (ZTNA / SASE)",
}


def simulate_latency_and_bandwidth(
    strategy_id: str,
    concurrent_users: int = 500,
    protocol: str = "wireguard",
    gateway_capacity_mbps: float = 1000.0,
    avg_user_total_mbps: float = 2.2,
) -> LatencyProfileResult:
    """Belirli bir strateji ve yük profili için gecikme ve bant genişliği analizi yapar."""
    if strategy_id not in STRATEGY_NAMES:
        raise ValueError(f"Bilinmeyen strateji: {strategy_id}")
    proto = protocol.lower()
    if proto not in PROTOCOL_OVERHEAD_MS:
        raise ValueError(f"Desteklenmeyen protokol: {protocol}. Seçenekler: wireguard, ipsec, openvpn")
    if concurrent_users <= 0:
        raise ValueError("concurrent_users pozitif olmalıdır.")

    overhead = PROTOCOL_OVERHEAD_MS[proto]["encap_ms"]
    tfactor = PROTOCOL_OVERHEAD_MS[proto]["throughput_factor"]

    # Trafik dağılımı: %25 iç ağ, %50 SaaS/Video, %25 genel internet
    if strategy_id == "full_tunnel":
        vpn_traffic_ratio = 1.00
        base_internal_rtt = 28.0 + overhead
        base_saas_rtt = 78.0 + overhead * 1.4  # Hairpinning cezası
        base_public_rtt = 72.0 + overhead * 1.4
        base_jitter = 6.5
    elif strategy_id == "split_include":
        vpn_traffic_ratio = 0.25
        base_internal_rtt = 26.0 + overhead
        base_saas_rtt = 19.0  # Doğrudan ISP çıkışı
        base_public_rtt = 24.0
        base_jitter = 2.1
    elif strategy_id == "split_exclude":
        vpn_traffic_ratio = 0.50
        base_internal_rtt = 27.0 + overhead
        base_saas_rtt = 21.0  # Güvenilir SaaS doğrudan
        base_public_rtt = 64.0 + overhead * 1.2
        base_jitter = 3.2
    else:  # hybrid_ztna
        vpn_traffic_ratio = 0.35
        base_internal_rtt = 27.0 + overhead * 0.9
        base_saas_rtt = 24.0  # En yakın SASE PoP
        base_public_rtt = 29.0
        base_jitter = 2.6

    # VPN Gateway üzerindeki toplam trafik ve doygunluk gecikmesi (queuing delay)
    total_vpn_demand_mbps = concurrent_users * avg_user_total_mbps * vpn_traffic_ratio
    effective_capacity = gateway_capacity_mbps * tfactor
    utilization_pct = min(100.0, round((total_vpn_demand_mbps / effective_capacity) * 100.0, 1))

    # M/M/1 benzeri kuyruk gecikmesi etkisi (%70 üzeri yükte gecikme hızla artar)
    if utilization_pct < 60.0:
        queuing_penalty_ms = utilization_pct * 0.08
    elif utilization_pct < 85.0:
        queuing_penalty_ms = 4.8 + (utilization_pct - 60.0) * 0.55
    else:
        queuing_penalty_ms = 18.5 + (utilization_pct - 85.0) * 2.4

    internal_rtt = round(base_internal_rtt + queuing_penalty_ms, 1)
    saas_rtt = round(
        base_saas_rtt + (queuing_penalty_ms if strategy_id == "full_tunnel" else 0.0),
        1,
    )
    public_rtt = round(
        base_public_rtt
        + (queuing_penalty_ms if strategy_id in ("full_tunnel", "split_exclude") else 0.0),
        1,
    )
    jitter = round(base_jitter + (queuing_penalty_ms * 0.18), 1)

    # İstemci başına tahmini kullanılabilir bant genişliği
    per_user_mbps = round(
        min(100.0, (effective_capacity / max(1, concurrent_users * vpn_traffic_ratio))),
        1,
    )
    bottleneck = utilization_pct >= 80.0

    if bottleneck:
        verdict = (
            f"DARBOĞAZ UYARISI — VPN ağ geçidi %{utilization_pct} yüke ulaştı; "
            f"SaaS gecikmesi {saas_rtt} ms düzeyinde."
        )
    elif saas_rtt <= 30.0:
        verdict = (
            f"YÜKSEK PERFORMANS — Düşük SaaS gecikmesi ({saas_rtt} ms) ve "
            f"verimli gateway yükü (%{utilization_pct})."
        )
    else:
        verdict = (
            f"DENGELİ — Kabul edilebilir gateway yükü (%{utilization_pct}), "
            f"ortalama SaaS gecikmesi {saas_rtt} ms."
        )

    return LatencyProfileResult(
        strategy_id=strategy_id,
        strategy_name=STRATEGY_NAMES[strategy_id],
        protocol=proto,
        concurrent_users=concurrent_users,
        internal_rtt_ms=internal_rtt,
        saas_rtt_ms=saas_rtt,
        public_web_rtt_ms=public_rtt,
        jitter_ms=jitter,
        vpn_gateway_utilization_pct=utilization_pct,
        estimated_throughput_mbps=per_user_mbps,
        bottleneck_warning=bottleneck,
        performance_verdict=verdict,
    )


def run_all_latency_benchmarks(
    concurrent_users: int = 500,
    protocol: str = "wireguard",
) -> List[LatencyProfileResult]:
    """Dört temel strateji için gecikme ve bant genişliği karşılaştırması yürütür."""
    return [
        simulate_latency_and_bandwidth(sid, concurrent_users=concurrent_users, protocol=protocol)
        for sid in ("full_tunnel", "split_include", "split_exclude", "hybrid_ztna")
    ]
