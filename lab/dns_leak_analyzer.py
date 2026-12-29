"""DNS Sızıntısı (DNS Leak) Analiz ve Simülasyon Modülü.

Full Tunnel, Split-Include (NRPT olmadan / NRPT ile), Split-Exclude ve Hibrit ZTNA
stratejilerinde DNS sorgularının nasıl yönlendirildiğini ve sızıntı riskini analiz eder.
"""

from __future__ import annotations

from typing import List, Tuple

from .models import DnsAnalysisReport, DnsQueryResult

SAMPLE_DNS_QUERIES: List[Tuple[str, str]] = [
    ("erp.corp.example", "internal"),
    ("git.internal.local", "internal"),
    ("hr-db.corp.example", "internal"),
    ("teams.microsoft.com", "saas"),
    ("zoom.us", "saas"),
    ("outlook.office365.com", "saas"),
    ("github.com", "public"),
    ("news.example.org", "public"),
    ("suspicious-c2.bad-domain.example", "malicious"),
    ("phishing-login.example.net", "malicious"),
]

STRATEGY_NAMES = {
    "full_tunnel": "Full Tunnel (Tam Tünel)",
    "split_include": "Split Tunnel — Split-Include (Korumasız)",
    "split_exclude": "Split Tunnel — Split-Exclude (Split-DNS)",
    "hybrid_ztna": "Hibrit Dinamik Tünel (ZTNA + DoH/NRPT)",
}


def analyze_dns_leaks(
    strategy_id: str,
    enable_nrpt: bool = False,
    enable_killswitch: bool = True,
) -> DnsAnalysisReport:
    """Belirli bir tünel stratejisi için DNS sızıntısı simülasyonu yürütür."""
    if strategy_id not in STRATEGY_NAMES:
        raise ValueError(f"Bilinmeyen strateji: {strategy_id}")

    results: List[DnsQueryResult] = []
    mitigations: List[str] = []

    for domain, category in SAMPLE_DNS_QUERIES:
        if strategy_id == "full_tunnel":
            if enable_killswitch:
                results.append(
                    DnsQueryResult(
                        domain=domain,
                        category=category,
                        resolver_used="corporate_vpn_dns",
                        via_tunnel=True,
                        is_leak=False,
                        risk_level="none",
                        notes="Kill-switch ve tünel DNS zorlaması aktif; sızıntı yok.",
                    )
                )
            else:
                # Kill-switch kapalıysa Windows SMHNR kaynaklı kısmi sızıntı riski
                leaked = category in ("public", "malicious")
                results.append(
                    DnsQueryResult(
                        domain=domain,
                        category=category,
                        resolver_used="isp_local_dns" if leaked else "corporate_vpn_dns",
                        via_tunnel=not leaked,
                        is_leak=leaked,
                        risk_level="medium" if leaked else "none",
                        notes=(
                            "Kill-switch kapalı: SMHNR paralel sorgusu ISP DNS'e sızdı."
                            if leaked
                            else "Kurumsal DNS üzerinden çözümlendi."
                        ),
                    )
                )

        elif strategy_id == "split_include":
            if enable_nrpt and category == "internal":
                results.append(
                    DnsQueryResult(
                        domain=domain,
                        category=category,
                        resolver_used="corporate_vpn_dns",
                        via_tunnel=True,
                        is_leak=False,
                        risk_level="none",
                        notes="NRPT kuralı iç alan adını kurumsal DNS'e yönlendirdi.",
                    )
                )
            elif not enable_nrpt and category == "internal":
                # İç alan adı sızıntısı: kritik risk
                results.append(
                    DnsQueryResult(
                        domain=domain,
                        category=category,
                        resolver_used="isp_local_dns",
                        via_tunnel=False,
                        is_leak=True,
                        risk_level="critical",
                        notes="KRİTİK SIZINTI: Kurumsal iç alan adı ISP DNS sunucusuna sızdı!",
                    )
                )
            else:
                # İnternet/SaaS/zararlı sorgular yerel ISP DNS'e gider
                risk = "high" if category == "malicious" else "medium"
                results.append(
                    DnsQueryResult(
                        domain=domain,
                        category=category,
                        resolver_used="isp_local_dns",
                        via_tunnel=False,
                        is_leak=True,
                        risk_level=risk,
                        notes="Split-Include nedeniyle sorgu yerel ISP DNS'ten çıktı; kurumsal DNS filtresi baypas edildi.",
                    )
                )

        elif strategy_id == "split_exclude":
            if category == "saas":
                results.append(
                    DnsQueryResult(
                        domain=domain,
                        category=category,
                        resolver_used="isp_local_dns",
                        via_tunnel=False,
                        is_leak=False,
                        risk_level="low",
                        notes="Güvenilir SaaS istisnası kapsamında doğrudan yerel DNS ile çözümlendi (bilinçli istisna).",
                    )
                )
            else:
                results.append(
                    DnsQueryResult(
                        domain=domain,
                        category=category,
                        resolver_used="corporate_vpn_dns",
                        via_tunnel=True,
                        is_leak=False,
                        risk_level="none",
                        notes="İç ağ ve bilinmeyen/zararlı sorgular kurumsal VPN DNS üzerinden denetlendi.",
                    )
                )

        elif strategy_id == "hybrid_ztna":
            if category == "internal":
                results.append(
                    DnsQueryResult(
                        domain=domain,
                        category=category,
                        resolver_used="corporate_vpn_dns",
                        via_tunnel=True,
                        is_leak=False,
                        risk_level="none",
                        notes="NRPT + ZTNA ile kurumsal iç DNS üzerinden güvenli çözümleme.",
                    )
                )
            else:
                results.append(
                    DnsQueryResult(
                        domain=domain,
                        category=category,
                        resolver_used="cloud_doh_dns",
                        via_tunnel=False,
                        is_leak=False,
                        risk_level="none",
                        notes="Şifreli Kurumsal Bulut DNS (DoH/DoT) ile en yakın PoP üzerinden koruma; ISP göremez.",
                    )
                )

    total = len(results)
    leaked_count = sum(1 for r in results if r.is_leak)
    internal_leaks = sum(1 for r in results if r.is_leak and r.category == "internal")
    leak_rate = round((leaked_count / total) * 100.0, 2) if total else 0.0

    if strategy_id == "full_tunnel":
        mitigations = [
            "OpenVPN 'block-outside-dns' veya WireGuard güvenlik duvarı kill-switch kuralını etkin tutun.",
            "IPv6 DNS sızıntısını önlemek için '::/0' yönlendirmesi veya IPv6 engelleme uygulayın.",
        ]
    elif strategy_id == "split_include":
        mitigations = [
            "Windows istemcilerde NRPT (Name Resolution Policy Table) ile iç alan adlarını zorlayın.",
            "Uç noktalarda şifreli kurumsal DNS (DoH/DoT) ve DNS güvenlik ajanı (Cisco Umbrella / Cloudflare WARP) kullanın.",
            "Smart Multi-Homed Name Resolution (SMHNR) özelliğini GPO üzerinden kapatın.",
        ]
    elif strategy_id == "split_exclude":
        mitigations = [
            "Hariç tutulan SaaS alan adı/IP listesini otomatik güncelleme ile güncel tutun.",
            "Kurumsal alan adları için Split-DNS / NRPT kurallarını doğrulayın.",
        ]
    else:
        mitigations = [
            "Tüm uç noktalarda DoH/DoT sertifika doğrulamasını ve istemci posture kontrolünü zorunlu kılın.",
            "Tünel dışı düz metin UDP/53 trafiğini uç nokta güvenlik duvarında engelleyin.",
        ]

    if leak_rate == 0.0:
        verdict = "GÜVENLİ — DNS sızıntısı tespit edilmedi."
    elif internal_leaks > 0:
        verdict = f"KRİTİK RİSK — %{leak_rate} DNS sızıntısı ({internal_leaks} iç kurumsal alan adı ISP'ye sızdı)."
    else:
        verdict = f"ORTA/YÜKSEK RİSK — %{leak_rate} oranında DNS sorgusu kurumsal denetim dışına çıktı."

    return DnsAnalysisReport(
        strategy_id=strategy_id,
        strategy_name=STRATEGY_NAMES[strategy_id],
        total_queries=total,
        leaked_queries=leaked_count,
        leak_rate_pct=leak_rate,
        internal_domain_leaks=internal_leaks,
        security_verdict=verdict,
        mitigations=mitigations,
        queries=results,
    )


def run_all_dns_analyses() -> List[DnsAnalysisReport]:
    """Dört temel strateji için DNS sızıntı analizini çalıştırır."""
    return [
        analyze_dns_leaks("full_tunnel", enable_killswitch=True),
        analyze_dns_leaks("split_include", enable_nrpt=False),
        analyze_dns_leaks("split_exclude", enable_nrpt=True),
        analyze_dns_leaks("hybrid_ztna", enable_nrpt=True),
    ]
