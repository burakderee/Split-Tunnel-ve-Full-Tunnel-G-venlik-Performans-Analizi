"""Split Tunnel ve Full Tunnel Güvenlik/Performans Analizi — Komut Satırı Arayüzü (CLI)."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path
from typing import List

from .access_control_sim import run_all_access_control_sims
from .dns_leak_analyzer import run_all_dns_analyses
from .latency_benchmark import run_all_latency_benchmarks
from .matrix_engine import (
    evaluate_strategy_matrix,
    export_matrix_csv,
    load_matrix_data,
    load_strategy_profiles,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUTPUTS_DIR = PROJECT_ROOT / "outputs"


def _render_markdown_summary(
    dns_reports,
    latency_reports,
    access_reports,
    scenario_decisions,
) -> str:
    lines: List[str] = [
        "# Laboratuvar Uygulama Çıktısı: Split Tunnel vs Full Tunnel Analizi",
        "",
        "## 1. DNS Sızıntısı (DNS Leak) Test Sonuçları",
        "",
        "| Strateji | Toplam Sorgu | Sızan Sorgu | Sızıntı Oranı | İç Alan Adı Sızıntısı | Değerlendirme |",
        "| :--- | :---: | :---: | :---: | :---: | :--- |",
    ]
    for r in dns_reports:
        lines.append(
            f"| {r.strategy_name} | {r.total_queries} | {r.leaked_queries} | "
            f"%{r.leak_rate_pct} | {r.internal_domain_leaks} | {r.security_verdict} |"
        )

    lines.extend(
        [
            "",
            "## 2. Gecikme (Latency) ve Bant Genişliği Karşılaştırması (500 Kullanıcı, WireGuard)",
            "",
            "| Strateji | İç Ağ RTT (ms) | SaaS RTT (ms) | Jitter (ms) | VPN Gateway Yükü | Değerlendirme |",
            "| :--- | :---: | :---: | :---: | :---: | :--- |",
        ]
    )
    for r in latency_reports:
        lines.append(
            f"| {r.strategy_name} | {r.internal_rtt_ms} | {r.saas_rtt_ms} | "
            f"{r.jitter_ms} | %{r.vpn_gateway_utilization_pct} | {r.performance_verdict} |"
        )

    lines.extend(
        [
            "",
            "## 3. Erişim Kontrolü ve SOC Görünürlük Sonuçları",
            "",
            "| Strateji | SOC Görünürlük | Tehdit Engelleme | Yan Hareket (Lateral Movement) Riski |",
            "| :--- | :---: | :---: | :--- |",
        ]
    )
    for r in access_reports:
        lines.append(
            f"| {r.strategy_name} | %{r.visibility_coverage_pct} | "
            f"%{r.threat_block_rate_pct} | {r.lateral_movement_risk} |"
        )

    lines.extend(
        [
            "",
            "## 4. Strateji Seçim Matrisi — Kurumsal Senaryo Gerekçeleri",
            "",
        ]
    )
    for pair in scenario_decisions:
        d = pair["overall"]
        t = pair["traditional_vpn"]
        lines.append(f"### {d.scenario_name}")
        lines.append(f"- **Genel Öneri (ZTNA Dahil):** {d.recommended_strategy_name} (`{d.rankings[0].weighted_total}/100`)")
        lines.append(f"- **Geleneksel VPN Önerisi (Split vs Full):** {t.recommended_strategy_name} (`{t.rankings[0].weighted_total}/100`)")
        lines.append(
            f"- **Ağırlıklar:** Güvenlik `%{int(d.weights['security']*100)}` | "
            f"Görünürlük `%{int(d.weights['visibility']*100)}` | "
            f"Bant Genişliği `%{int(d.weights['bandwidth']*100)}`"
        )
        lines.append(f"- **Geleneksel VPN Gerekçesi:** {t.justification}")
        lines.append(f"- **Modern Mimari Notu:** {d.justification}")
        lines.append("")

    return "\n".join(lines)


def cmd_run_all(args: argparse.Namespace) -> None:
    OUTPUTS_DIR.mkdir(parents=True, exist_ok=True)
    profiles = load_strategy_profiles()
    raw_data = load_matrix_data()

    dns_reports = run_all_dns_analyses()
    latency_reports = run_all_latency_benchmarks(
        concurrent_users=args.users,
        protocol=args.protocol,
    )
    access_reports = run_all_access_control_sims()

    scenario_decisions = []
    for sc in raw_data["scenarios"]:
        w = sc["weights"]
        overall = evaluate_strategy_matrix(
            security_weight=w["security"],
            visibility_weight=w["visibility"],
            bandwidth_weight=w["bandwidth"],
            scenario_name=sc["name"],
            profiles=profiles,
            exclude_hybrid_ztna=False,
        )
        traditional = evaluate_strategy_matrix(
            security_weight=w["security"],
            visibility_weight=w["visibility"],
            bandwidth_weight=w["bandwidth"],
            scenario_name=sc["name"],
            profiles=profiles,
            exclude_hybrid_ztna=True,
        )
        scenario_decisions.append({"overall": overall, "traditional_vpn": traditional})

    # JSON çıktı
    report_payload = {
        "project": raw_data["project"],
        "parameters": {"concurrent_users": args.users, "protocol": args.protocol},
        "dns_analysis": [asdict(r) for r in dns_reports],
        "latency_benchmark": [asdict(r) for r in latency_reports],
        "access_control": [asdict(r) for r in access_reports],
        "scenario_decisions": [
            {
                "overall": asdict(pair["overall"]),
                "traditional_vpn": asdict(pair["traditional_vpn"]),
            }
            for pair in scenario_decisions
        ],
    }
    json_path = OUTPUTS_DIR / "lab_report.json"
    json_path.write_text(json.dumps(report_payload, ensure_ascii=False, indent=2), encoding="utf-8")

    # CSV matris çıktısı
    csv_path = export_matrix_csv(profiles, OUTPUTS_DIR / "strategy_matrix.csv")

    # Markdown özet çıktısı
    md_summary = _render_markdown_summary(
        dns_reports, latency_reports, access_reports, scenario_decisions
    )
    md_path = OUTPUTS_DIR / "lab_summary.md"
    md_path.write_text(md_summary, encoding="utf-8")

    print("=== Laboratuvar Analizi Tamamlandı ===")
    print(f"- JSON Raporu : {json_path}")
    print(f"- CSV Matris  : {csv_path}")
    print(f"- MD Özet     : {md_path}")
    print("\n--- Senaryo Önerileri ---")
    for pair in scenario_decisions:
        d = pair["overall"]
        t = pair["traditional_vpn"]
        print(
            f"* {d.scenario_name}: Geleneksel VPN -> {t.recommended_strategy_name} ({t.rankings[0].weighted_total}/100) | "
            f"Genel -> {d.recommended_strategy_name} ({d.rankings[0].weighted_total}/100)"
        )


def cmd_evaluate(args: argparse.Namespace) -> None:
    decision = evaluate_strategy_matrix(
        security_weight=args.security,
        visibility_weight=args.visibility,
        bandwidth_weight=args.bandwidth,
        scenario_name=args.scenario,
        exclude_hybrid_ztna=args.traditional_only,
    )
    print(f"\n=== Strateji Seçim Matrisi Sonucu: {decision.scenario_name} ===")
    for item in decision.rankings:
        print(
            f"{item.rank}. {item.strategy_name:<52} "
            f"Skor: {item.weighted_total:>5.2f}/100 "
            f"(G:{item.security_score:.0f} | Gör:{item.visibility_score:.0f} | BG:{item.bandwidth_score:.0f})"
        )
    print(f"\nÖNERİ: {decision.recommended_strategy_name}")
    print(f"GEREKÇE: {decision.justification}")


def cmd_dns_test(_args: argparse.Namespace) -> None:
    print("\n=== DNS Sızıntısı Analizi ===")
    for r in run_all_dns_analyses():
        print(f"- {r.strategy_name}: Sızıntı %{r.leak_rate_pct} ({r.leaked_queries}/{r.total_queries}) -> {r.security_verdict}")


def cmd_latency_test(args: argparse.Namespace) -> None:
    print(f"\n=== Gecikme ve Bant Genişliği Analizi ({args.users} kullanıcı, {args.protocol}) ===")
    for r in run_all_latency_benchmarks(concurrent_users=args.users, protocol=args.protocol):
        print(
            f"- {r.strategy_name}: İç Ağ={r.internal_rtt_ms}ms | SaaS={r.saas_rtt_ms}ms | "
            f"Jitter={r.jitter_ms}ms | GW Yükü=%{r.vpn_gateway_utilization_pct}"
        )


def cmd_access_test(_args: argparse.Namespace) -> None:
    print("\n=== Erişim Kontrolü ve Görünürlük Simülasyonu ===")
    for r in run_all_access_control_sims():
        print(
            f"- {r.strategy_name}: Görünürlük=%{r.visibility_coverage_pct} | "
            f"Tehdit Engelleme=%{r.threat_block_rate_pct} | Yan Hareket={r.lateral_movement_risk}"
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Split Tunnel ve Full Tunnel Güvenlik/Performans Analizi Laboratuvar Aracı"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_all = sub.add_parser("run-all", help="Tüm laboratuvar testlerini çalıştırır ve çıktı dosyalarını üretir.")
    p_all.add_argument("--users", type=int, default=500, help="Eşzamanlı kullanıcı sayısı (varsayılan: 500)")
    p_all.add_argument("--protocol", type=str, default="wireguard", choices=["wireguard", "ipsec", "openvpn"])
    p_all.set_defaults(func=cmd_run_all)

    p_eval = sub.add_parser("evaluate", help="Özel ağırlıklarla Strateji Seçim Matrisini çalıştırır.")
    p_eval.add_argument("--security", type=float, required=True, help="Güvenlik ağırlığı (örn. 0.5)")
    p_eval.add_argument("--visibility", type=float, required=True, help="Görünürlük ağırlığı (örn. 0.3)")
    p_eval.add_argument("--bandwidth", type=float, required=True, help="Bant genişliği ağırlığı (örn. 0.2)")
    p_eval.add_argument("--scenario", type=str, default="Özel Kurumsal Senaryo")
    p_eval.add_argument(
        "--traditional-only",
        action="store_true",
        help="Yalnızca geleneksel VPN stratejilerini (Full Tunnel, Split-Include, Split-Exclude) değerlendir.",
    )
    p_eval.set_defaults(func=cmd_evaluate)

    p_dns = sub.add_parser("dns-test", help="DNS sızıntısı analizini çalıştırır.")
    p_dns.set_defaults(func=cmd_dns_test)

    p_lat = sub.add_parser("latency-test", help="Gecikme ve bant genişliği testini çalıştırır.")
    p_lat.add_argument("--users", type=int, default=500)
    p_lat.add_argument("--protocol", type=str, default="wireguard", choices=["wireguard", "ipsec", "openvpn"])
    p_lat.set_defaults(func=cmd_latency_test)

    p_acc = sub.add_parser("access-test", help="Erişim kontrolü ve görünürlük testini çalıştırır.")
    p_acc.set_defaults(func=cmd_access_test)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
