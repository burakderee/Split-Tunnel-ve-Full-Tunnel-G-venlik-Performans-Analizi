"""Strateji Seçim Matrisi (Güvenlik, Görünürlük, Bant Genişliği) Karar Motoru."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Dict, List, Optional

from .models import MatrixDecisionReport, MatrixEvaluationItem, StrategyProfile

DEFAULT_DATA_PATH = Path(__file__).resolve().parent.parent / "data" / "strategy_matrix.json"


def load_matrix_data(data_path: Optional[Path] = None) -> dict:
    path = data_path or DEFAULT_DATA_PATH
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def load_strategy_profiles(data_path: Optional[Path] = None) -> List[StrategyProfile]:
    raw = load_matrix_data(data_path)
    profiles: List[StrategyProfile] = []
    for item in raw["strategies"]:
        profiles.append(
            StrategyProfile(
                id=item["id"],
                name=item["name"],
                short_name=item["short_name"],
                routing_model=item["routing_model"],
                security_score=float(item["scores"]["security"]),
                visibility_score=float(item["scores"]["visibility"]),
                bandwidth_score=float(item["scores"]["bandwidth"]),
                dns_leak_risk=item["metrics"]["dns_leak_risk"],
                avg_saas_latency_ms=float(item["metrics"]["avg_saas_latency_ms"]),
                avg_internal_latency_ms=float(item["metrics"]["avg_internal_latency_ms"]),
                vpn_gateway_load_pct=float(item["metrics"]["vpn_gateway_load_pct"]),
                access_control_enforcement=item["metrics"]["access_control_enforcement"],
                strengths=list(item.get("strengths", [])),
                weaknesses=list(item.get("weaknesses", [])),
                best_for=list(item.get("best_for", [])),
            )
        )
    return profiles


def normalize_weights(security: float, visibility: float, bandwidth: float) -> Dict[str, float]:
    if security < 0 or visibility < 0 or bandwidth < 0:
        raise ValueError("Ağırlıklar negatif olamaz.")
    total = security + visibility + bandwidth
    if total <= 0:
        raise ValueError("Ağırlıkların toplamı sıfırdan büyük olmalıdır.")
    return {
        "security": round(security / total, 4),
        "visibility": round(visibility / total, 4),
        "bandwidth": round(bandwidth / total, 4),
    }


def evaluate_strategy_matrix(
    security_weight: float,
    visibility_weight: float,
    bandwidth_weight: float,
    scenario_name: str = "Özel Senaryo",
    profiles: Optional[List[StrategyProfile]] = None,
    exclude_hybrid_ztna: bool = False,
) -> MatrixDecisionReport:
    """Güvenlik, Görünürlük ve Bant Genişliği ağırlıklarına göre en uygun stratejiyi seçer ve gerekçelendirir."""
    weights = normalize_weights(security_weight, visibility_weight, bandwidth_weight)
    candidates = profiles if profiles is not None else load_strategy_profiles()
    if exclude_hybrid_ztna:
        candidates = [p for p in candidates if p.id != "hybrid_ztna"]

    scored: List[MatrixEvaluationItem] = []
    for p in candidates:
        total = round(
            weights["security"] * p.security_score
            + weights["visibility"] * p.visibility_score
            + weights["bandwidth"] * p.bandwidth_score,
            2,
        )
        scored.append(
            MatrixEvaluationItem(
                strategy_id=p.id,
                strategy_name=p.name,
                security_score=p.security_score,
                visibility_score=p.visibility_score,
                bandwidth_score=p.bandwidth_score,
                weighted_total=total,
                rank=0,
            )
        )

    scored.sort(key=lambda x: x.weighted_total, reverse=True)
    for idx, item in enumerate(scored, start=1):
        item.rank = idx

    winner = scored[0]
    runner_up = scored[1] if len(scored) > 1 else None
    winner_profile = next(p for p in candidates if p.id == winner.strategy_id)

    dominant_axis = max(weights.items(), key=lambda kv: kv[1])[0]
    axis_labels = {
        "security": "Güvenlik",
        "visibility": "Görünürlük",
        "bandwidth": "Bant Genişliği",
    }

    margin_text = (
        f"En yakın alternatif olan '{runner_up.strategy_name}' stratejisini "
        f"{round(winner.weighted_total - runner_up.weighted_total, 2)} puan farkla geride bırakmıştır."
        if runner_up
        else ""
    )

    justification = (
        f"'{scenario_name}' senaryosunda baskın öncelik '{axis_labels[dominant_axis]}' "
        f"(ağırlıklar: Güvenlik %{int(weights['security']*100)}, Görünürlük %{int(weights['visibility']*100)}, "
        f"Bant Genişliği %{int(weights['bandwidth']*100)}) olarak belirlenmiştir. "
        f"Bu profilde '{winner.strategy_name}' stratejisi {winner.weighted_total}/100 ağırlıklı skor ile "
        f"birinci sırayı almıştır. {margin_text} "
        f"Temel teknik gerekçe: {winner_profile.strengths[0]} "
        f"DNS sızıntı profili: {winner_profile.dns_leak_risk}; "
        f"ortalama SaaS gecikmesi: {winner_profile.avg_saas_latency_ms} ms."
    )

    return MatrixDecisionReport(
        scenario_name=scenario_name,
        weights=weights,
        rankings=scored,
        recommended_strategy_id=winner.strategy_id,
        recommended_strategy_name=winner.strategy_name,
        justification=justification,
    )


def export_matrix_csv(profiles: List[StrategyProfile], output_path: Path) -> Path:
    """Strateji seçim matrisini CSV formatında dışa aktarır."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "Strateji ID",
                "Strateji Adı",
                "Yönlendirme Modeli",
                "Güvenlik (0-100)",
                "Görünürlük (0-100)",
                "Bant Genişliği (0-100)",
                "DNS Sızıntı Riski",
                "Ortalama SaaS Gecikmesi (ms)",
                "VPN Gateway Yükü (%)",
                "Erişim Kontrolü",
            ]
        )
        for p in profiles:
            writer.writerow(
                [
                    p.id,
                    p.name,
                    p.routing_model,
                    p.security_score,
                    p.visibility_score,
                    p.bandwidth_score,
                    p.dns_leak_risk,
                    p.avg_saas_latency_ms,
                    p.vpn_gateway_load_pct,
                    p.access_control_enforcement,
                ]
            )
    return output_path
