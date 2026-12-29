"""Laboratuvar motoru için otomatik birim testleri."""

from __future__ import annotations

import unittest

from lab.access_control_sim import simulate_access_control
from lab.dns_leak_analyzer import analyze_dns_leaks
from lab.latency_benchmark import simulate_latency_and_bandwidth
from lab.matrix_engine import evaluate_strategy_matrix, normalize_weights


class TestDnsLeakAnalyzer(unittest.TestCase):
    def test_full_tunnel_with_killswitch_has_zero_leaks(self) -> None:
        report = analyze_dns_leaks("full_tunnel", enable_killswitch=True)
        self.assertEqual(report.leaked_queries, 0)
        self.assertEqual(report.leak_rate_pct, 0.0)
        self.assertEqual(report.internal_domain_leaks, 0)

    def test_unprotected_split_include_has_internal_leaks(self) -> None:
        report = analyze_dns_leaks("split_include", enable_nrpt=False)
        self.assertGreater(report.leaked_queries, 0)
        self.assertGreater(report.internal_domain_leaks, 0)

    def test_split_include_with_nrpt_eliminates_internal_leaks(self) -> None:
        report = analyze_dns_leaks("split_include", enable_nrpt=True)
        self.assertEqual(report.internal_domain_leaks, 0)

    def test_hybrid_ztna_has_zero_leaks(self) -> None:
        report = analyze_dns_leaks("hybrid_ztna", enable_nrpt=True)
        self.assertEqual(report.leaked_queries, 0)


class TestLatencyBenchmark(unittest.TestCase):
    def test_full_tunnel_has_higher_saas_latency_than_split_include(self) -> None:
        full = simulate_latency_and_bandwidth("full_tunnel", concurrent_users=500, protocol="wireguard")
        split = simulate_latency_and_bandwidth("split_include", concurrent_users=500, protocol="wireguard")
        self.assertGreater(full.saas_rtt_ms, split.saas_rtt_ms)
        self.assertGreater(full.vpn_gateway_utilization_pct, split.vpn_gateway_utilization_pct)

    def test_wireguard_is_faster_than_openvpn(self) -> None:
        wg = simulate_latency_and_bandwidth("full_tunnel", concurrent_users=300, protocol="wireguard")
        ovpn = simulate_latency_and_bandwidth("full_tunnel", concurrent_users=300, protocol="openvpn")
        self.assertLess(wg.internal_rtt_ms, ovpn.internal_rtt_ms)


class TestAccessControlSim(unittest.TestCase):
    def test_full_tunnel_blocks_threats_with_full_visibility(self) -> None:
        report = simulate_access_control("full_tunnel")
        self.assertEqual(report.visibility_coverage_pct, 100.0)
        self.assertEqual(report.threat_block_rate_pct, 100.0)

    def test_split_include_bypasses_internet_threats(self) -> None:
        report = simulate_access_control("split_include")
        self.assertEqual(report.threat_block_rate_pct, 0.0)
        self.assertLess(report.visibility_coverage_pct, 50.0)


class TestStrategyMatrixEngine(unittest.TestCase):
    def test_normalize_weights(self) -> None:
        w = normalize_weights(50, 30, 20)
        self.assertAlmostEqual(sum(w.values()), 1.0, places=3)

    def test_security_heavy_traditional_selects_full_tunnel(self) -> None:
        decision = evaluate_strategy_matrix(
            security_weight=0.55,
            visibility_weight=0.35,
            bandwidth_weight=0.10,
            scenario_name="Finans Testi",
            exclude_hybrid_ztna=True,
        )
        self.assertEqual(decision.recommended_strategy_id, "full_tunnel")

    def test_bandwidth_heavy_traditional_selects_split_include(self) -> None:
        decision = evaluate_strategy_matrix(
            security_weight=0.15,
            visibility_weight=0.15,
            bandwidth_weight=0.70,
            scenario_name="Yüksek Bant Genişliği Testi",
            exclude_hybrid_ztna=True,
        )
        self.assertEqual(decision.recommended_strategy_id, "split_include")


if __name__ == "__main__":
    unittest.main()
