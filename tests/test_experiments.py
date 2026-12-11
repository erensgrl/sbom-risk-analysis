"""
Deneysel araştırma modülleri (Çalışma A-E) için pytest doğrulama testleri.

Ortak teknik sözleşmedeki veri şemasını, çözücü arayüzünü, metrik hesaplamalarını
ve tekrar üretilebilirlik (seed) garantilerini test eder.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from scipy.sparse.linalg import spsolve

from src.sbom_risk.experiments.benchmark import (
    run_scaling_benchmark,
    run_sor_omega_analysis,
)
from src.sbom_risk.experiments.metrics import (
    compute_relative_error,
    compute_residual_metrics,
    compute_risk_reduction_pct,
    compute_spearman_rank_correlation,
    rank_candidates_by_cvss,
    rank_candidates_by_sensitivity,
)
from src.sbom_risk.experiments.monte_carlo import (
    run_alpha_sweep,
    run_cvss_vs_sensitivity_study,
    run_monte_carlo_study,
)
from src.sbom_risk.experiments.synthetic_graphs import (
    EDGES_COLUMNS,
    NODES_COLUMNS,
    SyntheticGraphConfig,
    generate_synthetic_graph,
    validate_graph,
)
from tests.mocks.mock_numerical_model import (
    build_system_from_dataframes,
    solve_gauss_seidel,
    solve_jacobi,
    solve_sensitivity_direct,
    solve_sor,
)


@pytest.fixture(scope="module")
def small_synthetic_graph():
    """Tüm testlerde hızlı çalışacak küçük, tekrar üretilebilir sentetik ağ."""
    cfg = SyntheticGraphConfig(n_nodes=40, seed=999)
    nodes_df, edges_df = generate_synthetic_graph(cfg)
    return nodes_df, edges_df


def test_synthetic_graph_contract_and_reproducibility():
    """Aynı seed ile birebir aynı DAG üretilmeli ve şema sözleşmesine uymalıdır."""
    cfg = SyntheticGraphConfig(n_nodes=50, seed=123)
    n1, e1 = generate_synthetic_graph(cfg)
    n2, e2 = generate_synthetic_graph(cfg)

    assert list(n1.columns) == NODES_COLUMNS
    assert list(e1.columns) == EDGES_COLUMNS
    pd.testing.assert_frame_equal(n1, n2)
    pd.testing.assert_frame_equal(e1, e2)

    stats = validate_graph(n1, e1)
    assert stats["n_nodes"] == 50
    assert stats["density"] < 0.25
    assert stats["scored_vulnerable_nodes"] >= 1


def test_solvers_interface_and_accuracy(small_synthetic_graph):
    """Jacobi, Gauss-Seidel ve SOR ortak arayüze uymalı ve spsolve ile örtüşmelidir."""
    nodes_df, edges_df = small_synthetic_graph
    _, A, b, _ = build_system_from_dataframes(nodes_df, edges_df, alpha=0.5)
    x_ref = np.asarray(spsolve(A.tocsc(), b), dtype=float)

    required_keys = {
        "converged",
        "iterations",
        "residual_norm",
        "relative_residual",
        "elapsed_seconds",
        "residual_history",
    }

    for fn in (
        lambda: solve_jacobi(A, b, tol=1e-10),
        lambda: solve_gauss_seidel(A, b, tol=1e-10),
        lambda: solve_sor(A, b, omega=1.0, tol=1e-10),
    ):
        x_sol, info = fn()
        assert required_keys.issubset(info.keys())
        assert info["converged"] is True
        assert info["iterations"] > 0
        assert len(info["residual_history"]) == info["iterations"]

        _, rel_res = compute_residual_metrics(A, b, x_sol)
        assert rel_res < 1e-10
        assert compute_relative_error(x_sol, x_ref) < 1e-9


def test_sor_omega_analysis_runs(small_synthetic_graph):
    """SOR omega taraması tüm omega değerlerini raporlamalı ve en iyi omega'yı seçmelidir."""
    nodes_df, edges_df = small_synthetic_graph
    _, A, b, _ = build_system_from_dataframes(nodes_df, edges_df, alpha=0.5)

    omegas = (0.8, 1.0, 1.2)
    sor_df, best_omega = run_sor_omega_analysis(
        A,
        b,
        dataset_name="test_small",
        omegas=omegas,
        warmup=0,
        repeats=1,
    )
    assert len(sor_df) == len(omegas)
    assert best_omega in omegas
    assert bool(sor_df["converged"].any())


def test_scaling_benchmark_on_temp_dir(tmp_path: Path, small_synthetic_graph):
    """Benchmark altyapısı CSV'den okuyup özet ve geçmiş tablolarını üretmelidir."""
    nodes_df, edges_df = small_synthetic_graph
    ds_dir = tmp_path / "synthetic_test"
    ds_dir.mkdir()
    nodes_df.to_csv(ds_dir / "nodes.csv", index=False)
    edges_df.to_csv(ds_dir / "edges.csv", index=False)

    summary_df, history_df = run_scaling_benchmark(
        data_root=tmp_path,
        dataset_names=("synthetic_test",),
        sor_omega=1.0,
        warmup=0,
        repeats=1,
    )
    assert set(summary_df["method"]) == {
        "spsolve_ref",
        "jacobi",
        "gauss_seidel",
        "sor_omega_1.0",
    }
    assert bool(summary_df["converged"].all())
    assert not history_df.empty


def test_cvss_vs_sensitivity_and_alpha_sweep(small_synthetic_graph):
    """Duyarlılık sıralaması en az CVSS kadar (veya daha fazla) risk azaltımı sağlamalıdır."""
    nodes_df, edges_df = small_synthetic_graph
    alpha_df = run_alpha_sweep(nodes_df, edges_df, alphas=(0.2, 0.5, 0.8))
    # Alfa arttıkça root riski azalmamalıdır
    assert np.all(np.diff(alpha_df["root_risk"].to_numpy()) >= -1e-12)

    comp_df, top5_df = run_cvss_vs_sensitivity_study(nodes_df, edges_df, alpha=0.5, k_values=(1, 3, 5))
    assert set(comp_df["strategy"]) == {"cvss", "sensitivity_delta_r"}
    assert len(top5_df) <= 10

    # İlk 1 pakette doğrusal modelde Delta R_j = b_j * s_j matematiksel olarak optimaldir
    cvss_k1 = float(comp_df[(comp_df["strategy"] == "cvss") & (comp_df["k"] == 1)]["reduction_pct"].iloc[0])
    sens_k1 = float(
        comp_df[(comp_df["strategy"] == "sensitivity_delta_r") & (comp_df["k"] == 1)][
            "reduction_pct"
        ].iloc[0]
    )
    assert sens_k1 + 1e-9 >= cvss_k1


def test_monte_carlo_reproducibility(small_synthetic_graph):
    """Sabit seed ile Monte Carlo simülasyonu birebir aynı sonuçları üretmelidir."""
    nodes_df, edges_df = small_synthetic_graph
    sim1, pkg1, stats1 = run_monte_carlo_study(nodes_df, edges_df, n_simulations=15, seed=42)
    sim2, pkg2, stats2 = run_monte_carlo_study(nodes_df, edges_df, n_simulations=15, seed=42)

    assert len(sim1) == 15
    pd.testing.assert_frame_equal(sim1, sim2)
    pd.testing.assert_frame_equal(pkg1, pkg2)
    assert stats1["mc_root_risk_mean"] == pytest.approx(stats2["mc_root_risk_mean"])
    assert (pkg1["top5_freq"] >= 0.0).all() and (pkg1["top5_freq"] <= 1.0).all()


def test_metrics_edge_cases():
    """Metrik fonksiyonları sınır durumlarında güvenli çalışmalıdır."""
    assert compute_risk_reduction_pct(0.0, 0.0) == 0.0
    assert compute_risk_reduction_pct(10.0, 7.5) == pytest.approx(25.0)
    assert compute_spearman_rank_correlation(np.array([1.0, 2.0, 3.0]), np.array([1.0, 2.0, 3.0])) == pytest.approx(1.0)