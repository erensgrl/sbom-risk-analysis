"""
Deneysel araştırma modülleri için pytest doğrulama paketi.
Gerçek sbom_risk.numerical çözücüleriyle tam entegre çalışır.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
from scipy.sparse.linalg import spsolve

from sbom_risk.experiments.benchmark import (
    run_scaling_benchmark,
    run_sor_omega_analysis,
)
from sbom_risk.experiments.metrics import (
    compute_relative_error,
    compute_risk_reduction_pct,
    compute_spearman_rank_correlation,
)
from sbom_risk.experiments.monte_carlo import (
    run_alpha_sweep,
    run_cvss_vs_sensitivity_study,
    run_monte_carlo_study,
)
from sbom_risk.experiments.synthetic_graphs import (
    SyntheticGraphConfig,
    generate_synthetic_graph,
    validate_graph,
)
from sbom_risk.numerical.risk_model import build_risk_system
from sbom_risk.numerical.solvers import (
    solve_gauss_seidel,
    solve_jacobi,
    solve_sor,
)


def test_synthetic_graph_contract_and_reproducibility() -> None:
    cfg = SyntheticGraphConfig(n_nodes=40, seed=777)
    n1, e1 = generate_synthetic_graph(cfg)
    n2, e2 = generate_synthetic_graph(cfg)

    pd.testing.assert_frame_equal(n1, n2)
    pd.testing.assert_frame_equal(e1, e2)
    stats = validate_graph(n1, e1)
    assert stats["n_nodes"] == 40
    assert stats["scored_vulnerable_nodes"] >= 1


def test_solvers_interface_and_accuracy() -> None:
    nodes, edges = generate_synthetic_graph(SyntheticGraphConfig(n_nodes=50, seed=11))
    A, b, _, _ = build_risk_system(nodes, edges, alpha=0.5)
    x_ref = np.asarray(spsolve(A.tocsc(), b), dtype=float)

    for solver_fn in (
        lambda: solve_jacobi(A, b, tol=1e-10),
        lambda: solve_gauss_seidel(A, b, tol=1e-10),
        lambda: solve_sor(A, b, omega=1.0, tol=1e-10),
    ):
        x, info = solver_fn()
        assert info["converged"] is True
        assert info["iterations"] >= 1
        assert compute_relative_error(x, x_ref) < 1e-8


def test_sor_omega_analysis_runs() -> None:
    nodes, edges = generate_synthetic_graph(SyntheticGraphConfig(n_nodes=40, seed=12))
    A, b, _, _ = build_risk_system(nodes, edges, alpha=0.5)
    df, best_omega = run_sor_omega_analysis(
        A, b, dataset_name="test_40", omegas=(0.8, 1.0, 1.2), warmup=0, repeats=1
    )
    assert len(df) == 3
    assert best_omega in (0.8, 1.0, 1.2)


def test_scaling_benchmark_on_temp_dir(tmp_path: Path) -> None:
    ds_dir = tmp_path / "syn_30"
    ds_dir.mkdir()
    nodes, edges = generate_synthetic_graph(SyntheticGraphConfig(n_nodes=30, seed=13))
    nodes.to_csv(ds_dir / "nodes.csv", index=False)
    edges.to_csv(ds_dir / "edges.csv", index=False)

    summary_df, hist_df = run_scaling_benchmark(
        data_root=tmp_path,
        dataset_names=("syn_30",),
        warmup=0,
        repeats=1,
    )
    assert set(summary_df["method"]) == {"spsolve_ref", "jacobi", "gauss_seidel", "sor_omega_1.0"}
    assert not hist_df.empty


def test_cvss_vs_sensitivity_and_alpha_sweep() -> None:
    nodes, edges = generate_synthetic_graph(SyntheticGraphConfig(n_nodes=50, seed=14))
    alpha_df = run_alpha_sweep(nodes, edges, alphas=(0.2, 0.5, 0.8))
    assert list(alpha_df["alpha"]) == [0.2, 0.5, 0.8]
    assert alpha_df["root_risk"].iloc[0] <= alpha_df["root_risk"].iloc[-1]

    comp_df, top5_df = run_cvss_vs_sensitivity_study(nodes, edges, alpha=0.5)
    assert len(comp_df) == 6
    assert len(top5_df) <= 10


def test_monte_carlo_reproducibility() -> None:
    nodes, edges = generate_synthetic_graph(SyntheticGraphConfig(n_nodes=40, seed=15))
    sim1, pkg1, stats1 = run_monte_carlo_study(nodes, edges, n_simulations=10, seed=42)
    sim2, pkg2, stats2 = run_monte_carlo_study(nodes, edges, n_simulations=10, seed=42)

    pd.testing.assert_frame_equal(sim1, sim2)
    pd.testing.assert_frame_equal(pkg1, pkg2)
    assert stats1 == stats2


def test_metrics_edge_cases() -> None:
    assert compute_risk_reduction_pct(0.0, 0.0) == 0.0
    assert np.isclose(compute_risk_reduction_pct(10.0, 7.5), 25.0)
    assert np.isnan(compute_spearman_rank_correlation(np.array([1.0]), np.array([1.0])))