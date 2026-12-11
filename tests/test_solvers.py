"""Iteratif cozuculer (Jacobi, Gauss-Seidel, SOR) birim testleri."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from scipy.sparse import csr_matrix, eye
from scipy.sparse.linalg import spsolve

from sbom_risk.numerical.risk_model import build_risk_system
from sbom_risk.numerical.solvers import solve_gauss_seidel, solve_jacobi, solve_sor

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"

REQUIRED_INFO_KEYS = {
    "converged",
    "iterations",
    "residual_norm",
    "relative_residual",
    "elapsed_seconds",
    "residual_history",
}


def _make_cyclic_system() -> tuple[csr_matrix, np.ndarray, np.ndarray]:
    """Dongulu (rho > 0) elle cozulebilir 3 dugumlu sistem: app -> A, A <-> B.

    alpha = 0.5, b = [0.0, 0.4, 0.8] icin kesin cozum:
        x_B = 0.8 + 0.5 x_A, x_A = 0.4 + 0.5 x_B
        => x_A = 16/15, x_B = 4/3, x_app = 8/15
    """
    W = csr_matrix([[0.0, 1.0, 0.0], [0.0, 0.0, 1.0], [0.0, 1.0, 0.0]], dtype=np.float64)
    A = (eye(3, format="csr", dtype=np.float64) - 0.5 * W).tocsr()
    b = np.array([0.0, 0.4, 0.8], dtype=np.float64)
    x_exact = np.array([8.0 / 15.0, 16.0 / 15.0, 4.0 / 3.0], dtype=np.float64)
    return A, b, x_exact


def test_solvers_match_exact_solution_on_cyclic_system():
    A, b, x_exact = _make_cyclic_system()

    x_j, info_j = solve_jacobi(A, b, tol=1e-10)
    x_gs, info_gs = solve_gauss_seidel(A, b, tol=1e-10)
    x_sor, info_sor = solve_sor(A, b, omega=1.1, tol=1e-10)

    for x_sol, info in [(x_j, info_j), (x_gs, info_gs), (x_sor, info_sor)]:
        assert REQUIRED_INFO_KEYS.issubset(info.keys())
        assert info["converged"] is True
        assert info["iterations"] > 0
        assert len(info["residual_history"]) == info["iterations"]
        assert info["relative_residual"] <= 1e-10
        np.testing.assert_allclose(x_sol, x_exact, rtol=1e-9, atol=1e-9)

    assert info_sor["omega"] == pytest.approx(1.1)
    # Dongulu bu sistemde omega=1.1, Gauss-Seidel'den daha az iterasyonda yakinsar
    assert info_sor["iterations"] < info_gs["iterations"]


def test_solvers_match_spsolve_on_fixture_and_verify_residuals():
    nodes = pd.read_csv(FIXTURES / "nodes.csv", dtype={"node_id": str})
    edges = pd.read_csv(FIXTURES / "edges.csv", dtype=str)
    A, b, _, _ = build_risk_system(nodes, edges, alpha=0.5)
    x_ref = spsolve(A.tocsc(), b)
    b_scale = max(float(np.linalg.norm(b, np.inf)), 1e-15)

    runs = [
        solve_jacobi(A, b),
        solve_gauss_seidel(A, b),
        solve_sor(A, b, omega=1.0),
        solve_sor(A, b, omega=1.2),
    ]
    for x_sol, info in runs:
        assert info["converged"] is True
        np.testing.assert_allclose(x_sol, x_ref, rtol=1e-9, atol=1e-9)

        # Artik normu manuel dogrulamasi
        expected_res = float(np.linalg.norm(A @ x_sol - b, np.inf))
        assert info["residual_norm"] == pytest.approx(expected_res, rel=1e-12, abs=1e-15)
        assert info["relative_residual"] == pytest.approx(
            expected_res / b_scale, rel=1e-12, abs=1e-15
        )
        assert info["residual_history"][-1] == pytest.approx(info["relative_residual"])


def test_sor_omega_one_equals_gauss_seidel():
    A, b, _ = _make_cyclic_system()
    x_gs, info_gs = solve_gauss_seidel(A, b)
    x_sor, info_sor = solve_sor(A, b, omega=1.0)
    assert info_sor["iterations"] == info_gs["iterations"]
    np.testing.assert_allclose(x_sor, x_gs, rtol=1e-14, atol=1e-14)


def test_zero_rhs_and_exact_initial_guess_converge_immediately():
    A, b, x_exact = _make_cyclic_system()

    # b = 0, x0 = 0 -> 0 iterasyonda sifir cozum
    b_zero = np.zeros_like(b)
    for solver in (
        lambda: solve_jacobi(A, b_zero),
        lambda: solve_gauss_seidel(A, b_zero),
        lambda: solve_sor(A, b_zero, omega=1.2),
    ):
        x_sol, info = solver()
        assert info["converged"] is True
        assert info["iterations"] == 0
        assert info["residual_history"] == []
        np.testing.assert_allclose(x_sol, np.zeros_like(b))

    # x0 = x_exact -> 0 iterasyonda yakinsama
    x_sol, info = solve_gauss_seidel(A, b, x0=x_exact)
    assert info["converged"] is True
    assert info["iterations"] == 0


def test_non_convergence_and_divergence_are_reported_cleanly():
    A, b, _ = _make_cyclic_system()

    # max_iter yetersizse sessizce basarili donmemeli
    _, info_short = solve_jacobi(A, b, tol=1e-12, max_iter=2)
    assert info_short["converged"] is False
    assert info_short["iterations"] == 2
    assert len(info_short["residual_history"]) == 2

    # Kosegen baskin olmayan iraksayan sistem: A = [[1, 3], [3, 1]]
    A_div = csr_matrix([[1.0, 3.0], [3.0, 1.0]], dtype=np.float64)
    b_div = np.array([1.0, 1.0], dtype=np.float64)
    _, info_j = solve_jacobi(A_div, b_div, max_iter=50)
    _, info_gs = solve_gauss_seidel(A_div, b_div, max_iter=50)
    assert info_j["converged"] is False
    assert info_gs["converged"] is False


def test_invalid_inputs_raise_errors():
    A, b, _ = _make_cyclic_system()

    # Sifir kosegen
    A_zero_diag = csr_matrix([[0.0, 1.0], [1.0, 1.0]], dtype=np.float64)
    with pytest.raises(ValueError, match="sifir kosegen"):
        solve_jacobi(A_zero_diag, np.array([1.0, 1.0]))

    # Boyut uyumsuzlugu
    with pytest.raises(ValueError):
        solve_gauss_seidel(A, np.array([1.0, 2.0]))
    with pytest.raises(ValueError):
        solve_jacobi(csr_matrix([[1.0, 2.0, 3.0], [4.0, 5.0, 6.0]]), np.array([1.0, 2.0]))

    # NaN / Inf
    b_nan = b.copy()
    b_nan[0] = np.nan
    with pytest.raises(ValueError):
        solve_jacobi(A, b_nan)

    # Gecersiz omega
    for bad_omega in (0.0, -0.5, 2.0, 2.5, float("nan"), float("inf")):
        with pytest.raises(ValueError):
            solve_sor(A, b, omega=bad_omega)

    # Gecersiz tol / max_iter
    with pytest.raises(ValueError):
        solve_jacobi(A, b, tol=0.0)
    with pytest.raises(ValueError):
        solve_gauss_seidel(A, b, max_iter=0)