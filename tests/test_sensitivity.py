"""Duyarlilik analizi (sensitivity.py) ve onceliklendirme (prioritization.py) testleri."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from scipy.sparse import csr_matrix, eye
from scipy.sparse.linalg import spsolve

from sbom_risk.numerical.prioritization import (
    get_manual_review_nodes,
    rank_mitigations,
    simulate_mitigation_reduction,
)
from sbom_risk.numerical.risk_model import build_risk_system
from sbom_risk.numerical.sensitivity import (
    solve_sensitivity,
    verify_sensitivity_finite_difference,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


def test_hand_solvable_chain_exact_sensitivity():
    """app -> pkgA -> pkgB (alpha=0.5) icin elle duyarlilik: s = [1.0, 0.5, 0.25]."""
    W = csr_matrix([[0.0, 1.0, 0.0], [0.0, 0.0, 1.0], [0.0, 0.0, 0.0]], dtype=np.float64)
    A = (eye(3, format="csr", dtype=np.float64) - 0.5 * W).tocsr()
    b = np.array([0.0, 0.4, 0.8], dtype=np.float64)

    s = solve_sensitivity(A, root_idx=0)
    np.testing.assert_allclose(s, [1.0, 0.5, 0.25], rtol=1e-12, atol=1e-12)

    # Ozdeslik: R_root == e_r^T x == b^T s
    x = spsolve(A.tocsc(), b)
    assert x[0] == pytest.approx(float(np.dot(b, s)), rel=1e-12, abs=1e-12)


def test_sensitivity_matches_finite_difference_on_fixture():
    nodes = pd.read_csv(FIXTURES / "nodes.csv", dtype={"node_id": str})
    edges = pd.read_csv(FIXTURES / "edges.csv", dtype=str)
    A, b, node_ids, meta = build_risk_system(nodes, edges, alpha=0.5)
    root_idx = meta["root_idx"]

    s = solve_sensitivity(A, root_idx)

    # A^T s = e_root denklemini dogrudan kontrol et
    e_root = np.zeros(len(node_ids), dtype=np.float64)
    e_root[root_idx] = 1.0
    assert np.linalg.norm(A.T @ s - e_root, np.inf) <= 1e-12

    # Sonlu fark dogrulamasi (tum 10 dugum icin)
    fd_report = verify_sensitivity_finite_difference(A, b, root_idx, eps=1e-6)
    assert fd_report["max_abs_error"] < 1e-8
    np.testing.assert_allclose(fd_report["adjoint"], fd_report["finite_difference"], atol=1e-8)


def test_alpha_zero_gives_unit_sensitivity_only_at_root():
    nodes = pd.read_csv(FIXTURES / "nodes.csv", dtype={"node_id": str})
    edges = pd.read_csv(FIXTURES / "edges.csv", dtype=str)
    A, _, node_ids, meta = build_risk_system(nodes, edges, alpha=0.0)
    root_idx = meta["root_idx"]

    s = solve_sensitivity(A, root_idx)
    expected = np.zeros(len(node_ids), dtype=np.float64)
    expected[root_idx] = 1.0
    np.testing.assert_allclose(s, expected, atol=1e-14)


def test_rank_mitigations_contract_and_cvss_vs_sensitivity_on_fixture():
    nodes = pd.read_csv(FIXTURES / "nodes.csv", dtype={"node_id": str})
    edges = pd.read_csv(FIXTURES / "edges.csv", dtype=str)
    A, b, node_ids, meta = build_risk_system(nodes, edges, alpha=0.5)
    root_idx = meta["root_idx"]
    s = solve_sensitivity(A, root_idx)

    ranking = rank_mitigations(nodes, b, s, node_ids)

    required_cols = {
        "node_id",
        "name",
        "version",
        "b",
        "sensitivity",
        "priority_score",
        "score_status",
    }
    assert required_cols.issubset(ranking.columns)
    assert len(ranking) == len(node_ids)

    # Fixture'da qs@6.11.0 en yuksek CVSS'ye (9.8) sahip olmasina ragmen derinde oldugu icin
    # express@4.18.2 (CVSS=7.5, dogrudan bagimlilik) en yuksek Delta R_j ile 1. sirada olmali
    assert ranking.iloc[0]["node_id"] == "pkg:npm/express@4.18.2"
    assert ranking.iloc[0]["priority_score"] == pytest.approx(0.09375, rel=1e-12)

    # Manuel inceleme listesi unscored ve partially_scored dugumleri korumali
    manual = get_manual_review_nodes(ranking)
    assert set(manual["node_id"]) == {"pkg:npm/debug@3.2.7", "pkg:npm/debug@4.3.4"}
    unscored_row = manual.loc[manual["node_id"] == "pkg:npm/debug@3.2.7"].iloc[0]
    assert pd.isna(unscored_row["cvss_max"])
    assert unscored_row["sensitivity"] == pytest.approx(0.125, rel=1e-12)

    # Top-1 giderme simülasyonu: express (37.27%) > qs (6.09%) ve tam lineer esitlik
    red_sens = simulate_mitigation_reduction(A, b, node_ids, root_idx, ["pkg:npm/express@4.18.2"])
    red_cvss = simulate_mitigation_reduction(A, b, node_ids, root_idx, ["pkg:npm/qs@6.11.0"])
    assert red_sens["absolute_reduction"] == pytest.approx(0.09375, rel=1e-12)
    assert red_sens["reduction_percent"] > red_cvss["reduction_percent"]


def test_invalid_inputs_raise_errors():
    A = eye(3, format="csr", dtype=np.float64)
    b = np.array([0.0, 0.5, 0.2], dtype=np.float64)

    with pytest.raises(ValueError):
        solve_sensitivity(A, root_idx=-1)
    with pytest.raises(ValueError):
        solve_sensitivity(A, root_idx=3)
    with pytest.raises(ValueError):
        verify_sensitivity_finite_difference(A, b, root_idx=0, eps=0.0)

    nodes = pd.DataFrame([
        {"node_id": "a", "name": "a", "version": "1", "score_status": "root"},
        {"node_id": "b", "name": "b", "version": "1", "score_status": "scored"},
    ])
    with pytest.raises(ValueError):
        rank_mitigations(nodes, np.array([0.0]), np.array([1.0, 0.5]), ["a", "b"])