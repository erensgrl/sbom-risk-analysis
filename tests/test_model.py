"""Matematiksel model (weight_matrix.py ve risk_model.py) birim testleri."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from scipy.sparse import isspmatrix_csr
from scipy.sparse.linalg import spsolve

from sbom_risk.graph.weight_matrix import build_weight_matrix
from sbom_risk.numerical.risk_model import (
    build_risk_system,
    check_strict_row_diagonal_dominance,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


def _make_hand_solvable_chain() -> tuple[pd.DataFrame, pd.DataFrame]:
    """Elle cozulebilir 3 dugumlu zincir: app -> pkgA -> pkgB (CVSS=8.0)."""
    nodes = pd.DataFrame([
        {"node_id": "app", "is_root": True, "cvss_max": np.nan, "score_status": "root"},
        {"node_id": "pkgA", "is_root": False, "cvss_max": 4.0, "score_status": "scored"},
        {"node_id": "pkgB", "is_root": False, "cvss_max": 8.0, "score_status": "scored"},
    ])
    edges = pd.DataFrame([
        {"dependent_id": "app", "dependency_id": "pkgA"},
        {"dependent_id": "pkgA", "dependency_id": "pkgB"},
    ])
    return nodes, edges


def test_hand_solvable_chain_exact_matrices_and_solution():
    nodes, edges = _make_hand_solvable_chain()
    A, b, node_ids, meta = build_risk_system(nodes, edges, alpha=0.5)

    assert isspmatrix_csr(A)
    assert node_ids == ["app", "pkgA", "pkgB"]
    assert meta["root_id"] == "app"
    assert meta["root_idx"] == 0
    assert meta["is_strictly_diagonally_dominant"] is True

    # W = [[0, 1, 0], [0, 0, 1], [0, 0, 0]]
    expected_W = np.array([[0.0, 1.0, 0.0], [0.0, 0.0, 1.0], [0.0, 0.0, 0.0]])
    np.testing.assert_allclose(meta["W"].toarray(), expected_W)
    np.testing.assert_allclose(b, [0.0, 0.4, 0.8])

    # Elle cozum:
    # x_B = 0.8
    # x_A = 0.4 + 0.5 * 0.8 = 0.8
    # x_app = 0.0 + 0.5 * 0.8 = 0.4
    x = spsolve(A.tocsc(), b)
    np.testing.assert_allclose(x, [0.4, 0.8, 0.8], rtol=1e-12, atol=1e-12)


def test_alpha_zero_returns_identity_and_solution_equals_b():
    nodes, edges = _make_hand_solvable_chain()
    A, b, _, _ = build_risk_system(nodes, edges, alpha=0.0)
    x = spsolve(A.tocsc(), b)
    np.testing.assert_allclose(A.toarray(), np.eye(3))
    np.testing.assert_allclose(x, b)


def test_zero_initial_risk_gives_zero_solution():
    nodes, edges = _make_hand_solvable_chain()
    nodes["cvss_max"] = np.nan
    A, b, _, _ = build_risk_system(nodes, edges, alpha=0.5)
    x = spsolve(A.tocsc(), b)
    np.testing.assert_allclose(b, np.zeros(3))
    np.testing.assert_allclose(x, np.zeros(3))


def test_fixture_contract_and_exact_root_risk():
    nodes = pd.read_csv(FIXTURES / "nodes.csv", dtype={"node_id": str})
    edges = pd.read_csv(FIXTURES / "edges.csv", dtype=str)

    A, b, node_ids, meta = build_risk_system(nodes, edges, alpha=0.5)
    W = meta["W"]

    assert A.shape == (10, 10)
    assert np.all(W.data >= 0.0)
    row_sums = np.asarray(W.sum(axis=1)).ravel()
    assert np.all(row_sums <= 1.0 + 1e-12)
    assert check_strict_row_diagonal_dominance(A)

    # Puansiz ve kismen puanli dugumler metadata'da korunmali
    assert meta["unscored_node_ids"] == ["pkg:npm/debug@3.2.7"]
    assert meta["partially_scored_node_ids"] == ["pkg:npm/debug@4.3.4"]

    # Elle hesaplanan kesin kok riski: 0.2515625
    x = spsolve(A.tocsc(), b)
    assert x[meta["root_idx"]] == pytest.approx(0.2515625, rel=1e-12, abs=1e-12)


def test_invalid_inputs_raise_value_error():
    nodes, edges = _make_hand_solvable_chain()

    # Gecersiz alpha
    with pytest.raises(ValueError):
        build_risk_system(nodes, edges, alpha=1.0)
    with pytest.raises(ValueError):
        build_risk_system(nodes, edges, alpha=-0.1)

    # Self-loop
    bad_edges = pd.concat(
        [edges, pd.DataFrame([{"dependent_id": "pkgA", "dependency_id": "pkgA"}])],
        ignore_index=True,
    )
    with pytest.raises(ValueError):
        build_weight_matrix(nodes, bad_edges)

    # Tekrarli kenar
    dup_edges = pd.concat([edges, edges.iloc[[0]]], ignore_index=True)
    with pytest.raises(ValueError):
        build_weight_matrix(nodes, dup_edges)

    # CVSS aralik disi
    bad_nodes = nodes.copy()
    bad_nodes.loc[1, "cvss_max"] = 10.5
    with pytest.raises(ValueError):
        build_risk_system(bad_nodes, edges, alpha=0.5)