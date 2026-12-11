"""
GEÇİCİ MOCK MODÜL (Üretim kodu değildir).
"""
from __future__ import annotations

import time
from typing import Dict, Optional, Tuple

import numpy as np
import pandas as pd
from scipy import sparse
from scipy.sparse.linalg import spsolve, spsolve_triangular


def build_system_from_dataframes(
    nodes_df: pd.DataFrame,
    edges_df: pd.DataFrame,
    alpha: float = 0.5,
    edge_weights: Optional[np.ndarray] = None,
) -> Tuple[sparse.csr_matrix, sparse.csr_matrix, np.ndarray, int]:
    """
    nodes_df ve edges_df üzerinden seyrek W, A = I - alpha*W matrislerini,
    başlangıç risk vektörü b'yi ve root indeksini döndürür.

    edge_weights verilirse her düğümün çıkış kenarları satır bazında normalize edilir.
    """
    n = len(nodes_df)
    node_to_idx = {nid: idx for idx, nid in enumerate(nodes_df["node_id"].astype(str))}

    root_mask = nodes_df["is_root"].astype(bool).to_numpy()
    root_indices = np.flatnonzero(root_mask)
    if len(root_indices) != 1:
        raise ValueError(f"Tam olarak 1 root düğümü olmalı, bulunan: {len(root_indices)}")
    root_idx = int(root_indices[0])

    # b_i = max(CVSS / 10), skoru yoksa 0.0
    cvss = nodes_df["cvss_max"].to_numpy(dtype=float)
    b = np.where(np.isnan(cvss), 0.0, cvss / 10.0)
    b[root_idx] = 0.0

    rows = edges_df["dependent_id"].astype(str).map(node_to_idx).to_numpy(dtype=int)
    cols = edges_df["dependency_id"].astype(str).map(node_to_idx).to_numpy(dtype=int)

    if edge_weights is None:
        raw_w = np.ones(len(rows), dtype=float)
    else:
        raw_w = np.asarray(edge_weights, dtype=float)
        if len(raw_w) != len(rows):
            raise ValueError("edge_weights uzunluğu kenar sayısına eşit olmalıdır.")

    # Satır bazında normalizasyon (d_i > 0 olan satırların toplamı 1 olur)
    row_sums = np.zeros(n, dtype=float)
    np.add.at(row_sums, rows, raw_w)
    norm_w = np.divide(
        raw_w,
        row_sums[rows],
        out=np.zeros_like(raw_w),
        where=row_sums[rows] > 0.0,
    )

    W = sparse.csr_matrix((norm_w, (rows, cols)), shape=(n, n), dtype=float)
    I = sparse.identity(n, format="csr", dtype=float)
    A = (I - alpha * W).tocsr()
    return W, A, b, root_idx


def solve_sensitivity_direct(
    A: sparse.spmatrix,
    root_idx: int,
) -> np.ndarray:
    """
    Duyarlılık sistemini (A^T s = e_r) SciPy spsolve ile doğrudan çözer.
    """
    n = A.shape[0]
    e_r = np.zeros(n, dtype=float)
    e_r[root_idx] = 1.0
    return np.asarray(spsolve(A.T.tocsc(), e_r), dtype=float)


def solve_jacobi(
    A: sparse.spmatrix,
    b: np.ndarray,
    x0: Optional[np.ndarray] = None,
    tol: float = 1e-10,
    max_iter: int = 100000,
) -> Tuple[np.ndarray, Dict[str, object]]:
    """
    Seyrek Jacobi çözücüsü (Ortak teknik sözleşme arayüzü).
    """
    t0 = time.perf_counter()
    A_csr = A.tocsr()
    b_vec = np.asarray(b, dtype=float)
    n = len(b_vec)
    x = np.zeros(n, dtype=float) if x0 is None else np.asarray(x0, dtype=float).copy()

    diag = A_csr.diagonal()
    if np.any(diag == 0.0):
        raise ValueError("Jacobi için matris köşegeninde sıfır eleman bulunamaz.")
    inv_diag = 1.0 / diag
    R = A_csr - sparse.diags(diag, format="csr")

    b_norm = float(np.linalg.norm(b_vec, ord=2))
    denom = b_norm if b_norm > 0.0 else 1.0

    residual_history = []
    converged = False
    iterations = 0
    res_norm = float("inf")
    rel_res = float("inf")

    for k in range(1, max_iter + 1):
        x = inv_diag * (b_vec - R @ x)
        res = b_vec - A_csr @ x
        res_norm = float(np.linalg.norm(res, ord=2))
        rel_res = res_norm / denom
        residual_history.append(rel_res)
        iterations = k

        if not np.isfinite(rel_res) or rel_res > 1e12:
            break
        if rel_res < tol:
            converged = True
            break

    elapsed = time.perf_counter() - t0
    info: Dict[str, object] = {
        "converged": converged,
        "iterations": iterations,
        "residual_norm": res_norm,
        "relative_residual": rel_res,
        "elapsed_seconds": elapsed,
        "residual_history": residual_history,
    }
    return x, info


def solve_gauss_seidel(
    A: sparse.spmatrix,
    b: np.ndarray,
    x0: Optional[np.ndarray] = None,
    tol: float = 1e-10,
    max_iter: int = 100000,
) -> Tuple[np.ndarray, Dict[str, object]]:
    """
    Seyrek Gauss-Seidel çözücüsü (SOR'un omega=1.0 özel hali).
    """
    return solve_sor(A, b, omega=1.0, x0=x0, tol=tol, max_iter=max_iter)


def solve_sor(
    A: sparse.spmatrix,
    b: np.ndarray,
    omega: float,
    x0: Optional[np.ndarray] = None,
    tol: float = 1e-10,
    max_iter: int = 100000,
) -> Tuple[np.ndarray, Dict[str, object]]:
    """
    Seyrek Successive Over-Relaxation (SOR) çözücüsü.
    (D + omega * L) x^(k+1) = omega * b + ((1 - omega) * D - omega * U) x^(k)
    """
    t0 = time.perf_counter()
    A_csr = A.tocsr()
    b_vec = np.asarray(b, dtype=float)
    n = len(b_vec)
    x = np.zeros(n, dtype=float) if x0 is None else np.asarray(x0, dtype=float).copy()

    diag = A_csr.diagonal()
    if np.any(diag == 0.0):
        raise ValueError("SOR için matris köşegeninde sıfır eleman bulunamaz.")

    D = sparse.diags(diag, format="csr")
    L = sparse.tril(A_csr, k=-1, format="csr")
    U = sparse.triu(A_csr, k=1, format="csr")

    M = (D + omega * L).tocsr()
    N_mat = ((1.0 - omega) * D - omega * U).tocsr()
    omega_b = omega * b_vec

    b_norm = float(np.linalg.norm(b_vec, ord=2))
    denom = b_norm if b_norm > 0.0 else 1.0

    residual_history = []
    converged = False
    iterations = 0
    res_norm = float("inf")
    rel_res = float("inf")

    for k in range(1, max_iter + 1):
        rhs = omega_b + N_mat @ x
        x = spsolve_triangular(M, rhs, lower=True)

        res = b_vec - A_csr @ x
        res_norm = float(np.linalg.norm(res, ord=2))
        rel_res = res_norm / denom
        residual_history.append(rel_res)
        iterations = k

        if not np.isfinite(rel_res) or rel_res > 1e12:
            break
        if rel_res < tol:
            converged = True
            break

    elapsed = time.perf_counter() - t0
    info: Dict[str, object] = {
        "converged": converged,
        "iterations": iterations,
        "residual_norm": res_norm,
        "relative_residual": rel_res,
        "elapsed_seconds": elapsed,
        "residual_history": residual_history,
    }
    return x, info