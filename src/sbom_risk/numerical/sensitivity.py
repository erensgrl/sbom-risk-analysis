"""Eklenik (adjoint) duyarlilik analizi ve sonlu fark dogrulama modulu.

Matematiksel tanim:
    R_root = e_r^T x,   A x = b
    A^T s = e_r    ==>  s_j = d(R_root) / d(b_j)
"""

from __future__ import annotations

from typing import Any, Sequence

import numpy as np
from scipy.sparse import csr_matrix, issparse
from scipy.sparse.linalg import spsolve


def solve_sensitivity(A: csr_matrix, root_idx: int) -> np.ndarray:
    """ A^T s = e_root eklenik sistemini tek seferde cozerek duyarlilik vektorunu dondurur.

    Parametreler
    ------------
    A : scipy.sparse.csr_matrix, shape (n, n)
        Sistem matrisi A = I - alpha * W.
    root_idx : int
        Kok dugumun node_ids icindeki indexi (0 <= root_idx < n).

    Donus
    -----
    s : np.ndarray, shape (n,), dtype float64
        Her j dugumu icin d(R_root) / d(b_j) duyarlilik degerleri
    """
    if not issparse(A):
        raise TypeError("A matrisi SciPy sparse formatinda olmalidir.")
    if A.ndim != 2 or A.shape[0] != A.shape[1]:
        raise ValueError(f"A kare matris olmalidir, gelen sekil: {A.shape}")
    n = A.shape[0]
    if n == 0:
        raise ValueError("A matrisi bos olamaz.")
    if not np.all(np.isfinite(A.data)):
        raise ValueError("A matrisinde NaN veya Inf deger bulunuyor.")

    if isinstance(root_idx, bool) or not isinstance(root_idx, (int, np.integer)):
        raise ValueError(f"root_idx tam sayi olmalidir, gelen: {root_idx!r}")
    root_idx_int = int(root_idx)
    if not (0 <= root_idx_int < n):
        raise ValueError(f"root_idx [0, {n - 1}] araliginda olmalidir, gelen: {root_idx_int}")

    e_root = np.zeros(n, dtype=np.float64)
    e_root[root_idx_int] = 1.0

    # SuperLU sutun tabanli CSC formatinda en verimli calisir.
    A_T_csc = A.T.tocsc().astype(np.float64, copy=False)
    s = np.asarray(spsolve(A_T_csc, e_root), dtype=np.float64)

    if s.shape != (n,) or not np.all(np.isfinite(s)):
        raise ValueError("Duyarlilik sistemi sonlu bir cozum uretmedi (A^T tekil olabilir.)")

    return s


def verify_sensitivity_finite_difference(
    A: csr_matrix,
    b: np.ndarray,
    root_idx: int,
    indices: Sequence[int] | None = None,
    eps: float = 1e-6,
) -> dict[str, Any]:
    """Eklenik duyarliligi ileri sonlu fark yaklasimiyla dogrular.

    Yaklasim:
        s_j_fd = (R_root(b + eps * e_j) - R_root(b)) / eps

    Parametreler
    ------------
    A : scipy.sparse.csr_matrix
        Sistem matrisi.
    b : np.ndarray, shape (n,)
        Baslangic risk vektoru.
    root_idx : int
        Kok dugum indeksi.
    indices : Sequence[int] | None, default=None
        Kontrol edilecek dugum indeksleri. None ise tum dugumler kontrol edilir.
    eps : float, default=1e-6
        Sonlu fark perturbasyon adimi (eps > 0).

    Donus
    -----
    report : dict[str, Any]
        indices, adjoint, finite_difference, abs_errors, max_abs_error, max_rel_error, eps.
    """
    if not isinstance(eps, (int, float, np.floating)) or not np.isfinite(eps) or eps <= 0.0:
        raise ValueError(f"eps pozitif ve sonlu olmalidir, gelen: {eps!r}")
    eps_val = float(eps)

    s_adjoint = solve_sensitivity(A, root_idx)
    n = A.shape[0]

    b_vec = np.asarray(b, dtype=np.float64)
    if b_vec.ndim != 1 or b_vec.shape[0] != n:
        raise ValueError(f"b vektorunun boyutu ({n},) olmalidir, gelen: {b_vec.shape}")
    if not np.all(np.isfinite(b_vec)):
        raise ValueError("b vektorunde NaN veya Inf deger bulunuyor.")

    check_indices = list(range(n)) if indices is None else [int(idx) for idx in indices]
    for j in check_indices:
        if not (0 <= j < n):
            raise ValueError(f"Gecersiz dugum indeksi: {j}")

    A_csc = A.tocsc().astype(np.float64, copy=False)
    r_base = float(spsolve(A_csc, b_vec)[root_idx])

    fd_values = np.empty(len(check_indices), dtype=np.float64)
    adj_values = np.empty(len(check_indices), dtype=np.float64)

    for k, j in enumerate(check_indices):
        b_pert = b_vec.copy()
        b_pert[j] += eps_val
        r_pert = float(spsolve(A_csc, b_pert)[root_idx])
        fd_values[k] = (r_pert - r_base) / eps_val
        adj_values[k] = s_adjoint[j]

    abs_errors = np.abs(fd_values - adj_values)
    max_abs_error = float(np.max(abs_errors)) if len(abs_errors) > 0 else 0.0
    scale = max(float(np.max(np.abs(adj_values))) if len(adj_values) > 0 else 0.0, 1e-15)
    max_rel_error = max_abs_error / scale

    return {
        "indices": check_indices,
        "adjoint": adj_values,
        "finite_difference": fd_values,
        "abs_errors": abs_errors,
        "max_abs_error": max_abs_error,
        "max_rel_error": max_rel_error,
        "eps": eps_val,
    }