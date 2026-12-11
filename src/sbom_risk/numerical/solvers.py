"""Seyrek dogrusal sistemler (A x = b) icin iteratif cozuculer.

Sifirdan gerceklenen yontemler:
    - Jacobi
    - Gauss-Seidel
    - SOR (Successive Over-Relaxation)

Ortak durdurma olcutu:
    ||A x_k - b||_inf / max(||b||_inf, 1e-15) <= tol

Kayit politikasi:
    residual_history, tamamlanan her iterasyonun (k = 1, 2, ...) sonundaki
    goreli artik degerini icerir; dolayisiyla len(residual_history) == iterations.
"""

from __future__ import annotations

import time
from typing import Any

import numpy as np
from scipy.sparse import csr_matrix, issparse


def _validate_and_prepare(
    A: csr_matrix,
    b: np.ndarray,
    x0: np.ndarray | None,
    tol: float,
    max_iter: int,
) -> tuple[csr_matrix, np.ndarray, np.ndarray, np.ndarray]:
    """Girdileri dogrular ve matrisi dense'e cevirmeden CSR formatinda hazirlar."""
    if not issparse(A):
        raise TypeError("A matrisi SciPy sparse formatinda (tercihen csr_matrix) olmalidir.")
    A_csr = A.tocsr().astype(np.float64, copy=False)

    if A_csr.ndim != 2 or A_csr.shape[0] != A_csr.shape[1]:
        raise ValueError(f"A kare matris olmalidir, gelen sekil: {A_csr.shape}")
    n = A_csr.shape[0]
    if n == 0:
        raise ValueError("A matrisi bos olamaz.")
    if not np.all(np.isfinite(A_csr.data)):
        raise ValueError("A matrisinde NaN veya Inf deger bulunuyor.")

    b_vec = np.asarray(b, dtype=np.float64)
    if b_vec.ndim != 1 or b_vec.shape[0] != n:
        raise ValueError(f"b vektorunun boyutu ({n},) olmalidir, gelen: {b_vec.shape}")
    if not np.all(np.isfinite(b_vec)):
        raise ValueError("b vektorunde NaN veya Inf deger bulunuyor.")

    if x0 is None:
        x_vec = np.zeros(n, dtype=np.float64)
    else:
        x_vec = np.array(x0, dtype=np.float64, copy=True)
        if x_vec.ndim != 1 or x_vec.shape[0] != n:
            raise ValueError(f"x0 vektorunun boyutu ({n},) olmalidir, gelen: {x_vec.shape}")
        if not np.all(np.isfinite(x_vec)):
            raise ValueError("x0 vektorunde NaN veya Inf deger bulunuyor.")

    if not isinstance(tol, (int, float, np.floating)) or not np.isfinite(tol) or tol <= 0.0:
        raise ValueError(f"tol pozitif ve sonlu bir sayi olmalidir, gelen: {tol!r}")
    if (
        isinstance(max_iter, bool)
        or not isinstance(max_iter, (int, np.integer))
        or max_iter < 1
    ):
        raise ValueError(f"max_iter >= 1 tam sayi olmalidir, gelen: {max_iter!r}")

    diag = A_csr.diagonal().astype(np.float64, copy=False)
    if np.any(diag == 0.0):
        zero_idx = int(np.flatnonzero(diag == 0.0)[0])
        raise ValueError(f"A matrisinde sifir kosegen elemani var (indeks={zero_idx}).")

    return A_csr, b_vec, x_vec, diag


def solve_jacobi(
    A: csr_matrix,
    b: np.ndarray,
    x0: np.ndarray | None = None,
    tol: float = 1e-10,
    max_iter: int = 100000,
) -> tuple[np.ndarray, dict[str, Any]]:
    """Jacobi iteratif yontemi ile A x = b sistemini cozer.

    Guncelleme:
        r^(k-1) = b - A x^(k-1)
        x^(k)   = x^(k-1) + D^{-1} r^(k-1)
    """
    A_csr, b_vec, x, diag = _validate_and_prepare(A, b, x0, tol, max_iter)
    inv_diag = 1.0 / diag
    b_scale = max(float(np.linalg.norm(b_vec, np.inf)), 1e-15)

    t0 = time.perf_counter()
    residual_history: list[float] = []

    # Baslangic artigi kontrolu (k = 0)
    r = b_vec - A_csr @ x
    res_norm = float(np.linalg.norm(r, np.inf))
    rel_res = res_norm / b_scale
    if rel_res <= tol:
        return x, {
            "converged": True,
            "iterations": 0,
            "residual_norm": res_norm,
            "relative_residual": rel_res,
            "elapsed_seconds": time.perf_counter() - t0,
            "residual_history": residual_history,
        }

    converged = False
    iterations = 0
    for k in range(1, max_iter + 1):
        # Tek SpMV ile Jacobi adimi: D^{-1}(b - (A - D)x) == x + D^{-1}(b - Ax)
        x = x + inv_diag * r
        iterations = k

        if not np.all(np.isfinite(x)):
            res_norm = float("inf")
            rel_res = float("inf")
            residual_history.append(rel_res)
            break

        r = b_vec - A_csr @ x
        res_norm = float(np.linalg.norm(r, np.inf))
        rel_res = res_norm / b_scale
        residual_history.append(rel_res)

        if rel_res <= tol:
            converged = True
            break

    return x, {
        "converged": converged,
        "iterations": iterations,
        "residual_norm": res_norm,
        "relative_residual": rel_res,
        "elapsed_seconds": time.perf_counter() - t0,
        "residual_history": residual_history,
    }


def _run_sor_sweep(
    A_csr: csr_matrix,
    b_vec: np.ndarray,
    x: np.ndarray,
    diag: np.ndarray,
    omega: float,
    tol: float,
    max_iter: int,
) -> tuple[np.ndarray, dict[str, Any]]:
    """CSR satirlari uzerinde yerinde (in-place) Gauss-Seidel / SOR taramasi yapar.

    omega = 1.0 icin yontem birebir Gauss-Seidel'e esdegerdir.
    """
    n = A_csr.shape[0]
    b_scale = max(float(np.linalg.norm(b_vec, np.inf)), 1e-15)
    one_minus_omega = 1.0 - omega

    # Saf Python dongusunde NumPy skaler kutulama maliyetini kaldirmak icin listeye aliyoruz.
    indptr = A_csr.indptr.tolist()
    indices = A_csr.indices.tolist()
    data = A_csr.data.tolist()
    b_list = b_vec.tolist()
    x_list = x.tolist()
    inv_diag_list = (1.0 / diag).tolist()

    t0 = time.perf_counter()
    residual_history: list[float] = []

    # Baslangic artigi kontrolu (k = 0)
    x_arr = np.array(x_list, dtype=np.float64)
    res_norm = float(np.linalg.norm(A_csr @ x_arr - b_vec, np.inf))
    rel_res = res_norm / b_scale
    if rel_res <= tol:
        return x_arr, {
            "converged": True,
            "iterations": 0,
            "residual_norm": res_norm,
            "relative_residual": rel_res,
            "elapsed_seconds": time.perf_counter() - t0,
            "residual_history": residual_history,
        }

    converged = False
    iterations = 0
    for k in range(1, max_iter + 1):
        for i in range(n):
            sigma = 0.0
            for p in range(indptr[i], indptr[i + 1]):
                j = indices[p]
                if j != i:
                    sigma += data[p] * x_list[j]
            gs_val = (b_list[i] - sigma) * inv_diag_list[i]
            x_list[i] = one_minus_omega * x_list[i] + omega * gs_val

        iterations = k
        x_arr = np.array(x_list, dtype=np.float64)

        if not np.all(np.isfinite(x_arr)):
            res_norm = float("inf")
            rel_res = float("inf")
            residual_history.append(rel_res)
            break

        res_norm = float(np.linalg.norm(A_csr @ x_arr - b_vec, np.inf))
        rel_res = res_norm / b_scale
        residual_history.append(rel_res)

        if rel_res <= tol:
            converged = True
            break

    return x_arr, {
        "converged": converged,
        "iterations": iterations,
        "residual_norm": res_norm,
        "relative_residual": rel_res,
        "elapsed_seconds": time.perf_counter() - t0,
        "residual_history": residual_history,
    }


def solve_gauss_seidel(
    A: csr_matrix,
    b: np.ndarray,
    x0: np.ndarray | None = None,
    tol: float = 1e-10,
    max_iter: int = 100000,
) -> tuple[np.ndarray, dict[str, Any]]:
    """Gauss-Seidel iteratif yontemi ile A x = b sistemini cozer."""
    A_csr, b_vec, x, diag = _validate_and_prepare(A, b, x0, tol, max_iter)
    return _run_sor_sweep(A_csr, b_vec, x, diag, omega=1.0, tol=tol, max_iter=max_iter)


def solve_sor(
    A: csr_matrix,
    b: np.ndarray,
    omega: float,
    x0: np.ndarray | None = None,
    tol: float = 1e-10,
    max_iter: int = 100000,
) -> tuple[np.ndarray, dict[str, Any]]:
    """SOR (Successive Over-Relaxation) yontemi ile A x = b sistemini cozer.

    Kahan teoremi geregi yakinsama icin gerekli kosul olan 0 < omega < 2 disindaki
    degerler gecersiz kabul edilir ve ValueError uretir.
    """
    if (
        isinstance(omega, bool)
        or not isinstance(omega, (int, float, np.floating))
        or not np.isfinite(omega)
    ):
        raise ValueError(f"omega sonlu bir sayi olmalidir, gelen: {omega!r}")
    omega_val = float(omega)
    if not (0.0 < omega_val < 2.0):
        raise ValueError(f"omega (0, 2) araliginda olmalidir, gelen: {omega_val}")

    A_csr, b_vec, x, diag = _validate_and_prepare(A, b, x0, tol, max_iter)
    x_sol, info = _run_sor_sweep(
        A_csr, b_vec, x, diag, omega=omega_val, tol=tol, max_iter=max_iter
    )
    info["omega"] = omega_val
    return x_sol, info