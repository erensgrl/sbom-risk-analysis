"""
Çalışma B (Benchmark Altyapısı) ve Çalışma C (SOR Omega Parametre Analizi).

Gerçek sbom_risk.numerical çözücülerini (Jacobi, Gauss-Seidel, SOR) SciPy spsolve
referans çözümüne göre doğruluk, iterasyon sayısı ve medyan çalışma süresi açısından
hem gerçek OWASP Juice Shop verisinde hem de sentetik ölçekleme ağlarında karşılaştırır.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

import numpy as np
import pandas as pd
from scipy import sparse
from scipy.sparse.linalg import spsolve

from sbom_risk.experiments.metrics import (
    compute_relative_error,
    compute_residual_metrics,
)
from sbom_risk.numerical.risk_model import build_risk_system
from sbom_risk.numerical.solvers import (
    solve_gauss_seidel,
    solve_jacobi,
    solve_sor,
)


@dataclass(frozen=True)
class SolverBundle:
    """Ortak teknik sözleşmeye uygun çözücü fonksiyon paketi."""

    jacobi: Callable = solve_jacobi
    gauss_seidel: Callable = solve_gauss_seidel
    sor: Callable = solve_sor


DEFAULT_DATASET_NAMES: Tuple[str, ...] = (
    "synthetic_n100",
    "synthetic_n500",
    "synthetic_n1000",
    "synthetic_n5000",
)

DEFAULT_OMEGAS: Tuple[float, ...] = tuple(round(0.5 + 0.1 * i, 1) for i in range(15))


def _find_root_idx(nodes_df: pd.DataFrame, node_ids: Sequence[str]) -> int:
    roots = nodes_df[nodes_df["is_root"].astype(bool)]
    if len(roots) != 1:
        raise ValueError(f"Tam olarak 1 root düğümü olmalı, bulunan: {len(roots)}")
    root_id = str(roots.iloc[0]["node_id"])
    return list(node_ids).index(root_id)


def load_system(
    dataset_dir: Path,
    alpha: float = 0.5,
    shuffle_non_root_seed: Optional[int] = None,
) -> Tuple[sparse.csr_matrix, np.ndarray, int, pd.DataFrame, pd.DataFrame]:
    """
    nodes.csv ve edges.csv dosyalarından gerçek build_risk_system ile
    seyrek A matrisini ve b vektörünü hazırlar.
    """
    nodes_df = pd.read_csv(dataset_dir / "nodes.csv")
    edges_df = pd.read_csv(dataset_dir / "edges.csv")

    if shuffle_non_root_seed is not None:
        rng = np.random.default_rng(shuffle_non_root_seed)
        root_df = nodes_df[nodes_df["is_root"].astype(bool)]
        other_df = nodes_df[~nodes_df["is_root"].astype(bool)]
        perm = rng.permutation(len(other_df))
        nodes_df = pd.concat([root_df, other_df.iloc[perm]], ignore_index=True)

    A, b, node_ids, _ = build_risk_system(nodes_df, edges_df, alpha=alpha)
    nodes_aligned = nodes_df.set_index("node_id").loc[node_ids].reset_index()
    root_idx = _find_root_idx(nodes_aligned, node_ids)
    return A.tocsr(), np.asarray(b, dtype=float), root_idx, nodes_aligned, edges_df


def _measure_reference_spsolve(
    A: sparse.spmatrix,
    b: np.ndarray,
    warmup: int = 1,
    repeats: int = 5,
) -> Tuple[np.ndarray, float]:
    """Referans direct solver (spsolve) çözümünü ve medyan çalışma süresini ölçer."""
    A_csc = A.tocsc()
    x_ref = np.zeros_like(b)
    for _ in range(warmup):
        x_ref = np.asarray(spsolve(A_csc, b), dtype=float)

    times: List[float] = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        x_ref = np.asarray(spsolve(A_csc, b), dtype=float)
        times.append(time.perf_counter() - t0)

    return x_ref, float(np.median(times))


def _measure_iterative_solver(
    run_fn: Callable[[], Tuple[np.ndarray, Dict[str, object]]],
    warmup: int = 1,
    repeats: int = 5,
) -> Tuple[np.ndarray, Dict[str, object], float, float]:
    """Aynı (A, b, x0, tol) için ısınma sonrası tekrarlı medyan süre ölçümü yapar."""
    for _ in range(warmup):
        run_fn()

    times: List[float] = []
    x_last: Optional[np.ndarray] = None
    info_last: Dict[str, object] = {}

    for _ in range(repeats):
        t0 = time.perf_counter()
        x_last, info_last = run_fn()
        times.append(time.perf_counter() - t0)

    assert x_last is not None
    return x_last, info_last, float(np.median(times)), float(np.std(times))


def run_sor_omega_analysis(
    A: sparse.spmatrix,
    b: np.ndarray,
    dataset_name: str,
    alpha: float = 0.5,
    omegas: Sequence[float] = DEFAULT_OMEGAS,
    tol: float = 1e-10,
    max_iter: int = 100000,
    warmup: int = 1,
    repeats: int = 3,
    solvers: SolverBundle = SolverBundle(),
) -> Tuple[pd.DataFrame, Optional[float]]:
    """
    Çalışma C: omega = 0.5, 0.6, ..., 1.9 için SOR yakınsama ve hız analizi.
    """
    n = len(b)
    x0 = np.zeros(n, dtype=float)
    x_ref, _ = _measure_reference_spsolve(A, b, warmup=1, repeats=3)

    rows: List[Dict[str, object]] = []
    for omega in omegas:
        x_sol, info, med_time, std_time = _measure_iterative_solver(
            lambda w=omega: solvers.sor(A, b, omega=w, x0=x0.copy(), tol=tol, max_iter=max_iter),
            warmup=warmup,
            repeats=repeats,
        )
        converged = bool(info["converged"])
        if converged and np.all(np.isfinite(x_sol)):
            res_norm, rel_res = compute_residual_metrics(A, b, x_sol)
            rel_err = compute_relative_error(x_sol, x_ref)
        else:
            res_norm = float(info["residual_norm"])
            rel_res = float(info["relative_residual"])
            rel_err = float("nan")

        rows.append(
            {
                "dataset": dataset_name,
                "n_nodes": n,
                "nnz": int(A.nnz),
                "alpha": alpha,
                "omega": float(omega),
                "tol": tol,
                "converged": converged,
                "iterations": int(info["iterations"]),
                "median_elapsed_seconds": med_time,
                "std_elapsed_seconds": std_time,
                "residual_norm": res_norm,
                "relative_residual": rel_res,
                "relative_error_vs_ref": rel_err,
            }
        )

    df = pd.DataFrame(rows)
    conv_df = df[df["converged"] == True]  # noqa: E712
    best_omega: Optional[float] = None
    if not conv_df.empty:
        best_row = conv_df.sort_values(
            by=["iterations", "median_elapsed_seconds"], ascending=[True, True]
        ).iloc[0]
        best_omega = float(best_row["omega"])

    return df, best_omega


def _benchmark_single_system(
    A: sparse.csr_matrix,
    b: np.ndarray,
    dataset_name: str,
    alpha: float,
    sor_omega: float,
    tol: float,
    max_iter: int,
    warmup: int,
    repeats: int,
    node_order: str,
    solvers: SolverBundle,
) -> Tuple[List[Dict[str, object]], List[Dict[str, object]]]:
    n = len(b)
    x0 = np.zeros(n, dtype=float)
    summary_rows: List[Dict[str, object]] = []
    history_rows: List[Dict[str, object]] = []

    x_ref, ref_med_time = _measure_reference_spsolve(A, b, warmup=warmup, repeats=repeats)
    ref_res_norm, ref_rel_res = compute_residual_metrics(A, b, x_ref)
    summary_rows.append(
        {
            "dataset": dataset_name,
            "n_nodes": n,
            "nnz": int(A.nnz),
            "alpha": alpha,
            "method": "spsolve_ref",
            "omega": np.nan,
            "tol": tol,
            "converged": True,
            "iterations": 1,
            "median_elapsed_seconds": ref_med_time,
            "std_elapsed_seconds": 0.0,
            "residual_norm": ref_res_norm,
            "relative_residual": ref_rel_res,
            "relative_error_vs_ref": 0.0,
            "node_order": node_order,
        }
    )

    method_specs = [
        (
            "jacobi",
            np.nan,
            lambda: solvers.jacobi(A, b, x0=x0.copy(), tol=tol, max_iter=max_iter),
        ),
        (
            "gauss_seidel",
            1.0,
            lambda: solvers.gauss_seidel(A, b, x0=x0.copy(), tol=tol, max_iter=max_iter),
        ),
        (
            f"sor_omega_{sor_omega:.1f}",
            sor_omega,
            lambda: solvers.sor(
                A, b, omega=sor_omega, x0=x0.copy(), tol=tol, max_iter=max_iter
            ),
        ),
    ]

    for method_name, omega_val, fn in method_specs:
        x_sol, info, med_time, std_time = _measure_iterative_solver(
            fn, warmup=warmup, repeats=repeats
        )
        converged = bool(info["converged"])
        if converged and np.all(np.isfinite(x_sol)):
            res_norm, rel_res = compute_residual_metrics(A, b, x_sol)
            rel_err = compute_relative_error(x_sol, x_ref)
        else:
            res_norm = float(info["residual_norm"])
            rel_res = float(info["relative_residual"])
            rel_err = float("nan")

        summary_rows.append(
            {
                "dataset": dataset_name,
                "n_nodes": n,
                "nnz": int(A.nnz),
                "alpha": alpha,
                "method": method_name,
                "omega": omega_val,
                "tol": tol,
                "converged": converged,
                "iterations": int(info["iterations"]),
                "median_elapsed_seconds": med_time,
                "std_elapsed_seconds": std_time,
                "residual_norm": res_norm,
                "relative_residual": rel_res,
                "relative_error_vs_ref": rel_err,
                "node_order": node_order,
            }
        )

        for it_idx, hist_val in enumerate(info["residual_history"], start=1):
            history_rows.append(
                {
                    "dataset": dataset_name,
                    "n_nodes": n,
                    "method": method_name,
                    "iteration": it_idx,
                    "relative_residual": float(hist_val),
                }
            )

    return summary_rows, history_rows


def run_scaling_benchmark(
    data_root: Path = Path("data/synthetic"),
    dataset_names: Sequence[str] = DEFAULT_DATASET_NAMES,
    alpha: float = 0.5,
    sor_omega: float = 1.0,
    tol: float = 1e-10,
    max_iter: int = 100000,
    warmup: int = 1,
    repeats: int = 5,
    shuffle_non_root_seed: Optional[int] = 42,
    solvers: SolverBundle = SolverBundle(),
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """
    Çalışma B: Sentetik boyutlar (100, 500, 1000, 5000) için ölçekleme benchmark'ı.
    """
    all_summary: List[Dict[str, object]] = []
    all_history: List[Dict[str, object]] = []
    node_order = "shuffled" if shuffle_non_root_seed is not None else "topological"

    for ds_name in dataset_names:
        ds_dir = data_root / ds_name
        A, b, _, _, _ = load_system(
            ds_dir, alpha=alpha, shuffle_non_root_seed=shuffle_non_root_seed
        )
        s_rows, h_rows = _benchmark_single_system(
            A, b, ds_name, alpha, sor_omega, tol, max_iter, warmup, repeats, node_order, solvers
        )
        all_summary.extend(s_rows)
        all_history.extend(h_rows)
        print(f"[OK] Benchmark tamamlandı: {ds_name} (N={len(b)}, nnz={A.nnz})")

    return pd.DataFrame(all_summary), pd.DataFrame(all_history)


def run_all_benchmarks(
    real_dataset_dir: Path = Path("data/processed"),
    synthetic_root: Path = Path("data/synthetic"),
    tables_dir: Path = Path("results/tables"),
    alpha: float = 0.5,
    tol: float = 1e-10,
    shuffle_synthetic_seed: Optional[int] = 42,
) -> None:
    """
    1. Gerçek OWASP Juice Shop verisi (data/processed) üzerinde Çalışma C (SOR omega)
       ve Çalışma B (çözücü benchmark) çalıştırır.
    2. Sentetik veri setleri (N=100, 500, 1000, 5000) üzerinde boyut ölçekleme benchmark'ı yapar.
    """
    tables_dir.mkdir(parents=True, exist_ok=True)
    solvers = SolverBundle()

    # 1. Gerçek OWASP Juice Shop: Çalışma C (SOR omega analizi)
    A_real, b_real, _, _, _ = load_system(
        real_dataset_dir, alpha=alpha, shuffle_non_root_seed=None
    )
    sor_df, best_omega = run_sor_omega_analysis(
        A_real,
        b_real,
        dataset_name="juice_shop_v20.5.0",
        alpha=alpha,
        tol=tol,
        solvers=solvers,
    )
    sor_csv = tables_dir / "sor_omega_analysis.csv"
    sor_df.to_csv(sor_csv, index=False)
    print(f"\n[OK] Çalışma C (SOR omega analizi - Gerçek Juice Shop) kaydedildi: {sor_csv}")
    print(f"     En iyi deneysel omega: {best_omega}")

    chosen_omega = best_omega if best_omega is not None else 1.0

    # 2. Gerçek OWASP Juice Shop: Çalışma B (çözücü benchmark)
    real_sum, real_hist = _benchmark_single_system(
        A_real,
        b_real,
        dataset_name="juice_shop_v20.5.0",
        alpha=alpha,
        sor_omega=chosen_omega,
        tol=tol,
        max_iter=100000,
        warmup=1,
        repeats=5,
        node_order="natural",
        solvers=solvers,
    )
    print(f"[OK] Benchmark tamamlandı: juice_shop_v20.5.0 (N={len(b_real)}, nnz={A_real.nnz})")

    # 3. Sentetik ağlar: Çalışma B (ölçeklenebilirlik)
    syn_df, syn_hist_df = run_scaling_benchmark(
        data_root=synthetic_root,
        alpha=alpha,
        sor_omega=chosen_omega,
        tol=tol,
        shuffle_non_root_seed=shuffle_synthetic_seed,
        solvers=solvers,
    )

    scaling_df = pd.concat([pd.DataFrame(real_sum), syn_df], ignore_index=True)
    history_df = pd.concat([pd.DataFrame(real_hist), syn_hist_df], ignore_index=True)

    scaling_csv = tables_dir / "benchmark_scaling.csv"
    history_csv = tables_dir / "benchmark_convergence_history.csv"
    scaling_df.to_csv(scaling_csv, index=False)
    history_df.to_csv(history_csv, index=False)

    print(f"\n[OK] Çalışma B özet tablosu kaydedildi: {scaling_csv}")
    print(f"[OK] Yakınsama geçmişi kaydedildi: {history_csv}\n")
    print(
        scaling_df[
            [
                "dataset",
                "method",
                "converged",
                "iterations",
                "median_elapsed_seconds",
                "relative_error_vs_ref",
            ]
        ].to_string(index=False)
    )


if __name__ == "__main__":
    run_all_benchmarks()