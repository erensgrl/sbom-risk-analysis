"""
Çalışma D (Monte Carlo Simülasyonu) ve Çalışma E (CVSS vs. Duyarlılık Karşılaştırması).

Gerçek sbom_risk.numerical modülünü (build_risk_system, solve_sensitivity) kullanır.
Kesin deney parametreleri:
- Seed: 42 | Simülasyon sayısı: 200
- Alfa: Uniform(0.1, 0.9)
- Ham kenar ağırlıkları: Uniform(0.5, 1.5) -> satır bazında normalizasyon
- Referans çözüm: SciPy spsolve
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

import numpy as np
import pandas as pd
from scipy import sparse
from scipy.sparse.linalg import spsolve

from sbom_risk.experiments.metrics import (
    compute_spearman_rank_correlation,
    evaluate_top_k_patch_reduction,
    get_candidate_indices,
    rank_candidates_by_cvss,
    rank_candidates_by_sensitivity,
)
from sbom_risk.numerical.risk_model import build_risk_system
from sbom_risk.numerical.sensitivity import solve_sensitivity


def _build_aligned_system(
    nodes_df: pd.DataFrame,
    edges_df: pd.DataFrame,
    alpha: float = 0.5,
) -> Tuple[sparse.csr_matrix, np.ndarray, int, List[str], pd.DataFrame]:
    A, b, node_ids, _ = build_risk_system(nodes_df, edges_df, alpha=alpha)
    nodes_aligned = nodes_df.set_index("node_id").loc[node_ids].reset_index()
    roots = nodes_aligned[nodes_aligned["is_root"].astype(bool)]
    if len(roots) != 1:
        raise ValueError(f"Tam olarak 1 root düğümü olmalı, bulunan: {len(roots)}")
    root_idx = int(roots.index[0])
    return A.tocsr(), np.asarray(b, dtype=float), root_idx, list(node_ids), nodes_aligned


def _build_weighted_system(
    node_ids: Sequence[str],
    edges_df: pd.DataFrame,
    alpha: float,
    raw_edge_weights: np.ndarray,
) -> sparse.csr_matrix:
    """
    Monte Carlo için rastgele ham kenar ağırlıklarını satır bazında normalize edip
    A = I - alpha * W seyrek matrisini kurar.
    """
    n = len(node_ids)
    node_to_idx = {str(nid): idx for idx, nid in enumerate(node_ids)}
    rows = edges_df["dependent_id"].astype(str).map(node_to_idx).to_numpy(dtype=int)
    cols = edges_df["dependency_id"].astype(str).map(node_to_idx).to_numpy(dtype=int)

    row_sums = np.zeros(n, dtype=float)
    np.add.at(row_sums, rows, raw_edge_weights)
    norm_w = np.divide(
        raw_edge_weights,
        row_sums[rows],
        out=np.zeros_like(raw_edge_weights),
        where=row_sums[rows] > 0.0,
    )
    W = sparse.csr_matrix((norm_w, (rows, cols)), shape=(n, n), dtype=float)
    return (sparse.identity(n, format="csr", dtype=float) - alpha * W).tocsr()


def run_alpha_sweep(
    nodes_df: pd.DataFrame,
    edges_df: pd.DataFrame,
    alphas: Sequence[float] = tuple(round(0.1 * i, 1) for i in range(1, 10)),
) -> pd.DataFrame:
    """Görsel 6 için deterministik alfa taraması (eşit kenar ağırlıklarıyla)."""
    rows: List[Dict[str, float]] = []
    for alpha in alphas:
        A, b, root_idx, _, _ = _build_aligned_system(nodes_df, edges_df, alpha=alpha)
        x = np.asarray(spsolve(A.tocsc(), b), dtype=float)
        rows.append(
            {
                "alpha": float(alpha),
                "root_risk": float(x[root_idx]),
                "mean_node_risk": float(np.mean(x)),
                "max_node_risk": float(np.max(x)),
            }
        )
    return pd.DataFrame(rows)


def run_cvss_vs_sensitivity_study(
    nodes_df: pd.DataFrame,
    edges_df: pd.DataFrame,
    alpha: float = 0.5,
    k_values: Sequence[int] = (1, 3, 5),
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """
    Çalışma E: CVSS sıralaması (eşitlikte node_id alfabetik) ile
    Delta R_j = b_j * s_j sıralamasının ilk 1, 3 ve 5 paket için risk azaltımı kıyası.
    """
    A, b, root_idx, _, nodes_aligned = _build_aligned_system(
        nodes_df, edges_df, alpha=alpha
    )
    sensitivity = np.asarray(solve_sensitivity(A, root_idx), dtype=float)
    delta_r = b * sensitivity

    cvss_ranked = rank_candidates_by_cvss(nodes_aligned, b)
    sens_ranked = rank_candidates_by_sensitivity(nodes_aligned, b, sensitivity)

    comparison_rows: List[Dict[str, object]] = []
    for strategy_name, ranked_idx in [
        ("cvss", cvss_ranked),
        ("sensitivity_delta_r", sens_ranked),
    ]:
        evals = evaluate_top_k_patch_reduction(
            A=A,
            b=b,
            root_idx=root_idx,
            ranked_indices=ranked_idx,
            k_values=k_values,
        )
        for item in evals:
            comparison_rows.append({"strategy": strategy_name, "alpha": alpha, **item})

    top5_rows: List[Dict[str, object]] = []
    for strategy_name, ranked_idx in [
        ("cvss", cvss_ranked[:5]),
        ("sensitivity_delta_r", sens_ranked[:5]),
    ]:
        for rank_pos, idx in enumerate(ranked_idx, start=1):
            row = nodes_aligned.iloc[int(idx)]
            top5_rows.append(
                {
                    "strategy": strategy_name,
                    "rank": rank_pos,
                    "node_id": str(row["node_id"]),
                    "name": str(row["name"]),
                    "version": str(row["version"]),
                    "cvss_max": float(row["cvss_max"]),
                    "b_i": float(b[idx]),
                    "sensitivity_s_i": float(sensitivity[idx]),
                    "delta_r": float(delta_r[idx]),
                }
            )

    return pd.DataFrame(comparison_rows), pd.DataFrame(top5_rows)


def run_monte_carlo_study(
    nodes_df: pd.DataFrame,
    edges_df: pd.DataFrame,
    n_simulations: int = 200,
    seed: int = 42,
    alpha_low: float = 0.1,
    alpha_high: float = 0.9,
    weight_low: float = 0.5,
    weight_high: float = 1.5,
    baseline_alpha: float = 0.5,
) -> Tuple[pd.DataFrame, pd.DataFrame, Dict[str, float]]:
    """
    Çalışma D: Parametre belirsizliği altında 200 Monte Carlo simülasyonu çalıştırır.
    """
    rng = np.random.default_rng(seed)
    edges_clean = edges_df.drop_duplicates(subset=["dependent_id", "dependency_id"]).reset_index(
        drop=True
    )
    n_edges = len(edges_clean)

    # Temel deterministik referans (alpha=0.5, eşit ağırlıklar)
    A_base, b_base, root_idx, node_ids, nodes_aligned = _build_aligned_system(
        nodes_df, edges_clean, alpha=baseline_alpha
    )
    x_base = np.asarray(spsolve(A_base.tocsc(), b_base), dtype=float)
    s_base = np.asarray(solve_sensitivity(A_base, root_idx), dtype=float)
    delta_r_base = b_base * s_base

    candidates = get_candidate_indices(nodes_aligned, b_base)
    n_cand = len(candidates)
    if n_cand == 0:
        raise ValueError("Pozitif CVSS başlangıç riskine sahip aday paket bulunamadı.")

    base_cand_delta_r = delta_r_base[candidates]
    base_order = np.argsort(-base_cand_delta_r, kind="mergesort")
    base_ranks = np.empty(n_cand, dtype=int)
    base_ranks[base_order] = np.arange(1, n_cand + 1)

    cand_sens_matrix = np.zeros((n_simulations, n_cand), dtype=float)
    cand_delta_r_matrix = np.zeros((n_simulations, n_cand), dtype=float)
    cand_rank_matrix = np.zeros((n_simulations, n_cand), dtype=int)
    top5_counts = np.zeros(n_cand, dtype=int)

    sim_rows: List[Dict[str, object]] = []

    for sim_id in range(1, n_simulations + 1):
        alpha_sim = float(rng.uniform(alpha_low, alpha_high))
        raw_weights = rng.uniform(weight_low, weight_high, size=n_edges)

        A_sim = _build_weighted_system(node_ids, edges_clean, alpha_sim, raw_weights)
        x_sim = np.asarray(spsolve(A_sim.tocsc(), b_base), dtype=float)
        r_root_sim = float(x_sim[root_idx])

        s_sim = np.asarray(solve_sensitivity(A_sim, root_idx), dtype=float)
        delta_r_sim = b_base * s_sim

        cand_s = s_sim[candidates]
        cand_dr = delta_r_sim[candidates]
        cand_sens_matrix[sim_id - 1] = cand_s
        cand_delta_r_matrix[sim_id - 1] = cand_dr

        order = np.argsort(-cand_dr, kind="mergesort")
        ranks = np.empty(n_cand, dtype=int)
        ranks[order] = np.arange(1, n_cand + 1)
        cand_rank_matrix[sim_id - 1] = ranks

        top5_local = order[: min(5, n_cand)]
        top5_counts[top5_local] += 1

        spearman_corr = compute_spearman_rank_correlation(base_cand_delta_r, cand_dr)
        top1_global_idx = int(candidates[order[0]])

        sim_rows.append(
            {
                "sim_id": sim_id,
                "seed": seed,
                "alpha": alpha_sim,
                "root_risk": r_root_sim,
                "spearman_corr_vs_baseline": spearman_corr,
                "top1_node_id": str(nodes_aligned.iloc[top1_global_idx]["node_id"]),
                "top1_delta_r": float(cand_dr[order[0]]),
            }
        )

    sim_df = pd.DataFrame(sim_rows)

    pkg_rows: List[Dict[str, object]] = []
    for local_i, global_idx in enumerate(candidates):
        node_row = nodes_aligned.iloc[int(global_idx)]
        pkg_rows.append(
            {
                "node_id": str(node_row["node_id"]),
                "name": str(node_row["name"]),
                "version": str(node_row["version"]),
                "cvss_max": float(node_row["cvss_max"]),
                "b_i": float(b_base[global_idx]),
                "baseline_rank": int(base_ranks[local_i]),
                "baseline_delta_r": float(base_cand_delta_r[local_i]),
                "mean_rank": float(np.mean(cand_rank_matrix[:, local_i])),
                "std_rank": float(np.std(cand_rank_matrix[:, local_i], ddof=1)),
                "top5_count": int(top5_counts[local_i]),
                "top5_freq": float(top5_counts[local_i] / n_simulations),
                "mean_sensitivity": float(np.mean(cand_sens_matrix[:, local_i])),
                "std_sensitivity": float(np.std(cand_sens_matrix[:, local_i], ddof=1)),
                "mean_delta_r": float(np.mean(cand_delta_r_matrix[:, local_i])),
                "std_delta_r": float(np.std(cand_delta_r_matrix[:, local_i], ddof=1)),
            }
        )

    pkg_df = pd.DataFrame(pkg_rows).sort_values(
        by=["top5_freq", "mean_delta_r"], ascending=[False, False]
    ).reset_index(drop=True)

    summary_stats = {
        "baseline_root_risk": float(x_base[root_idx]),
        "mc_root_risk_mean": float(sim_df["root_risk"].mean()),
        "mc_root_risk_std": float(sim_df["root_risk"].std(ddof=1)),
        "mc_root_risk_min": float(sim_df["root_risk"].min()),
        "mc_root_risk_max": float(sim_df["root_risk"].max()),
        "spearman_mean": float(sim_df["spearman_corr_vs_baseline"].mean()),
        "spearman_std": float(sim_df["spearman_corr_vs_baseline"].std(ddof=1)),
        "spearman_min": float(sim_df["spearman_corr_vs_baseline"].min()),
    }
    return sim_df, pkg_df, summary_stats


def run_all_mc_and_ranking_experiments(
    dataset_dir: Path = Path("data/processed"),
    tables_dir: Path = Path("results/tables"),
    n_simulations: int = 200,
    seed: int = 42,
) -> None:
    """
    Alfa taraması, Çalışma E (CVSS vs Duyarlılık) ve Çalışma D (Monte Carlo)
    deneylerini çalıştırır ve ham sonuçları CSV olarak kaydeder.
    """
    tables_dir.mkdir(parents=True, exist_ok=True)
    nodes_df = pd.read_csv(dataset_dir / "nodes.csv")
    edges_df = pd.read_csv(dataset_dir / "edges.csv")

    alpha_df = run_alpha_sweep(nodes_df, edges_df)
    alpha_csv = tables_dir / "alpha_sweep.csv"
    alpha_df.to_csv(alpha_csv, index=False)

    comp_df, top5_df = run_cvss_vs_sensitivity_study(nodes_df, edges_df, alpha=0.5)
    comp_csv = tables_dir / "cvss_vs_sensitivity_reduction.csv"
    top5_csv = tables_dir / "cvss_vs_sensitivity_top5_packages.csv"
    comp_df.to_csv(comp_csv, index=False)
    top5_df.to_csv(top5_csv, index=False)

    sim_df, pkg_df, stats = run_monte_carlo_study(
        nodes_df, edges_df, n_simulations=n_simulations, seed=seed
    )
    sim_csv = tables_dir / "mc_simulations.csv"
    pkg_csv = tables_dir / "mc_package_summary.csv"
    sim_df.to_csv(sim_csv, index=False)
    pkg_df.to_csv(pkg_csv, index=False)

    print(f"[OK] Veri seti: {dataset_dir}")
    print(f"[OK] Alfa taraması kaydedildi: {alpha_csv}")
    print(f"[OK] Çalışma E kaydedildi: {comp_csv} ve {top5_csv}")
    print(f"[OK] Çalışma D kaydedildi: {sim_csv} ve {pkg_csv}\n")

    print("=== Çalışma E: CVSS vs. Duyarlılık Risk Azaltımı (%) ===")
    print(comp_df[["strategy", "k", "R_0", "R_k", "reduction_pct"]].to_string(index=False))

    print("\n=== Çalışma D: Monte Carlo Özeti (N_sim=200, seed=42) ===")
    for key, val in stats.items():
        print(f"  {key}: {val:.6f}")

    print("\n=== Monte Carlo İlk 5'e Girme Sıklığı En Yüksek 8 Paket ===")
    print(
        pkg_df[
            [
                "name",
                "version",
                "cvss_max",
                "baseline_rank",
                "mean_rank",
                "top5_count",
                "top5_freq",
                "mean_delta_r",
            ]
        ]
        .head(8)
        .to_string(index=False)
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Çalışma D (Monte Carlo) ve Çalışma E (CVSS vs. Duyarlılık)"
    )
    parser.add_argument(
        "--dataset",
        type=Path,
        default=Path("data/processed"),
        help="nodes.csv ve edges.csv içeren klasör yolu",
    )
    parser.add_argument(
        "--tables-dir",
        type=Path,
        default=Path("results/tables"),
        help="CSV çıktı klasörü",
    )
    parser.add_argument("--n-sim", type=int, default=200)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    run_all_mc_and_ranking_experiments(
        dataset_dir=args.dataset,
        tables_dir=args.tables_dir,
        n_simulations=args.n_sim,
        seed=args.seed,
    )