"""
Deneysel değerlendirme metrikleri:
- Artık hata ve referans çözüme göre bağıl hata
- Paket güncellemesi sonrası risk azaltımı: Reduction(k) = (R0 - Rk) / R0 * 100
- CVSS ve duyarlılık (Delta R_j) tabanlı aday paket sıralamaları
- Spearman sıra korelasyonu
"""

from __future__ import annotations

from typing import Dict, List, Sequence, Tuple

import numpy as np
import pandas as pd
from scipy import sparse
from scipy.sparse.linalg import spsolve
from scipy.stats import spearmanr


def compute_residual_metrics(
    A: sparse.spmatrix,
    b: np.ndarray,
    x: np.ndarray,
) -> Tuple[float, float]:
    """
    Mutlak artık normu ||Ax - b||_inf ve ortak sözleşmeye uygun normalize edilmiş
    artık hata ||Ax - b||_inf / max(||b||_inf, 1e-15).
    """
    residual = A @ x - b
    res_norm = float(np.linalg.norm(residual, ord=np.inf))
    b_scale = max(float(np.linalg.norm(b, ord=np.inf)), 1e-15)
    rel_res = res_norm / b_scale
    return res_norm, float(rel_res)


def compute_relative_error(x: np.ndarray, x_ref: np.ndarray) -> float:
    """
    Referans çözüme (spsolve) göre L2 bağıl hata: ||x - x_ref||_2 / ||x_ref||_2.
    """
    ref_norm = float(np.linalg.norm(x_ref, ord=2))
    diff_norm = float(np.linalg.norm(x - x_ref, ord=2))
    if ref_norm == 0.0:
        return diff_norm
    return diff_norm / ref_norm


def compute_risk_reduction_pct(r0: float, rk: float) -> float:
    """
    Model tabanlı risk azaltım yüzdesi:
        Reduction(k) = ((R_0 - R_k) / R_0) * 100
    """
    if r0 <= 0.0:
        return 0.0
    return float(((r0 - rk) / r0) * 100.0)


def get_candidate_indices(nodes_df: pd.DataFrame, b: np.ndarray) -> np.ndarray:
    """
    Ortak sözleşmeye göre karşılaştırma aday kümesi:
    - Root olmayan
    - CVSS v3.x skoru bulunan ve pozitif başlangıç riskine (b_j > 0) sahip bileşenler.
    """
    is_not_root = ~(nodes_df["is_root"].astype(bool).to_numpy())
    has_cvss = nodes_df["cvss_max"].notna().to_numpy()
    positive_risk = np.asarray(b, dtype=float) > 0.0
    return np.flatnonzero(is_not_root & has_cvss & positive_risk)


def rank_candidates_by_cvss(
    nodes_df: pd.DataFrame,
    b: np.ndarray,
) -> np.ndarray:
    """
    Aday paketleri en yüksek CVSS skoruna göre azalan sırada indeksler.
    Eşitlik durumunda deterministik sıralama için node_id alfabetik sırası kullanılır.
    """
    candidates = get_candidate_indices(nodes_df, b)
    if len(candidates) == 0:
        return candidates

    cvss_vals = nodes_df["cvss_max"].to_numpy(dtype=float)[candidates]
    node_ids = nodes_df["node_id"].astype(str).to_numpy()[candidates]

    order = sorted(
        range(len(candidates)),
        key=lambda idx: (-cvss_vals[idx], node_ids[idx]),
    )
    return candidates[order]


def rank_candidates_by_sensitivity(
    nodes_df: pd.DataFrame,
    b: np.ndarray,
    sensitivity: np.ndarray,
) -> np.ndarray:
    """
    Aday paketleri en yüksek Delta R_j = b_j * s_j değerine göre azalan sırada indeksler.
    """
    candidates = get_candidate_indices(nodes_df, b)
    if len(candidates) == 0:
        return candidates

    delta_r = np.asarray(b, dtype=float) * np.asarray(sensitivity, dtype=float)
    cand_delta = delta_r[candidates]
    node_ids = nodes_df["node_id"].astype(str).to_numpy()[candidates]

    order = sorted(
        range(len(candidates)),
        key=lambda idx: (-cand_delta[idx], node_ids[idx]),
    )
    return candidates[order]


def evaluate_top_k_patch_reduction(
    A: sparse.spmatrix,
    b: np.ndarray,
    root_idx: int,
    ranked_indices: Sequence[int],
    k_values: Sequence[int] = (1, 3, 5),
) -> List[Dict[str, float | int]]:
    """
    Seçilen ilk k bileşenin başlangıç riski b_j = 0 yapılıp A matrisi sabit tutularak
    ana uygulama riskindeki (R_root) azalmayı hesaplar.
    """
    A_csc = A.tocsc()
    x0 = spsolve(A_csc, b)
    r0 = float(x0[root_idx])

    results: List[Dict[str, float | int]] = []
    for k in k_values:
        effective_k = min(int(k), len(ranked_indices))
        patched_b = b.copy()
        if effective_k > 0:
            patched_b[list(ranked_indices[:effective_k])] = 0.0
        xk = spsolve(A_csc, patched_b)
        rk = float(xk[root_idx])
        results.append(
            {
                "k": int(k),
                "effective_k": effective_k,
                "R_0": r0,
                "R_k": rk,
                "absolute_reduction": r0 - rk,
                "reduction_pct": compute_risk_reduction_pct(r0, rk),
            }
        )
    return results


def compute_spearman_rank_correlation(
    baseline_scores: np.ndarray,
    simulated_scores: np.ndarray,
) -> float:
    """
    Temel deterministik sıralama ile simülasyon sıralaması arasındaki
    Spearman sıra korelasyonunu döndürür.
    """
    if len(baseline_scores) < 2:
        return float("nan")
    if np.allclose(baseline_scores, baseline_scores[0]) or np.allclose(
        simulated_scores, simulated_scores[0]
    ):
        return float("nan")
    corr, _ = spearmanr(baseline_scores, simulated_scores)
    return float(corr)