"""Dogrusal risk yayilim sistemi (A x = b) kurulum modulu.

Matematiksel model:
    x = b + alpha * W @ x
    A = I - alpha * W
    A @ x = b

Burada:
    - b_i = cvss_max_i / 10 (puanli zafiyeti olmayan dugumlerde sayisal yer tutucu 0.0)
    - 0 <= alpha < 1 icin A kati satir kosegen baskindir ve tekil degildir.
"""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
from scipy.sparse import csr_matrix, eye

from sbom_risk.graph.weight_matrix import build_weight_matrix


def check_strict_row_diagonal_dominance(A: csr_matrix) -> bool:
    """Her satir icin |A_ii| > sum_{j != i} |A_ij| kosulunu sparse olarak denetler."""
    diag_abs = np.abs(A.diagonal())
    row_abs_sum = np.asarray(np.abs(A).sum(axis=1)).ravel()
    off_diag_abs_sum = row_abs_sum - diag_abs
    return bool(np.all(diag_abs > off_diag_abs_sum))


def build_risk_system(
    nodes_df: pd.DataFrame,
    edges_df: pd.DataFrame,
    alpha: float = 0.5,
) -> tuple[csr_matrix, np.ndarray, list[str], dict[str, Any]]:
    """Ortak sozlesmeye uygun olarak A, b, node_ids ve metadata uretir.

    Parametreler
    ------------
    nodes_df : pd.DataFrame
        En az node_id, is_root, cvss_max (ve varsa score_status) sutunlarini icerir.
    edges_df : pd.DataFrame
        dependent_id -> dependency_id yonlu kenarlari.
    alpha : float, default=0.5
        Risk yayilim katsayisi; ana model araligi 0 <= alpha < 1.

    Donus
    -----
    A : scipy.sparse.csr_matrix, shape (n, n)
        A = I - alpha * W sistem matrisi.
    b : np.ndarray, shape (n,)
        [0, 1] araligina olceklenmis baslangic risk sinyali vektoru.
    node_ids : list[str]
        Matris ve vektor indekslerine karsilik gelen dugum kimlikleri.
    metadata : dict[str, Any]
        root_id, root_idx, alpha, W, out_degrees ve puansiz/kismen puanli dugum ozetleri.
    """
    # 1. alpha parametresi kontrolu
    if not isinstance(alpha, (int, float, np.floating)) or not np.isfinite(alpha):
        raise ValueError(f"alpha sonlu bir sayi olmalidir, gelen: {alpha!r}")
    alpha = float(alpha)
    if not (0.0 <= alpha < 1.0):
        raise ValueError(f"alpha [0, 1) araliginda olmalidir, gelen: {alpha}")

    required_cols = {"node_id", "is_root", "cvss_max"}
    missing = required_cols - set(nodes_df.columns)
    if missing:
        raise ValueError(f"nodes_df icinde eksik sutunlar var: {sorted(missing)}")

    # 2. Seyrek agirlik matrisi W'yi kur
    W, node_ids, out_degrees = build_weight_matrix(nodes_df, edges_df)
    n = len(node_ids)

    # 3. Kök dugumu is_root sutunundan belirle (sabit satir numarasi varsayilmaz)
    is_root_mask = nodes_df["is_root"].astype(bool).to_numpy()
    root_indices = np.flatnonzero(is_root_mask)
    if len(root_indices) != 1:
        raise ValueError(f"Tam olarak 1 root dugum bekleniyor, bulunan: {len(root_indices)}")
    root_idx = int(root_indices[0])
    root_id = node_ids[root_idx]

    # 4. Baslangic risk vektoru b'yi kur: cvss_max / 10
    cvss_series = pd.to_numeric(nodes_df["cvss_max"], errors="raise")
    valid_scores = cvss_series.dropna()
    if ((valid_scores < 0.0) | (valid_scores > 10.0)).any():
        raise ValueError("cvss_max degerleri [0, 10] araliginda olmalidir.")

    # Puansiz dugumler icin 0.0 yalnizca sayisal yer tutucudur ("sifir risk" degildir).
    b = cvss_series.fillna(0.0).to_numpy(dtype=np.float64) / 10.0

    # 5. Sistem matrisi A = I - alpha * W (CSR formatinda)
    identity = eye(n, format="csr", dtype=np.float64)
    A = (identity - alpha * W).tocsr()
    A.sum_duplicates()
    A.sort_indices()

    # 6. Metadata ozeti (puansiz ve kismen puanli dugumlerin izini kaybetmemek icin)
    unscored_ids: list[str] = []
    partially_scored_ids: list[str] = []
    if "score_status" in nodes_df.columns:
        statuses = nodes_df["score_status"].astype(str).to_numpy()
        unscored_ids = [nid for nid, st in zip(node_ids, statuses) if st == "unscored"]
        partially_scored_ids = [
            nid for nid, st in zip(node_ids, statuses) if st == "partially_scored"
        ]

    metadata: dict[str, Any] = {
        "root_id": root_id,
        "root_idx": root_idx,
        "alpha": alpha,
        "n_nodes": n,
        "n_edges": int(W.nnz),
        "W": W,
        "out_degrees": out_degrees,
        "leaf_count": int(np.sum(out_degrees == 0)),
        "nonzero_b_count": int(np.sum(b > 0.0)),
        "unscored_node_ids": unscored_ids,
        "partially_scored_node_ids": partially_scored_ids,
        "is_strictly_diagonally_dominant": check_strict_row_diagonal_dominance(A),
    }
    return A, b, node_ids, metadata