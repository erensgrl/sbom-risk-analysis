"""Duyarlilik tabanli guncelleme onceliklendirme modulu.

Model tabanli oncelik puani:
    Delta R_j = b_j * s_j

Varsayim:
    Bagimlilik grafigi ve A matrisi sabit tutulur; bir paketin giderilmesi yalnizca
    baslangic risk sinyali b_j'nin sifirlanmasi olarak modellenir.
    Puansiz (unscored) dugumler b_j = 0 yer tutucusuna sahip olsa da dusuk risk
    sayilmaz ve ayri manuel inceleme listesinde raporlanir.
"""

from __future__ import annotations

from typing import Any, Sequence

import numpy as np
import pandas as pd
from scipy.sparse import csr_matrix
from scipy.sparse.linalg import spsolve


def rank_mitigations(
    nodes_df: pd.DataFrame,
    b: np.ndarray,
    s: np.ndarray,
    node_ids: list[str],
) -> pd.DataFrame:
    """Bilesenleri model tabanli risk azaltim skoru (Delta R_j = b_j * s_j) ile siralar.

    Parametreler
    ------------
    nodes_df : pd.DataFrame
        En az node_id, name, version ve score_status sutunlarini icerir.
    b : np.ndarray, shape (n,)
        Baslangic risk vektoru (node_ids sirasinda).
    s : np.ndarray, shape (n,)
        Eklenik duyarlilik vektoru (node_ids sirasinda).
    node_ids : list[str]
        Matris ve vektorlerle eslesen dugum kimlik listesi.

    Donus
    -----
    ranked_df : pd.DataFrame
        En az node_id, name, version, b, sensitivity, priority_score, score_status
        (ve ek olarak is_root, cvss_max, priority_rank) sutunlarini iceren tablo.
    """
    n = len(node_ids)
    if n == 0:
        raise ValueError("node_ids bos olamaz.")

    b_vec = np.asarray(b, dtype=np.float64)
    s_vec = np.asarray(s, dtype=np.float64)
    if b_vec.ndim != 1 or b_vec.shape[0] != n:
        raise ValueError(f"b vektorunun boyutu ({n},) olmalidir, gelen: {b_vec.shape}")
    if s_vec.ndim != 1 or s_vec.shape[0] != n:
        raise ValueError(f"s vektorunun boyutu ({n},) olmalidir, gelen: {s_vec.shape}")
    if not (np.all(np.isfinite(b_vec)) and np.all(np.isfinite(s_vec))):
        raise ValueError("b veya s vektorunde NaN/Inf deger bulunuyor.")

    required_cols = {"node_id", "name", "version", "score_status"}
    missing_cols = required_cols - set(nodes_df.columns)
    if missing_cols:
        raise ValueError(f"nodes_df icinde eksik sutunlar var: {sorted(missing_cols)}")

    indexed = nodes_df.copy()
    indexed["node_id"] = indexed["node_id"].astype(str)
    if not indexed["node_id"].is_unique:
        raise ValueError("nodes_df icinde tekrarli node_id tespit edildi.")
    indexed = indexed.set_index("node_id")

    node_id_strs = [str(nid) for nid in node_ids]
    if len(set(node_id_strs)) != n:
        raise ValueError("node_ids listesinde tekrarli kimlik bulunuyor.")
    missing_ids = [nid for nid in node_id_strs if nid not in indexed.index]
    if missing_ids:
        raise ValueError(f"nodes_df icinde bulunmayan node_id degerleri: {missing_ids[:5]}")

    aligned = indexed.loc[node_id_strs]

    is_root = (
        aligned["is_root"].astype(bool).to_numpy()
        if "is_root" in aligned.columns
        else np.zeros(n, dtype=bool)
    )
    cvss_max = (
        pd.to_numeric(aligned["cvss_max"], errors="coerce").to_numpy(dtype=np.float64)
        if "cvss_max" in aligned.columns
        else np.full(n, np.nan, dtype=np.float64)
    )

    priority_score = b_vec * s_vec

    result = pd.DataFrame(
        {
            "node_id": node_id_strs,
            "name": aligned["name"].astype(str).to_numpy(),
            "version": aligned["version"].astype(str).to_numpy(),
            "is_root": is_root,
            "cvss_max": cvss_max,
            "b": b_vec,
            "sensitivity": s_vec,
            "priority_score": priority_score,
            "score_status": aligned["score_status"].astype(str).to_numpy(),
        }
    )

    # Esitliklerde deterministik ve tekrar uretilebilir siralama
    result = result.sort_values(
        by=["priority_score", "sensitivity", "b", "node_id"],
        ascending=[False, False, False, True],
        kind="mergesort",
    ).reset_index(drop=True)
    result["priority_rank"] = np.arange(1, len(result) + 1, dtype=np.int64)
    return result


def get_manual_review_nodes(ranking_df: pd.DataFrame) -> pd.DataFrame:
    """Puansiz (unscored) ve kismen puanli (partially_scored) dugumleri ayirir.

    Bu dugumler b_i = 0 yer tutucusu nedeniyle dusuk risk sanilmamali; yapisal
    duyarliliklarina (sensitivity) gore manuel inceleme listesinde izlenmelidir.
    """
    if "score_status" not in ranking_df.columns or "sensitivity" not in ranking_df.columns:
        raise ValueError("ranking_df icinde 'score_status' ve 'sensitivity' sutunlari olmali.")
    mask = ranking_df["score_status"].isin(["unscored", "partially_scored"])
    return (
        ranking_df.loc[mask]
        .sort_values(by=["sensitivity", "node_id"], ascending=[False, True], kind="mergesort")
        .reset_index(drop=True)
    )


def simulate_mitigation_reduction(
    A: csr_matrix,
    b: np.ndarray,
    node_ids: Sequence[str],
    root_idx: int,
    mitigated_node_ids: Sequence[str],
) -> dict[str, Any]:
    """Secilen paketlerin b_j sinyalini sifirlayarak kok risk azalisini hesaplar.

    Sabit grafik (sabit A) varsayimi altinda gerceklesen yuzdesel azalis:
        Reduction(k) = (R_0 - R_k) / R_0 * 100
    """
    id_to_idx = {str(nid): i for i, nid in enumerate(node_ids)}
    b_vec = np.asarray(b, dtype=np.float64)
    A_csc = A.tocsc().astype(np.float64, copy=False)

    r_before = float(spsolve(A_csc, b_vec)[root_idx])

    b_after = b_vec.copy()
    for nid in mitigated_node_ids:
        nid_str = str(nid)
        if nid_str not in id_to_idx:
            raise ValueError(f"node_ids icinde bulunmayan kimlik: {nid_str}")
        b_after[id_to_idx[nid_str]] = 0.0

    r_after = float(spsolve(A_csc, b_after)[root_idx])
    abs_reduction = r_before - r_after
    reduction_percent = (abs_reduction / r_before * 100.0) if r_before > 0.0 else 0.0

    return {
        "r_before": r_before,
        "r_after": r_after,
        "absolute_reduction": abs_reduction,
        "reduction_percent": reduction_percent,
        "mitigated_count": len(mitigated_node_ids),
    }