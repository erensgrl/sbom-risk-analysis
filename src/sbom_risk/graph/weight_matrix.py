"""Seyrek bagimlilik agirlik matrisi (W) olusturma modulu.

Matematiksel tanim:
    W[i, j] = 1 / d_i   eger i dugumu j dugumune bagimliysa (dependent -> dependency)
    W[i, j] = 0         diger durumlarda

Burada d_i, i dugumunun dogrudan bagimlilik sayisidir (out-degree).
"""

from __future__ import annotations

import numpy as np
import pandas as pd
from scipy.sparse import csr_matrix


def build_weight_matrix(
    nodes_df: pd.DataFrame,
    edges_df: pd.DataFrame,
) -> tuple[csr_matrix, list[str], np.ndarray]:
    """nodes_df ve edges_df tablolarindan satir-normalize seyrek W matrisini kurar.

    Parametreler
    ------------
    nodes_df : pd.DataFrame
        En az 'node_id' sutununu iceren dugum tablosu.
    edges_df : pd.DataFrame
        'dependent_id' ve 'dependency_id' sutunlarini iceren yonlu kenar tablosu.

    Donus
    -----
    W : scipy.sparse.csr_matrix, shape (n, n)
        Negatif olmayan, satir toplamlari en fazla 1 olan agirlik matrisi.
    node_ids : list[str]
        Matrisin satir/sutun indeksine karsilik gelen sabit dugum sirasi.
    out_degrees : np.ndarray, shape (n,), dtype int64
        Her dugumun dogrudan bagimlilik sayisi (d_i).
    """
    if "node_id" not in nodes_df.columns:
        raise ValueError("nodes_df icinde 'node_id' sutunu bulunamadi.")
    if not {"dependent_id", "dependency_id"}.issubset(edges_df.columns):
        raise ValueError("edges_df icinde 'dependent_id' ve 'dependency_id' sutunlari olmali.")

    # 1. Sabit dugum sirasi ve benzersizlik kontrolu
    if nodes_df["node_id"].isna().any():
        raise ValueError("nodes_df icinde bos (NaN) node_id bulunuyor.")
    node_ids = nodes_df["node_id"].astype(str).tolist()
    n = len(node_ids)
    if n == 0:
        raise ValueError("nodes_df bos olamaz.")

    id_to_idx = {nid: idx for idx, nid in enumerate(node_ids)}
    if len(id_to_idx) != n:
        raise ValueError("nodes_df icinde tekrarli node_id tespit edildi.")

    # 2. Kenar yoksa sifir CSR matrisi dondur
    if edges_df.empty:
        W = csr_matrix((n, n), dtype=np.float64)
        return W, node_ids, np.zeros(n, dtype=np.int64)

    if edges_df[["dependent_id", "dependency_id"]].isna().any().any():
        raise ValueError("edges_df icinde bos (NaN) kenar ucu bulunuyor.")

    # 3. Kenarlari indekslere cevir; tanimsiz dugum, self-loop ve tekrar kontrolu yap
    rows = np.empty(len(edges_df), dtype=np.int64)
    cols = np.empty(len(edges_df), dtype=np.int64)
    seen_edges: set[tuple[int, int]] = set()

    for k, (dep_id, target_id) in enumerate(
        zip(
            edges_df["dependent_id"].astype(str),
            edges_df["dependency_id"].astype(str),
        )
    ):
        if dep_id not in id_to_idx or target_id not in id_to_idx:
            raise ValueError(f"Tanimsiz dugume isaret eden kenar: {dep_id} -> {target_id}")
        i = id_to_idx[dep_id]
        j = id_to_idx[target_id]
        if i == j:
            raise ValueError(f"Self-loop tespit edildi: {dep_id}")
        if (i, j) in seen_edges:
            raise ValueError(f"Tekrarli kenar tespit edildi: {dep_id} -> {target_id}")
        seen_edges.add((i, j))
        rows[k] = i
        cols[k] = j

    # 4. Cikis dereceleri d_i ve satir-normalize agirliklar (1 / d_i)
    # rows dizisi yalnizca en az bir kenari olan dugumleri icerdiginden d_i > 0 garantidir.
    out_degrees = np.bincount(rows, minlength=n)
    weights = 1.0 / out_degrees[rows]

    W = csr_matrix((weights, (rows, cols)), shape=(n, n), dtype=np.float64)
    W.sum_duplicates()
    W.sort_indices()
    return W, node_ids, out_degrees