from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Tuple

import networkx as nx
import numpy as np
import pandas as pd


NODES_COLUMNS = [
    "node_id",
    "name",
    "version",
    "purl",
    "is_root",
    "cvss_max",
    "vulnerability_count",
    "scored_vulnerability_count",
    "unscored_vulnerability_count",
    "score_status",
]

EDGES_COLUMNS = ["dependent_id", "dependency_id"]


@dataclass(frozen=True)
class SyntheticGraphConfig:
    """Tek bir sentetik bağımlılık ağı için üretim parametreleri."""

    n_nodes: int
    seed: int
    extra_edge_factor: float = 1.5
    vuln_node_ratio: float = 0.20
    unscored_vuln_prob: float = 0.12
    duplicate_name_ratio: float = 0.08


DEFAULT_CONFIGS: List[SyntheticGraphConfig] = [
    SyntheticGraphConfig(n_nodes=100, seed=101),
    SyntheticGraphConfig(n_nodes=500, seed=102),
    SyntheticGraphConfig(n_nodes=1000, seed=103),
    SyntheticGraphConfig(n_nodes=5000, seed=104),
]


def _sample_cvss_v3(rng: np.random.Generator, count: int) -> np.ndarray:
    """
    Gerçekçi CVSS v3.x Base Score dağılımı (Medium / High / Critical ağırlıklı).
    Sonuçlar NVD formatındaki gibi 1 ondalık basamağa yuvarlanır.
    """
    tiers = rng.choice([0, 1, 2, 3], size=count, p=[0.08, 0.37, 0.40, 0.15])
    scores = np.empty(count, dtype=float)
    for idx, tier in enumerate(tiers):
        if tier == 0:  # Low
            scores[idx] = rng.uniform(1.0, 3.9)
        elif tier == 1:  # Medium
            scores[idx] = rng.uniform(4.0, 6.9)
        elif tier == 2:  # High
            scores[idx] = rng.uniform(7.0, 8.9)
        else:  # Critical
            scores[idx] = rng.uniform(9.0, 10.0)
    return np.round(scores, 1)


def _generate_dag_edges(
    n_nodes: int,
    extra_edge_factor: float,
    rng: np.random.Generator,
) -> List[Tuple[int, int]]:
    """
    Tek root'lu (0), tüm düğümleri root'tan erişilebilir, çevrimsiz (DAG) ve
    seyrek bağımlılık kenarları üretir. Yön: dependent_id -> dependency_id.
    """
    if n_nodes < 2:
        raise ValueError("n_nodes en az 2 olmalıdır.")

    edges_set: set[Tuple[int, int]] = set()

    # 1. Aşama: Root'un doğrudan bağımlılıkları (npm projelerinde genelde O(sqrt(N)))
    root_direct_count = min(n_nodes - 1, max(4, int(round(1.5 * math.sqrt(n_nodes)))))
    for v in range(1, root_direct_count + 1):
        edges_set.add((0, v))

    # 2. Aşama: Kapsayan ağaç (her v > root_direct_count için u < v olacak şekilde ebeveyn)
    # u < v koşulu DAG yapısını ve root'tan erişilebilirliği garanti eder.
    for v in range(root_direct_count + 1, n_nodes):
        u = int(rng.integers(1, v))
        edges_set.add((u, v))

    # 3. Aşama: Paylaşılan yardımcı paketleri (hub) taklit eden seyrek çapraz kenarlar
    n_extra_attempts = int(round(n_nodes * extra_edge_factor))
    if n_nodes > 2 and n_extra_attempts > 0:
        targets_pool = np.arange(2, n_nodes)
        # Bazı paketlerin daha sık ortak bağımlılık olmasını sağlayan power-law ağırlıklar
        ranks = np.arange(1, len(targets_pool) + 1, dtype=float)
        weights = 1.0 / np.power(ranks, 0.75)
        # Popüler hedefleri ağın orta/alt katmanlarına dağıtmak için permütasyon
        perm = rng.permutation(len(targets_pool))
        probs = weights[perm]
        probs /= probs.sum()

        sampled_targets = rng.choice(targets_pool, size=n_extra_attempts, replace=True, p=probs)
        for v in sampled_targets:
            u = int(rng.integers(1, int(v)))
            edges_set.add((u, int(v)))

    return sorted(edges_set)


def generate_synthetic_graph(
    config: SyntheticGraphConfig,
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """
    Verilen konfigürasyona göre sentetik (nodes_df, edges_df) çiftini üretir.
    """
    rng = np.random.default_rng(config.seed)
    n = config.n_nodes

    node_ids = [f"syn_{i:05d}" for i in range(n)]
    edges_int = _generate_dag_edges(n, config.extra_edge_factor, rng)

    base_pkg_count = max(2, int(round((n - 1) * (1.0 - config.duplicate_name_ratio))))
    base_names = [f"pkg-{i:04d}" for i in range(1, base_pkg_count + 1)]
    version_counters: Dict[str, int] = {}

    n_vuln_nodes = max(1, int(round((n - 1) * config.vuln_node_ratio)))
    vuln_indices = set(
        rng.choice(np.arange(1, n), size=min(n - 1, n_vuln_nodes), replace=False).tolist()
    )

    node_rows: List[Dict[str, object]] = []
    for i in range(n):
        if i == 0:
            node_rows.append(
                {
                    "node_id": node_ids[i],
                    "name": f"synthetic-root-app-{n}",
                    "version": "1.0.0",
                    "purl": f"pkg:npm/synthetic-root-app-{n}@1.0.0",
                    "is_root": True,
                    "cvss_max": np.nan,
                    "vulnerability_count": 0,
                    "scored_vulnerability_count": 0,
                    "unscored_vulnerability_count": 0,
                    "score_status": "no_vulnerability",
                }
            )
            continue

        if i <= base_pkg_count:
            pkg_name = base_names[i - 1]
        else:
            pkg_name = base_names[int(rng.integers(0, base_pkg_count))]

        ver_idx = version_counters.get(pkg_name, 0) + 1
        version_counters[pkg_name] = ver_idx
        minor = int(rng.integers(0, 10))
        patch = int(rng.integers(0, 20))
        version = f"{ver_idx}.{minor}.{patch}"
        purl = f"pkg:npm/{pkg_name}@{version}"

        if i in vuln_indices:
            vuln_count = int(rng.choice([1, 2, 3, 4], p=[0.60, 0.25, 0.10, 0.05]))
            unscored_count = int(rng.binomial(vuln_count, config.unscored_vuln_prob))
            scored_count = vuln_count - unscored_count

            if scored_count > 0:
                scores = _sample_cvss_v3(rng, scored_count)
                cvss_max = float(np.max(scores))
                score_status = "scored" if unscored_count == 0 else "partial"
            else:
                cvss_max = np.nan
                score_status = "unscored_only"
        else:
            vuln_count = 0
            scored_count = 0
            unscored_count = 0
            cvss_max = np.nan
            score_status = "no_vulnerability"

        node_rows.append(
            {
                "node_id": node_ids[i],
                "name": pkg_name,
                "version": version,
                "purl": purl,
                "is_root": False,
                "cvss_max": cvss_max,
                "vulnerability_count": vuln_count,
                "scored_vulnerability_count": scored_count,
                "unscored_vulnerability_count": unscored_count,
                "score_status": score_status,
            }
        )

    nodes_df = pd.DataFrame(node_rows, columns=NODES_COLUMNS)
    edges_df = pd.DataFrame(
        [(node_ids[u], node_ids[v]) for u, v in edges_int],
        columns=EDGES_COLUMNS,
    )
    return nodes_df, edges_df


def validate_graph(nodes_df: pd.DataFrame, edges_df: pd.DataFrame) -> Dict[str, object]:
    """
    Üretilen sentetik ağın teknik sözleşmeye uygunluğunu doğrular ve yapısal özet döndürür.
    """
    assert list(nodes_df.columns) == NODES_COLUMNS, "nodes.csv sütunları sözleşmeyle uyuşmuyor."
    assert list(edges_df.columns) == EDGES_COLUMNS, "edges.csv sütunları sözleşmeyle uyuşmuyor."

    roots = nodes_df[nodes_df["is_root"] == True]  # noqa: E712
    assert len(roots) == 1, f"Tam olarak 1 root olmalı, bulunan: {len(roots)}"
    root_id = roots.iloc[0]["node_id"]

    # Öz-döngü kontrolü
    self_loops = edges_df[edges_df["dependent_id"] == edges_df["dependency_id"]]
    assert len(self_loops) == 0, f"Öz-döngü tespit edildi: {len(self_loops)}"

    G = nx.DiGraph()
    G.add_nodes_from(nodes_df["node_id"])
    G.add_edges_from(zip(edges_df["dependent_id"], edges_df["dependency_id"]))

    assert nx.is_directed_acyclic_graph(G), "Graf çevrim içeriyor (DAG değil)."

    reachable = nx.descendants(G, root_id) | {root_id}
    assert len(reachable) == len(nodes_df), (
        f"Root'tan erişilemeyen düğümler var: {len(nodes_df) - len(reachable)}"
    )

    out_degrees = np.array([deg for _, deg in G.out_degree()], dtype=float)
    in_degrees = np.array([deg for _, deg in G.in_degree()], dtype=float)
    scored_vuln_nodes = int((nodes_df["cvss_max"].notna() & (nodes_df["cvss_max"] > 0)).sum())
    assert scored_vuln_nodes >= 1, "En az bir skorlanmış güvenlik açığı olmalı."

    return {
        "n_nodes": int(G.number_of_nodes()),
        "n_edges": int(G.number_of_edges()),
        "density": float(nx.density(G)),
        "root_direct_dependencies": int(G.out_degree(root_id)),
        "avg_out_degree": float(out_degrees.mean()),
        "max_out_degree": int(out_degrees.max()),
        "max_in_degree": int(in_degrees.max()),
        "leaf_ratio": float((out_degrees == 0).mean()),
        "longest_path_length": int(nx.dag_longest_path_length(G)),
        "scored_vulnerable_nodes": scored_vuln_nodes,
        "unscored_only_nodes": int((nodes_df["score_status"] == "unscored_only").sum()),
    }


def generate_all_datasets(
    output_dir: Path | str = Path("data/synthetic"),
    configs: List[SyntheticGraphConfig] = DEFAULT_CONFIGS,
) -> Dict[str, object]:
    """
    Tüm standart boyutlardaki (100, 500, 1000, 5000) sentetik veri setlerini üretip kaydeder.
    """
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    manifest: Dict[str, object] = {"datasets": {}}

    for cfg in configs:
        dataset_name = f"synthetic_n{cfg.n_nodes}"
        ds_dir = out_path / dataset_name
        ds_dir.mkdir(parents=True, exist_ok=True)

        nodes_df, edges_df = generate_synthetic_graph(cfg)
        stats = validate_graph(nodes_df, edges_df)

        nodes_df.to_csv(ds_dir / "nodes.csv", index=False)
        edges_df.to_csv(ds_dir / "edges.csv", index=False)

        manifest["datasets"][dataset_name] = {
            "config": asdict(cfg),
            "stats": stats,
            "files": {
                "nodes": str(ds_dir / "nodes.csv"),
                "edges": str(ds_dir / "edges.csv"),
            },
        }
        print(
            f"[OK] {dataset_name}: N={stats['n_nodes']}, E={stats['n_edges']}, "
            f"density={stats['density']:.5f}, depth={stats['longest_path_length']}, "
            f"leaf_ratio={stats['leaf_ratio']:.2%}, scored_vulns={stats['scored_vulnerable_nodes']}"
        )

    manifest_path = out_path / "manifest.json"
    with manifest_path.open("w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)

    print(f"\nSeed ve yapısal özetler kaydedildi: {manifest_path}")
    return manifest


if __name__ == "__main__":
    generate_all_datasets()