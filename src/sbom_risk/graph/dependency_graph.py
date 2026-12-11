"""Bagimlilik grafigi (NetworkX) ve gorseller.

Bu modul, sbom_parser'in urettigi iki tablodan yonlu bir graf kurar:

* Dugum (node)  = bir paket (kimligi CycloneDX bom-ref)
* Kenar (edge)  = "A, B'ye bagimli"  ->  ok yonu A -> B  (dependent -> dependency)

Sonra:
1. Root'tan erisilemeyen dugumleri ayiklar (model veri setinden cikarir).
2. Veri butunlugu testlerini yapar.
3. Uc gorsel cizer: tam ag, root'un dogrudan bagimliliklari, aciklı paketler.

Calistirma (proje kok klasorunden):
    python src/sbom_risk/graph/dependency_graph.py
"""

from __future__ import annotations

import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # ekran acmadan dosyaya cizmek icin
import matplotlib.pyplot as plt
import networkx as nx
import pandas as pd

try:
    from sbom_risk.ingestion.sbom_parser import parse_sbom
except ImportError:  # dosya dogrudan calistirildiginda 'src' klasorunu yola ekle
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from sbom_risk.ingestion.sbom_parser import parse_sbom


# ---------------------------------------------------------------------------
# 1) Grafi kurma
# ---------------------------------------------------------------------------
def build_dependency_graph(components_df: pd.DataFrame, edges_df: pd.DataFrame) -> nx.DiGraph:
    """Bilesen ve kenar tablolarindan yonlu graf (DiGraph) kurar.

    Her dugumun ozellikleri (attribute): name, version, purl, is_root.
    Kenar yonu CycloneDX'teki dogal yondur: dependent -> dependency.
    """
    graph = nx.DiGraph()
    for row in components_df.itertuples(index=False):
        graph.add_node(
            row.node_id,
            name=row.name,
            version=row.version,
            purl=row.purl,
            is_root=bool(row.is_root),
        )
    for row in edges_df.itertuples(index=False):
        # Bilinmeyen bir dugume kenar eklemek NetworkX'te sessizce yeni dugum
        # yaratir. Bunu engellemek icin once kontrol ediyoruz.
        if row.dependent_id not in graph or row.dependency_id not in graph:
            raise ValueError(f"Kenar tanimsiz bir dugume isaret ediyor: {row.dependent_id} -> {row.dependency_id}")
        graph.add_edge(row.dependent_id, row.dependency_id)
    return graph


def get_root_id(graph: nx.DiGraph) -> str:
    """is_root=True olan tek dugumu dondurur; yoksa ya da birden fazlaysa hata verir."""
    roots = [n for n, data in graph.nodes(data=True) if data.get("is_root")]
    if len(roots) != 1:
        raise ValueError(f"Tam olarak 1 root bekleniyordu, bulunan: {len(roots)}")
    return roots[0]


# ---------------------------------------------------------------------------
# 2) Root'tan erisilebilirlik
# ---------------------------------------------------------------------------
def keep_reachable_from_root(graph: nx.DiGraph) -> tuple[nx.DiGraph, list[str]]:
    """Root'tan oklari takip ederek ulasilabilen dugumleri tutar.

    Dondurur: (yeni graf, cikarilan dugumlerin listesi)
    """
    root_id = get_root_id(graph)
    reachable = nx.descendants(graph, root_id) | {root_id}
    removed = sorted(set(graph.nodes) - reachable)
    return graph.subgraph(reachable).copy(), removed


# ---------------------------------------------------------------------------
# 3) Veri butunlugu testleri
# ---------------------------------------------------------------------------
def validate_graph(graph: nx.DiGraph) -> dict:
    """Grafin ortak veri sozlesmesine uyup uymadigini kontrol eder.

    Her kontrol True/False doner; 'ok' hepsi True ise True olur.
    """
    root_id = get_root_id(graph)
    reachable = nx.descendants(graph, root_id) | {root_id}
    checks = {
        "exactly_one_root": True,  # get_root_id hata vermediyse saglanir
        "root_has_no_incoming_edges": graph.in_degree(root_id) == 0,
        "no_self_loops": nx.number_of_selfloops(graph) == 0,
        "all_nodes_reachable_from_root": len(reachable) == graph.number_of_nodes(),
        "is_acyclic": nx.is_directed_acyclic_graph(graph),  # bilgi amacli; dongu hata degildir
    }
    checks["ok"] = all(v for k, v in checks.items() if k != "is_acyclic")
    return checks


def graph_summary(graph: nx.DiGraph) -> dict:
    """Rapor icin ozet sayilar."""
    root_id = get_root_id(graph)
    depths = nx.single_source_shortest_path_length(graph, root_id)
    return {
        "node_count": graph.number_of_nodes(),
        "edge_count": graph.number_of_edges(),
        "direct_dependency_count": graph.out_degree(root_id),
        "max_depth_from_root": max(depths.values()),
        "leaf_count": sum(1 for n in graph if graph.out_degree(n) == 0),
    }


# ---------------------------------------------------------------------------
# 4) Gorseller
# ---------------------------------------------------------------------------
ROOT_COLOR = "#534AB7"
NORMAL_COLOR = "#B4B2A9"
VULN_COLOR = "#E24B4A"


def _label(graph: nx.DiGraph, node: str) -> str:
    data = graph.nodes[node]
    return f"{data['name']}@{data['version']}"


def plot_full_graph(graph: nx.DiGraph, out_path: str | Path, seed: int = 42) -> None:
    """Tum bagimlilik agini cizer (etiketsiz; sadece yapi)."""
    root_id = get_root_id(graph)
    pos = nx.spring_layout(graph, seed=seed, k=0.15)
    colors = [ROOT_COLOR if n == root_id else NORMAL_COLOR for n in graph]
    sizes = [300 if n == root_id else 12 for n in graph]
    fig, ax = plt.subplots(figsize=(14, 14))
    nx.draw_networkx_edges(graph, pos, ax=ax, alpha=0.15, arrows=False, width=0.4)
    nx.draw_networkx_nodes(graph, pos, ax=ax, node_color=colors, node_size=sizes)
    ax.set_title(f"Tam bagimlilik agi: {graph.number_of_nodes()} dugum, {graph.number_of_edges()} kenar "
                 f"(mor = root)")
    ax.axis("off")
    _save(fig, out_path)


def plot_root_neighborhood(graph: nx.DiGraph, out_path: str | Path) -> None:
    """Root ve onun dogrudan bagimliliklarini (1. seviye) etiketli cizer."""
    root_id = get_root_id(graph)
    direct = list(graph.successors(root_id))
    sub = graph.subgraph([root_id, *direct])
    pos = nx.shell_layout(sub, nlist=[[root_id], direct])
    colors = [ROOT_COLOR if n == root_id else NORMAL_COLOR for n in sub]
    fig, ax = plt.subplots(figsize=(16, 16))
    nx.draw_networkx_edges(sub, pos, ax=ax, alpha=0.4, arrowsize=8)
    nx.draw_networkx_nodes(sub, pos, ax=ax, node_color=colors, node_size=250)
    nx.draw_networkx_labels(sub, pos, ax=ax, labels={n: _label(sub, n) for n in sub}, font_size=7)
    ax.set_title(f"Root ve {len(direct)} dogrudan bagimliligi")
    ax.axis("off")
    _save(fig, out_path)


def plot_vulnerable_graph(graph: nx.DiGraph, vulnerable_ids: set[str], out_path: str | Path, seed: int = 42) -> None:
    """Acigi bulunan paketleri kirmizi ve etiketli gosterir.

    vulnerable_ids: en az bir guvenlik acigi eslesen dugumlerin kimlikleri
    (Adim 6-7'de OSV sonuclarindan gelecek).
    """
    root_id = get_root_id(graph)
    pos = nx.spring_layout(graph, seed=seed, k=0.15)
    colors, sizes = [], []
    for n in graph:
        if n == root_id:
            colors.append(ROOT_COLOR); sizes.append(300)
        elif n in vulnerable_ids:
            colors.append(VULN_COLOR); sizes.append(60)
        else:
            colors.append(NORMAL_COLOR); sizes.append(10)
    fig, ax = plt.subplots(figsize=(14, 14))
    nx.draw_networkx_edges(graph, pos, ax=ax, alpha=0.12, arrows=False, width=0.4)
    nx.draw_networkx_nodes(graph, pos, ax=ax, node_color=colors, node_size=sizes)
    labels = {n: _label(graph, n) for n in graph if n in vulnerable_ids}
    nx.draw_networkx_labels(graph, pos, ax=ax, labels=labels, font_size=6)
    ax.set_title(f"Guvenlik acigi bulunan paketler (kirmizi): {len(labels)} / {graph.number_of_nodes() - 1}")
    ax.axis("off")
    _save(fig, out_path)


def _save(fig, out_path: str | Path) -> None:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Komut satirindan calistirma
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    sbom_path = sys.argv[1] if len(sys.argv) > 1 else "data/raw/sbom/juice-shop-server.cdx.json"
    components, edges, _report = parse_sbom(sbom_path)
    full = build_dependency_graph(components, edges)
    graph, removed = keep_reachable_from_root(full)

    print(f"Root'tan erisilemeyip cikarilan dugum: {len(removed)}")
    for key, value in graph_summary(graph).items():
        print(f"{key:28s}: {value}")
    print("--- Butunluk testleri ---")
    for key, value in validate_graph(graph).items():
        print(f"{key:28s}: {value}")

    figures = Path("results/figures")
    plot_full_graph(graph, figures / "dependency_graph_full.png")
    plot_root_neighborhood(graph, figures / "dependency_graph_root_neighborhood.png")
    print(f"\nGorseller kaydedildi: {figures}/")