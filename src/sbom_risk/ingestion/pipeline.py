"""Veri hattinin tamami: SBOM -> graf -> OSV -> CVSS -> CSV'ler + veri kalitesi raporu.

Uretilen dosyalar:
    data/processed/nodes.csv
    data/processed/edges.csv
    data/processed/vulnerabilities.csv
    data/processed/data_quality_report.json
    data/processed/data_quality_report.md
    results/figures/dependency_graph_vulnerable.png

Ham API yanitlari onbellekte (data/raw/osv, data/raw/nvd) varsa internete
cikilmaz; yoksa indirilir ve kaydedilir.

Calistirma (proje kok klasorunden):
    python src/sbom_risk/ingestion/pipeline.py
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    from sbom_risk.graph import dependency_graph as dg
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from sbom_risk.graph import dependency_graph as dg
from sbom_risk.ingestion.cvss_enricher import (NvdClient, build_nodes_table,
                                               build_vulnerabilities_table)
from sbom_risk.ingestion.osv_client import fetch_osv_vulnerabilities
from sbom_risk.ingestion.sbom_parser import parse_sbom


def validate_outputs(nodes, edges, vulns) -> dict:
    """PROJECT_SPEC.md 'Minimum kabul testleri' 1-4 maddelerinin veri tarafi."""
    ids = set(nodes["node_id"])
    scores = vulns["cvss_base_score"].dropna()
    unscored = vulns[vulns["score_status"] == "unscored"]
    return {
        "node_ids_unique": nodes["node_id"].is_unique,
        "exactly_one_root": int(nodes["is_root"].sum()) == 1,
        "edge_endpoints_defined": bool(edges["dependent_id"].isin(ids).all() and edges["dependency_id"].isin(ids).all()),
        "no_duplicate_edges": not edges.duplicated().any(),
        "no_self_loops": not (edges["dependent_id"] == edges["dependency_id"]).any(),
        "vulnerability_node_ids_defined": bool(vulns["node_id"].isin(ids).all()),
        "cvss_scores_in_0_10": bool(((scores >= 0) & (scores <= 10)).all()),
        "unscored_rows_have_empty_score": bool(unscored[["cvss_version", "cvss_base_score", "cvss_vector"]].isna().all().all()),
        "unscored_rows_have_source_none": bool((unscored["score_source"] == "none").all()),
    }


def write_csvs(nodes, edges, vulns, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    nodes = nodes.copy()
    nodes["is_root"] = nodes["is_root"].map({True: "true", False: "false"})  # fixture bicimi
    nodes.to_csv(out_dir / "nodes.csv", index=False)
    edges.to_csv(out_dir / "edges.csv", index=False)
    vulns.to_csv(out_dir / "vulnerabilities.csv", index=False)


def to_markdown(report: dict) -> str:
    s = report["sbom"]; g = report["graph"]; o = report["osv"]; c = report["cvss"]
    lines = [
        "# Veri kalitesi raporu",
        "",
        f"Olusturulma zamani: {report['generated_at']}",
        "",
        "## SBOM ayristirma",
        f"- Bilesen sayisi (root dahil): {s['component_count_including_root']}",
        f"- Ic ice (nested) bilesen: {s['nested_component_count']}",
        f"- Kenar sayisi: {s['edge_count']}",
        f"- Benzersiz PURL: {s['unique_purl_count']}",
        f"- Birden fazla surumu olan paket adi: {s['names_with_multiple_versions']}",
        f"- Eksik bom-ref: {len(s['missing_bom_ref'])}, tekrarli bom-ref: {len(s['duplicate_bom_ref'])}, eksik purl: {len(s['missing_purl'])}",
        f"- Tanimsiz dependencies.ref: {len(s['unknown_dependency_ref'])}, tanimsiz dependsOn: {len(s['unknown_depends_on'])}",
        f"- Self-loop: {len(s['self_loops'])}, temizlenen tekrarli kenar: {s['duplicate_edges_removed']}",
        f"- `cdx:npm:package:development=true` isaretli ama root'tan erisilebilen bilesen: {len(s['development_flagged'])} "
        "(SBOM `--omit=dev` ile uretildi; bu paketler sqlite3/node-gyp zinciri uzerinden production grafina bagli oldugu icin tutuldu)",
        "",
        "## Graf",
        f"- Root'tan erisilemeyip cikarilan dugum: {g['removed_unreachable']}",
        f"- Dugum: {g['node_count']}, kenar: {g['edge_count']}, root'un dogrudan bagimliligi: {g['direct_dependency_count']}",
        f"- Maksimum derinlik: {g['max_depth_from_root']}, yaprak dugum: {g['leaf_count']}, dongusuz (DAG): {g['checks']['is_acyclic']}",
        "",
        "## OSV eslestirme",
        f"- Sorgulanan benzersiz PURL: {o['queried_purls']}, OSV sonucu donen: {o['purls_with_osv_hits']}",
        f"- Benzersiz OSV kaydi: {o['unique_osv_ids']}, acigi olan dugum: {o['matched_nodes']}, dugum-acik satiri: {o['match_rows']}",
        f"- Geri cekilmis kayit: {len(o['withdrawn_skipped'])}, surum kontrolunde reddedilen: {len(o['version_check_rejected'])}, "
        f"surum kontrolu yapilamayan: {len(o['version_check_unparseable'])}",
        "",
        "## CVSS",
        f"- Benzersiz aciklarin puan kaynagi: {c['score_source_per_unique_vuln']}",
        f"- Dugum score_status dagilimi: {c['node_score_status']}",
        f"- Basarisiz NVD istegi: {len(c['nvd_failures'])}",
        "- Puansiz (unscored) kayitlar sifir risk olarak yorumlanmamalidir; ayri grupta raporlanmalidir.",
        "",
        "## Kabul kontrolleri",
        *[f"- {k}: {v}" for k, v in report["checks"].items()],
        "",
    ]
    return "\n".join(lines)


def run(sbom_path="data/raw/sbom/juice-shop-server.cdx.json", out_dir="data/processed",
        figures_dir="results/figures") -> dict:
    out_dir, figures_dir = Path(out_dir), Path(figures_dir)

    # 1) SBOM
    components, edges, sbom_report = parse_sbom(sbom_path)
    # 2) Graf: sadece root'tan erisilebilen dugumler
    graph, removed = dg.keep_reachable_from_root(dg.build_dependency_graph(components, edges))
    keep = set(graph.nodes)
    components = components[components["node_id"].isin(keep)].reset_index(drop=True)
    edges = edges[edges["dependent_id"].isin(keep) & edges["dependency_id"].isin(keep)].reset_index(drop=True)
    # 3) OSV
    matches, records, osv_report = fetch_osv_vulnerabilities(components)
    # 4) CVSS
    nvd = NvdClient()
    vulns = build_vulnerabilities_table(matches, records, nvd)
    nodes = build_nodes_table(components, vulns)
    # 5) Cikti + rapor
    write_csvs(nodes, edges, vulns, out_dir)
    vulnerable_ids = set(nodes.loc[nodes["vulnerability_count"] > 0, "node_id"])
    dg.plot_vulnerable_graph(graph, vulnerable_ids, figures_dir / "dependency_graph_vulnerable.png")

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sbom": sbom_report,
        "graph": {"removed_unreachable": len(removed), **dg.graph_summary(graph),
                  "checks": dg.validate_graph(graph)},
        "osv": osv_report,
        "cvss": {
            "score_source_per_unique_vuln": vulns.drop_duplicates("osv_id")["score_source"].value_counts().to_dict(),
            "node_score_status": nodes["score_status"].value_counts().to_dict(),
            "nvd_failures": nvd.failures,
        },
        "checks": validate_outputs(nodes, edges, vulns),
    }
    with open(out_dir / "data_quality_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False, default=str)
    with open(out_dir / "data_quality_report.md", "w", encoding="utf-8") as f:
        f.write(to_markdown(report))
    return report


if __name__ == "__main__":
    rep = run()
    print(to_markdown(rep))
    print("Dosyalar: data/processed/ ve results/figures/dependency_graph_vulnerable.png")