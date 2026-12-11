"""CycloneDX JSON SBOM ayristirici (parser).

Bu modul bir CycloneDX JSON SBOM dosyasini okur ve iki tablo uretir:

* components: her bilesen (paket) icin bir satir
  (node_id, name, version, purl, is_root)
* edges: her bagimlilik iliskisi icin bir satir
  (dependent_id -> dependency_id)

Ayrica bir veri kalitesi raporu (sozluk) dondurur. Eksik veya hatali
referanslar sessizce atlanmaz; rapora yazilir.

Calistirma (proje kok klasorunden):
    python src/sbom_risk/ingestion/sbom_parser.py data/raw/sbom/juice-shop-server.cdx.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.parse import unquote

import pandas as pd

COMPONENT_COLUMNS = ["node_id", "name", "version", "purl", "is_root"]
EDGE_COLUMNS = ["dependent_id", "dependency_id"]


# ---------------------------------------------------------------------------
# 1) Dosyayi okuma
# ---------------------------------------------------------------------------
def load_sbom(path: str | Path) -> dict:
    """SBOM dosyasini okuyup Python sozlugu olarak dondurur."""
    with open(path, encoding="utf-8") as f:
        bom = json.load(f)
    if bom.get("bomFormat") != "CycloneDX":
        raise ValueError(f"{path} bir CycloneDX SBOM degil (bomFormat alani yok/yanlis).")
    return bom


# ---------------------------------------------------------------------------
# 2) Yardimci fonksiyonlar
# ---------------------------------------------------------------------------
def full_package_name(component: dict) -> str:
    """npm paket adini tam haliyle dondurur.

    CycloneDX, '@ai-sdk/openai-compatible' gibi kapsamli (scoped) paketleri
    group='@ai-sdk' ve name='openai-compatible' olarak ikiye boler.
    OSV sorgusunda tam ad gerektigi icin ikisini birlestiriyoruz.
    """
    group = component.get("group")
    name = component.get("name", "")
    return f"{group}/{name}" if group else name


def purl_without_qualifiers(purl: str | None) -> str | None:
    """PURL'deki '?...' (qualifier) ve '#...' (subpath) kismini atar.

    Ornek: 'pkg:npm/juice-shop@20.5.0?vcs_url=...' -> 'pkg:npm/juice-shop@20.5.0'
    """
    if not purl:
        return purl
    return purl.split("?", 1)[0].split("#", 1)[0]


def name_from_purl(purl: str) -> str:
    """'pkg:npm/%40ai-sdk/openai-compatible@2.0.63' -> '@ai-sdk/openai-compatible'."""
    body = purl_without_qualifiers(purl).removeprefix("pkg:npm/")
    name, _, _version = body.rpartition("@")
    return unquote(name)


def iter_components(components: list[dict]):
    """Ic ice (nested) bilesenleri duz bir listeye acar.

    cyclonedx-npm, baska bir paketin node_modules klasorune kurulmus
    paketleri o paketin 'components' alaninin icine yerlestirir.
    Bunlari kacirmamak icin her seviyeyi geziyoruz (ozyineleme/recursion).
    """
    for component in components:
        yield component
        yield from iter_components(component.get("components", []))


def _is_development(component: dict) -> bool:
    for prop in component.get("properties", []):
        if prop.get("name") == "cdx:npm:package:development" and prop.get("value") == "true":
            return True
    return False


# ---------------------------------------------------------------------------
# 3) Ana fonksiyon
# ---------------------------------------------------------------------------
def parse_sbom(path: str | Path) -> tuple[pd.DataFrame, pd.DataFrame, dict]:
    """SBOM'u ayristirir.

    Dondurur:
        components_df: node_id, name, version, purl, is_root
        edges_df:      dependent_id, dependency_id  (dogal CycloneDX yonu)
        report:        veri kalitesi raporu (sozluk)
    """
    bom = load_sbom(path)
    report: dict = {
        "sbom_file": str(path),
        "spec_version": bom.get("specVersion"),
        "missing_bom_ref": [],          # bom-ref alani olmayan bilesenler
        "duplicate_bom_ref": [],        # ayni bom-ref'e sahip birden fazla bilesen
        "missing_purl": [],             # purl alani olmayan bilesenler
        "unknown_dependency_ref": [],   # dependencies.ref -> tanimsiz bilesen
        "unknown_depends_on": [],       # dependsOn -> tanimsiz bilesen
        "self_loops": [],               # A -> A
        "duplicate_edges_removed": 0,
        "components_without_dependency_entry": [],
        "development_flagged": [],      # cdx:npm:package:development=true
    }

    # --- Kok (root) bileseni: metadata.component ---
    root = bom.get("metadata", {}).get("component")
    if not root or not root.get("bom-ref"):
        raise ValueError("SBOM'da metadata.component veya onun bom-ref alani yok; root bulunamadi.")

    rows = []
    seen_refs: set[str] = set()

    def add_row(component: dict, is_root: bool) -> None:
        ref = component.get("bom-ref")
        if not ref:
            report["missing_bom_ref"].append(full_package_name(component) + "@" + str(component.get("version")))
            return
        if ref in seen_refs:
            report["duplicate_bom_ref"].append(ref)
            return
        seen_refs.add(ref)
        purl = component.get("purl")
        if not purl:
            report["missing_purl"].append(ref)
        if _is_development(component):
            report["development_flagged"].append(ref)
        rows.append(
            {
                "node_id": ref,
                "name": full_package_name(component),
                "version": component.get("version", ""),
                "purl": purl_without_qualifiers(purl) if is_root else purl,
                "is_root": is_root,
            }
        )

    add_row(root, is_root=True)
    all_components = list(iter_components(bom.get("components", [])))
    for component in all_components:
        add_row(component, is_root=False)

    components_df = pd.DataFrame(rows, columns=COMPONENT_COLUMNS)

    # --- Kenarlar: dependencies[].ref -> dependsOn[] ---
    edges = []
    edge_set: set[tuple[str, str]] = set()
    refs_with_entry: set[str] = set()
    for entry in bom.get("dependencies", []):
        dependent = entry.get("ref")
        if dependent not in seen_refs:
            report["unknown_dependency_ref"].append(dependent)
            continue
        refs_with_entry.add(dependent)
        for dependency in entry.get("dependsOn", []):
            if dependency not in seen_refs:
                report["unknown_depends_on"].append([dependent, dependency])
                continue
            if dependency == dependent:
                report["self_loops"].append(dependent)
                continue
            edge = (dependent, dependency)
            if edge in edge_set:
                report["duplicate_edges_removed"] += 1
                continue
            edge_set.add(edge)
            edges.append(edge)

    edges_df = pd.DataFrame(edges, columns=EDGE_COLUMNS)
    report["components_without_dependency_entry"] = sorted(seen_refs - refs_with_entry)

    # --- Ozet sayilar ---
    report["root_id"] = root["bom-ref"]
    report["component_count_including_root"] = len(components_df)
    report["nested_component_count"] = len(all_components) - len(bom.get("components", []))
    report["edge_count"] = len(edges_df)
    report["unique_purl_count"] = int(components_df.loc[~components_df["is_root"], "purl"].nunique())
    multi = components_df[~components_df["is_root"]].groupby("name")["version"].nunique()
    report["names_with_multiple_versions"] = int((multi > 1).sum())
    return components_df, edges_df, report


def summarize(report: dict) -> str:
    """Raporu okunabilir kisa bir metne cevirir."""
    lines = [
        f"Root                     : {report['root_id']}",
        f"Bilesen sayisi (root dahil): {report['component_count_including_root']}",
        f"  - ic ice (nested) bilesen: {report['nested_component_count']}",
        f"Kenar (bagimlilik) sayisi : {report['edge_count']}",
        f"Benzersiz PURL sayisi     : {report['unique_purl_count']}",
        f"Birden fazla surumu olan paket adi: {report['names_with_multiple_versions']}",
        "--- Veri kalitesi ---",
    ]
    for key in [
        "missing_bom_ref", "duplicate_bom_ref", "missing_purl", "unknown_dependency_ref",
        "unknown_depends_on", "self_loops", "components_without_dependency_entry",
        "development_flagged",
    ]:
        lines.append(f"{key:38s}: {len(report[key])}")
    lines.append(f"{'duplicate_edges_removed':38s}: {report['duplicate_edges_removed']}")
    return "\n".join(lines)


if __name__ == "__main__":
    sbom_path = sys.argv[1] if len(sys.argv) > 1 else "data/raw/sbom/juice-shop-server.cdx.json"
    comps, edges, rep = parse_sbom(sbom_path)
    print(summarize(rep))
    print("\nIlk 5 bilesen:")
    print(comps.head().to_string(index=False))
