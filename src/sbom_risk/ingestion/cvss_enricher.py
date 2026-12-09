"""CVSS v3.x puanlarini bulma (zenginlestirme / enrichment).

Her OSV kaydi icin CVSS v3.x Base Score su oncelikle aranir:

1. Kaydin CVE alias'i varsa NVD'den CVSS v3.1
2. NVD'de v3.1 yoksa NVD'den CVSS v3.0
3. NVD'de uygun puan yoksa OSV kaydindaki CVSS_V3 vektorunden hesaplanan puan
4. Hicbiri yoksa: 'unscored' (puansiz). Puansiz kayit ASLA 0 puan sayilmaz.

CVSS v2 ve v4 kullanilmaz.

NVD API anahtari (istege bagli) NVD_API_KEY ortam degiskeninden okunur;
koda veya GitHub'a yazilmaz. Anahtarsiz NVD 30 saniyede en fazla 5 istek
kabul ettigi icin istekler arasinda ~6.5 saniye beklenir.

Ham NVD yanitlari data/raw/nvd/<CVE>.json olarak saklanir (onbellek).

Calistirma (proje kok klasorunden):
    python src/sbom_risk/ingestion/cvss_enricher.py
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import pandas as pd
import requests
from cvss import CVSS3

try:
    from sbom_risk.ingestion.osv_client import _read_json, _write_json
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from sbom_risk.ingestion.osv_client import _read_json, _write_json

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
VULN_COLUMNS = ["node_id", "osv_id", "aliases", "cvss_version", "cvss_base_score",
                "cvss_vector", "score_source", "score_status"]
NODE_COLUMNS = ["node_id", "name", "version", "purl", "is_root", "cvss_max", "vulnerability_count",
                "scored_vulnerability_count", "unscored_vulnerability_count", "score_status"]


# ---------------------------------------------------------------------------
# 1) Puan cikarma yardimcilari
# ---------------------------------------------------------------------------
def cve_ids_for(record: dict) -> list[str]:
    """OSV kaydinin kendisi ve alias'lari arasindaki CVE kimlikleri (sirali)."""
    ids = [record.get("id", ""), *record.get("aliases", [])]
    return sorted({i for i in ids if i.startswith("CVE-")})


def extract_nvd_cvss(nvd_json: dict, version: str) -> dict | None:
    """NVD yanitindan istenen surumdeki (3.1 veya 3.0) CVSS puanini alir.

    Bir CVE'de birden fazla kaynak puan verebilir; NVD'nin kendi
    degerlendirmesi olan 'Primary' kaydi tercih edilir.
    """
    key = {"3.1": "cvssMetricV31", "3.0": "cvssMetricV30"}[version]
    for vuln in nvd_json.get("vulnerabilities", []):
        metrics = vuln.get("cve", {}).get("metrics", {}).get(key, [])
        if not metrics:
            continue
        chosen = next((m for m in metrics if m.get("type") == "Primary"), metrics[0])
        data = chosen["cvssData"]
        return {"cvss_version": data["version"], "cvss_base_score": float(data["baseScore"]),
                "cvss_vector": data["vectorString"], "score_source": "NVD"}
    return None


def extract_osv_cvss(record: dict) -> dict | None:
    """OSV kaydindaki CVSS_V3 vektorunden Base Score hesaplar (cvss kutuphanesi).

    severity alani kaydin en ustunde veya 'affected' icinde olabilir.
    """
    severities = list(record.get("severity", []))
    for affected in record.get("affected", []):
        severities.extend(affected.get("severity", []))
    for item in severities:
        if item.get("type") != "CVSS_V3":
            continue
        vector = item.get("score", "")
        try:
            score = float(CVSS3(vector).base_score)
        except Exception:  # bozuk vektor -> bu kaydi kullanma
            continue
        version = "3.1" if vector.startswith("CVSS:3.1/") else "3.0"
        return {"cvss_version": version, "cvss_base_score": score, "cvss_vector": vector,
                "score_source": "OSV"}
    return None


UNSCORED = {"cvss_version": None, "cvss_base_score": None, "cvss_vector": None,
            "score_source": "none", "score_status": "unscored"}


def score_vulnerability(record: dict, nvd_lookup) -> dict:
    """Kaynak onceligine gore tek bir OSV kaydinin CVSS v3.x puanini secer.

    nvd_lookup: CVE kimligi alip NVD yanitini (ya da None) donduren fonksiyon.
    """
    cves = cve_ids_for(record)
    nvd_responses = [r for r in (nvd_lookup(c) for c in cves) if r]
    for version in ("3.1", "3.0"):
        for response in nvd_responses:
            found = extract_nvd_cvss(response, version)
            if found:
                return {**found, "score_status": "scored"}
    found = extract_osv_cvss(record)
    if found:
        return {**found, "score_status": "scored"}
    return dict(UNSCORED)


# ---------------------------------------------------------------------------
# 2) NVD istemcisi (onbellekli + hiz sinirli)
# ---------------------------------------------------------------------------
class NvdClient:
    def __init__(self, raw_dir: str | Path = "data/raw/nvd", session: requests.Session | None = None,
                 api_key: str | None = None, refresh: bool = False):
        self.raw_dir = Path(raw_dir)
        self.session = session or requests.Session()
        self.api_key = api_key if api_key is not None else os.environ.get("NVD_API_KEY")
        self.refresh = refresh
        self.delay = 0.7 if self.api_key else 6.5  # NVD hiz siniri
        self._last_request = 0.0
        self.failures: list[list[str]] = []
        self.live_requests = 0

    def __call__(self, cve_id: str) -> dict | None:
        cache_file = self.raw_dir / f"{cve_id}.json"
        if cache_file.exists() and not self.refresh:
            return _read_json(cache_file)
        headers = {"apiKey": self.api_key} if self.api_key else None
        error = "bilinmeyen hata"
        for attempt in range(3):  # en fazla 3 deneme
            wait = self.delay - (time.monotonic() - self._last_request)
            if wait > 0:
                time.sleep(wait)
            try:
                response = self.session.get(NVD_URL, params={"cveId": cve_id}, headers=headers, timeout=30)
                self._last_request = time.monotonic()
                # NVD hiz siniri asildiginda 429 yerine 403 de dondurebilir.
                if response.status_code in (403, 429) or response.status_code >= 500:
                    error = f"HTTP {response.status_code}"
                    time.sleep(30 * (attempt + 1))
                    continue
                response.raise_for_status()
                data = response.json()
            except (requests.ConnectionError, requests.Timeout) as exc:
                self._last_request = time.monotonic()
                error = type(exc).__name__
                continue
            except Exception as exc:  # ornegin 404: tekrar denemenin anlami yok
                error = str(exc)
                break
            self.live_requests += 1
            _write_json(cache_file, data)
            return data
        self.failures.append([cve_id, error])  # hata sessizce yutulmaz: rapora yazilir
        return None


# ---------------------------------------------------------------------------
# 3) Tablolari olusturma
# ---------------------------------------------------------------------------
def build_vulnerabilities_table(matches_df: pd.DataFrame, records: dict[str, dict], nvd_lookup
                                ) -> pd.DataFrame:
    """vulnerabilities.csv tablosunu olusturur (her dugum-acik eslesmesi bir satir)."""
    scores = {vuln_id: score_vulnerability(records[vuln_id], nvd_lookup)
              for vuln_id in sorted(matches_df["osv_id"].unique())}
    rows = [{"node_id": m.node_id, "osv_id": m.osv_id, "aliases": m.aliases, **scores[m.osv_id]}
            for m in matches_df.itertuples(index=False)]
    return pd.DataFrame(rows, columns=VULN_COLUMNS)


def build_nodes_table(components_df: pd.DataFrame, vulnerabilities_df: pd.DataFrame) -> pd.DataFrame:
    """nodes.csv tablosunu olusturur.

    cvss_max: puanli aciklarin en yuksek Base Score'u (0-10, normalize EDILMEZ).
    Puanli acik yoksa bos (NaN) kalir; 0 yazilmaz.
    """
    vulns = vulnerabilities_df
    total = vulns.groupby("node_id").size()
    scored = vulns[vulns["score_status"] == "scored"].groupby("node_id").size()
    unscored = vulns[vulns["score_status"] == "unscored"].groupby("node_id").size()
    cvss_max = vulns.groupby("node_id")["cvss_base_score"].max()

    nodes = components_df[["node_id", "name", "version", "purl", "is_root"]].copy()
    nodes["cvss_max"] = nodes["node_id"].map(cvss_max)
    nodes["vulnerability_count"] = nodes["node_id"].map(total).fillna(0).astype(int)
    nodes["scored_vulnerability_count"] = nodes["node_id"].map(scored).fillna(0).astype(int)
    nodes["unscored_vulnerability_count"] = nodes["node_id"].map(unscored).fillna(0).astype(int)

    def status(row) -> str:
        if row.is_root:
            return "root"
        if row.vulnerability_count == 0:
            return "none"
        if row.unscored_vulnerability_count == 0:
            return "scored"
        if row.scored_vulnerability_count == 0:
            return "unscored"
        return "partially_scored"

    nodes["score_status"] = nodes.apply(status, axis=1)
    return nodes[NODE_COLUMNS]


if __name__ == "__main__":
    from sbom_risk.ingestion.osv_client import fetch_osv_vulnerabilities
    from sbom_risk.ingestion.sbom_parser import parse_sbom

    components, _edges, _ = parse_sbom("data/raw/sbom/juice-shop-server.cdx.json")
    matches, records, _ = fetch_osv_vulnerabilities(components)  # onbellekten okur
    nvd = NvdClient()
    print(f"NVD API anahtari: {'var' if nvd.api_key else 'yok (istekler arasi ~6.5 sn beklenecek)'}")
    cve_count = len({c for i in matches['osv_id'].unique() for c in cve_ids_for(records[i])})
    print(f"Sorgulanacak CVE sayisi: {cve_count} (onbellekte olanlar tekrar sorulmaz)")

    vulns = build_vulnerabilities_table(matches, records, nvd)
    nodes = build_nodes_table(components, vulns)

    per_vuln = vulns.drop_duplicates("osv_id")
    print(f"\nYeni NVD istegi: {nvd.live_requests}, basarisiz: {len(nvd.failures)}")
    print("Benzersiz aciklarin puan kaynagi:")
    print(per_vuln["score_source"].value_counts().to_string())
    print("\nDugumlerin score_status dagilimi:")
    print(nodes["score_status"].value_counts().to_string())
    print("\nEn yuksek cvss_max'a sahip 10 dugum:")
    top = nodes.dropna(subset=["cvss_max"]).sort_values("cvss_max", ascending=False).head(10)
    print(top[["name", "version", "cvss_max", "vulnerability_count", "score_status"]].to_string(index=False))