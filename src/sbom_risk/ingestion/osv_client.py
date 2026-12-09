"""OSV (Open Source Vulnerabilities) istemcisi.

Is akisi:
1. SBOM'daki her benzersiz paket/surum (PURL) icin OSV'ye sorgu hazirla.
2. POST /v1/querybatch ile toplu sorgu gonder. Bu uc nokta SADECE zafiyet
   kimliklerini (id + modified) dondurur, tam kaydi degil.
3. Her benzersiz kimlik icin GET /v1/vulns/{id} ile tam kaydi al.
4. Kaydin 'affected' alanina bakarak surumun GERCEKTEN etkilendigini
   kendimiz de dogrula (versions listesi veya SEMVER/ECOSYSTEM araliklari).
5. Sonucu ayni PURL'e sahip butun bom-ref dugumlerine esle.

Butun ham yanitlar data/raw/osv/ altina JSON olarak kaydedilir. Ayni komut
tekrar calistirildiginda once bu onbellek (cache) kullanilir; boylece API
erisimi kesilse bile analiz tekrar uretilebilir.

Calistirma (proje kok klasorunden):
    python src/sbom_risk/ingestion/osv_client.py
"""

from __future__ import annotations

import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import requests

try:
    from sbom_risk.ingestion.sbom_parser import parse_sbom
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from sbom_risk.ingestion.sbom_parser import parse_sbom

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
ECOSYSTEM = "npm"
BATCH_SIZE = 1000  # OSV querybatch tek istekte en fazla 1000 sorgu kabul eder
MATCH_COLUMNS = ["node_id", "purl", "osv_id", "aliases"]


# ---------------------------------------------------------------------------
# 1) HTTP: timeout + tekrar deneme (retry)
# ---------------------------------------------------------------------------
def request_json(session: requests.Session, method: str, url: str, *, json_body=None,
                 headers=None, params=None, timeout: float = 30, retries: int = 4,
                 backoff: float = 2.0) -> dict:
    """JSON donduren bir HTTP istegi atar.

    429 (cok fazla istek) ve 5xx (sunucu hatasi) durumlarinda ve ag
    hatalarinda bekleyip tekrar dener: 2 s, 4 s, 8 s ... (ustel bekleme).
    Diger hatalarda (ornegin 404) hemen istisna (exception) firlatir.
    """
    last_error: Exception | None = None
    for attempt in range(retries + 1):
        try:
            response = session.request(method, url, json=json_body, headers=headers,
                                       params=params, timeout=timeout)
            if response.status_code == 429 or response.status_code >= 500:
                last_error = requests.HTTPError(f"HTTP {response.status_code} - {url}")
            else:
                response.raise_for_status()
                return response.json()
        except (requests.ConnectionError, requests.Timeout) as exc:
            last_error = exc
        if attempt < retries:
            time.sleep(backoff * (2 ** attempt))
    raise RuntimeError(f"Istek {retries + 1} denemede basarisiz oldu: {url}") from last_error


def _read_json(path: Path) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# 2) Sorgulari hazirlama (PURL bazinda tekillestirme)
# ---------------------------------------------------------------------------
def build_queries(components_df: pd.DataFrame) -> list[dict]:
    """Root haric her benzersiz PURL icin bir OSV sorgusu hazirlar.

    Ayni paket/surum birden fazla yerde kuruluysa (ayni PURL, farkli bom-ref)
    sadece bir kez sorulur; sonuc daha sonra hepsine eslenir.
    """
    packages = (
        components_df.loc[~components_df["is_root"], ["purl", "name", "version"]]
        .drop_duplicates("purl")
        .sort_values("purl")
    )
    return [
        {"purl": row.purl, "package": {"name": row.name, "ecosystem": ECOSYSTEM}, "version": row.version}
        for row in packages.itertuples(index=False)
    ]


# ---------------------------------------------------------------------------
# 3) OSV'den veri cekme (onbellekli)
# ---------------------------------------------------------------------------
def fetch_querybatch(queries: list[dict], raw_dir: Path, session: requests.Session,
                     refresh: bool = False) -> dict[str, list[str]]:
    """Her PURL icin OSV'nin dondurdugu zafiyet kimliklerini bulur.

    Dondurur: {purl: [osv_id, ...]}
    Ham yanitlar raw_dir/querybatch/ altina kaydedilir.
    """
    batch_dir = raw_dir / "querybatch"
    ids_by_purl: dict[str, list[str]] = {q["purl"]: [] for q in queries}

    for start in range(0, len(queries), BATCH_SIZE):
        chunk = queries[start:start + BATCH_SIZE]
        cache_file = batch_dir / f"batch_{start // BATCH_SIZE:03d}.json"
        body = {"queries": [{"package": q["package"], "version": q["version"]} for q in chunk]}

        if cache_file.exists() and not refresh:
            saved = _read_json(cache_file)
            if saved.get("request") != body:
                raise ValueError(f"{cache_file} farkli bir sorguya ait; refresh=True ile yeniden calistirin.")
            results = saved["response"]["results"]
        else:
            response = request_json(session, "POST", OSV_QUERYBATCH_URL, json_body=body)
            _write_json(cache_file, {"requested_at": _now(), "endpoint": OSV_QUERYBATCH_URL,
                                     "request": body, "response": response})
            results = response.get("results", [])

        if len(results) != len(chunk):
            raise ValueError("OSV querybatch yanitindaki sonuc sayisi sorgu sayisiyla uyusmuyor.")

        for query, result in zip(chunk, results):
            ids_by_purl[query["purl"]].extend(v["id"] for v in result.get("vulns", []))
            # Cok sayida zafiyeti olan paketlerde OSV sonuclari sayfalara boler.
            page, token = 1, result.get("next_page_token")
            while token:
                page_file = batch_dir / f"page_{_safe_name(query['purl'])}_{page}.json"
                page_body = {"queries": [{"package": query["package"], "version": query["version"],
                                          "page_token": token}]}
                if page_file.exists() and not refresh:
                    page_result = _read_json(page_file)["response"]["results"][0]
                else:
                    page_response = request_json(session, "POST", OSV_QUERYBATCH_URL, json_body=page_body)
                    _write_json(page_file, {"requested_at": _now(), "endpoint": OSV_QUERYBATCH_URL,
                                            "request": page_body, "response": page_response})
                    page_result = page_response["results"][0]
                ids_by_purl[query["purl"]].extend(v["id"] for v in page_result.get("vulns", []))
                page, token = page + 1, page_result.get("next_page_token")

    return {purl: sorted(set(ids)) for purl, ids in ids_by_purl.items()}


def fetch_vuln_records(vuln_ids: set[str], raw_dir: Path, session: requests.Session,
                       refresh: bool = False) -> dict[str, dict]:
    """Her benzersiz OSV kimligi icin tam kaydi indirir (raw_dir/vulns/<ID>.json)."""
    records = {}
    for vuln_id in sorted(vuln_ids):
        cache_file = raw_dir / "vulns" / f"{_safe_name(vuln_id)}.json"
        if cache_file.exists() and not refresh:
            records[vuln_id] = _read_json(cache_file)
        else:
            record = request_json(session, "GET", OSV_VULN_URL.format(vuln_id=vuln_id))
            _write_json(cache_file, record)
            records[vuln_id] = record
    return records


# ---------------------------------------------------------------------------
# 4) Surumun gercekten etkilenip etkilenmedigini dogrulama
# ---------------------------------------------------------------------------
_SEMVER_RE = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def semver_key(version: str) -> tuple:
    """Surum metnini karsilastirilabilir bir demete (tuple) cevirir.

    SemVer kurali: 1.0.0-beta < 1.0.0 (on surum/pre-release daha kucuktur).
    OSV'de '0' "en bastan beri" anlamina gelir.
    """
    match = _SEMVER_RE.match(version.strip())
    if not match:
        raise ValueError(f"SemVer olarak okunamayan surum: {version!r}")
    major, minor, patch, pre = match.groups()
    core = (int(major), int(minor or 0), int(patch or 0))
    if pre is None:
        return core + ((1,),)  # pre-release yok -> ayni cekirdekli on surumlerden buyuk
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return core + ((0, parts),)


def _in_range(version: str, events: list[dict]) -> bool:
    """OSV semasindaki olay (event) listesine gore surum aralikta mi?

    OSV belgesindeki algoritma: olaylar surume gore siralanir ve sirayla
    gezilir. 'introduced' etkilenmeyi baslatir, 'fixed' (dahil degil) ve
    'last_affected' (dahil) bitirir. 'limit' sadece arama sinirdir.
    """
    v = semver_key(version)

    def event_key(event: dict):
        kind, value = next(iter(event.items()))
        return semver_key("0.0.0") if value == "0" else semver_key(value)

    affected = False
    for event in sorted(events, key=event_key):
        if "introduced" in event:
            if event["introduced"] == "0" or v >= semver_key(event["introduced"]):
                affected = True
        elif "fixed" in event:
            if v >= semver_key(event["fixed"]):
                affected = False
        elif "last_affected" in event:
            if v > semver_key(event["last_affected"]):
                affected = False
    return affected


def is_version_affected(record: dict, package_name: str, version: str) -> bool:
    """OSV kaydinin bu paket adi + surumunu gercekten etkileyip etkilemedigini kontrol eder.

    Sadece paket adina bakmiyoruz: once 'versions' listesine, sonra
    SEMVER/ECOSYSTEM araliklarina bakiyoruz.
    """
    for affected in record.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("ecosystem") != ECOSYSTEM or pkg.get("name") != package_name:
            continue
        if version in affected.get("versions", []):
            return True
        for rng in affected.get("ranges", []):
            if rng.get("type") in ("SEMVER", "ECOSYSTEM") and _in_range(version, rng.get("events", [])):
                return True
    return False


# ---------------------------------------------------------------------------
# 5) Eslestirme: PURL -> butun bom-ref dugumleri
# ---------------------------------------------------------------------------
def match_vulnerabilities(components_df: pd.DataFrame, ids_by_purl: dict[str, list[str]],
                          records: dict[str, dict]) -> tuple[pd.DataFrame, dict]:
    """OSV sonuclarini dugumlere esler ve bir rapor dondurur."""
    report = {"withdrawn_skipped": [], "version_check_rejected": [], "version_check_unparseable": [],
              "missing_record": []}
    confirmed: dict[str, list[str]] = {}

    name_version = (components_df.loc[~components_df["is_root"]]
                    .drop_duplicates("purl").set_index("purl")[["name", "version"]])
    for purl, ids in ids_by_purl.items():
        name, version = name_version.loc[purl, "name"], name_version.loc[purl, "version"]
        for vuln_id in ids:
            record = records.get(vuln_id)
            if record is None:
                report["missing_record"].append(vuln_id)
                continue
            if record.get("withdrawn"):
                report["withdrawn_skipped"].append(vuln_id)
                continue
            try:
                affected = is_version_affected(record, name, version)
            except ValueError:
                # Aralikta SemVer disi bir surum metni var; OSV sunucusunun kendi
                # surum eslesmesine guveniyoruz ama bunu rapora yaziyoruz.
                report["version_check_unparseable"].append([purl, vuln_id])
                affected = True
            if not affected:
                report["version_check_rejected"].append([purl, vuln_id])
                continue
            confirmed.setdefault(purl, []).append(vuln_id)

    rows = []
    for node in components_df.loc[~components_df["is_root"]].itertuples(index=False):
        for vuln_id in confirmed.get(node.purl, []):
            aliases = sorted(records[vuln_id].get("aliases", []))
            rows.append({"node_id": node.node_id, "purl": node.purl, "osv_id": vuln_id,
                         "aliases": json.dumps(aliases)})
    matches = pd.DataFrame(rows, columns=MATCH_COLUMNS)

    report["queried_purls"] = len(ids_by_purl)
    report["purls_with_osv_hits"] = sum(1 for ids in ids_by_purl.values() if ids)
    report["unique_osv_ids"] = len({i for ids in ids_by_purl.values() for i in ids})
    report["confirmed_purls"] = len(confirmed)
    report["matched_nodes"] = int(matches["node_id"].nunique()) if len(matches) else 0
    report["match_rows"] = len(matches)
    return matches, report


# ---------------------------------------------------------------------------
# 6) Hepsini birlestiren fonksiyon
# ---------------------------------------------------------------------------
def fetch_osv_vulnerabilities(components_df: pd.DataFrame, raw_dir: str | Path = "data/raw/osv",
                              refresh: bool = False, session: requests.Session | None = None
                              ) -> tuple[pd.DataFrame, dict[str, dict], dict]:
    """SBOM bilesenleri icin OSV'den zafiyetleri bulur.

    Dondurur: (matches_df, {osv_id: tam_kayit}, rapor)
    """
    raw_dir = Path(raw_dir)
    session = session or requests.Session()
    queries = build_queries(components_df)
    ids_by_purl = fetch_querybatch(queries, raw_dir, session, refresh)
    all_ids = {i for ids in ids_by_purl.values() for i in ids}
    records = fetch_vuln_records(all_ids, raw_dir, session, refresh)
    matches, report = match_vulnerabilities(components_df, ids_by_purl, records)
    return matches, records, report


def _safe_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", text)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


if __name__ == "__main__":
    sbom_path = sys.argv[1] if len(sys.argv) > 1 else "data/raw/sbom/juice-shop-server.cdx.json"
    components, _edges, _ = parse_sbom(sbom_path)
    matches, records, report = fetch_osv_vulnerabilities(components)
    print(f"Sorgulanan benzersiz paket (PURL)   : {report['queried_purls']}")
    print(f"OSV'nin acik dondurdugu paket       : {report['purls_with_osv_hits']}")
    print(f"Benzersiz OSV kaydi                 : {report['unique_osv_ids']}")
    print(f"Surum kontrolunden gecen paket      : {report['confirmed_purls']}")
    print(f"Acigi olan dugum (bom-ref)          : {report['matched_nodes']}")
    print(f"Toplam dugum-acik eslesmesi         : {report['match_rows']}")
    print(f"Geri cekilmis (withdrawn) kayit     : {len(report['withdrawn_skipped'])}")
    print(f"Surum kontrolunde reddedilen        : {len(report['version_check_rejected'])}")
    print(f"Surum kontrolu yapilamayan          : {len(report['version_check_unparseable'])}")
    if len(matches):
        print("\nEn cok acigi olan 10 paket:")
        top = matches.groupby("purl").size().sort_values(ascending=False).head(10)
        print(top.to_string())