"""Veri hatti testleri (SBOM parser, graf, OSV eslestirme, CVSS).

Butun testler tests/fixtures/ altindaki SENTETIK verilerle calisir ve
internete cikmaz. API cagrilari sahte (mock) oturumlarla taklit edilir.

Calistirma (proje kok klasorunden):
    python -m pytest tests/test_sbom.py -v
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd
import pytest
import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sbom_risk.graph import dependency_graph as dg  # noqa: E402
from sbom_risk.ingestion import cvss_enricher as ce  # noqa: E402
from sbom_risk.ingestion import osv_client as oc  # noqa: E402
from sbom_risk.ingestion.sbom_parser import parse_sbom  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"
MINI_SBOM = FIXTURES / "mini-sbom.cdx.json"


# ---------------------------------------------------------------------------
# Yardimcilar
# ---------------------------------------------------------------------------
def load_fixture_osv_records() -> dict[str, dict]:
    records = {}
    for name in ["osv_response_express.json", "osv_response_qs.json"]:
        for vuln in json.loads((FIXTURES / name).read_text(encoding="utf-8"))["vulns"]:
            records[vuln["id"]] = vuln
    return records


class FakeResponse:
    def __init__(self, data, status_code=200):
        self._data, self.status_code = data, status_code

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")


class FakeOsvSession:
    """OSV API'sini fixture kayitlariyla taklit eder ve cagri sayisini tutar."""

    def __init__(self, records):
        self.records, self.calls = records, 0

    def request(self, method, url, json=None, **kwargs):
        self.calls += 1
        if method == "POST":
            results = []
            for q in json["queries"]:
                ids = [i for i, r in self.records.items()
                       if r["affected"][0]["package"]["name"] == q["package"]["name"]]
                results.append({"vulns": [{"id": i, "modified": "x"} for i in ids]} if ids else {})
            return FakeResponse({"results": results})
        return FakeResponse(self.records[url.rsplit("/", 1)[1]])


def write_sbom(tmp_path: Path, bom: dict) -> Path:
    path = tmp_path / "bom.json"
    path.write_text(json.dumps(bom), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# 1) SBOM parser
# ---------------------------------------------------------------------------
def test_parser_reads_root_components_and_edges():
    components, edges, report = parse_sbom(MINI_SBOM)
    assert len(components) == 10
    assert components["is_root"].sum() == 1
    assert components.loc[components["is_root"], "node_id"].item() == "pkg:npm/juice-shop-server@20.5.0"
    assert len(edges) == 10
    assert components["node_id"].is_unique


def test_parser_keeps_natural_edge_direction():
    _, edges, _ = parse_sbom(MINI_SBOM)
    pairs = set(edges.itertuples(index=False, name=None))
    assert ("pkg:npm/express@4.18.2", "pkg:npm/body-parser@1.20.1") in pairs
    assert ("pkg:npm/body-parser@1.20.1", "pkg:npm/express@4.18.2") not in pairs


def test_parser_keeps_different_versions_as_separate_nodes():
    components, _, _ = parse_sbom(MINI_SBOM)
    debug = components[components["name"] == "debug"]
    assert set(debug["version"]) == {"4.3.4", "3.2.7"}
    assert debug["node_id"].nunique() == 2


def test_parser_flattens_nested_components_and_joins_scoped_names(tmp_path):
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "app@1.0.0", "name": "app", "version": "1.0.0",
                                   "purl": "pkg:npm/app@1.0.0?vcs_url=x"}},
        "components": [
            {"bom-ref": "app@1.0.0|@scope/a@1.0.0", "group": "@scope", "name": "a", "version": "1.0.0",
             "purl": "pkg:npm/%40scope/a@1.0.0",
             "components": [{"bom-ref": "app@1.0.0|@scope/a@1.0.0|b@2.0.0", "name": "b",
                             "version": "2.0.0", "purl": "pkg:npm/b@2.0.0"}]},
        ],
        "dependencies": [
            {"ref": "app@1.0.0", "dependsOn": ["app@1.0.0|@scope/a@1.0.0"]},
            {"ref": "app@1.0.0|@scope/a@1.0.0", "dependsOn": ["app@1.0.0|@scope/a@1.0.0|b@2.0.0"]},
        ],
    }
    components, edges, report = parse_sbom(write_sbom(tmp_path, bom))
    assert len(components) == 3
    assert report["nested_component_count"] == 1
    assert "@scope/a" in set(components["name"])
    # root PURL'deki qualifier (?vcs_url=...) atilir
    assert components.loc[components["is_root"], "purl"].item() == "pkg:npm/app@1.0.0"


def test_parser_reports_bad_references_instead_of_silently_dropping(tmp_path):
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "app", "name": "app", "version": "1"}},
        "components": [{"bom-ref": "a", "name": "a", "version": "1", "purl": "pkg:npm/a@1"},
                       {"name": "no-ref", "version": "1"}],
        "dependencies": [
            {"ref": "app", "dependsOn": ["a", "a", "missing"]},
            {"ref": "a", "dependsOn": ["a"]},
            {"ref": "ghost", "dependsOn": ["a"]},
        ],
    }
    components, edges, report = parse_sbom(write_sbom(tmp_path, bom))
    assert report["missing_bom_ref"] == ["no-ref@1"]
    assert report["unknown_depends_on"] == [["app", "missing"]]
    assert report["self_loops"] == ["a"]
    assert report["unknown_dependency_ref"] == ["ghost"]
    assert report["duplicate_edges_removed"] == 1
    assert list(edges.itertuples(index=False, name=None)) == [("app", "a")]


def test_parser_rejects_non_cyclonedx(tmp_path):
    with pytest.raises(ValueError):
        parse_sbom(write_sbom(tmp_path, {"bomFormat": "SPDX"}))


# ---------------------------------------------------------------------------
# 2) Graf
# ---------------------------------------------------------------------------
def test_graph_matches_fixture_csvs():
    components, edges, _ = parse_sbom(MINI_SBOM)
    graph, removed = dg.keep_reachable_from_root(dg.build_dependency_graph(components, edges))
    expected_nodes = pd.read_csv(FIXTURES / "nodes.csv", dtype={"node_id": str})
    expected_edges = pd.read_csv(FIXTURES / "edges.csv", dtype=str)
    assert removed == []
    assert set(graph.nodes) == set(expected_nodes["node_id"])
    assert set(graph.edges) == set(expected_edges.itertuples(index=False, name=None))
    assert graph.nodes["pkg:npm/juice-shop-server@20.5.0"]["is_root"] is True
    assert dg.validate_graph(graph)["ok"]


def test_graph_removes_nodes_unreachable_from_root():
    components, edges, _ = parse_sbom(MINI_SBOM)
    orphan = pd.DataFrame([{"node_id": "orphan", "name": "orphan", "version": "1",
                            "purl": "pkg:npm/orphan@1", "is_root": False}])
    graph, removed = dg.keep_reachable_from_root(
        dg.build_dependency_graph(pd.concat([components, orphan], ignore_index=True), edges))
    assert removed == ["orphan"]
    assert "orphan" not in graph


def test_graph_rejects_edge_to_unknown_node():
    components, edges, _ = parse_sbom(MINI_SBOM)
    bad = pd.concat([edges, pd.DataFrame([{"dependent_id": "pkg:npm/qs@6.11.0", "dependency_id": "nope"}])])
    with pytest.raises(ValueError):
        dg.build_dependency_graph(components, bad)


# ---------------------------------------------------------------------------
# 3) OSV: surum kontrolu ve eslestirme
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("version, expected", [
    ("4.18.2", True), ("4.19.0", False), ("4.19.1", False), ("4.19.0-rc.1", True), ("0.0.1", True),
])
def test_semver_range_with_fixed(version, expected):
    assert oc._in_range(version, [{"introduced": "0"}, {"fixed": "4.19.0"}]) is expected


@pytest.mark.parametrize("version, expected", [
    ("0.9.0", False), ("1.2.3", True), ("1.2.4", False), ("2.0.5", True), ("2.1.0", False),
])
def test_semver_range_with_last_affected_and_multiple_intervals(version, expected):
    events = [{"introduced": "1.0.0"}, {"last_affected": "1.2.3"}, {"introduced": "2.0.0"}, {"fixed": "2.1.0"}]
    assert oc._in_range(version, events) is expected


def test_version_check_uses_exact_package_name():
    record = load_fixture_osv_records()["OSV-FIXTURE-001"]  # express
    assert oc.is_version_affected(record, "express", "4.18.2")
    assert not oc.is_version_affected(record, "express-session", "4.18.2")
    assert not oc.is_version_affected(record, "express", "5.0.0")


def test_osv_fetch_matches_fixture_and_uses_cache(tmp_path):
    components, _, _ = parse_sbom(MINI_SBOM)
    session = FakeOsvSession(load_fixture_osv_records())
    matches, records, report = oc.fetch_osv_vulnerabilities(components, raw_dir=tmp_path, session=session)
    assert set(zip(matches["node_id"], matches["osv_id"])) == {
        ("pkg:npm/express@4.18.2", "OSV-FIXTURE-001"), ("pkg:npm/qs@6.11.0", "OSV-FIXTURE-002")}
    assert json.loads(matches.iloc[0]["aliases"])[0].startswith("CVE-FIXTURE")
    assert (tmp_path / "querybatch" / "batch_000.json").exists()
    assert (tmp_path / "vulns" / "OSV-FIXTURE-001.json").exists()
    calls = session.calls
    oc.fetch_osv_vulnerabilities(components, raw_dir=tmp_path, session=session)
    assert session.calls == calls  # ikinci calistirma tamamen onbellekten


def test_osv_results_are_mapped_to_every_node_with_same_purl_and_bad_matches_rejected():
    components = pd.DataFrame([
        {"node_id": "root", "name": "app", "version": "1.0.0", "purl": "pkg:npm/app@1.0.0", "is_root": True},
        {"node_id": "path-a", "name": "x", "version": "1.5.0", "purl": "pkg:npm/x@1.5.0", "is_root": False},
        {"node_id": "path-b", "name": "x", "version": "1.5.0", "purl": "pkg:npm/x@1.5.0", "is_root": False},
    ])
    records = {
        "FIXED": {"id": "FIXED", "affected": [{"package": {"ecosystem": "npm", "name": "x"},
                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.4.0"}]}]}]},
        "WITHDRAWN": {"id": "WITHDRAWN", "withdrawn": "2025-01-01T00:00:00Z", "affected": []},
        "HIT": {"id": "HIT", "aliases": ["CVE-1"], "affected": [{"package": {"ecosystem": "npm", "name": "x"},
                "versions": ["1.5.0"]}]},
    }
    matches, report = oc.match_vulnerabilities(components, {"pkg:npm/x@1.5.0": ["FIXED", "WITHDRAWN", "HIT"]}, records)
    assert set(zip(matches["node_id"], matches["osv_id"])) == {("path-a", "HIT"), ("path-b", "HIT")}
    assert report["version_check_rejected"] == [["pkg:npm/x@1.5.0", "FIXED"]]
    assert report["withdrawn_skipped"] == ["WITHDRAWN"]


# ---------------------------------------------------------------------------
# 4) CVSS
# ---------------------------------------------------------------------------
NVD_FIXTURE = json.loads((FIXTURES / "nvd_response_cve_fixture_001.json").read_text(encoding="utf-8"))


def test_nvd_score_has_priority_over_osv_vector():
    record = {"id": "X", "aliases": ["CVE-FIXTURE-001"],
              "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
    score = ce.score_vulnerability(record, lambda cve: NVD_FIXTURE)
    assert (score["score_source"], score["cvss_base_score"], score["cvss_version"]) == ("NVD", 7.5, "3.1")


def test_osv_vector_is_used_when_nvd_has_no_score():
    record = load_fixture_osv_records()["OSV-FIXTURE-002"]
    score = ce.score_vulnerability(record, lambda cve: None)
    assert (score["score_source"], score["cvss_base_score"], score["score_status"]) == ("OSV", 9.8, "scored")


def test_nvd_v30_is_used_when_v31_missing():
    nvd = {"vulnerabilities": [{"cve": {"metrics": {"cvssMetricV30": [{"type": "Primary", "cvssData": {
        "version": "3.0", "baseScore": 5.3, "vectorString": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}}]}}}]}
    score = ce.score_vulnerability({"id": "CVE-2020-1"}, lambda cve: nvd)
    assert (score["cvss_version"], score["cvss_base_score"]) == ("3.0", 5.3)


def test_cvss_v4_only_record_is_unscored_not_zero():
    record = {"id": "X", "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]}
    score = ce.score_vulnerability(record, lambda cve: None)
    assert score["score_status"] == "unscored"
    assert score["cvss_base_score"] is None
    assert score["score_source"] == "none"


def test_nodes_table_reproduces_fixture_nodes_csv():
    components, _, _ = parse_sbom(MINI_SBOM)
    vulns = pd.read_csv(FIXTURES / "vulnerabilities.csv", dtype={"cvss_version": str})
    expected = pd.read_csv(FIXTURES / "nodes.csv").set_index("node_id")
    nodes = ce.build_nodes_table(components, vulns).set_index("node_id")
    for col in ["vulnerability_count", "scored_vulnerability_count", "unscored_vulnerability_count", "score_status"]:
        assert nodes[col].to_dict() == expected[col].to_dict(), col
    pd.testing.assert_series_equal(nodes["cvss_max"], expected.loc[nodes.index, "cvss_max"], check_names=False)
    assert pd.isna(nodes.loc["pkg:npm/debug@3.2.7", "cvss_max"])  # unscored -> bos, 0 degil


def test_nvd_client_retries_on_403_and_reports_failures(tmp_path, monkeypatch):
    monkeypatch.setattr(ce.time, "sleep", lambda s: None)
    responses = [FakeResponse(None, 403), FakeResponse(NVD_FIXTURE), FakeResponse(None, 404)]

    class Session:
        def get(self, *args, **kwargs):
            return responses.pop(0)

    client = ce.NvdClient(raw_dir=tmp_path, session=Session(), api_key="")
    assert client("CVE-FIXTURE-001") is not None
    assert (tmp_path / "CVE-FIXTURE-001.json").exists()
    assert client("CVE-MISSING") is None
    assert client.failures == [["CVE-MISSING", "HTTP 404"]]