import hashlib
import json
import sys
import tempfile
import unittest
from datetime import date, datetime, timezone
from pathlib import Path


SOURCE_ROOT = Path(__file__).resolve().parents[1] / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from csaf_analytics import oracle_kev


ORACLE_MAP = b"""<!doctype html><html><body>
<p>The following table, updated to include the July 21, 2026 Critical Patch
Update, maps CVEs to advisories.</p>
<table><thead><tr><th>Unrelated</th></tr></thead><tbody></tbody></table>
<table><thead><tr>
<th>Vulnerability Identifier</th><th>Product [Product ID]</th><th>Advisory</th>
</tr></thead><tbody>
<tr><td rowspan="2">CVE-2026-21962</td>
<td>Oracle HTTP Server [1042]</td>
<td><a href="/security-alerts/cpujan2026.html">Oracle CPU January 2026</a></td></tr>
<tr><td>Oracle WebLogic Server Proxy Plug-in [1043]</td>
<td><a href="https://www.oracle.com/security-alerts/cpujan2026.html">Oracle CPU January 2026</a></td></tr>
<tr><td rowspan="1">CVE-2025-11111</td><td>Oracle Database [5]</td>
<td><a href="/security-alerts/cpuoct2025.html">Oracle CPU October 2025</a></td></tr>
</tbody></table></body></html>"""


def kev_catalog():
    return {
        "title": "CISA Known Exploited Vulnerabilities Catalog",
        "catalogVersion": "2026.08.25",
        "dateReleased": "2026-08-25T17:43:58Z",
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-21962",
                "vendorProject": "Oracle",
                "product": "HTTP Server",
                "vulnerabilityName": "Oracle HTTP Server Access Control",
                "dateAdded": "2026-08-24",
                "shortDescription": "Description </script><script>alert(1)</script>",
                "requiredAction": "Apply mitigations.",
                "dueDate": "2026-08-27",
                "knownRansomwareCampaignUse": "Unknown",
                "notes": "https://example.test/cve",
                "cwes": ["CWE-284"],
            },
            {
                "cveID": "CVE-2025-11111",
                "vendorProject": "Oracle",
                "product": "Database",
                "vulnerabilityName": "Old Oracle vulnerability",
                "dateAdded": "2025-01-01",
                "requiredAction": "Apply mitigations.",
                "dueDate": "2025-01-22",
                "knownRansomwareCampaignUse": "Known",
            },
            {
                "cveID": "CVE-2026-99999",
                "vendorProject": "Other",
                "product": "Other",
                "vulnerabilityName": "Non-Oracle vulnerability",
                "dateAdded": "2026-08-20",
                "requiredAction": "Apply mitigations.",
                "dueDate": "2026-09-01",
                "knownRansomwareCampaignUse": "Unknown",
            },
        ],
    }


def nvd_catalog():
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-21962",
                    "published": "2026-01-20T12:00:00.000",
                }
            }
        ]
    }


def epss_catalog():
    return {
        "status": "OK",
        "data": [
            {
                "cve": "CVE-2026-21962",
                "epss": "0.123400000",
                "percentile": "0.987600000",
            }
        ],
    }


class OracleKevTests(unittest.TestCase):
    def test_oracle_map_parser_handles_rowspan_products(self):
        mappings, source_note = oracle_kev.parse_oracle_cve_map(ORACLE_MAP)

        self.assertEqual(len(mappings["CVE-2026-21962"]), 2)
        self.assertEqual(
            mappings["CVE-2026-21962"][0],
            {
                "product": "Oracle HTTP Server",
                "product_id": "1042",
                "advisory": "Oracle CPU January 2026",
                "advisory_url": (
                    "https://www.oracle.com/security-alerts/cpujan2026.html"
                ),
            },
        )
        self.assertEqual(source_note, "July 21, 2026 Critical Patch Update")

    def test_correlation_filters_window_and_non_oracle_mappings(self):
        mappings, _source_note = oracle_kev.parse_oracle_cve_map(ORACLE_MAP)
        rows = oracle_kev.correlate_oracle_kevs(
            mappings,
            kev_catalog(),
            as_of=date(2026, 8, 25),
            days=365,
        )

        self.assertEqual([row["cve"] for row in rows], ["CVE-2026-21962"])
        self.assertEqual(rows[0]["days_since_added"], 1)
        self.assertNotIn("overdue", rows[0])
        self.assertEqual(len(rows[0]["oracle_products"]), 2)

    def test_correlation_orders_kev_additions_newest_first(self):
        def mapping(product):
            return {
                "product": product,
                "product_id": "1",
                "advisory": "Oracle Advisory",
                "advisory_url": "https://www.oracle.com/security-alerts/",
            }

        mappings = {
            "CVE-2026-10001": [mapping("Older Oracle Product")],
            "CVE-2026-10002": [mapping("Newest Oracle Product")],
            "CVE-2026-10003": [mapping("Middle Oracle Product")],
        }
        catalog = {
            "vulnerabilities": [
                {
                    "cveID": "CVE-2026-10001",
                    "dateAdded": "2026-01-10",
                },
                {
                    "cveID": "CVE-2026-10002",
                    "dateAdded": "2026-08-24",
                },
                {
                    "cveID": "CVE-2026-10003",
                    "dateAdded": "2026-06-15",
                },
            ]
        }

        rows = oracle_kev.correlate_oracle_kevs(
            mappings,
            catalog,
            as_of=date(2026, 8, 25),
            days=365,
        )

        self.assertEqual(
            [row["date_added"] for row in rows],
            ["2026-08-24", "2026-06-15", "2026-01-10"],
        )

    def test_report_data_counts_90_day_and_one_year_views(self):
        rows = [
            {
                "days_since_added": age,
                "oracle_products": ["Oracle Product"],
                "publication_to_kev_days": None,
                "ransomware": "Unknown",
            }
            for age in (1, 90, 91, 365, 366)
        ]

        report = oracle_kev.build_report_data(
            rows,
            {"vulnerabilities": []},
            as_of=date(2026, 8, 25),
            days=400,
            generated_at=datetime(2026, 8, 25, 12, 0, tzinfo=timezone.utc),
            mapping_count=1,
            mapping_source_note="Test mapping",
            nvd_status="disabled",
            nvd_detail="Test",
            epss_status="disabled",
            epss_detail="Test",
        )

        self.assertEqual(report["kpis"]["oracle_kevs"], 5)
        self.assertEqual(report["kpis"]["added_last_90_days"], 2)
        self.assertEqual(report["kpis"]["added_last_365_days"], 4)

    def test_offline_generator_creates_separate_safe_html_bundle(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            oracle_file = root / "oracle-map.html"
            kev_file = root / "kev.json"
            nvd_file = root / "nvd.json"
            epss_file = root / "epss.json"
            oracle_file.write_bytes(ORACLE_MAP)
            kev_file.write_text(json.dumps(kev_catalog()), encoding="utf-8")
            nvd_file.write_text(json.dumps(nvd_catalog()), encoding="utf-8")
            epss_file.write_text(json.dumps(epss_catalog()), encoding="utf-8")
            publish_dir = root / "published" / "kev-reports"

            output = oracle_kev.generate_oracle_kev_report(
                root / "output",
                publish_dir=publish_dir,
                oracle_map_file=oracle_file,
                kev_file=kev_file,
                nvd_file=nvd_file,
                epss_file=epss_file,
                as_of=date(2026, 8, 25),
                now=datetime(2026, 8, 25, 12, 0, tzinfo=timezone.utc),
            )

            self.assertEqual(
                output.name,
                "20260825T120000Z_ORACLE_KEV",
            )
            self.assertEqual(output.parent.name, "oracle-kev")
            self.assertEqual(
                {path.name for path in output.iterdir()},
                {
                    "manifest.json",
                    "oracle-kev-report-data.json",
                    "report-oracle-kev.html",
                },
            )
            report = json.loads(
                (output / "oracle-kev-report-data.json").read_text()
            )
            self.assertEqual(report["schema_version"], 3)
            self.assertEqual(report["kpis"]["oracle_kevs"], 1)
            self.assertEqual(report["kpis"]["added_last_90_days"], 1)
            self.assertEqual(report["kpis"]["added_last_365_days"], 1)
            self.assertNotIn("added_last_60_days", report["kpis"])
            self.assertNotIn("added_last_30_days", report["kpis"])
            self.assertNotIn("past_cisa_due_date", report["kpis"])
            self.assertNotIn("due_date", report["kevs"][0])
            self.assertNotIn("required_action", report["kevs"][0])
            self.assertEqual(report["kevs"][0]["cve_published"], "2026-01-20")
            self.assertEqual(
                report["kevs"][0]["publication_to_kev_days"],
                (date(2026, 8, 24) - date(2026, 1, 20)).days,
            )
            self.assertEqual(
                report["kpis"]["median_publication_to_kev_days"],
                (date(2026, 8, 24) - date(2026, 1, 20)).days,
            )
            self.assertEqual(report["kevs"][0]["epss"], 0.1234)
            self.assertEqual(report["kevs"][0]["epss_percentile"], 0.9876)
            self.assertEqual(report["sources"]["epss"]["scores"], 1)
            rendered = (output / "report-oracle-kev.html").read_text()
            self.assertIn("KEV/EPSS Exposure for Oracle Products", rendered)
            self.assertIn("CVE-2026-21962", rendered)
            self.assertNotIn("CISA due", rendered)
            self.assertNotIn("Past CISA due date", rendered)
            self.assertNotIn("Required action", rendered)
            self.assertIn("KEV added", rendered)
            self.assertIn("Top priorities", rendered)
            self.assertIn("CRITICAL", rendered)
            self.assertIn("IMPORTANT", rendered)
            self.assertIn("EPSS", rendered)
            self.assertIn('"epss":0.1234', rendered)
            self.assertIn('"risk_tier":"CRITICAL"', rendered)
            self.assertNotIn("Added in 60 days", rendered)
            self.assertIn('<meta name="new90D" content="1">', rendered)
            self.assertIn('<meta name="critical" content="1">', rendered)
            self.assertNotIn("</script><script>alert(1)</script>", rendered)
            self.assertIn("<\\/script><script>alert(1)<\\/script>", rendered)
            self.assertEqual(
                (publish_dir / "report-oracle-kev.html").read_text(),
                rendered,
            )
            self.assertEqual(
                (publish_dir / "report-oracle-kev.html.cksum").read_text(),
                f"{hashlib.sha256(rendered.encode('utf-8')).hexdigest()}  "
                "report-oracle-kev.html\n",
            )

    def test_publish_dir_overwrites_existing_html(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source.html"
            publish_dir = root / "published"
            publish_dir.mkdir()
            destination = publish_dir / "report-oracle-kev.html"
            checksum_destination = publish_dir / "report-oracle-kev.html.cksum"
            source.write_text("new report", encoding="utf-8")
            destination.write_text("old report", encoding="utf-8")
            checksum_destination.write_text("old checksum", encoding="ascii")

            published = oracle_kev._publish_html_report(
                source,
                publish_dir,
                None,
            )

            self.assertEqual(published, destination)
            self.assertEqual(destination.read_text(encoding="utf-8"), "new report")
            self.assertEqual(
                checksum_destination.read_text(encoding="ascii"),
                f"{hashlib.sha256(b'new report').hexdigest()}  "
                "report-oracle-kev.html\n",
            )
            self.assertCountEqual(
                publish_dir.iterdir(),
                [destination, checksum_destination],
            )

    def test_parser_accepts_short_publish_directory_flag(self):
        args = oracle_kev._parser().parse_args(["-d", "published"])

        self.assertEqual(args.publish_dir, Path("published"))


class EpssSelectionTests(unittest.TestCase):
    def test_old_kev_kept_only_when_epss_reaches_threshold(self) -> None:
        rows = [
            {"cve": "CVE-A", "in_window": True, "epss": 0.01},
            {"cve": "CVE-B", "in_window": False, "epss": 0.99999},
            {"cve": "CVE-C", "in_window": False, "epss": 0.5},
            {"cve": "CVE-D", "in_window": False, "epss": None},
        ]
        kept = oracle_kev.select_by_epss(rows, 0.9)
        self.assertEqual([r["cve"] for r in kept], ["CVE-A", "CVE-B"])
        self.assertEqual(kept[1]["inclusion"], "high_epss")
        self.assertEqual(kept[0]["inclusion"], "recent_kev")

    def test_disabled_threshold_keeps_window_only(self) -> None:
        rows = [
            {"cve": "CVE-A", "in_window": True, "epss": 0.01},
            {"cve": "CVE-B", "in_window": False, "epss": 0.99999},
        ]
        kept = oracle_kev.select_by_epss(rows, None)
        self.assertEqual([r["cve"] for r in kept], ["CVE-A"])


class RiskTierTests(unittest.TestCase):
    def test_tiers_and_ranking(self) -> None:
        def row(cve, days, epss, ransom="Unknown"):
            return {"cve": cve, "days_since_added": days, "epss": epss,
                    "ransomware": ransom, "date_added": f"2026-01-{days % 28 + 1:02d}"}
        rows = [
            row("IMP", 200, 0.1),
            row("HIGH", 900, 0.99),
            row("NEW", 10, 0.01),
            row("RANSOM", 900, 0.95, "Known"),
        ]
        ranked = oracle_kev.add_risk_tiers(rows, 0.9)
        tiers = {r["cve"]: r["risk_tier"] for r in ranked}
        self.assertEqual(
            tiers,
            {"IMP": "IMPORTANT", "HIGH": "HIGH", "NEW": "CRITICAL", "RANSOM": "CRITICAL"},
        )
        self.assertEqual([r["cve"] for r in ranked], ["RANSOM", "NEW", "HIGH", "IMP"])

    def test_old_oracle_advisory_demotes_critical_to_high(self) -> None:
        def row(cve, advisory_url):
            return {"cve": cve, "days_since_added": 900, "epss": 0.99,
                    "ransomware": "Known", "date_added": "2023-01-01",
                    "oracle_advisories": [["t", advisory_url]]}
        ranked = oracle_kev.add_risk_tiers(
            [
                row("OLD", "https://x/cpujan2022.html"),
                row("NEW", "https://x/cpuoct2026.html"),
                row("UNKNOWN", "https://x/alert-cve-2021-44228.html"),
            ],
            0.9,
            date(2026, 11, 18),
        )
        tiers = {r["cve"]: r["risk_tier"] for r in ranked}
        self.assertEqual(tiers, {"OLD": "HIGH", "NEW": "CRITICAL", "UNKNOWN": "CRITICAL"})
        old = next(r for r in ranked if r["cve"] == "OLD")
        self.assertEqual(old["oracle_latest_advisory"], "2022-01")
        self.assertTrue(old["stale_advisory"])
        self.assertFalse(next(r for r in ranked if r["cve"] == "NEW")["stale_advisory"])
        self.assertIn("likely patched", old["risk_reasons"][-1])


class ProductTreeTests(unittest.TestCase):
    def test_family_product_version_cve_grouping(self) -> None:
        from csaf_analytics.product_families import load_family_rules

        def row(cve, tier, products):
            return {"cve": cve, "risk_tier": tier, "oracle_products": products}

        rows = [
            row("CVE-1", "IMPORTANT", ["Siebel CRM"]),
            row("CVE-2", "CRITICAL", ["Oracle Communications Policy Management"]),
            row("CVE-3", "HIGH", ["Siebel CRM", "Unknown Gadget"]),
        ]
        versions = {
            ("CVE-1", "Siebel CRM"): "23.1, 23.2",
            ("CVE-3", "Siebel CRM"): "23.1, 23.2",
            ("CVE-2", "Oracle Communications Policy Management"): "12.6",
        }
        tree = oracle_kev.build_product_tree(rows, versions, load_family_rules())
        self.assertEqual(
            [node["family"] for node in tree],
            ["Communications", "Siebel CRM", "Other Oracle products"],
        )
        siebel = tree[1]["products"][0]
        self.assertEqual(siebel["groups"], [{"versions": "23.1, 23.2", "cves": ["CVE-1", "CVE-3"]}])
        self.assertEqual(tree[2]["products"][0]["groups"][0]["versions"], "")

    def test_ledger_versions_merge_tokens(self) -> None:
        import sqlite3

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "ledger.sqlite"
            with sqlite3.connect(path) as db:
                db.execute(
                    "CREATE TABLE cve_mapping (cve text, product text, "
                    "supported_versions text, advisory_url text)"
                )
                db.executemany(
                    "INSERT INTO cve_mapping VALUES (?,?,?,?)",
                    [
                        ("CVE-1", "P", "1.0, 2.0", "a"),
                        ("CVE-1", "P", "2.0, 3.0", "b"),
                    ],
                )
            self.assertEqual(
                oracle_kev.ledger_versions(path), {("CVE-1", "P"): "1.0, 2.0, 3.0"}
            )


if __name__ == "__main__":
    unittest.main()
