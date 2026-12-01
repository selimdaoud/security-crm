"""Shared CSAF exchange constants."""

from __future__ import annotations




EPSS_CSV_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


EPSS_GITHUB_URL = (
    "https://raw.githubusercontent.com/empiricalsec/epss_scores/main/"
    "{year}/epss_scores-{date}.csv.gz"
)


KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)


KEV_GITHUB_URL = (
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/"
    "known_exploited_vulnerabilities.json"
)


NVD_CVE_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


NVD_BATCH_SIZE = 100


NVD_REQUEST_INTERVAL = 0.7


USER_AGENT = "csaf-phase0/1.0"


REPORT_SCHEMA_VERSION = 8


PRIORITIZATION_VERSION = 4


P1_EPSS_THRESHOLD = 0.70


HIGH_EPSS_PERCENTILE = 0.95


BUNDLE_FORMAT_VERSION = 3


GENERATED_ARTIFACT_FILENAMES = {
    "manifest.json",
    "report-data.json",
    "findings.csv",
    "enrichment.csv",
}


AFFECTED_STATUSES = {
    "known_affected",
    "first_affected",
    "last_affected",
    "under_investigation",
}


FINDING_COLUMNS = [
    "batch_id",
    "vendor",
    "advisory_reference",
    "advisory_revision",
    "advisory_title",
    "advisory_url",
    "source_hash",
    "source_filename",
    "source_url",
    "published_date",
    "revised_date",
    "tlp",
    "cve",
    "description",
    "description_candidates",
    "component_name",
    "third_party_component",
    "product_id",
    "product_family",
    "product_name",
    "product_version",
    "cpe",
    "status",
    "vex_justification",
    "cvss_score",
    "cvss_vector",
    "cvss_source",
    "av",
    "pr",
    "ui",
    "scope_value",
    "confidentiality",
    "integrity",
    "availability",
    "pre_auth",
    "scope_changed",
    "high_impact",
    "fix_url",
    "fix_note",
    "fix_category",
    "vendor_bug_id",
]


ENRICHMENT_COLUMNS = [
    "batch_id",
    "cve",
    "observed_date",
    "epss",
    "epss_percentile",
    "kev",
    "kev_added",
    "kev_due",
    "kev_ransomware",
    "public_exploits",
    "exploit_url",
    "epss_status",
    "kev_status",
    "exploit_status",
]


STATUS_PRECEDENCE = [
    "known_affected",
    "first_affected",
    "last_affected",
    "under_investigation",
    "fixed",
    "first_fixed",
    "known_not_affected",
]
