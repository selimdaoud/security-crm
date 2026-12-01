#!/usr/bin/env python3
"""Generate and verify advisory/cohort reports from synthetic local inputs only."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import tempfile

from csaf_analytics.cohorts import generate as generate_cohorts
from csaf_analytics.phase0 import generate_phase0

REPOSITORY = Path(__file__).resolve().parents[1]
FIXTURES = REPOSITORY / 'csaf-analytics' / 'examples' / 'offline'


def generate_demo(output_dir: Path) -> Path:
    """Use production generators; fail if the documented example stops matching."""
    expected = json.loads((FIXTURES / 'expected.json').read_text(encoding='utf-8'))
    output_dir = output_dir.expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix='demo-', dir=output_dir))
    bundle = generate_phase0(
        str(FIXTURES / 'democsaf.json'), run / 'advisory', offline=True,
        epss_file=FIXTURES / 'epss.json', kev_file=FIXTURES / 'kev.json',
        nvd_file=FIXTURES / 'nvd.json', nvd_api_key='',
        now=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    manifest = json.loads((bundle / 'manifest.json').read_text(encoding='utf-8'))
    report = json.loads((bundle / 'report-data.json').read_text(encoding='utf-8'))
    if any(value['status'] != 'success' for value in manifest['source_statuses'].values()):
        raise ValueError('Synthetic enrichment did not load completely')
    cohorts = generate_cohorts(bundle, run / 'cohorts')
    actual = {
        'schema_version': report['schema_version'],
        'prioritization_version': report['prioritization_version'],
        'findings': manifest['findings_count'],
        'affected_findings': report['kpis']['affected_findings'],
        'affected_cves': report['kpis']['affected_cves'],
        'cohorts': cohorts['summary']['cohorts'],
        'priorities': {row['cve']: row['priority_code'] for row in report['cves']},
    }
    if actual != expected:
        raise ValueError(f'Example changed: expected {expected!r}, received {actual!r}')
    for key, name in manifest['files'].items():
        if hashlib.sha256((bundle / name).read_bytes()).hexdigest() != manifest['file_hashes'][key]:
            raise ValueError(f'Source bundle changed during cohort generation: {name}')
    summary = {
        'synthetic': True, 'fixture_time': '2026-01-01T00:00:00Z',
        'checks': actual,
        'advisory_html': str((bundle / 'report-demo.html').relative_to(run)),
        'cohort_html': 'cohorts/cohort-view.html',
    }
    (run / 'demo-summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    return run


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path,
                        default=REPOSITORY / 'csaf-analytics/var/reports/demo')
    args = parser.parse_args(argv)
    run = generate_demo(args.output_dir)
    print(f'Synthetic example verified: {run}')
    print(f'Open {run / "demo-summary.json"} for the generated report paths.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
