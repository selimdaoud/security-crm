"""Publication selection, failure isolation, and real Phase 0 reuse without network."""
import contextlib
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from csaf_analytics import cli, phase0, phase1
from csaf_analytics.phase0 import Phase0Error
from test_csaf_phase0 import sample_csaf

NOW = datetime(2026, 11, 30, 12, tzinfo=timezone.utc)
CPU = 'https://www.oracle.com/security-alerts/cpuoct2026.html'
CSPU = 'https://www.oracle.com/security-alerts/cspunov2026.html'
ALERT = 'https://www.oracle.com/security-alerts/alert-cve-2026-109618.html'
OLD_ALERT = 'https://www.oracle.com/security-alerts/alert-cve-2026-114820.html'


def advisory(url, date, revised=None, status='final'):
    name = url.rsplit('/', 1)[1][:-5].removeprefix('alert-') + 'csaf'
    csaf_url = 'https://www.oracle.com/docs/tech/security-alerts/' + name + '.json'
    doc = sample_csaf()
    doc['document']['csaf_version'] = '2.0'
    doc['document']['references'] = [{'url': url}, {'category': 'self', 'url': csaf_url}]
    doc['document']['tracking'].update(id=name, initial_release_date=date,
                                       current_release_date=revised or date, status=status)
    return csaf_url, json.dumps(doc).encode()


class Phase1Tests(unittest.TestCase):
    def sources(self):
        urls = [CPU, CSPU, ALERT, OLD_ALERT]
        raw = ('<html>' + ''.join(f'<a href="{u}">publication</a>' for u in urls) + '</html>').encode()
        mapping = {phase1.INDEX_URL: raw}
        for url, date, revision in [(CPU, '2026-10-20T20:00:00Z', '2026-11-25T20:00:00Z'),
                                    (CSPU, '2026-11-17T20:00:00Z', None),
                                    (ALERT, '2026-11-10T20:00:00Z', None),
                                    (OLD_ALERT, '2026-10-30T20:00:00Z', '2026-11-29T20:00:00Z')]:
            csaf_url, document = advisory(url, date, revision)
            mapping[url] = f'<a href="{csaf_url}">CSAF JSON</a>'.encode()
            mapping[csaf_url] = document
        return mapping

    def run_with(self, mapping, **kwargs):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        def download(url, *args, **kw):
            if url not in mapping:
                raise Phase0Error('download unavailable')
            return mapping[url]
        def process(url, root, **kw):
            bundle = root / 'batch'
            bundle.mkdir(parents=True)
            (bundle / 'manifest.json').write_text(json.dumps({'csaf_source_hash': hashlib.sha256(mapping[url]).hexdigest()}))
            return bundle
        with patch.object(phase1, '_http_bytes', side_effect=download), patch.object(phase1, 'generate_phase0', side_effect=process) as processor:
            run = phase1.generate_phase1(Path(tmp.name), now=NOW, **kwargs)
        return run, json.loads((run / 'summary.json').read_text()), processor

    def test_latest_each_type_and_initial_date_not_revision(self):
        run, summary, processor = self.run_with(self.sources())
        self.assertEqual(summary['status'], 'completed')
        self.assertEqual(summary['results']['cpu']['status'], 'no_publication_in_window')
        self.assertEqual(summary['results']['security-alert']['selected']['advisory_url'], ALERT)
        self.assertEqual(processor.call_count, 2)
        self.assertTrue((run / 'discovery-index.html').is_file())
        self.assertFalse(any(c.args[0].endswith('cpuoct2026csaf.json') for c in processor.call_args_list))

    def test_longer_window_includes_cpu(self):
        _, summary, processor = self.run_with(self.sources(), days=90)
        self.assertEqual(processor.call_count, 3)
        self.assertEqual(summary['results']['cpu']['selected']['initial_release_date'], '2026-10-20T20:00:00+00:00')

    def test_empty_window_and_filtered_types(self):
        _, summary, processor = self.run_with(self.sources(), days=1, types=['cspu'])
        self.assertEqual(summary['status'], 'no_publications')
        self.assertEqual(list(summary['results']), ['cspu'])
        processor.assert_not_called()

    def test_failed_candidate_does_not_silently_fall_back(self):
        mapping = self.sources()
        del mapping[ALERT]
        _, summary, processor = self.run_with(mapping, days=90)
        self.assertEqual(summary['status'], 'partial_failure')
        self.assertEqual(summary['results']['security-alert']['status'], 'discovery_failed')
        self.assertNotIn('selected', summary['results']['security-alert'])
        self.assertEqual(processor.call_count, 2)

    def test_processing_failure_does_not_prevent_other_types(self):
        mapping = self.sources()
        def process(url, *args, **kwargs):
            raise Phase0Error('processor failed')
        with patch.object(phase1, 'generate_phase0', side_effect=process), tempfile.TemporaryDirectory() as tmp:
            with patch.object(phase1, '_http_bytes', side_effect=lambda url, *a, **kw: mapping[url]):
                run = phase1.generate_phase1(Path(tmp), now=NOW)
            summary = json.loads((run / 'summary.json').read_text())
        self.assertEqual(summary['status'], 'failed')
        self.assertEqual(summary['results']['cspu']['status'], 'processing_failed')
        self.assertEqual(summary['results']['security-alert']['status'], 'processing_failed')

    def test_boundary_future_and_draft(self):
        mapping = self.sources()
        for date, status, expected in [
            ('2026-10-31T12:00:00Z', 'final', 'completed'),
            ('2026-10-31T11:59:59Z', 'final', 'no_publications'),
            ('2026-12-01T00:00:00Z', 'final', 'no_publications'),
            ('2026-11-17T20:00:00Z', 'draft', 'no_publications')]:
            url, raw = advisory(CSPU, date, status=status)
            mapping[url] = raw
            _, summary, _ = self.run_with(mapping, types=['cspu'])
            self.assertEqual(summary['status'], expected)

    def test_link_resolution_and_external_links(self):
        page = b'<a href="https://evil.test/cpucsaf.json">bad</a><a href="/docs/cpucsaf.json">CSAF</a>'
        self.assertEqual(phase1.resolve_csaf(page, CPU), 'https://www.oracle.com/docs/cpucsaf.json')
        with self.assertRaises(Phase0Error):
            phase1.resolve_csaf(b'<a href="/a/csaf.json">a</a><a href="/b/csaf.json">b</a>', CPU)
        with self.assertRaises(Phase0Error):
            phase1.resolve_csaf(b'no link', CPU)

    def test_index_revision_dates_skip_old_alerts_without_csaf(self):
        raw = f'<table><tr><td><a href="{OLD_ALERT}">old alert</a></td><td>Rev 3, 18 November 2024</td></tr><tr><td><a href="{ALERT}">new alert</a></td><td>Rev 1, 10 November 2026</td></tr></table>'.encode()
        candidates = phase1.discover_candidates(raw, NOW.replace(month=10, day=31))
        self.assertEqual(candidates['security-alert'], [ALERT])
        # No candidates inside the window remains a successful empty selection.
        mapping = {phase1.INDEX_URL: f'<table><tr><td><a href="{OLD_ALERT}">old</a></td><td>Rev 1, 1 January 2024</td></tr></table>'.encode()}
        _, summary, processor = self.run_with(mapping)
        self.assertEqual(summary['status'], 'no_publications')
        processor.assert_not_called()

    def test_invalid_discovery_and_metadata(self):
        _, summary, processor = self.run_with({phase1.INDEX_URL: b'<html>unavailable</html>'})
        self.assertEqual(summary['status'], 'failed')
        processor.assert_not_called()
        url, raw = advisory(CSPU, '2026-11-17T20:00:00Z')
        with self.assertRaises(Phase0Error):
            phase1.inspect_csaf(raw, url, CPU)
        with self.assertRaises(Phase0Error):
            phase1.inspect_csaf(b'{', url, CSPU)

    def test_invalid_arguments_do_not_create_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'unused'
            for options in ({'days': 0}, {'days': -1}, {'days': 10**12}, {'types': []}, {'types': ['invalid']}, {'timeout': 0}, {'timeout': float('nan')}, {'retries': -1}):
                with self.assertRaises(Phase0Error):
                    phase1.generate_phase1(root, **options)
            self.assertFalse(root.exists())

    def test_uses_actual_phase0_and_produces_cohort_compatible_bundle(self):
        mapping = self.sources()
        def read_source(url, timeout):
            return mapping[url], url.rsplit('/', 1)[1], url
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(phase1, '_http_bytes', side_effect=lambda url, *a, **kw: mapping[url]), patch.object(phase0, '_read_source', side_effect=read_source):
                run = phase1.generate_phase1(Path(tmp), now=NOW, types=['cspu'], offline=True)
            summary = json.loads((run / 'summary.json').read_text())
            self.assertEqual(summary['status'], 'completed')
            bundle = run / summary['results']['cspu']['bundle']
            self.assertEqual(json.loads((bundle / 'report-data.json').read_text())['schema_version'], 8)
            self.assertTrue((bundle / 'findings.csv').is_file())
            self.assertTrue((bundle / 'report-cspunov2026.html').is_file())

    def test_detects_source_change_during_processing(self):
        with tempfile.TemporaryDirectory() as tmp:
            mapping = self.sources()
            def changed(url, root, **kw):
                root.mkdir(parents=True)
                (root / 'manifest.json').write_text('{"csaf_source_hash":"changed"}')
                return root
            with patch.object(phase1, '_http_bytes', side_effect=lambda url, *a, **kw: mapping[url]), patch.object(phase1, 'generate_phase0', side_effect=changed):
                run = phase1.generate_phase1(Path(tmp), types=['cspu'], now=NOW)
            summary = json.loads((run / 'summary.json').read_text())
            self.assertEqual(summary['results']['cspu']['status'], 'processing_failed')

    def test_cli_defaults_dispatch_and_exit_status(self):
        with patch.object(phase1, 'main', return_value=0) as entry:
            self.assertEqual(cli.main(['phase1', '--days', '45']), 0)
            self.assertEqual(entry.call_args.args[0], ['--days', '45'])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for status, code in [('completed', 0), ('no_publications', 0), ('failed', 1), ('partial_failure', 1)]:
                (root / 'summary.json').write_text(json.dumps({'status': status}))
                with patch.object(phase1, 'generate_phase1', return_value=root) as generate, contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(phase1.main(['--quiet']), code)
                    self.assertEqual(generate.call_args.args[0], Path('.report/phase1'))
                    self.assertEqual(generate.call_args.kwargs['days'], 30)


if __name__ == '__main__':
    unittest.main()
