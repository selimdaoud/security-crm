"""Published commands must match help and preserve legacy invocations."""
import contextlib
import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from csaf_analytics import cli


class PublishedCliTests(unittest.TestCase):
    def test_help_lists_published_commands_without_loading_optional_generators(self):
        with patch.object(cli, 'import_module') as load, contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(cli.main(['--help']), 0)
        load.assert_not_called()
        for name in ['report', 'phase1', 'cohorts', 'kev', 'ledger']:
            self.assertIn(name, output.getvalue())
        self.assertNotIn('preview-cohorts', output.getvalue())

    def test_dispatch_and_legacy_arguments(self):
        for name, (module, _) in cli.COMMANDS.items():
            with self.subTest(command=name), patch.object(cli, 'import_module') as load:
                load.return_value.main.return_value = 7
                self.assertEqual(cli.main([name, '--help']), 7)
                load.assert_called_once_with('.' + module, 'csaf_analytics')
                load.return_value.main.assert_called_once_with(['--help'])
        with patch.object(cli, 'import_module') as load:
            load.return_value.main.return_value = 0
            self.assertEqual(cli.main(['--url', 'https://example.invalid/advisory.json']), 0)
            load.return_value.main.assert_called_once_with(['--url', 'https://example.invalid/advisory.json'])
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(['not-a-command']), 2)


if __name__ == '__main__':
    unittest.main()
