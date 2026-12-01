"""Commands provided by the published analytics package."""
from importlib import import_module
import sys

COMMANDS = {
    'report': ('phase0', 'Generate one enriched CSAF advisory bundle'),
    'phase1': ('phase1', 'Discover and process the latest Oracle advisories'),
    'cohorts': ('cohorts', 'Generate cohorts from a saved advisory bundle'),
    'kev': ('oracle_kev', 'Generate the Oracle KEV report'),
    'ledger': ('oracle_cve_ledger', 'Maintain the Oracle advisory ledger'),
}


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ('-h', '--help'):
        print('Usage: csaf-analytics COMMAND [options]\n')
        for name, (_, description) in COMMANDS.items():
            print(f'  {name:10} {description}')
        print('\nRun COMMAND --help for its options. Legacy --url URL arguments remain supported.')
        return 0
    if args[0].startswith('-'):
        return import_module('.phase0', __package__).main(args)
    command = args[0]
    if command not in COMMANDS:
        print(f'Unknown command: {command}. Run --help for available commands.', file=sys.stderr)
        return 2
    module, _ = COMMANDS[command]
    return import_module('.' + module, __package__).main(args[1:])


__all__ = ['main']
