"""Public command-line entry point, including Phase 1 discovery."""
import sys

from .phase0 import main as report_main


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "phase1":
        from .phase1 import main as phase1_main
        return phase1_main(args[1:])
    if args and args[0] == "cohorts":
        from .cohorts import main as cohorts_main
        return cohorts_main(args[1:])
    return report_main(args)


__all__ = ["main"]
