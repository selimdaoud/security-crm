#!/usr/bin/env python3
"""Build a standalone cohort view from an existing Phase 0 output bundle."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from csaf_analytics.cohorts import main

if __name__ == "__main__":
    raise SystemExit(main())
