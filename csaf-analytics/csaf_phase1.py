#!/usr/bin/env python3
"""Launch Phase 1: latest Oracle advisory per type within a publication window."""
from pathlib import Path
import sys

SOURCE_ROOT = Path(__file__).resolve().parent / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from csaf_analytics.phase1 import main

if __name__ == "__main__":
    raise SystemExit(main())
