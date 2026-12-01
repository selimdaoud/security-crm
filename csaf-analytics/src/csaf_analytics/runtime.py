"""Canonical local paths; callers can override them with one data directory."""
from dataclasses import dataclass
import os
from pathlib import Path


def project_root() -> Path:
    source_root = Path(__file__).resolve().parents[2]
    return source_root if (source_root / "pyproject.toml").is_file() else Path.cwd()


@dataclass(frozen=True)
class RuntimePaths:
    data: Path

    @property
    def reports(self):
        return self.data / "reports"

    @property
    def state(self):
        return self.data / "state" / "case-management"

    @property
    def cache(self):
        return self.data / "cache"

    @property
    def inputs(self):
        return self.data / "input"

    @property
    def ledger(self):
        return self.state / "oracle-cve-ledger.sqlite"

    def as_dict(self):
        return {"data": str(self.data), "reports": str(self.reports), "state": str(self.state),
                "cache": str(self.cache), "input": str(self.inputs), "ledger": str(self.ledger)}


def runtime_paths(data_dir: Path | None = None) -> RuntimePaths:
    selected = data_dir or os.environ.get("CSAF_ANALYTICS_DATA_DIR") or project_root() / "var"
    return RuntimePaths(Path(selected).expanduser().resolve())
