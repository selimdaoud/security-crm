#!/usr/bin/env bash
# Rebuild the local Oracle CVE ledger, then generate and publish the KEV report.

set -euo pipefail

# Cron does not read ~/.profile.  Load optional secrets (for example
# NVD_API_KEY) from a private file kept outside the repository.
ENV_FILE="${SECURITY_CRM_ENV_FILE:-$HOME/.config/security-crm/env}"
if [ -r "$ENV_FILE" ]; then
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="${CSAF_ANALYTICS_DATA_DIR:-$SCRIPT_DIR/var}"
DATA_DIR="$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).expanduser().resolve())' "$DATA_DIR")"
LEDGER_DIR="$DATA_DIR/state/case-management"
PUBLISH_DIR="/var/www/itx0/security-crm/kev-reports"

mkdir -p "$LEDGER_DIR" "$PUBLISH_DIR"

cd "$SCRIPT_DIR"

python3 oracle_cve_ledger.py rebuild \
  --database "$LEDGER_DIR/oracle-cve-ledger.sqlite" \
  --map-html "$LEDGER_DIR/oracle-cve-advisory-map.html"

python3 oracle_kev_report.py \
  --oracle-map-file "$LEDGER_DIR/oracle-cve-advisory-map.html" \
  --ledger "$LEDGER_DIR/oracle-cve-ledger.sqlite" \
  --output-dir "$DATA_DIR/reports" \
  -d "$PUBLISH_DIR"

# Generate the published OSINT product-risk report.  Keep its SQLite state
# alongside the other runtime data rather than in the source checkout.
python3 osint/product_watch.py \
  --db "$LEDGER_DIR/product_watch.db" \
  --out "$PUBLISH_DIR" \
  --full

# Run Phase 1 (latest final CPU, CSPU and Security Alert in the 30-day window)
# with cohort reports.  Each run creates a new <timestamp>_<run-id> folder under
# the published tree.  It runs last so a Phase 1 failure cannot block the KEV
# and product-watch reports above.
PHASE1_DIR="$PUBLISH_DIR/phase1-reports"
mkdir -p "$PHASE1_DIR"

python3 csaf_phase1.py \
  --output-dir "$PHASE1_DIR" \
  --cohorts \
  --quiet
