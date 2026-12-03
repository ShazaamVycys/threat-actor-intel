#!/usr/bin/env bash
# Regenerates the 7-day summary and copies the deliverables from build/ to out/.
# Called by ./run_all.sh and scripts/radar.sh; run it on its own after a git pull to refresh out/WHATS_NEW.md.
# out/ holds only: WHATS_NEW.md, iocs.csv, iocs.stix.json, iocs.ndjson, threat_actors.xlsx, incidents.xlsx, vulnerabilities.xlsx.
set -euo pipefail
P="$(cd "$(dirname "$0")/.." && pwd)"; D="$P/data"; OUT="$P/out"; B="$P/build"
"$P/scripts/restore_state.sh"
mkdir -p "$OUT"
python3 -I "$P/scripts/whats_new.py" "$D" "$B/state_sponsored" "$B" | sed 's/^/   /'
cp "$B/WHATS_NEW.md" "$OUT/WHATS_NEW.md"
pub(){ [ -f "$1" ] && cp "$1" "$OUT/$2" || true; }   # workbooks not rebuilt in this run keep their last published copy
pub "$B/state_sponsored/state_sponsored_threat_actor_intel.xlsx" threat_actors.xlsx
pub "$B/incidents/major_incidents.xlsx" incidents.xlsx
pub "$B/vulns/vulnerabilities.xlsx" vulnerabilities.xlsx
echo "   published: $(cd "$OUT" && ls | tr '\n' ' ')"
