#!/usr/bin/env bash
# Quick incident watch (no full rebuild): refresh vendor IOC repos, CISA KEV and the PoC feeds, then list what is new in
# build/incidents/RADAR.md and build/vulns/VULN_RADAR.md, and refresh out/WHATS_NEW.md and out/vulnerabilities.xlsx.
# Usage: scripts/radar.sh      (run ./run_all.sh afterwards only if incidents were added or changed)
set -euo pipefail
P="$(cd "$(dirname "$0")/.." && pwd)"; D="$P/data"; B="$P/build"
"$P/scripts/restore_state.sh"
echo "[$(date -u +%H:%M:%S)] Refreshing vendor IOC repos and CISA KEV"
"$P/scripts/sync_feeds.sh" "$D"
echo "[$(date -u +%H:%M:%S)] Radar"
python3 -I "$P/scripts/incident_radar.py" "$D" "$B/state_sponsored" "$B/incidents"
echo "[$(date -u +%H:%M:%S)] Vulnerability radar (new PoCs/exploits for critical or tracked CVEs)"
python3 -I "$P/scripts/vuln_radar.py" "$D" "$B/state_sponsored" "$B"
python3 -I "$P/scripts/build_vulns_xlsx.py" "$B/vulns" | sed 's/^/   /'
echo "[$(date -u +%H:%M:%S)] What's new + publish"
"$P/scripts/publish.sh"
