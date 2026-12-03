#!/usr/bin/env bash
# In a fresh clone build/ does not exist. Recreate the few reference files the radars, rec2.py and whats_new.py read
# from the copies saved by the last full build in data/state/ (never overwrites files a build just produced).
set -euo pipefail
P="$(cd "$(dirname "$0")/.." && pwd)"; S="$P/data/state"; B="$P/build"
mkdir -p "$B/state_sponsored" "$B/all_actors" "$B/incidents" "$B/vulns"
r(){ [ -f "$2" ] || { [ -f "$1" ] && cp "$1" "$2"; } || true; }
r "$S/state_actors_summary.csv"     "$B/state_sponsored/state_actors_summary.csv"
r "$S/state_actors_alias_index.csv" "$B/state_sponsored/state_actors_alias_index.csv"
r "$S/all_actors_alias_index.csv"   "$B/all_actors/alias_index.csv"
r "$S/incidents.csv"                "$B/incidents/incidents.csv"
