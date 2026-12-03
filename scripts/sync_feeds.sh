#!/usr/bin/env bash
# Downloads/updates the vendor IOC repos and the CISA KEV catalog (read as text/JSON only, never executed).
# Usage: scripts/sync_feeds.sh <data dir>
set -uo pipefail
D=$1; mkdir -p "$D/ext/kev"
sync_full(){ # full shallow clone or update
  local url=$1 dir=$2
  if [ -d "$dir/.git" ]; then git -C "$dir" fetch -q --depth 1 origin && git -C "$dir" reset -q --hard FETCH_HEAD
  else git clone -q --depth 1 "$url" "$dir"; fi || { echo "   WARNING: could not refresh $(basename "$dir"); using last good copy"; return 0; }
  echo "   $(basename "$dir") @ $(git -C "$dir" rev-parse --short HEAD) ($(git -C "$dir" log -1 --format=%cs))"
}
sync_full https://github.com/eset/malware-ioc.git "$D/ext/eset"
# full ESET history (text only, a few MB): dates each IOC by the commit that first published it (STIX retention window)
H="$D/ext/eset_hist.git"
if [ -d "$H" ]; then git -C "$H" fetch -q origin '+refs/heads/*:refs/heads/*'
else git clone -q --bare https://github.com/eset/malware-ioc.git "$H"; fi || echo "   WARNING: could not refresh eset history; using last good copy"
sync_full https://github.com/Cisco-Talos/IOCs.git "$D/ext/talos"
sync_full https://github.com/volexity/threat-intel.git "$D/ext/volexity"
sync_full https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel.git "$D/ext/unit42"
K="$D/ext/kev/known_exploited_vulnerabilities.json"
if curl -sSfL -m 120 -o "$K.new" https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json \
   && python3 -I "$(dirname "$0")/check_json.py" "$K.new"; then mv "$K.new" "$K"; echo "   kev @ $(python3 -I -c 'import json,sys;d=json.load(open(sys.argv[1]));print(d["catalogVersion"],d["count"])' "$K")"
else rm -f "$K.new"; echo "   WARNING: could not refresh CISA KEV; using last good copy"; fi

# Vulnerability radar feeds (metadata only; PoC code is never downloaded or run): GitHub PoC index, Exploit-DB, Metasploit, Nuclei, EPSS
sync_full https://github.com/nomi-sec/PoC-in-GitHub.git "$D/ext/poc"
mkdir -p "$D/ext/vuln"
getv(){ # url file check(json|jsonl|csv|gz)
  local url=$1 out="$D/ext/vuln/$2" kind=$3 ok=1
  if curl -sSfL -m 300 -o "$out.new" "$url"; then
    case $kind in
      json) python3 -I -c "import json,sys;json.load(open(sys.argv[1]))" "$out.new" 2>/dev/null || ok=0;;
      jsonl) python3 -I -c "import json,sys;[json.loads(l) for l in open(sys.argv[1]) if l.strip()]" "$out.new" 2>/dev/null || ok=0;;
      csv) head -1 "$out.new" | grep -q '^id,file,description' || ok=0;;
      gz) gzip -t "$out.new" 2>/dev/null || ok=0;;
    esac
  else ok=0; fi
  if [ $ok = 1 ]; then mv "$out.new" "$out"; echo "   $2 ok ($(du -h "$out" | cut -f1))"
  else rm -f "$out.new"; echo "   WARNING: could not refresh $2; using last good copy"; fi
}
getv https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json nuclei_cves.json jsonl
getv https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json msf.json json
getv https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv edb.csv csv
getv https://epss.empiricalsecurity.com/epss_scores-current.csv.gz epss.csv.gz gz
