# Threat Actor Intel Pipeline

State-sponsored threat actors, major incidents, their IOCs, and new exploits for the CVEs they use, rebuilt daily from
public sources.

## What to open (`out/`, the only published files)
| File | What it is |
|---|---|
| `WHATS_NEW.md` | **Start here.** Everything new or updated in the last 7 days, newest first: highlighted vulnerabilities, recent actor activity, new and updated incidents, new IOCs, CISA KEV additions, queued leads |
| `iocs.csv` | **Every IOC, once.** One row per indicator value from all sources (vendor actor reports, named-malware hashes, incidents), with Current, Published, Expires, Actors, Incidents, Malware, Confidence and Sources |
| `iocs.stix.json` | The current IOCs (Current = Yes) as STIX 2.1. **Upload to Splunk ES daily** |
| `iocs.ndjson` | The same current IOCs, one JSON object per line (for Splunk HEC, a monitored file, or any SIEM/script) |
| `threat_actors.xlsx` | State-sponsored actors: descriptions, recent activity, linked incidents, attribution review, aliases, malware, ATT&CK TTPs, host artifacts, IOC and hash counts per actor |
| `incidents.xlsx` | Major breaches, compromises and campaigns (any attribution), with IOC counts per incident |
| `vulnerabilities.xlsx` | New public PoCs/exploits for critical CVEs and for CVEs tied to tracked actors or incidents |

The data appears once. The IOCs live only in `iocs.csv`, with the current slice in two formats (`iocs.stix.json`, `iocs.ndjson`); the workbooks only count them.

## Repository layout
| Path | Purpose |
|---|---|
| `out/` | The seven deliverables above |
| `data/incidents/*.yaml`, `queue.txt` | One file per incident. Key new leads into `queue.txt` (`name \| report URL \| note`) |
| `data/work/web.jsonl` | Research log of recent actor activity (appended by the daily refresh) |
| `data/curation/` | Manual decisions: actor attribution reviews, vendor-report attributions, commercial-tool exclusions |
| `data/iocs/`, `data/hashes/`, `data/incidents/incident_iocs.csv`, `data/vulns/` | Build history (First Added dates). Inputs to `iocs.csv`; not for reading |
| `data/state/` | Reference files the incident watch needs between full builds, plus `LAST_BUILD` |
| `data/dl/`, `data/etda/`, `data/mitre/` | Last good copy of downloaded sources (used if a download fails) |
| `scripts/` | The pipeline. `run_all.sh` is the entry point |
| `build/` | Working files of the last build (not tracked; recreated by `./run_all.sh`) |

## Run
    ./run_all.sh          # full rebuild, a few minutes; needs Python 3, git, curl, openpyxl, pyyaml
    scripts/radar.sh      # quick incident/vulnerability radar (incident watch); refreshes WHATS_NEW.md and vulnerabilities.xlsx
    scripts/publish.sh    # regenerate WHATS_NEW.md and copy the deliverables to out/ (e.g. after a git pull)

`WHATS_NEW.md`: "New" means first added to this dataset, dated by the build that added it. Edits to an existing activity entry or
incident are listed under "Updated" (`data/work/first_seen.json`). Set `WHATS_NEW_DAYS=14 ./run_all.sh` for a longer window.
Working outputs of the last build (per-sheet CSVs, `build/incidents/RADAR.md`, `build/vulns/VULN_RADAR.md`,
`build/state_sponsored/state_actors_ioc_reports_to_review.csv`) stay in `build/`.

## Sources (re-downloaded every run)
| Source | What it adds | Update rhythm |
|---|---|---|
| MISP galaxy `threat-actor.json` | actors, aliases, CFR sponsor, malware links | several times a week |
| ETDA Threat Group Cards (`apt.etda.or.th`) | aliases, sponsor/unit, motivation, tools | irregular (last export Aug 2025) |
| MITRE ATT&CK (enterprise/mobile/ics STIX) | groups, aliases, techniques, procedures, software | 2 major releases a year + fixes |
| MISP galaxy malware clusters | actor↔malware links | several times a week |
| SigmaHQ rules | registry/file/pipe/task/service artifacts | daily |
| signature-base `filename-iocs.txt` | file-name IOC patterns | weekly |
| ESET `malware-ioc`, Cisco Talos `IOCs`, Volexity `threat-intel`, Unit 42 `timely-threat-intel` | IOCs and hashes from vendor reports on state-sponsored actors and incidents | with each vendor report |
| nomi-sec `PoC-in-GitHub`, Exploit-DB, Metasploit `modules_metadata_base.json`, Nuclei `cves.json` | public PoCs/exploits (metadata only) | daily |
| CVE Program `cvelistV5` (with CISA Vulnrichment), FIRST EPSS, CISA KEV | CVSS, CISA exploitation status, exploit probability | daily |

Every run safety-checks the downloaded JSON (no scripts, encoded blobs, hidden
characters or spreadsheet formulas) and prints the result.

## Recent-activity research (not automatic)
`data/work/web.jsonl` is the log of 2025–2026 activity gathered from vendor reports.
New findings are appended with `scripts/rec2.py` (one line per finding:
`Name|Date|Summary|URL`); names are resolved to actors through the alias index.
Re-run `./run_all.sh` afterwards to fold them into the Descriptions and Recent Activity sheets.

## Malware hashes
`scripts/hashes.py` reads the vendor IOC repos and keeps only hashes of **named, custom malware** tied to an actor in the
state-sponsored set. Commercial, open-source, commodity and legitimate tools are excluded (`data/curation/cots_exclusions.txt`),
as are hashes the source doesn't name (listed in `build/state_sponsored/state_actors_malware_hash_exclusions.csv`). The master list
`data/hashes/state_malware_hashes.csv` is cumulative: new hashes get today's date in **First Added**, existing rows are kept,
and the file is only rewritten when something changed. Rows are removed only if their actor leaves the state set or the
name becomes excluded. The hashes go into `out/iocs.csv`; `threat_actors.xlsx` has a **Malware Hash Summary** sheet.

## State-sponsored actor IOCs (all IOC types)
`scripts/state_iocs.py` reads every report in the Cisco Talos, Unit 42, Volexity and ESET IOC repos and keeps **all**
hashes, IPs, domains, URLs and emails from reports that are about **one** state-sponsored actor. The actor comes from
`data/curation/vendor_report_actors.csv` (reviewed reports; can add vendor-named clusters such as Talos UAT-xxxx with their
stated nexus, or exclude a report) or else from the actor named in the report title / file name via the alias index;
reports naming several actors are skipped. Reports whose title has state or espionage wording but no resolvable actor are
listed in `build/state_sponsored/state_actors_ioc_reports_to_review.csv` for review. Network indicators are defanged; private IPs, well-known
legitimate domains and files the source calls legitimate are excluded (`build/state_sponsored/state_actors_ioc_exclusions.csv`). The master
`data/iocs/state_actor_iocs.csv` is cumulative with **First Added**. The IOCs go into `out/iocs.csv`; `threat_actors.xlsx` has an
**Actor IOC Summary** sheet.

## Major incidents (breaches, compromises, campaigns)
Current-event incidents that need not be state-sponsored (e.g. ARTEX, a big exchange theft). One YAML file per incident in
`data/incidents/<id>.yaml` (copy `_template.yaml`): what happened, attribution (STATE, STATE_ALIGNED, CRIMINAL, HACKTIVIST,
INSIDER, UNATTRIBUTED or MIXED), actors as reported, CVEs, ATT&CK IDs, sources, and IOCs.
- **Incident watch:** every ~6 hours a scheduled run checks `build/incidents/RADAR.md` (new vendor IOC reports and CISA KEV
  entries, from `scripts/radar.sh`), breaking news from agencies and vendors, and every incident with `watch: true`, and adds
  new incidents and IOCs as they are published (RESEARCH.md section 5). You get a notification only when something new is found.
- **Key one in:** add a line `name | report URL | note` to `data/incidents/queue.txt` (the GitHub web editor works). The daily
  refresh researches it, writes the YAML and removes the line. The daily refresh also adds major new incidents on its own.
- **IOCs:** `ioc_feeds:` points at a report file in the vendor IOC repos (`talos:2026/11/x.json`, `unit42:…txt`, `eset:…`,
  `volexity:…`) and the build copies the values exactly; `iocs:` holds values keyed in from a report page, marked
  *transcribed – verify before blocking*. Types: hashes, IPv4/IPv6, domains, URLs, emails, file names, user agents, HTTP headers.
- Network indicators are stored **defanged** (`1.2.3[.]4`, `evil[.]com`, `hxxps://`); private IPs, placeholder and well-known
  legitimate domains, and files the source calls legitimate are excluded (`build/incidents/incident_ioc_exclusions.csv`). The IOC master
  `data/incidents/incident_iocs.csv` is cumulative with a **First Added** date; the IOCs go into `out/iocs.csv`. Any formula-like cell stops the build.
- Actor names resolve through the alias index; incidents tied to a state-sponsored actor also appear on the **Incidents** sheet
  of the state-sponsored workbook.

## Vulnerability radar (zero-days, n-days, PoCs)
`scripts/vuln_radar.py` runs in every `./run_all.sh` and every `scripts/radar.sh` (incident watch). It reads **metadata only** from
public PoC and exploit indexes and never downloads or runs exploit code:
- **PoCs / exploits:** GitHub PoC repositories (nomi-sec `PoC-in-GitHub`), Exploit-DB, Metasploit modules, Nuclei templates.
- **Severity and exploitation:** CVE records (CVE Program `cvelistV5`, including CISA ADP Vulnrichment SSVC "Exploitation"),
  FIRST EPSS daily scores, CISA KEV.

Scope: only CVEs **tied to a tracked state-sponsored actor or incident** (any age or severity) and **critical CVEs** (CVSS 9.0+)
published in the last year. PoCs for everything else are not recorded. CVE IDs without a published record (placeholders, fakes)
and rejected CVEs are dropped.
- **Highlighted:** tied to a tracked actor or incident, or critical and actively exploited (CISA KEV, or CISA-reported exploitation).
  These open `WHATS_NEW.md` and the daily report.
- **Other critical:** listed in WHATS_NEW and the daily report (no notifications).
- **Likely exploited, not on KEV:** critical or tracked CVEs whose EPSS newly reaches 0.5.
- GitHub accounts that publish many PoC repos at once are tagged *bulk publisher (likely auto-generated)*.

Outputs: `build/vulns/VULN_RADAR.md` (this run), `out/vulnerabilities.xlsx` (Highlighted, All New PoCs, Likely Exploited
(not KEV), Tracked CVEs: every actor/incident CVE with KEV status, EPSS and PoC counts). Cumulative master
`data/vulns/poc_events.csv` (First Added); state `data/vulns/vuln_state.json`; CVE fact cache `data/vulns/cve_cache.json`.
**PoC repositories are unvetted and often fake or malicious — treat them as a signal, never run them.**

## IOC list (one list, all sources, deduplicated)
`scripts/ioc_export.py` runs in every `./run_all.sh`. It merges the IOCs from vendor actor reports, named-malware hashes and
major incidents into **one row per indicator value**. A value reported by several sources is listed once, with every actor,
incident, malware family and report that reported it.
- `out/iocs.csv`: every indicator ever collected, refanged so it can be searched. Columns: Type, Indicator, Current, Published
  (newest source date), Expires, First Added, Actors, Sponsor, Incidents, Malware, Confidence, Sources, Links, Context.
- `out/iocs.stix.json`: only the rows with Current = Yes, as STIX 2.1 indicators. **Upload this to Splunk ES daily.**
- `out/iocs.ndjson`: the same current IOCs, one JSON object per line: `type`, `indicator`, `published`, `expires`,
  `first_added`, `actors`, `sponsors`, `incidents`, `malware` (lists), `confidence` (verified/transcribed), `sources`, `links`, `context`.

**Retention**, counted from the newest source publication date: network indicators (IPs, domains, URLs, emails, user agents)
30 days, file hashes and names 90 days (`STIX_DAYS_NETWORK`, `STIX_DAYS_FILE`). The source date is the vendor report date. ESET
files carry no dates, so for ESET it is the date the value first appeared in ESET's malware-ioc git history
(`data/ext/eset_hist.git`, cached in `data/work/eset_ioc_dates.json`). Incident IOCs use First Added. STIX indicators carry
`valid_from`/`valid_until`. Confidence is 80 (verified: copied exactly from a vendor file) or 30 (hand-transcribed, labelled
`transcribed-verify-before-blocking`). IDs are deterministic, so re-uploading updates indicators instead of duplicating them.

**Splunk ES:** go to Configure > Threat Intelligence and upload `iocs.stix.json` daily, or point a threat-intelligence source at it.
An upload adds and updates indicators but does not delete old ones. To make expired IOCs drop out, set the source's retention
(maximum age) to a few days.

## Licences
Sigma rules and signature-base are under the Detection Rule License 1.1 — keep author
attribution when sharing. MITRE ATT&CK © The MITRE Corporation (royalty-free licence).
