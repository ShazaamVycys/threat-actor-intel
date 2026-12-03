#!/usr/bin/env python3
"""One deduplicated IOC list from every source in the dataset, plus a STIX 2.1 file of the current ones for Splunk ES.

Usage: python3 -I scripts/ioc_export.py <data dir> <out dir>
Reads the three IOC masters (built earlier in run_all.sh; they keep First Added history):
  data/iocs/state_actor_iocs.csv       IOCs from single-actor vendor reports (Talos, ESET, Volexity, Unit 42)
  data/hashes/state_malware_hashes.csv hashes of named custom malware
  data/incidents/incident_iocs.csv     major-incident IOCs
Writes:
  <out>/iocs.csv        ONE row per indicator value, all sources merged (actors, incidents, malware, reports), with
                        Published (newest source date), Expires and Current. Values are refanged so they can be searched.
  <out>/iocs.stix.json  the rows with Current = Yes, as STIX 2.1 indicators (upload to Splunk ES daily).
  <out>/iocs.ndjson     the same current IOCs, one JSON object per line (Splunk HEC or a monitored file).
Retention window, counted from the newest source publication date: network indicators (IP, domain, URL, email, user agent)
STIX_DAYS_NETWORK (30) days, file hashes and names STIX_DAYS_FILE (90) days.
Source date = vendor report date; ESET files carry no dates, so the date the value first appeared in ESET's malware-ioc
git history (data/ext/eset_hist.git, cached in data/work/eset_ioc_dates.json); incident IOCs and anything undated: First Added.
Standard library only.
"""
import csv, datetime, json, os, re, subprocess, sys, uuid

NS = uuid.UUID("6f1f6c2e-4d1a-5b8e-9c51-3a6d0b8e2f10")
IDENTITY = "identity--" + str(uuid.uuid5(NS, "threat-actor-intel pipeline"))
DAYS_NET = int(os.environ.get("STIX_DAYS_NETWORK", "30"))
DAYS_FILE = int(os.environ.get("STIX_DAYS_FILE", "90"))
NET = {"ipv4", "ipv6", "domain", "url", "email", "user-agent"}
TODAY = datetime.datetime.now(datetime.timezone.utc).date()
HASH = {"sha256": "SHA-256", "sha1": "SHA-1", "md5": "MD5"}
ORDER = ["ipv4", "ipv6", "domain", "url", "email", "sha256", "sha1", "md5", "file-name", "user-agent"]
FIELDS = ["Type", "Indicator", "Current", "Published", "Expires", "First Added", "Actors", "Sponsor", "Incidents",
          "Malware", "Confidence", "Sources", "Links", "Context"]


def refang(v):
    v = v.strip()
    for a, b in (("[.]", "."), ("(.)", "."), ("[:]", ":"), ("[@]", "@"), ("[at]", "@")):
        v = v.replace(a, b)
    v = re.sub(r"hxxp", "http", v, flags=re.I)
    return re.sub(r"^fxp", "ftp", v, flags=re.I)


def canon(t, v):
    v = refang(v)
    if t in HASH or t in ("domain", "email"):
        return v.lower()
    if t == "url":
        m = re.match(r"(?i)^([a-z][a-z0-9+.-]*://)([^/]*)(.*)$", v)
        return (m.group(1).lower() + m.group(2).lower() + m.group(3)) if m else v
    return v


def q(v):
    return "'" + v.replace("\\", "\\\\").replace("'", "\\'") + "'"


def pattern(t, v):
    return {"sha256": f"[file:hashes.'SHA-256' = {q(v)}]", "sha1": f"[file:hashes.'SHA-1' = {q(v)}]",
            "md5": f"[file:hashes.'MD5' = {q(v)}]", "ipv4": f"[ipv4-addr:value = {q(v)}]",
            "ipv6": f"[ipv6-addr:value = {q(v)}]", "domain": f"[domain-name:value = {q(v)}]",
            "url": f"[url:value = {q(v)}]", "email": f"[email-addr:value = {q(v)}]",
            "file-name": f"[file:name = {q(v)}]",
            "user-agent": f"[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = {q(v)}]"}.get(t)


def day(v):
    v = (v or "").strip()[:10].replace("/", "-")
    if re.fullmatch(r"\d{4}-\d{2}", v[:7]) and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
        v = v[:7] + "-01"  # month-only report dates (e.g. Talos 2022/05)
    return v if re.fullmatch(r"\d{4}-\d{2}-\d{2}", v) else ""


def norm(text):
    t = text.lower()
    for a, b in (("[.]", "."), ("(.)", "."), ("[:]", ":"), ("[@]", "@"), ("hxxp", "http")):
        t = t.replace(a, b)
    return t


def eset_dates(d, wanted):
    """wanted: {folder: set(normalised values)} -> {folder: {value: first date in ESET git history}} (cached)."""
    cache_p = os.path.join(d, "work", "eset_ioc_dates.json")
    cache = json.load(open(cache_p, encoding="utf-8")) if os.path.exists(cache_p) else {}
    repo = os.path.join(d, "ext", "eset_hist.git")
    git = lambda *a: subprocess.run(["git", "-C", repo, *a], capture_output=True, text=True, errors="replace").stdout
    missing = {f: {v for v in vs if v not in cache.get(f, {})} for f, vs in wanted.items()}
    missing = {f: vs for f, vs in missing.items() if vs}
    if missing and os.path.isdir(repo):
        blob_text = {}
        for folder, vals in sorted(missing.items()):
            commits = [l.split() for l in git("log", "--reverse", "--format=%H %cs", "--", folder + "/").splitlines() if l.strip()]
            got = cache.setdefault(folder, {})
            for sha, cday in commits:
                if not vals:
                    break
                for line in git("ls-tree", "-r", sha, "--", folder + "/").splitlines():
                    meta, _, _path = line.partition("\t")
                    blob = meta.split()[2]
                    if blob not in blob_text:
                        blob_text[blob] = norm(git("cat-file", "blob", blob))
                    text = blob_text[blob]
                    for v in [v for v in vals if v in text]:
                        if re.search(r"(?<![\w.])" + re.escape(v) + r"(?![\w])", text):
                            got[v] = cday
                            vals.discard(v)
        os.makedirs(os.path.dirname(cache_p), exist_ok=True)
        with open(cache_p, "w", encoding="utf-8") as f:
            json.dump({k: dict(sorted(v.items())) for k, v in sorted(cache.items())}, f, indent=0, sort_keys=True)
    return cache


def rows(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


class Merged:
    """One entry per (type, canonical value), accumulating every source that reported it."""

    def __init__(self):
        self.e = {}

    def add(self, t, value, src_day, first_added, actor="", sponsor="", incident="", malware="", source="", link="",
            context="", transcribed=False):
        if t not in ORDER or not value.strip():
            return
        v = canon(t, value)
        e = self.e.setdefault((t, v), {"t": t, "v": v, "pub": "", "first": "", "actors": set(), "sponsors": set(),
                                       "incidents": set(), "malware": set(), "sources": set(), "links": [],
                                       "context": [], "verified": False})
        e["pub"] = max(e["pub"], src_day)
        e["first"] = min(e["first"] or "9999", first_added or src_day)
        for k, x in (("actors", actor), ("sponsors", sponsor), ("incidents", incident), ("malware", malware),
                     ("sources", source)):
            if x:
                e[k].add(x)
        if link and link not in e["links"]:
            e["links"].append(link)
        if context and context not in e["context"]:
            e["context"].append(context)
        e["verified"] |= not transcribed

    def entries(self):
        for e in self.e.values():
            exp = datetime.date.fromisoformat(e["pub"]) + datetime.timedelta(days=DAYS_NET if e["t"] in NET else DAYS_FILE)
            e["exp"], e["current"] = exp.isoformat(), exp > TODAY
        out = sorted(self.e.values(), key=lambda e: e["v"])
        out.sort(key=lambda e: e["pub"], reverse=True)  # newest first within each type
        out.sort(key=lambda e: (not e["current"], ORDER.index(e["t"])))
        return out


def collect(d):
    A = rows(os.path.join(d, "iocs", "state_actor_iocs.csv"))
    H = rows(os.path.join(d, "hashes", "state_malware_hashes.csv"))
    I = rows(os.path.join(d, "incidents", "incident_iocs.csv"))
    wanted = {}
    for r in A:
        if r["Vendor"] == "ESET" and not day(r.get("Report Date")):
            wanted.setdefault(r["Report ID"], set()).add(canon(r["Type"], r["Indicator"]).lower())
    for r in H:
        if r["Vendor"] == "ESET":
            for k in ("SHA256", "SHA1", "MD5"):
                if r.get(k, "").strip():
                    wanted.setdefault(r["Report"], set()).add(r[k].strip().lower())
    ed = eset_dates(d, wanted) if wanted else {}
    m = Merged()
    for r in A:
        v = canon(r["Type"], r["Indicator"])
        src = day(r.get("Report Date")) or (ed.get(r["Report ID"], {}).get(v.lower()) if r["Vendor"] == "ESET" else "") \
            or day(r.get("First Added")) or TODAY.isoformat()
        m.add(r["Type"], r["Indicator"], src, day(r.get("First Added")), actor=r["Actor"], sponsor=r.get("Sponsor", ""),
              malware=r.get("Malware", ""), source=f"{r['Vendor']}: {r['Report']}", link=r["Link"], context=r.get("Context", ""))
    for r in H:
        hs = [(k.lower(), r[k].strip().lower()) for k in ("SHA256", "SHA1", "MD5") if r.get(k, "").strip()]
        for t, h in hs:
            have = m.e.get((t, h))
            src = (have["pub"] if have else "") or (ed.get(r["Report"], {}).get(h) if r["Vendor"] == "ESET" else "") \
                or day(r.get("First Added")) or TODAY.isoformat()
            m.add(t, h, src, day(r.get("First Added")), actor=r["Actor"], sponsor=r.get("Sponsor", ""),
                  malware=r["Malware"], source=f"{r['Vendor']}: {r['Report']}", link=r["Link"],
                  context=r.get("Source detail", ""))
    for r in I:
        fa = day(r.get("First Added")) or TODAY.isoformat()
        m.add(r["Type"], r["Indicator"], fa, fa, incident=r["Incident ID"], source=f"Incident: {r['Incident']}",
              link=r.get("Source", ""), context=r.get("Context", ""),
              transcribed="transcribed" in r.get("Provenance", "").lower())
    return m.entries()


def cell(x):
    x = re.sub(r"\s+", " ", str(x)).strip()
    return ("'" + x) if x[:1] in ("=", "+", "-", "@") else x  # never a spreadsheet formula


def main():
    d, out = sys.argv[1], sys.argv[2]
    E = collect(d)
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "iocs.csv"), "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(FIELDS)
        for e in E:
            w.writerow([cell(x) for x in (
                e["t"], e["v"], "Yes" if e["current"] else "No", e["pub"], e["exp"], e["first"],
                "; ".join(sorted(e["actors"])), "; ".join(sorted(e["sponsors"])), "; ".join(sorted(e["incidents"])),
                "; ".join(sorted(e["malware"])), "verified" if e["verified"] else "transcribed - verify before blocking",
                "; ".join(sorted(e["sources"]))[:400], " ".join(e["links"][:3]), " | ".join(e["context"][:2])[:240])])
    # NDJSON: one JSON object per line, the current IOCs (same set as iocs.stix.json), for Splunk HEC / file monitoring
    with open(os.path.join(out, "iocs.ndjson"), "w", encoding="utf-8") as f:
        for e in E:
            if e["current"]:
                f.write(json.dumps({
                    "type": e["t"], "indicator": e["v"], "published": e["pub"], "expires": e["exp"], "first_added": e["first"],
                    "actors": sorted(e["actors"]), "sponsors": sorted(e["sponsors"]), "incidents": sorted(e["incidents"]),
                    "malware": sorted(e["malware"]), "confidence": "verified" if e["verified"] else "transcribed",
                    "sources": sorted(e["sources"]), "links": e["links"][:5], "context": " | ".join(e["context"][:2])[:240],
                }, ensure_ascii=False, separators=(",", ":")) + "\n")
    objs = [{"type": "identity", "spec_version": "2.1", "id": IDENTITY, "created": "2026-01-01T00:00:00.000Z",
             "modified": "2026-01-01T00:00:00.000Z", "name": "threat-actor-intel pipeline", "identity_class": "system"}]
    for e in E:
        if not e["current"]:
            continue
        labels = ([f"actor:{a}" for a in sorted(e["actors"])] + [f"sponsor:{s}" for s in sorted(e["sponsors"])]
                  + [f"incident:{i}" for i in sorted(e["incidents"])] + [f"malware:{x}" for x in sorted(e["malware"])])
        if not e["verified"]:
            labels.append("transcribed-verify-before-blocking")
        who = ", ".join(sorted(e["actors"]) + sorted(e["incidents"])) or "unattributed"
        created = e["first"] + "T00:00:00.000Z"
        o = {"type": "indicator", "spec_version": "2.1", "id": "indicator--" + str(uuid.uuid5(NS, e["t"] + "|" + e["v"])),
             "created": created, "modified": max(created, e["pub"] + "T00:00:00.000Z"), "created_by_ref": IDENTITY,
             "name": f"{e['t']} {e['v'][:150]}", "description": f"{who}. Sources: " + "; ".join(sorted(e["sources"]))[:600],
             "indicator_types": ["malicious-activity"], "pattern": pattern(e["t"], e["v"]), "pattern_type": "stix",
             "valid_from": e["pub"] + "T00:00:00.000Z", "valid_until": e["exp"] + "T00:00:00.000Z",
             "confidence": 80 if e["verified"] else 30, "labels": labels}
        refs = [{"source_name": "source", "url": u} for u in e["links"][:5] if u.startswith("http")]
        if refs:
            o["external_references"] = refs
        objs.append(o)
    text = json.dumps({"type": "bundle", "id": "bundle--" + str(uuid.uuid5(NS, "iocs-current")), "objects": objs},
                      ensure_ascii=False, separators=(",", ":"))
    if re.search("[\\u200b-\\u200f\\u202a-\\u202e\\u2066-\\u2069]", text):
        raise SystemExit("ERROR: hidden or bidi characters in IOC output")
    with open(os.path.join(out, "iocs.stix.json"), "w", encoding="utf-8") as f:
        f.write(text + "\n")
    cur = [e for e in E if e["current"]]
    by = {}
    for e in cur:
        by[e["t"]] = by.get(e["t"], 0) + 1
    print(f"iocs: {len(E)} unique indicators ({len(cur)} current: {by}); window network {DAYS_NET}d, files {DAYS_FILE}d; "
          f"iocs.csv + iocs.stix.json + iocs.ndjson ({os.path.getsize(os.path.join(out, 'iocs.stix.json')) // 1024} KB)")


if __name__ == "__main__":
    main()
