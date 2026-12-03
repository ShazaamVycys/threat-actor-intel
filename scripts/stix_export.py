#!/usr/bin/env python3
"""Export the IOC masters as STIX 2.1 bundles for Splunk Enterprise Security (Threat Intelligence Management upload).

Usage: python3 -I scripts/stix_export.py <data dir> <out dir>
Writes two sets, each with state_actor_iocs, state_malware_hashes and incident_iocs bundles:
  <out>/stix/current/  only IOCs whose source was published within the retention window (default: network indicators
                       30 days, file hashes/names 90 days; env STIX_DAYS_NETWORK, STIX_DAYS_FILE). Upload these daily.
  <out>/stix/all/      every IOC ever collected (archive; large bundles are split into parts of STIX_PART_MB, default 5).
Source date of an IOC = the vendor report date; for ESET (no dates in the repo files) the date the value first appeared in
the ESET malware-ioc git history (data/ext/eset_hist.git, cached in data/work/eset_ioc_dates.json); for incident IOCs and
anything undated, First Added. Each indicator gets valid_from = source date and valid_until = source date + window.
Network indicators are refanged inside STIX patterns. IDs are deterministic (UUIDv5), so re-uploading updates, not duplicates.
Hand-transcribed incident IOCs are kept, labelled "transcribed-verify-before-blocking", with confidence 30.
Standard library only.
"""
import csv, datetime, json, os, re, subprocess, sys, uuid

NS = uuid.UUID("6f1f6c2e-4d1a-5b8e-9c51-3a6d0b8e2f10")
IDENTITY = "identity--" + str(uuid.uuid5(NS, "threat-actor-intel pipeline"))
CONF_EXACT, CONF_TRANSCRIBED = 80, 30
STABLE = "2026-01-01T00:00:00.000Z"  # fixed timestamps for shared actor/malware objects
DAYS_NET = int(os.environ.get("STIX_DAYS_NETWORK", "30"))
DAYS_FILE = int(os.environ.get("STIX_DAYS_FILE", "90"))
NET = {"ipv4", "ipv6", "domain", "url", "email", "user-agent"}
TODAY = datetime.datetime.now(datetime.timezone.utc).date()
PART_BYTES = int(os.environ.get("STIX_PART_MB", "5")) * 1024 * 1024  # max size of one upload file


def sid(kind, *parts):
    return f"{kind}--{uuid.uuid5(NS, kind + '|' + '|'.join(parts))}"


def ts(day):
    day = (day or "").strip()[:10]
    return (day if re.fullmatch(r"\d{4}-\d{2}-\d{2}", day) else "2026-01-01") + "T00:00:00.000Z"


def refang(v):
    v = v.strip()
    v = v.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[@]", "@").replace("[at]", "@")
    v = re.sub(r"hxxp", "http", v, flags=re.I)
    v = re.sub(r"^fxp", "ftp", v, flags=re.I)
    return v


def q(v):  # STIX pattern string literal
    return "'" + v.replace("\\", "\\\\").replace("'", "\\'") + "'"


HASH = {"sha256": "SHA-256", "sha1": "SHA-1", "md5": "MD5"}


def pattern(typ, value):
    t, v = typ.strip().lower(), refang(value)
    if not v:
        return None
    if t in HASH:
        return f"[file:hashes.'{HASH[t]}' = {q(v.lower())}]"
    if t == "ipv4":
        return f"[ipv4-addr:value = {q(v)}]"
    if t == "ipv6":
        return f"[ipv6-addr:value = {q(v)}]"
    if t == "domain":
        return f"[domain-name:value = {q(v.lower())}]"
    if t == "url":
        return f"[url:value = {q(v)}]"
    if t == "email":
        return f"[email-addr:value = {q(v.lower())}]"
    if t == "file-name":
        return f"[file:name = {q(v)}]"
    if t == "user-agent":
        return f"[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = {q(v)}]"
    return None  # http-header, docker-image, app-id, other: no clean STIX observable; left out


def ext_ref(name, url, ext_id=None):
    r = {"source_name": (name or "source")[:200]}
    if url:
        r["url"] = url
    if ext_id:
        r["external_id"] = ext_id
    return r


def base(kind, oid, created, **kw):
    o = {"type": kind, "spec_version": "2.1", "id": oid, "created": created, "modified": created,
         "created_by_ref": IDENTITY}
    o.update({k: v for k, v in kw.items() if v not in (None, "", [], {})})
    return o


def identity():
    return {"type": "identity", "spec_version": "2.1", "id": IDENTITY, "created": "2026-01-01T00:00:00.000Z",
            "modified": "2026-01-01T00:00:00.000Z", "name": "threat-actor-intel pipeline", "identity_class": "system",
            "description": "Aggregated from public vendor IOC repositories and reports; see each object's external references."}


class Bundle:
    def __init__(self, name):
        self.name, self.objs, self.skipped, self.n_ind = name, {}, {}, 0
        self.add(identity())

    def add(self, o):
        prev = self.objs.get(o["id"])
        if prev is None or o.get("modified", "") < prev.get("modified", "~"):
            self.objs[o["id"]] = o  # keep the earliest First Added
        return o["id"]

    def rel(self, src, rtype, dst, created):
        self.add(base("relationship", sid("relationship", src, rtype, dst), created,
                      relationship_type=rtype, source_ref=src, target_ref=dst))

    def skip(self, why):
        self.skipped[why] = self.skipped.get(why, 0) + 1

    def write(self, out_dir, limit=PART_BYTES):
        """Write <name>.stix.json, or <name>.partNN.stix.json when the bundle is over `limit` bytes.
        Each part is self-contained: its indicators plus every relationship and object they reference."""
        objs = sorted(self.objs.values(), key=lambda o: (o["type"] != "identity", o["type"], o.get("name", ""), o["id"]))
        for old in os.listdir(out_dir):
            if old.startswith(self.name + ".") and old.endswith(".stix.json"):
                os.remove(os.path.join(out_dir, old))
        whole = self._dump(objs, self.name)
        self.n_ind = sum(1 for o in objs if o["type"] == "indicator")
        if len(whole.encode()) <= limit or not any(o["type"] == "indicator" for o in objs):
            return [self._save(out_dir, self.name, whole)]
        by_id = {o["id"]: o for o in objs}
        order = {o["id"]: i for i, o in enumerate(objs)}
        rels_from = {}
        for o in objs:
            if o["type"] == "relationship":
                rels_from.setdefault(o["source_ref"], []).append(o)
        inds = [o for o in objs if o["type"] == "indicator"]
        n_parts = len(whole.encode()) // limit + 1
        size = -(-len(inds) // n_parts)
        paths = []
        for i in range(n_parts):
            chunk = inds[i * size:(i + 1) * size]
            if not chunk:
                break
            keep = {IDENTITY: by_id[IDENTITY]}
            todo = [o["id"] for o in chunk]
            while todo:
                oid = todo.pop()
                if oid in keep or oid not in by_id:
                    continue
                keep[oid] = by_id[oid]
                for r in rels_from.get(oid, []):
                    keep[r["id"]] = r
                    todo.append(r["target_ref"])
                    for r2 in rels_from.get(r["target_ref"], []):  # actor uses malware
                        keep[r2["id"]] = r2
                        todo.append(r2["target_ref"])
                for ref in by_id[oid].get("object_refs", []):
                    todo.append(ref)
            part = f"{self.name}.part{i + 1:02d}"
            paths.append(self._save(out_dir, part, self._dump(sorted(keep.values(), key=lambda o: order[o["id"]]), part)))
        return paths

    @staticmethod
    def _dump(objs, name):
        text = json.dumps({"type": "bundle", "id": sid("bundle", name), "objects": objs},
                          ensure_ascii=False, separators=(",", ":"))
        if re.search("[\u200b-\u200f\u202a-\u202e\u2066-\u2069]", text):
            raise SystemExit("ERROR: hidden or bidi characters in STIX output")
        return text

    @staticmethod
    def _save(out_dir, name, text):
        path = os.path.join(out_dir, f"{name}.stix.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text + "\n")
        return path


def window(typ):
    return DAYS_NET if typ in NET else DAYS_FILE


def day(v):
    v = (v or "").strip()[:10].replace("/", "-")
    if re.fullmatch(r"\d{4}-\d{2}", v[:7]) and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
        v = v[:7] + "-01"  # month-only report dates (e.g. Talos 2022/05)
    return v if re.fullmatch(r"\d{4}-\d{2}-\d{2}", v) else ""


def until(src_day, typ):
    d = datetime.date.fromisoformat(src_day) + datetime.timedelta(days=window(typ))
    return d.isoformat() + "T00:00:00.000Z", d


def current(src_day, typ):
    return until(src_day, typ)[1] > TODAY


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


def actor_obj(b, name, sponsor):
    aid = sid("threat-actor", name)
    b.add(base("threat-actor", aid, STABLE, name=name, threat_actor_types=["nation-state"] if sponsor else None,
               description=f"Suspected state sponsor: {sponsor}" if sponsor else None,
               labels=[f"sponsor:{sponsor}"] if sponsor else None))
    return aid


def malware_obj(b, name):
    mid = sid("malware", name.lower())
    b.add(base("malware", mid, STABLE, name=name, is_family=True))
    return mid


def rows(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def indicator(b, iid, typ, src_day, first_added, **kw):
    c = ts(first_added)
    vu, _ = until(src_day, typ)
    b.add(base("indicator", iid, c, indicator_types=["malicious-activity"], pattern_type="stix",
               valid_from=ts(src_day), valid_until=vu, **kw))
    return c


def actor_iocs(R, keep):
    b = Bundle("state_actor_iocs")
    for r in R:
        p = pattern(r["Type"], r["Indicator"])
        if not p:
            b.skip(f"type {r['Type']}")
            continue
        if not keep(r["_src"], r["Type"]):
            continue
        actor = r["Actor"].strip() or r["Reported As"].strip()
        aid = actor_obj(b, actor, r.get("Sponsor", "").strip())
        desc = f"{r['Type']} from {r['Vendor']} report '{r['Report']}' ({r['_src_how']} {r['_src']}) attributed to {actor}"
        if r.get("Reported As") and r["Reported As"] != actor:
            desc += f" (reported as {r['Reported As']})"
        if r.get("Context"):
            desc += f". Context: {r['Context']}"
        iid = sid("indicator", "actor", p, actor)
        c = indicator(b, iid, r["Type"], r["_src"], r.get("First Added"),
                      name=f"{actor}: {r['Type']} {refang(r['Indicator'])[:120]}", description=desc, pattern=p,
                      confidence=CONF_EXACT,
                      labels=["state-sponsored", f"vendor:{r['Vendor']}", f"state-link:{r.get('State-Link', '')}"],
                      external_references=[ext_ref(f"{r['Vendor']}: {r['Report']}", r["Link"], r.get("Report ID"))])
        b.rel(iid, "indicates", aid, c)
        if r.get("Malware", "").strip():
            mid = malware_obj(b, r["Malware"].strip())
            b.rel(iid, "indicates", mid, c)
            b.rel(aid, "uses", mid, c)
    return b


def malware_hashes(R, keep):
    b = Bundle("state_malware_hashes")
    for r in R:
        parts = [f"file:hashes.'{HASH[k]}' = {q(r[k.upper()].strip().lower())}"
                 for k in ("sha256", "sha1", "md5") if r.get(k.upper(), "").strip()]
        if not parts:
            b.skip("no hash")
            continue
        if not keep(r["_src"], "sha256"):
            continue
        key = (r.get("SHA256") or r.get("SHA1") or r.get("MD5")).strip().lower()
        iid = sid("indicator", "hash", key, r["Actor"].strip())
        aid = actor_obj(b, r["Actor"].strip(), r.get("Sponsor", "").strip())
        mid = malware_obj(b, r["Malware"].strip())
        desc = (f"{r['Malware']} ({r['Actor']}), named custom malware ({r['_src_how']} {r['_src']}). "
                f"{r.get('Source detail', '')}").strip()
        c = indicator(b, iid, "sha256", r["_src"], r.get("First Added"),
                      name=f"{r['Malware']} ({r['Actor']}): {key[:16]}…", description=desc,
                      pattern="[" + " OR ".join(parts) + "]", confidence=CONF_EXACT,
                      labels=["state-sponsored", "named-custom-malware", f"vendor:{r['Vendor']}"],
                      external_references=[ext_ref(f"{r['Vendor']}: {r['Report']}", r["Link"])])
        b.rel(iid, "indicates", mid, c)
        b.rel(iid, "indicates", aid, c)
        b.rel(aid, "uses", mid, c)
    return b


def incident_iocs(R, keep):
    b = Bundle("incident_iocs")
    reports = {}
    for r in R:
        p = pattern(r["Type"], r["Indicator"])
        if not p:
            b.skip(f"type {r['Type']}")
            continue
        if not keep(r["_src"], r["Type"]):
            continue
        transcribed = "transcribed" in r.get("Provenance", "").lower()
        iid = sid("indicator", "incident", p, r["Incident ID"])
        labels = ["incident", f"incident:{r['Incident ID']}"] + (["transcribed-verify-before-blocking"] if transcribed else [])
        desc = f"{r['Type']} for incident '{r['Incident']}' ({r['Provenance']}; added {r['_src']})"
        if r.get("Context"):
            desc += f". Context: {r['Context']}"
        c = indicator(b, iid, r["Type"], r["_src"], r.get("First Added"),
                      name=f"{r['Incident ID']}: {r['Type']} {refang(r['Indicator'])[:120]}", description=desc,
                      pattern=p, confidence=CONF_TRANSCRIBED if transcribed else CONF_EXACT, labels=labels,
                      external_references=[ext_ref(r["Incident ID"], r.get("Source"))])
        rep = reports.setdefault(r["Incident ID"], {"name": r["Incident"], "c": c, "refs": set()})
        rep["c"] = min(rep["c"], c)
        rep["refs"].add(iid)
    for inc, rep in reports.items():
        b.add(base("report", sid("report", inc), rep["c"], name=rep["name"], published=rep["c"],
                   report_types=["threat-report"], labels=[f"incident:{inc}"], object_refs=sorted(rep["refs"]),
                   external_references=[ext_ref("threat-actor-intel incident", None, inc)]))
    return b


def date_sources(d, A, H, I):
    """Set r['_src'] (source publication date) and r['_src_how'] on every row."""
    wanted = {}
    for r in A:
        if r["Vendor"] == "ESET" and not day(r.get("Report Date")):
            wanted.setdefault(r["Report ID"], set()).add(refang(r["Indicator"]).lower())
    for r in H:
        if r["Vendor"] == "ESET":
            for k in ("SHA256", "SHA1", "MD5"):
                if r.get(k, "").strip():
                    wanted.setdefault(r["Report"], set()).add(r[k].strip().lower())
    ed = eset_dates(d, wanted) if wanted else {}
    by_val = {}
    for r in A:
        rd = day(r.get("Report Date"))
        if rd:
            r["_src"], r["_src_how"] = rd, "report published"
        elif r["Vendor"] == "ESET" and ed.get(r["Report ID"], {}).get(refang(r["Indicator"]).lower()):
            r["_src"], r["_src_how"] = ed[r["Report ID"]][refang(r["Indicator"]).lower()], "first published by ESET"
        else:
            r["_src"], r["_src_how"] = day(r.get("First Added")) or TODAY.isoformat(), "first added"
        by_val[refang(r["Indicator"]).lower()] = (r["_src"], r["_src_how"])
    for r in H:
        hs = [r[k].strip().lower() for k in ("SHA256", "SHA1", "MD5") if r.get(k, "").strip()]
        hit = next((by_val[h] for h in hs if h in by_val), None)
        if not hit and r["Vendor"] == "ESET":
            ds = [ed.get(r["Report"], {}).get(h) for h in hs]
            ds = [x for x in ds if x]
            hit = (min(ds), "first published by ESET") if ds else None
        r["_src"], r["_src_how"] = hit or (day(r.get("First Added")) or TODAY.isoformat(), "first added")
    for r in I:
        r["_src"], r["_src_how"] = day(r.get("First Added")) or TODAY.isoformat(), "first added"


def main():
    d, out = sys.argv[1], sys.argv[2]
    A = rows(os.path.join(d, "iocs", "state_actor_iocs.csv"))
    H = rows(os.path.join(d, "hashes", "state_malware_hashes.csv"))
    I = rows(os.path.join(d, "incidents", "incident_iocs.csv"))
    date_sources(d, A, H, I)
    sets = [("all", lambda s, t: True, None), ("current", current, None)]
    for sub, keep, _ in sets:
        sd = os.path.join(out, "stix", sub)
        os.makedirs(sd, exist_ok=True)
        for name, fn, R in (("state_actor_iocs", actor_iocs, A), ("state_malware_hashes", malware_hashes, H),
                            ("incident_iocs", incident_iocs, I)):
            b = fn(R, keep)
            paths = b.write(sd)
            total = sum(os.path.getsize(x) for x in paths)
            by = {}
            for o in b.objs.values():
                if o["type"] == "indicator":
                    t = o["pattern"].split(":")[0].strip("[")
                    by[t] = by.get(t, 0) + 1
            print(f"stix {sub}/{name}: {b.n_ind} indicators {by or ''} in {len(paths)} file(s), {total // 1024} KB"
                  + (f"; left out {b.skipped}" if b.skipped and sub == "all" else ""))
    print(f"stix current window: network {DAYS_NET} days, files {DAYS_FILE} days (by source publication date)")


if __name__ == "__main__":
    main()
