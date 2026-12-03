#!/usr/bin/env python3
"""Export the IOC masters as STIX 2.1 bundles for Splunk Enterprise Security (Threat Intelligence Management upload).

Usage: python3 -I scripts/stix_export.py <data dir> <out dir>
Writes <out>/stix/:
  state_actor_iocs.stix.json      every IOC from single-actor vendor reports (data/iocs/state_actor_iocs.csv)
  state_malware_hashes.stix.json  hashes of named custom malware (data/hashes/state_malware_hashes.csv)
  incident_iocs.stix.json         major-incident IOCs (data/incidents/incident_iocs.csv)
Network indicators are refanged inside STIX patterns (Splunk must match real values). Object IDs are UUIDv5 of the
indicator and its context, and timestamps come from First Added, so re-ingesting the same IOC updates, not duplicates.
Hand-transcribed incident IOCs are kept, labelled "transcribed-verify-before-blocking", with confidence 30.
No libraries beyond the standard library; output is plain JSON.
"""
import csv, json, os, re, sys, uuid

NS = uuid.UUID("6f1f6c2e-4d1a-5b8e-9c51-3a6d0b8e2f10")
IDENTITY = "identity--" + str(uuid.uuid5(NS, "threat-actor-intel pipeline"))
CONF_EXACT, CONF_TRANSCRIBED = 80, 30
STABLE = "2026-01-01T00:00:00.000Z"  # fixed timestamps for shared actor/malware objects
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


def actor_obj(b, name, sponsor, created):
    aid = sid("threat-actor", name)
    b.add(base("threat-actor", aid, STABLE, name=name, threat_actor_types=["nation-state"] if sponsor else None,
               sophistication=None, primary_motivation=None,
               description=f"Suspected state sponsor: {sponsor}" if sponsor else None,
               labels=[f"sponsor:{sponsor}"] if sponsor else None))
    return aid


def malware_obj(b, name, created):
    mid = sid("malware", name.lower())
    b.add(base("malware", mid, STABLE, name=name, is_family=True))
    return mid


def rows(path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def actor_iocs(path):
    b = Bundle("state_actor_iocs")
    for r in rows(path):
        p = pattern(r["Type"], r["Indicator"])
        if not p:
            b.skip(f"type {r['Type']}")
            continue
        c = ts(r.get("First Added"))
        actor = r["Actor"].strip() or r["Reported As"].strip()
        aid = actor_obj(b, actor, r.get("Sponsor", "").strip(), c)
        refs = [ext_ref(f"{r['Vendor']}: {r['Report']}", r["Link"], r.get("Report ID"))]
        labels = ["state-sponsored", f"vendor:{r['Vendor']}", f"state-link:{r.get('State-Link', '')}"]
        desc = f"{r['Type']} from {r['Vendor']} report '{r['Report']}' attributed to {actor}"
        if r.get("Reported As") and r["Reported As"] != actor:
            desc += f" (reported as {r['Reported As']})"
        if r.get("Context"):
            desc += f". Context: {r['Context']}"
        iid = sid("indicator", "actor", p, actor)
        b.add(base("indicator", iid, c, name=f"{actor}: {r['Type']} {refang(r['Indicator'])[:120]}", description=desc,
                   indicator_types=["malicious-activity"], pattern=p, pattern_type="stix", valid_from=c,
                   confidence=CONF_EXACT, labels=labels, external_references=refs))
        b.rel(iid, "indicates", aid, c)
        if r.get("Malware", "").strip():
            mid = malware_obj(b, r["Malware"].strip(), c)
            b.rel(iid, "indicates", mid, c)
            b.rel(aid, "uses", mid, c)
    return b


def malware_hashes(path):
    b = Bundle("state_malware_hashes")
    for r in rows(path):
        parts = [f"file:hashes.'{HASH[k]}' = {q(r[k.upper()].strip().lower())}"
                 for k in ("sha256", "sha1", "md5") if r.get(k.upper(), "").strip()]
        if not parts:
            b.skip("no hash")
            continue
        p = "[" + " OR ".join(parts) + "]"
        c = ts(r.get("First Added"))
        aid = actor_obj(b, r["Actor"].strip(), r.get("Sponsor", "").strip(), c)
        mid = malware_obj(b, r["Malware"].strip(), c)
        key = (r.get("SHA256") or r.get("SHA1") or r.get("MD5")).strip().lower()
        iid = sid("indicator", "hash", key, r["Actor"].strip())
        desc = f"{r['Malware']} ({r['Actor']}), named custom malware. {r.get('Source detail', '')}".strip()
        b.add(base("indicator", iid, c, name=f"{r['Malware']} ({r['Actor']}): {key[:16]}…", description=desc,
                   indicator_types=["malicious-activity"], pattern=p, pattern_type="stix", valid_from=c,
                   confidence=CONF_EXACT, labels=["state-sponsored", "named-custom-malware", f"vendor:{r['Vendor']}"],
                   external_references=[ext_ref(f"{r['Vendor']}: {r['Report']}", r["Link"])]))
        b.rel(iid, "indicates", mid, c)
        b.rel(iid, "indicates", aid, c)
        b.rel(aid, "uses", mid, c)
    return b


def incident_iocs(path):
    b = Bundle("incident_iocs")
    reports = {}
    for r in rows(path):
        p = pattern(r["Type"], r["Indicator"])
        if not p:
            b.skip(f"type {r['Type']}")
            continue
        c = ts(r.get("First Added"))
        transcribed = "transcribed" in r.get("Provenance", "").lower()
        iid = sid("indicator", "incident", p, r["Incident ID"])
        labels = ["incident", f"incident:{r['Incident ID']}"]
        if transcribed:
            labels.append("transcribed-verify-before-blocking")
        desc = f"{r['Type']} for incident '{r['Incident']}' ({r['Provenance']})"
        if r.get("Context"):
            desc += f". Context: {r['Context']}"
        b.add(base("indicator", iid, c, name=f"{r['Incident ID']}: {r['Type']} {refang(r['Indicator'])[:120]}",
                   description=desc, indicator_types=["malicious-activity"], pattern=p, pattern_type="stix",
                   valid_from=c, confidence=CONF_TRANSCRIBED if transcribed else CONF_EXACT, labels=labels,
                   external_references=[ext_ref(r["Incident ID"], r.get("Source"))]))
        rep = reports.setdefault(r["Incident ID"], {"name": r["Incident"], "c": c, "refs": set()})
        rep["c"] = min(rep["c"], c)
        rep["refs"].add(iid)
    for inc, rep in reports.items():
        b.add(base("report", sid("report", inc), rep["c"], name=rep["name"], published=rep["c"],
                   report_types=["threat-report"], labels=[f"incident:{inc}"], object_refs=sorted(rep["refs"]),
                   external_references=[ext_ref("threat-actor-intel incident", None, inc)]))
    return b


def main():
    d, out = sys.argv[1], sys.argv[2]
    sd = os.path.join(out, "stix")
    os.makedirs(sd, exist_ok=True)
    jobs = [("state_actor_iocs", actor_iocs, os.path.join(d, "iocs", "state_actor_iocs.csv")),
            ("state_malware_hashes", malware_hashes, os.path.join(d, "hashes", "state_malware_hashes.csv")),
            ("incident_iocs", incident_iocs, os.path.join(d, "incidents", "incident_iocs.csv"))]
    for name, fn, src in jobs:
        if not os.path.exists(src):
            print(f"stix {name}: source missing, skipped")
            continue
        b = fn(src)
        paths = b.write(sd)
        total = sum(os.path.getsize(x) for x in paths)
        print(f"stix {name}: {b.n_ind} indicators in {len(paths)} file(s), {total // 1024} KB; left out {b.skipped or 'none'}")

if __name__ == "__main__":
    main()
