# Writes <out>/WHATS_NEW.md (published to out/ by scripts/publish.sh): a rolling, newest-first view of everything that entered the dataset in the last N days
# (default 7; env WHATS_NEW_DAYS): recent-activity entries, new and updated incidents, actor IOCs, malware hashes,
# incident IOCs, CISA KEV additions, new vendor IOC reports seen by the radar, and leads still waiting in the queue.
# "New" means new to this dataset (first seen by a build), not the article date.
# State: data/work/first_seen.json records when each activity entry and incident was first seen and when an incident's
# "updated" date last changed. If the file is missing, everything present is recorded as baseline and not listed.
# Usage: whats_new.py <data dir> <state-sponsored out dir> <out dir>
import csv,os,sys,json,hashlib,datetime,collections,re
D,ST,OUT=sys.argv[1:4]
csv.field_size_limit(10**8)
NOW=datetime.datetime.now(datetime.timezone.utc); TODAY=NOW.strftime('%Y-%m-%d')
DAYS=int(os.environ.get('WHATS_NEW_DAYS','7'))
SINCE=(NOW-datetime.timedelta(days=DAYS-1)).strftime('%Y-%m-%d')   # inclusive window: today and the previous DAYS-1 days
inwin=lambda d: bool(d) and d!='baseline' and SINCE<=d[:10]<=TODAY

def read(p):
    return list(csv.DictReader(open(p,encoding='utf-8-sig'))) if os.path.exists(p) else []
def cell(s):  # keep table cells and list lines safe for Markdown
    return re.sub(r'\s+',' ',str(s or '')).replace('|','\\|').strip()
def short(s,n=320):
    s=cell(s); return s if len(s)<=n else s[:n].rsplit(' ',1)[0]+' …'
def link(u,label=None):
    u=(u or '').strip()
    if not u.startswith('http'): return cell(label or u)
    host=re.sub(r'^https?://(www\.)?','',u).split('/')[0]
    return f"[{cell(label or host)}]({u})"

SP=os.path.join(D,'work','first_seen.json')
fresh=not os.path.exists(SP)
state=json.load(open(SP)) if not fresh else {}
act_seen=state.setdefault('activity',{}); inc_seen=state.setdefault('incidents',{})
mark=lambda: 'baseline' if fresh else TODAY

# ---------- recent-activity entries (data/work/web.jsonl)
sponsor={r['actor']:r.get('Suspected-State-Sponsor','') for r in read(os.path.join(ST,'state_actors_summary.csv'))}
# An entry is identified by actor + first source URL (+ occurrence number); its content hash detects later edits.
# Older state files keyed entries by content hash only; those values are migrated on first use.
h16=lambda o: hashlib.sha1(json.dumps(o,ensure_ascii=False).encode()).hexdigest()[:16]
acts,act_upd=[],[]; occ=collections.Counter(); live=set()
for line in open(os.path.join(D,'work','web.jsonl'),encoding='utf-8'):
    line=line.strip()
    if not line: continue
    r=json.loads(line)
    ident=f"{r.get('actor')}|{(r.get('sources') or [''])[0]}"; occ[ident]+=1; ident+=f"|{occ[ident]}"; live.add(ident)
    ch=h16([r.get('actor'),r.get('date'),r.get('summary'),r.get('sources')])
    s=act_seen.get(ident)
    if not isinstance(s,dict):
        old=act_seen.pop(h16([r.get('actor'),r.get('date'),r.get('summary')]),None)
        s=act_seen[ident]={'first':old or mark(),'hash':ch,'changed':old or mark()}
    elif s.get('hash')!=ch: s.update(hash=ch,changed=TODAY)
    if inwin(s['first']): acts.append((s['first'],r))
    elif inwin(s.get('changed')): act_upd.append((s['changed'],r))
for k in [k for k,v in act_seen.items() if not isinstance(v,dict) or k not in live]: del act_seen[k]   # drop removed/legacy keys

# ---------- incidents (build/incidents/incidents.csv)
new_inc,upd_inc=[],[]
for r in read(os.path.join(OUT,'incidents','incidents.csv')):
    i=r['Incident ID']; s=inc_seen.get(i)
    ch=h16([r.get(c) for c in sorted(r)])   # any change to the incident row (facts, sources, IOC count, watch flag, …)
    if s is None: s=inc_seen[i]={'first':mark(),'updated':r['Last Updated'],'hash':ch,'changed':mark()}
    elif 'hash' not in s: s['hash']=ch   # state from before content hashing: start tracking without re-dating
    elif s['hash']!=ch: s.update(updated=r['Last Updated'],hash=ch,changed=TODAY)
    if inwin(s['first']): new_inc.append((s['first'],r))
    elif inwin(s.get('changed')): upd_inc.append((s['changed'],r))

# ---------- cumulative masters with a First Added column (the earliest date in each file is its seeding baseline)
def added(rows):
    ds=sorted({r.get('First Added','') for r in rows if r.get('First Added')})
    base=ds[0] if ds else ''
    return [r for r in rows if inwin(r.get('First Added','')) and r.get('First Added')!=base]
ioc_new=added(read(os.path.join(D,'iocs','state_actor_iocs.csv')))
hash_new=added(read(os.path.join(D,'hashes','state_malware_hashes.csv')))
iioc_new=added(read(os.path.join(D,'incidents','incident_iocs.csv')))

# ---------- CISA KEV additions and vendor reports first seen by the radar
kev=[]
kp=os.path.join(D,'ext','kev','known_exploited_vulnerabilities.json')
if os.path.exists(kp):
    kev=sorted((v for v in json.load(open(kp)).get('vulnerabilities',[]) if inwin(v.get('dateAdded',''))),key=lambda v:(v['dateAdded'],v['cveID']),reverse=True)
rs=os.path.join(D,'incidents','radar_state.json'); vend=[]
if os.path.exists(rs):
    st=json.load(open(rs)); base=st.get('baseline','')[:10]
    vend=sorted(((d,k) for k,d in st.get('vendor_reports',{}).items() if inwin(d) and d!=base),reverse=True)
incname={r['Incident ID']:r['Incident'] for r in read(os.path.join(OUT,'incidents','incidents.csv'))}

# ---------- vulnerability radar (data/vulns/poc_events.csv, epss_jumps.csv): critical or tracked CVEs with new public PoCs/exploits
vrows=[r for r in read(os.path.join(D,'vulns','poc_events.csv')) if inwin(r.get('First Added',''))]
vjump=[r for r in read(os.path.join(D,'vulns','epss_jumps.csv')) if inwin(r.get('First Added',''))]
def vgroup(rows):
    g=collections.OrderedDict()
    for r in sorted(rows,key=lambda r:(r['First Added'],r['CVE']),reverse=True): g.setdefault(r['CVE'],[]).append(r)
    return g
vh=vgroup([r for r in vrows if r['Priority']=='HIGHLIGHT']); vc=vgroup([r for r in vrows if r['Priority']=='CRITICAL'])
def vline(c,rs,full=True):
    r=rs[0]; vp=' '.join(x for x in (r.get('Vendor',''),r.get('Product','')) if x and x!='n/a')
    sev=f"CVSS {r['CVSS']}" if r.get('CVSS') else (r.get('Severity') or 'no CVSS yet')
    srcs=collections.Counter(x['Source'] for x in rs)
    links=' · '.join(link(x['Link'],x['Source']) for x in rs[:3])+(f' +{len(rs)-3}' if len(rs)>3 else '')
    bulk=all('bulk publisher' in x.get('Note','') for x in rs if x['Source']=='GitHub') and set(srcs)=={'GitHub'}
    return (f"- `{r['First Added']}` **{link(r['CVE Record'],c)}** {cell(vp)} — {short(r.get('Title'),110 if full else 80)} · {sev}"+(f" · EPSS {r['EPSS']}" if r.get('EPSS') else '')+
            (f" · _{cell(r['Why'])}_" if full and r.get('Why') else '')+(' · _bulk-generated PoC only_' if bulk else '')+f" — {links}")

# ---------- queue
queue=[]
qp=os.path.join(D,'incidents','queue.txt')
if os.path.exists(qp):
    queue=[l.strip() for l in open(qp,encoding='utf-8') if l.strip() and not l.lstrip().startswith('#')]

# ---------- write
L=[f"# What's new — last {DAYS} days ({SINCE} to {TODAY})","",
   f"Built {NOW:%Y-%m-%d %H:%M} UTC. Newest first. \"New\" = first added to this dataset in the window (the date shown), "
   "not the article date. Every IOC is in `iocs.csv` (one deduplicated list); the current ones for Splunk are in `iocs.stix.json`.",""]
L+=["| Item | New in window |","|---|---|",
    f"| Recent-activity entries (state-sponsored actors) — new / updated | {len(acts)} / {len(act_upd)} |",
    f"| Incidents — new / updated | {len(new_inc)} / {len(upd_inc)} |",
    f"| Actor IOCs (vendor reports) | {len(ioc_new)} |",
    f"| Malware hashes (named custom malware) | {len(hash_new)} |",
    f"| Incident IOCs | {len(iioc_new)} |",
    f"| CISA KEV additions | {len(kev)} |",
    f"| New vendor IOC reports (radar) | {len(vend)} |",
    f"| Leads waiting in the incident queue | {len(queue)} |",
    f"| **Highlighted vulnerabilities** (new PoC/exploit; tracked actor/incident, or critical and actively exploited) | **{len(vh)}** |",
    f"| Other critical CVEs with new PoCs/exploits | {len(vc)} |",
    f"| Critical/tracked CVEs newly likely exploited (EPSS >= 0.5), not on KEV | {len(vjump)} |",""]
L+=["## Highlighted vulnerabilities — new public PoC or exploit",
    "_CVEs tied to a tracked state-sponsored actor or incident, or critical (CVSS 9+) and actively exploited (CISA KEV or CISA-reported). "
    "PoC repositories are unvetted and often fake or malicious: a signal only, never run them. Full list: `vulnerabilities.xlsx`._"]
L+=[vline(c,rs) for c,rs in vh.items()] or ["_None._"]
if vjump:
    L+=["","**Likely exploited but not on CISA KEV (EPSS newly >= 0.5)**"]
    L+=[f"- `{r['First Added']}` **{link(r['CVE Record'],r['CVE'])}** {cell(r.get('Vendor',''))} {cell(r.get('Product',''))} — {short(r.get('Title'),100)} · CVSS {r.get('CVSS') or '?'} · EPSS {r['EPSS']}" for r in vjump]
L.append("")

def act_line(d,r):
    sp=sponsor.get(r['actor'],''); ra=r.get('reported_as') or ''
    who=f"**{cell(r['actor'])}**"+(f" ({cell(sp)})" if sp else '')+(f" — reported as {cell(ra)}" if ra and ra!=r['actor'] else '')
    src=' · '.join(link(u) for u in r.get('sources',[])[:2])
    return f"- `{d}` {who} · _{cell(r.get('date'))}_ — {short(r.get('summary'))} {src}"
L.append("## Recent activity by state-sponsored actors")
if not acts: L.append("_Nothing new._")
L+=[act_line(d,r) for d,r in sorted(acts,key=lambda x:(x[0],x[1].get('actor','')),reverse=True)]
if act_upd:
    L+=["","**Updated entries**"]+[act_line(d,r) for d,r in sorted(act_upd,key=lambda x:(x[0],x[1].get('actor','')),reverse=True)]
L.append("")

def inc_line(d,r):
    ioc=f"{r['IOC Count']} IOCs ({cell(r['IOC Types'])})" if r.get('IOC Count') not in ('','0') else 'no IOCs yet'
    act=cell(r.get('Linked Actors (dataset)') or r.get('Actors (as reported)'))
    src=(r.get('Sources') or '').split()
    return (f"- `{d}` **{cell(r['Incident'])}** (`{r['Incident ID']}`) — {cell(r['Attribution'])}"+(f", {act}" if act else '')+
            f"; {cell(r['Category'])}, {cell(r['Status'])}; {ioc}; reported {cell(r['First Reported'])}, updated {cell(r['Last Updated'])}"+
            (f" — {link(src[0])}" if src else ''))
L.append("## Major incidents")
L.append("**New**" if new_inc else "**New:** _none_")
L+=[inc_line(d,r) for d,r in sorted(new_inc,key=lambda x:x[0],reverse=True)]
L.append("")
L.append("**Updated**" if upd_inc else "**Updated:** _none_")
L+=[inc_line(d,r) for d,r in sorted(upd_inc,key=lambda x:x[0],reverse=True)]
L.append("")

L.append("## Actor IOCs from vendor reports")
if not ioc_new: L.append("_Nothing new._")
g=collections.defaultdict(collections.Counter); meta={}
for r in ioc_new:
    k=(r['First Added'],r['Actor'],r['Vendor'],r['Report']); g[k][r['Type']]+=1; meta[k]=r['Link']
for k in sorted(g,key=lambda k:(k[0],k[2]=='Cisco Talos'),reverse=True):   # newest first, Cisco Talos first within a day
    d,a,v,rep=k
    L.append(f"- `{d}` **{cell(a)}** — {cell(v)}: {link(meta[k],rep or 'report')} — "+', '.join(f'{t} {n}' for t,n in sorted(g[k].items())))
L.append("")

L.append("## Malware hashes (named custom malware)")
if not hash_new: L.append("_No new malware hashes._")
c=collections.Counter((r['First Added'],r['Actor'],r['Malware'],r['Vendor'],r['Link']) for r in hash_new)
for (d,a,m,v,u),n in sorted(c.items(),reverse=True):
    L.append(f"- `{d}` **{cell(a)}** — {cell(m)} ({n}) — {link(u,v)}")
L.append("")

L.append("## Incident IOCs")
if not iioc_new: L.append("_Nothing new._")
c=collections.defaultdict(collections.Counter)
for r in iioc_new: c[(r['First Added'],r['Incident ID'])][r['Type']]+=1
for (d,i),k in sorted(c.items(),reverse=True):
    L.append(f"- `{d}` **{cell(incname.get(i,i))}** (`{i}`) — "+', '.join(f'{t} {n}' for t,n in sorted(k.items())))
L.append("")

L.append("## CISA KEV additions")
if not kev: L.append("_None._")
for v in kev:
    rw=' · **ransomware use known**' if v.get('knownRansomwareCampaignUse')=='Known' else ''
    L.append(f"- `{v['dateAdded']}` {link('https://nvd.nist.gov/vuln/detail/'+v['cveID'],v['cveID'])} — {cell(v.get('vulnerabilityName') or (v.get('vendorProject','')+' '+v.get('product','')))}{rw}")
L.append("")

L.append("## New vendor IOC reports (radar)")
if not vend: L.append("_None._")
for d,k in vend[:40]:
    L.append(f"- `{d}` {cell(k.replace('|',' — '))}")
if len(vend)>40: L.append(f"- …and {len(vend)-40} more (see `build/incidents/RADAR.md`)")
L.append("")

L.append("## Other critical CVEs with new PoCs/exploits")
L.append("_CVSS 9+ CVEs published in the last year, no tracked actor or incident, not known exploited._" if vc else "_None._")
L+=[vline(c,rs,False) for c,rs in list(vc.items())[:60]]
if len(vc)>60: L.append(f"- …and {len(vc)-60} more (see `vulnerabilities.xlsx`)")
L.append("")

L.append("## Leads waiting in the incident queue")
L.append("_Unverified — keyed in or queued for the next run to research._" if queue else "_Queue is empty._")
for q in queue:
    p=[x.strip() for x in q.split('|')]
    L.append(f"- **{cell(p[0])}**"+(f" — {link(p[1])}" if len(p)>1 and p[1] else '')+(f" — {short(p[2],200)}" if len(p)>2 and p[2] else ''))
L.append("")

open(os.path.join(OUT,'WHATS_NEW.md'),'w',encoding='utf-8').write('\n'.join(L))
json.dump(state,open(SP,'w'),indent=0,sort_keys=True)
print(f"whats new ({DAYS} days): {len(acts)} new / {len(act_upd)} updated activity, {len(new_inc)} new / {len(upd_inc)} updated incidents, {len(ioc_new)} actor IOCs, "
      f"{len(hash_new)} hashes, {len(iioc_new)} incident IOCs, {len(kev)} KEV, {len(vend)} vendor reports, {len(queue)} queued, "
      f"{len(vh)} highlighted / {len(vc)} other critical CVEs with new PoCs"
      +(" (first run: baseline recorded)" if fresh else ''))
