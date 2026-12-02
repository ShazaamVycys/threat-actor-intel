# Vulnerability radar: new public PoCs / exploits, and likely-exploited n-days that are not (yet) on CISA KEV.
# Reads only metadata (JSON/CSV) from the feeds downloaded by sync_feeds.sh; never clones, opens or runs PoC code.
#   PoCs/exploits: nomi-sec PoC-in-GitHub (data/ext/poc), Exploit-DB files_exploits.csv, Metasploit modules_metadata_base.json,
#                  ProjectDiscovery nuclei-templates cves.json            (data/ext/vuln/)
#   Severity / exploitation: CVE records from CVEProject/cvelistV5 (CNA CVSS + CISA ADP Vulnrichment SSVC "Exploitation"),
#                  FIRST EPSS daily scores, CISA KEV.
# Scope: only CVEs tied to a tracked state-sponsored actor (data/work/web.jsonl) or incident (data/incidents/*.yaml), any age or
# severity, and CRITICAL CVEs (CVSS >= 9.0) published in the last 365 days. PoCs for anything else are not recorded.
#   HIGHLIGHT  tied to a tracked actor or incident, or CRITICAL and actively exploited (on CISA KEV, or CISA ADP Vulnrichment
#              SSVC "Exploitation: active")
#   CRITICAL   every other in-scope critical CVE (listed in WHATS_NEW and the daily report)
# GitHub accounts that publish many PoC repositories at once are tagged "bulk publisher (likely auto-generated)".
# CVE IDs without a published CVE record (placeholders such as CVE-2026-999999, typos, fakes) and REJECTED CVEs are dropped
# and counted.
# State: data/vulns/vuln_state.json (first run: baseline, with a 7-day look-back for GitHub PoCs and Exploit-DB);
# cache of CVE record facts: data/vulns/cve_cache.json; cumulative master: data/vulns/poc_events.csv (First Added).
# Usage: vuln_radar.py <data dir> <state-sponsored out dir> <out dir>
import csv,os,re,sys,json,glob,gzip,datetime,collections,urllib.request,urllib.error,concurrent.futures
import yaml
D,ST,OUT=sys.argv[1:4]
csv.field_size_limit(10**8)
NOWDT=datetime.datetime.now(datetime.timezone.utc); NOW=NOWDT.strftime('%Y-%m-%dT%H:%MZ'); TODAY=NOW[:10]
VD=os.path.join(D,'vulns'); VO=os.path.join(OUT,'vulns'); os.makedirs(VD,exist_ok=True); os.makedirs(VO,exist_ok=True)
SP=os.path.join(VD,'vuln_state.json'); CP=os.path.join(VD,'cve_cache.json'); EP=os.path.join(VD,'poc_events.csv')
state=json.load(open(SP)) if os.path.exists(SP) else {}
first=not state
cache=json.load(open(CP)) if os.path.exists(CP) else {}
CVE_RX=re.compile(r'CVE-\d{4}-\d{4,7}')
def iso(d): return (d or '')[:19]

# ---------- text hygiene (feed text is untrusted: strip control/bidi chars, keep cells from looking like formulas)
_BAD=re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f\x7f​-‏‪-‮⁦-⁩﻿]')
def clean(s,n=300):
    s=_BAD.sub('',re.sub(r'\s+',' ',str(s or ''))).strip()
    s=s.lstrip('=+-@\t\r ')
    return s if len(s)<=n else s[:n].rsplit(' ',1)[0]+' …'

# ---------- tracked CVEs: state-sponsored actors (activity log) and incidents
SA={x['actor'] for x in csv.DictReader(open(os.path.join(ST,'state_actors_summary.csv'),encoding='utf-8-sig'))}
by_actor=collections.defaultdict(set); by_inc=collections.defaultdict(set); inc_name={}
for line in open(os.path.join(D,'work','web.jsonl'),encoding='utf-8'):
    if not line.strip(): continue
    r=json.loads(line)
    if r.get('actor') in SA:
        for c in set(CVE_RX.findall(r.get('summary','')+' '+r.get('date',''))): by_actor[c].add(r['actor'])
for p in sorted(glob.glob(os.path.join(D,'incidents','*.yaml'))):
    if os.path.basename(p).startswith('_'): continue
    y=yaml.safe_load(open(p,encoding='utf-8')) or {}
    iid=y.get('id') or os.path.basename(p)[:-5]; inc_name[iid]=str(y.get('name',''))
    txt=' '.join(str(y.get(k,'')) for k in ('name','summary','keywords','cves'))
    for c in set(CVE_RX.findall(txt))|{str(c) for c in (y.get('cves') or []) if CVE_RX.fullmatch(str(c))}: by_inc[c].add(iid)
KEV={}
kp=os.path.join(D,'ext','kev','known_exploited_vulnerabilities.json')
if os.path.exists(kp):
    for v in json.load(open(kp,encoding='utf-8')).get('vulnerabilities',[]): KEV[v.get('cveID','')]=v

# ---------- read PoC / exploit feeds -> per-CVE availability and new items
avail=collections.defaultdict(lambda: collections.Counter())   # cve -> {'GitHub':n,'Exploit-DB':n,'Metasploit':n,'Nuclei':n}
new=[]   # (cve, source, ref_url, label, created, extra)
look=(NOWDT-datetime.timedelta(days=7)).strftime('%Y-%m-%dT%H:%M:%S')
# GitHub PoCs (nomi-sec index): new = repo created after the watermark (minus 3 days for indexing lag) and not seen recently
pw=state.get('poc_watermark',look if first else NOW); pw_lag=(datetime.datetime.fromisoformat(pw.replace('Z','')[:19])-datetime.timedelta(days=3)).strftime('%Y-%m-%dT%H:%M:%S')
recent=state.get('poc_recent',{})
for f in glob.glob(os.path.join(D,'ext','poc','[12][0-9][0-9][0-9]','CVE-*.json')):
    cve=os.path.basename(f)[:-5]
    if not CVE_RX.fullmatch(cve): continue
    try: repos=json.load(open(f,encoding='utf-8'))
    except Exception: continue
    for r in repos if isinstance(repos,list) else []:
        avail[cve]['GitHub']+=1
        rid=str(r.get('id','')); ca=iso(r.get('created_at'))
        if ca>pw_lag and rid not in recent:
            recent[rid]=TODAY
            url=str(r.get('html_url',''))
            if url.startswith('https://github.com/'):
                new.append((cve,'GitHub',url,clean(r.get('full_name'),120),ca[:10],{'stars':r.get('stargazers_count',0),'desc':clean(r.get('description'),240)}))
recent={k:v for k,v in recent.items() if v>=(NOWDT-datetime.timedelta(days=21)).strftime('%Y-%m-%d')}
# Exploit-DB: new = id above the last maximum (first run: added in the last 7 days)
edb_max=int(state.get('edb_max',0)); top=edb_max
ep=os.path.join(D,'ext','vuln','edb.csv')
if os.path.exists(ep):
    for r in csv.DictReader(open(ep,encoding='utf-8',errors='replace')):
        cves=set(CVE_RX.findall(r.get('codes','')))
        try: i=int(r.get('id',0))
        except ValueError: continue
        top=max(top,i)
        for c in cves: avail[c]['Exploit-DB']+=1
        isnew=(r.get('date_added','')>=look[:10]) if first else i>edb_max
        if isnew:
            for c in cves: new.append((c,'Exploit-DB',f'https://www.exploit-db.com/exploits/{i}',clean(r.get('description'),160),r.get('date_added',''),{'verified':r.get('verified','')}))
# Metasploit: new = module (with CVE references) not seen before (first run: baseline)
msf_seen=set(state.get('msf',[])); msf_now=set()
mp=os.path.join(D,'ext','vuln','msf.json')
if os.path.exists(mp):
    for k,m in json.load(open(mp,encoding='utf-8')).items():
        cves={('CVE-'+x[4:]) if x.upper().startswith('CVE-') and not x.startswith('CVE-') else x for x in (m.get('references') or []) if str(x).upper().startswith('CVE-')}
        cves={c for c in cves if CVE_RX.fullmatch(c)}
        if not cves: continue
        fn=str(m.get('fullname','')); msf_now.add(fn)
        for c in cves: avail[c]['Metasploit']+=1
        if not first and fn not in msf_seen:
            for c in cves: new.append((c,'Metasploit',f"https://github.com/rapid7/metasploit-framework/blob/master{m.get('path','')}",clean(m.get('name'),160)+f" ({fn})",str(m.get('mod_time',''))[:10],{'rank':m.get('rank','')}))
# Nuclei templates: new = CVE template not seen before (first run: baseline); also gives a severity hint
nuc_seen=set(state.get('nuclei',[])); nuc_now=set(); nuc_sev={}
npth=os.path.join(D,'ext','vuln','nuclei_cves.json')
if os.path.exists(npth):
    for line in open(npth,encoding='utf-8'):
        try: r=json.loads(line)
        except Exception: continue
        c=r.get('ID','');
        if not CVE_RX.fullmatch(c): continue
        nuc_now.add(c); avail[c]['Nuclei']+=1; nuc_sev[c]=str((r.get('Info') or {}).get('Severity','')).lower()
        if not first and c not in nuc_seen:
            new.append((c,'Nuclei',f"https://github.com/projectdiscovery/nuclei-templates/blob/main/{r.get('file_path','')}",clean((r.get('Info') or {}).get('Name'),160),TODAY,{}))

# ---------- EPSS (full daily file) and CVEs newly crossing EPSS 0.5 that are not on KEV
EPSS={}; epss_date=''
ef=os.path.join(D,'ext','vuln','epss.csv.gz')
if os.path.exists(ef):
    with gzip.open(ef,'rt',encoding='utf-8') as f:
        for line in f:
            if line.startswith('#'): epss_date=(re.search(r'score_date:(\S+)',line) or [None,''])[1][:10]; continue
            p=line.strip().split(',')
            if len(p)==3 and p[0].startswith('CVE-'):
                try: EPSS[p[0]]=(float(p[1]),float(p[2]))
                except ValueError: pass
hi_prev=set(state.get('epss_hi',[])); hi_now={c for c,(e,pc) in EPSS.items() if e>=0.5}
epss_jump=[] if (first or not EPSS) else sorted(c for c in hi_now-hi_prev if c not in KEV)

# ---------- CVE record facts (cvelistV5), cached
def rec_url(c):
    y,nm=c[4:8],int(c.split('-')[2]); return f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{y}/{nm//1000}xxx/{c}.json"
def facts(c):
    try:
        with urllib.request.urlopen(rec_url(c),timeout=30) as h: d=json.load(h)
    except urllib.error.HTTPError as e:
        return {'found':False,'fetched':TODAY} if e.code==404 else None
    except Exception: return None
    md=d.get('cveMetadata',{}); con=d.get('containers',{}); cna=con.get('cna',{})
    out={'found':True,'fetched':TODAY,'state':md.get('state',''),'published':iso(md.get('datePublished'))[:10],'assigner':md.get('assignerShortName','')}
    best=None
    for src,ms in [('CNA',cna.get('metrics') or [])]+[('ADP',a.get('metrics') or []) for a in con.get('adp',[])]:
        for m in ms:
            for k in ('cvssV4_0','cvssV3_1','cvssV3_0'):
                if k in m and isinstance(m[k],dict) and m[k].get('baseScore') is not None:
                    s=float(m[k]['baseScore'])
                    if best is None or (src=='CNA' and best[2]!='CNA') or (src==best[2] and s>best[0]): best=(s,str(m[k].get('baseSeverity','')).upper(),src,k)
            o=m.get('other') or {}
            if o.get('type')=='ssvc':
                for opt in (o.get('content') or {}).get('options',[]):
                    if 'Exploitation' in opt: out['ssvc_exploitation']=str(opt['Exploitation']).lower()
                    if 'Automatable' in opt: out['ssvc_automatable']=str(opt['Automatable']).lower()
    if best: out.update(cvss=best[0],severity=best[1] or ('CRITICAL' if best[0]>=9 else ''),cvss_src=f"{best[2]} {best[3].replace('cvssV','v').replace('_','.')}")
    aff=(cna.get('affected') or [{}])[0]
    out['vendor']=clean(aff.get('vendor',''),60); out['product']=clean(aff.get('product',''),80)
    out['title']=clean(cna.get('title') or next((x.get('value','') for x in cna.get('descriptions',[]) if x.get('lang','').startswith('en')),''),200)
    return out
need=set(c for c,*_ in new)|set(epss_jump)|set(by_actor)|set(by_inc)
def stale(c):
    f=cache.get(c)
    if not f: return True
    age=(NOWDT.date()-datetime.date.fromisoformat(f.get('fetched','2000-01-01'))).days
    return age>=(3 if not f.get('found') else 7) or (c in {x[0] for x in new} and age>=1)
todo=sorted(c for c in need if stale(c))[:700]
fails=0
with concurrent.futures.ThreadPoolExecutor(16) as ex:
    for c,f in zip(todo,ex.map(facts,todo)):
        if f is None: fails+=1
        else: cache[c]=f

# ---------- classify CVEs with new PoCs/exploits
def is_crit(c):
    f=cache.get(c,{})
    return (f.get('cvss') or 0)>=9.0 or (not f.get('cvss') and nuc_sev.get(c)=='critical')
def recent_cve(c):
    pub=cache.get(c,{}).get('published','')
    return bool(pub) and pub>=(NOWDT-datetime.timedelta(days=365)).strftime('%Y-%m-%d')
def reasons(c):
    f=cache.get(c,{}); R=[]
    if by_actor.get(c): R.append('state actor: '+', '.join(sorted(by_actor[c])))
    if by_inc.get(c): R.append('incident: '+', '.join(sorted(by_inc[c])))
    if c in KEV: R.append('CISA KEV '+KEV[c].get('dateAdded','')+(' (ransomware)' if KEV[c].get('knownRansomwareCampaignUse')=='Known' else ''))
    if f.get('ssvc_exploitation')=='active': R.append('CISA ADP: exploitation active'+('' if c in KEV else ', not on KEV'))
    return R
def prio(c):
    f=cache.get(c,{})
    if c in by_actor or c in by_inc: return 'HIGHLIGHT'
    if not is_crit(c): return 'OUT'
    if not recent_cve(c): return 'OLD'
    if c in KEV or f.get('ssvc_exploitation')=='active': return 'HIGHLIGHT'
    return 'CRITICAL'
dropped=collections.Counter(); events=[]
# GitHub accounts publishing many PoC repos (this run >= 8, or seen before as bulk) are tagged
own=collections.Counter(x[3].split('/')[0].lower() for x in new if x[1]=='GitHub')
bulk=set(state.get('bulk_publishers',[]))|{o for o,n in own.items() if n>=8}
for c,src,url,label,created,extra in new:
    f=cache.get(c)
    if f is not None and not f.get('found'): dropped['no published CVE record']+=1; continue
    if f and f.get('state')=='REJECTED': dropped['CVE rejected']+=1; continue
    e=EPSS.get(c,(None,None))
    note=''
    if src=='GitHub': note=('bulk publisher (likely auto-generated); ' if label.split('/')[0].lower() in bulk else '')+f"stars {extra.get('stars',0)}; "+extra.get('desc','')
    elif src=='Exploit-DB': note='verified' if str(extra.get('verified'))=='1' else 'unverified'
    elif src=='Metasploit': note=f"rank {extra.get('rank','')}"
    f=f or {}
    pr=prio(c)
    if pr=='OUT': dropped['not critical, no tracked actor/incident']+=1; continue
    if pr=='OLD': dropped['critical but published over a year ago, no tracked actor/incident']+=1; continue
    events.append({'First Added':TODAY,'CVE':c,'Priority':pr,'Why':'; '.join(reasons(c)),'CVSS':f.get('cvss',''),'Severity':f.get('severity','') or (nuc_sev.get(c,'').upper()+' (nuclei)' if nuc_sev.get(c) else ''),
                   'EPSS':f'{e[0]:.4f}' if e[0] is not None else '','EPSS Percentile':f'{e[1]:.3f}' if e[1] is not None else '','On KEV':KEV.get(c,{}).get('dateAdded',''),
                   'CISA Exploitation':f.get('ssvc_exploitation',''),'Vendor':f.get('vendor',''),'Product':f.get('product',''),'Title':f.get('title',''),
                   'Tracked Actors':'; '.join(sorted(by_actor.get(c,[]))),'Tracked Incidents':'; '.join(sorted(by_inc.get(c,[]))),
                   'Source':src,'Exploit / PoC':label,'Link':url,'Created':created,'Note':clean(note,260),'CVE Record':f'https://www.cve.org/CVERecord?id={c}'})
# n-days newly at EPSS >= 0.5 and not on KEV (critical ones are highlighted)
jumps=[]
for c in epss_jump:
    f=cache.get(c,{})
    if not f.get('found') or f.get('state')=='REJECTED': continue
    if not ((is_crit(c) and recent_cve(c)) or c in by_actor or c in by_inc): continue
    e=EPSS[c]
    jumps.append({'First Added':TODAY,'CVE':c,'Priority':'HIGHLIGHT',
                  'EPSS':f'{e[0]:.4f}','EPSS Percentile':f'{e[1]:.3f}','CVSS':f.get('cvss',''),'Severity':f.get('severity',''),'CISA Exploitation':f.get('ssvc_exploitation',''),
                  'Vendor':f.get('vendor',''),'Product':f.get('product',''),'Title':f.get('title',''),'PoCs':', '.join(f'{k} {v}' for k,v in sorted(avail[c].items())),
                  'Tracked Actors':'; '.join(sorted(by_actor.get(c,[]))),'Tracked Incidents':'; '.join(sorted(by_inc.get(c,[]))),'CVE Record':f'https://www.cve.org/CVERecord?id={c}'})

# ---------- write masters and outputs
EF=['First Added','CVE','Priority','Why','CVSS','Severity','EPSS','EPSS Percentile','On KEV','CISA Exploitation','Vendor','Product','Title','Tracked Actors','Tracked Incidents','Source','Exploit / PoC','Link','Created','Note','CVE Record']
JF=['First Added','CVE','Priority','EPSS','EPSS Percentile','CVSS','Severity','CISA Exploitation','Vendor','Product','Title','PoCs','Tracked Actors','Tracked Incidents','CVE Record']
def safe(r): return {k:(clean(v,600) if isinstance(v,str) else v) for k,v in r.items()}
def merge(path,rows,fl,key):
    old=list(csv.DictReader(open(path,encoding='utf-8'))) if os.path.exists(path) else []
    have={key(r) for r in old}
    add=[safe(r) for r in rows if key(r) not in have]
    allr=add+old
    with open(path,'w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fl,lineterminator='\n',extrasaction='ignore'); w.writeheader(); w.writerows(allr)
    return add,allr
added,allev=merge(EP,events,EF,lambda r:(r['CVE'],r['Source'],r['Link']))
jadd,alljump=merge(os.path.join(VD,'epss_jumps.csv'),jumps,JF,lambda r:r['CVE'])
# tracked CVEs snapshot (actor / incident CVEs): exploitation and PoC availability
TF=['CVE','Tracked Actors','Tracked Incidents','On KEV','Ransomware Use','CISA Exploitation','CVSS','Severity','EPSS','EPSS Percentile','GitHub PoCs','Exploit-DB','Metasploit','Nuclei','Vendor','Product','Title','CVE Record']
tracked=[]
for c in sorted(set(by_actor)|set(by_inc),key=lambda c:(c[4:8],int(c.split('-')[2])),reverse=True):
    f=cache.get(c,{}); e=EPSS.get(c,(None,None)); a=avail.get(c,{})
    tracked.append(safe({'CVE':c,'Tracked Actors':'; '.join(sorted(by_actor.get(c,[]))),'Tracked Incidents':'; '.join(sorted(by_inc.get(c,[]))),'On KEV':KEV.get(c,{}).get('dateAdded',''),
        'Ransomware Use':KEV.get(c,{}).get('knownRansomwareCampaignUse',''),'CISA Exploitation':f.get('ssvc_exploitation',''),'CVSS':f.get('cvss',''),'Severity':f.get('severity',''),
        'EPSS':f'{e[0]:.4f}' if e[0] is not None else '','EPSS Percentile':f'{e[1]:.3f}' if e[1] is not None else '','GitHub PoCs':a.get('GitHub',0),'Exploit-DB':a.get('Exploit-DB',0),
        'Metasploit':a.get('Metasploit',0),'Nuclei':a.get('Nuclei',0),'Vendor':f.get('vendor',''),'Product':f.get('product',''),'Title':f.get('title',''),'CVE Record':f'https://www.cve.org/CVERecord?id={c}'}))
def wcsv(p,rows,fl):
    with open(p,'w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fl,lineterminator='\n',extrasaction='ignore'); w.writeheader(); w.writerows(rows)
wcsv(os.path.join(VO,'new_pocs.csv'),allev,EF); wcsv(os.path.join(VO,'epss_jumps_not_kev.csv'),alljump,JF); wcsv(os.path.join(VO,'tracked_cves.csv'),tracked,TF)
json.dump(cache,open(CP,'w'),indent=0,sort_keys=True)
state={'bulk_publishers':sorted(bulk),'baseline':state.get('baseline',NOW),'last_run':NOW,'poc_watermark':NOW,'poc_recent':recent,'edb_max':top,'msf':sorted(msf_now),'nuclei':sorted(nuc_now),
       'epss_hi':sorted(hi_now) if EPSS else state.get('epss_hi',[]),'epss_date':epss_date or state.get('epss_date','')}
json.dump(state,open(SP,'w'),indent=0,sort_keys=True)

# ---------- this run's report
def grp(rows):
    g=collections.OrderedDict()
    for r in rows: g.setdefault(r['CVE'],[]).append(r)
    return g
def line(c,rs):
    r=rs[0]; what=' · '.join(f"[{x['Source']}]({x['Link']})" for x in rs[:4])+(f' +{len(rs)-4}' if len(rs)>4 else '')
    sev=f"CVSS {r['CVSS']}" if r['CVSS']!='' else (r['Severity'] or 'no CVSS yet')
    vp=' '.join(x for x in (r['Vendor'],r['Product']) if x and x!='n/a')
    return f"- **[{c}]({r['CVE Record']})** {vp} — {r['Title'][:140]} · {sev}" + (f" · EPSS {r['EPSS']}" if r['EPSS'] else '') + (f" · _{r['Why']}_" if r['Why'] else '') + f" — {what}"
H=grp([r for r in added if r['Priority']=='HIGHLIGHT']); C=grp([r for r in added if r['Priority']=='CRITICAL'])
L=[f'# Vulnerability radar — {NOW}','',
   ('_Baseline run: GitHub PoCs and Exploit-DB entries from the last 7 days are listed; Metasploit modules and Nuclei templates recorded as baseline._\n' if first else ''),
   f"New public PoCs/exploits this run (critical or tied to a tracked actor/incident; critical = CVSS 9+ published in the last year): {len(H)} highlighted CVE(s), {len(C)} other critical. "
   f"Critical or tracked CVEs newly likely-exploited (EPSS >= 0.5, not on KEV): {len(jadd)}. Not listed: {dict(dropped) or 0}.",'',
   '> PoC repositories are unvetted and are often fake or malicious. They are listed as a signal only: never run them.','']
L+=['## Highlighted (tied to a tracked actor or incident, or critical and actively exploited: CISA KEV or CISA-reported exploitation)','']
L+=[line(c,rs) for c,rs in H.items()] or ['_None._']
L+=['','## Other critical CVEs with new PoCs/exploits','']+([line(c,rs) for c,rs in C.items()] or ['_None._'])
if jadd:
    L+=['','## Critical or tracked CVEs now likely exploited, not on CISA KEV (EPSS newly >= 0.5)','']
    for r in sorted(jadd,key=lambda r:-float(r['EPSS'])):
        L.append(f"- **[{r['CVE']}]({r['CVE Record']})** {r['Vendor']} {r['Product']} — {r['Title'][:120]} · CVSS {r['CVSS'] or '?'} · EPSS {r['EPSS']}"+(f" · PoCs: {r['PoCs']}" if r['PoCs'] else ''))
open(os.path.join(VO,'VULN_RADAR.md'),'w',encoding='utf-8').write('\n'.join(L)+'\n')
# formula-like cell check over the written CSVs
bad=0
for p in ('new_pocs.csv','epss_jumps_not_kev.csv','tracked_cves.csv'):
    for r in csv.reader(open(os.path.join(VO,p),encoding='utf-8')):
        bad+=sum(1 for v in r if v[:1] in ('=','+','@') or (v[:1]=='-' and not re.fullmatch(r'-?[\d.]+',v)))
print(f"   vulns: {'baseline + 7-day look-back' if first else 'ok'}; new PoCs/exploits {len(added)} rows / {len(H)+len(C)} CVEs "
      f"(highlight {len(H)}, critical {len(C)}); not listed {dict(dropped)}; EPSS>=0.5 new not-KEV {len(jadd)}; tracked CVEs {len(tracked)} "
      f"({sum(1 for t in tracked if int(t['GitHub PoCs'])+int(t['Exploit-DB'])+int(t['Metasploit'])+int(t['Nuclei'])>0)} with public PoC/exploit); "
      f"CVE lookups {len(todo)} ({fails} failed); EPSS {epss_date or 'not loaded'}; formula-like cells: {bad}")
