# Builds build/vulns/vulnerabilities.xlsx (published as out/vulnerabilities.xlsx) from the CSVs written by vuln_radar.py.
# Usage: build_vulns_xlsx.py <vulns out dir>
import csv,sys,os
from openpyxl import Workbook
from openpyxl.styles import Font,Alignment,PatternFill,Border,Side
from openpyxl.utils import get_column_letter
O=sys.argv[1]
thin=Side(style='thin',color='BFBFBF')
F=Font(name='Arial',size=10); FB=Font(name='Arial',size=10,bold=True); FH=Font(name='Arial',size=10,bold=True,color='FFFFFF')
def rows(f):
    p=os.path.join(O,f); return list(csv.DictReader(open(p,encoding='utf-8'))) if os.path.exists(p) else []
def num(v):
    try: return float(v) if '.' in v else int(v)
    except ValueError: return v
def flat(ws,rs,cols,hl=None):
    for c,(h,wd) in enumerate(cols,1):
        x=ws.cell(1,c,h); x.font=FH; x.fill=PatternFill('solid',fgColor='1F3864'); x.alignment=Alignment(vertical='center',wrap_text=True)
        ws.column_dimensions[get_column_letter(c)].width=wd
    for i,r in enumerate(rs,2):
        for c,(h,wd) in enumerate(cols,1):
            v=str(r.get(h,'') or '')
            cell=ws.cell(i,c,num(v) if h in ('CVSS','EPSS','EPSS Percentile','GitHub PoCs','Exploit-DB','Metasploit','Nuclei') and v else v[:32000])
            cell.font=FB if c==1 else F; cell.alignment=Alignment(vertical='top',wrap_text=wd>=30)
            cell.border=Border(left=thin,right=thin,top=thin,bottom=thin)
            if hl: hl(r,h,cell)
    ws.freeze_panes='B2'; ws.auto_filter.ref=f"A1:{get_column_letter(len(cols))}{len(rs)+1}"
    return len(rs)
RED=PatternFill('solid',fgColor='F8CBAD'); ORG=PatternFill('solid',fgColor='FCE4D6')
def hl(r,h,c):
    if h in ('CVE','Priority') and r.get('Priority')=='HIGHLIGHT': c.fill=RED
    if h=='On KEV' and r.get(h): c.fill=ORG
    if h=='CISA Exploitation' and r.get(h)=='active': c.fill=RED
EV=rows('new_pocs.csv'); J=rows('epss_jumps_not_kev.csv'); T=rows('tracked_cves.csv')
EC=[('CVE',17),('Priority',11),('First Added',11),('Why',40),('CVSS',7),('Severity',10),('EPSS',8),('EPSS Percentile',9),('On KEV',11),('CISA Exploitation',10),
    ('Vendor',16),('Product',20),('Title',50),('Tracked Actors',20),('Tracked Incidents',22),('Source',11),('Exploit / PoC',40),('Link',50),('Created',11),('Note',50),('CVE Record',40)]
wb=Workbook(); ws=wb.active; ws.title='Highlighted'
flat(ws,[r for r in EV if r['Priority']=='HIGHLIGHT'],EC,hl)
flat(wb.create_sheet('All New PoCs'),EV,EC,hl)
flat(wb.create_sheet('Likely Exploited (not KEV)'),J,[('CVE',17),('First Added',11),('EPSS',8),('EPSS Percentile',9),('CVSS',7),('Severity',10),('CISA Exploitation',10),
     ('Vendor',16),('Product',20),('Title',50),('PoCs',24),('Tracked Actors',20),('Tracked Incidents',22),('CVE Record',40)],hl)
flat(wb.create_sheet('Tracked CVEs'),T,[('CVE',17),('Tracked Actors',24),('Tracked Incidents',26),('On KEV',11),('Ransomware Use',10),('CISA Exploitation',10),('CVSS',7),
     ('Severity',10),('EPSS',8),('EPSS Percentile',9),('GitHub PoCs',8),('Exploit-DB',8),('Metasploit',9),('Nuclei',7),('Vendor',16),('Product',20),('Title',50),('CVE Record',40)],hl)
k=wb.create_sheet('Key')
items=[('What this is','New public proof-of-concept code and exploits for CVEs tied to a tracked state-sponsored actor or major incident (any age or severity) and for CRITICAL CVEs (CVSS 9.0+) published in the last year, plus such CVEs that look exploited but are not on CISA KEV. Other PoCs are not recorded.'),
 ('Highlighted (red)','Tied to a tracked actor or incident, or critical and actively exploited (on CISA KEV, or reported by CISA Vulnrichment SSVC as exploitation: active).'),
 ('Bulk publisher','GitHub accounts that publish many PoC repositories at once; their repositories are usually auto-generated and low quality.'),
 ('Sources','GitHub PoC repositories indexed by nomi-sec/PoC-in-GitHub; Exploit-DB; Metasploit modules; ProjectDiscovery Nuclei templates; CVE records (CVE Program, with CISA ADP Vulnrichment); FIRST EPSS; CISA KEV.'),
 ('Warning','PoC repositories are unvetted. Many are fake, broken or malware aimed at researchers. They are listed as an exploitation-risk signal only. Do not run them. CVE IDs without a published CVE record (placeholders, fakes) are dropped.'),
 ('EPSS','FIRST Exploit Prediction Scoring System: probability of exploitation activity in the next 30 days. Likely Exploited (not KEV) lists critical or tracked CVEs whose EPSS newly reached 0.5 or more while not on KEV.'),
 ('Tracked CVEs','Every CVE named in the state-sponsored recent-activity log or in an incident, with KEV status, EPSS and how many public PoCs/exploits exist.'),
 ('First Added','The radar run that first recorded the item. The lists are cumulative.')]
for i,(a,b) in enumerate(items,1):
    k.cell(i,1,a).font=FB; c=k.cell(i,2,b); c.font=F; c.alignment=Alignment(wrap_text=True,vertical='top')
k.column_dimensions['A'].width=24; k.column_dimensions['B'].width=110
wb.save(os.path.join(O,'vulnerabilities.xlsx'))
print(f"vulns workbook: {sum(1 for r in EV if r['Priority']=='HIGHLIGHT')} highlighted / {len(EV)} PoC rows, {len(J)} likely-exploited not-KEV, {len(T)} tracked CVEs")
