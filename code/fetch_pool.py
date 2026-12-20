"""Draw the two random CVE pools used for the generated networks (seed 7)."""
import json,csv,random,urllib.request
from concurrent.futures import ThreadPoolExecutor
random.seed(7)
kev={v['cveID']:v for v in json.load(open('kev_20260827.json'))['vulnerabilities']}
epss={r[0]:float(r[1]) for r in csv.reader(open('epss_20260828_full.csv')) if r and r[0].startswith('CVE-') and r[1]!='EPSS'}
def ok(c):
    y=int(c.split('-')[1]); return 2017<=y<=2026
allc=sorted(c for c in epss if ok(c)); k=sorted(c for c in kev if ok(c) and c in epss)
want=[('kev',c) for c in random.sample(k,400)]+[('nvd',c) for c in random.sample(allc,1500)]
def get(t):
    src,c=t; y,n=c.split('-')[1:]
    try:m=json.loads(urllib.request.urlopen(f"https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main/CVE-{y}/CVE-{y}-{n[:-2]}xx/{c}.json",timeout=40).read())
    except Exception: return None
    for key in('cvssMetricV31','cvssMetricV30'):
        E=m['metrics'].get(key,[])
        for t in(lambda e:e['type']=='Primary' and e['source']=='nvd@nist.gov',lambda e:e['source']=='nvd@nist.gov',lambda e:e['type']=='Primary',lambda e:True):
            h=[e for e in E if t(e)]
            if h:
                d=h[0]['cvssData']; return dict(cve=c,pool=src,cvss=d['baseScore'],vector=d['vectorString'],kev=c in kev,ransomware=kev.get(c,{}).get('knownRansomwareCampaignUse')=='Known',epss=epss[c],has_v4='cvssMetricV40' in m['metrics'])
    return None
with ThreadPoolExecutor(16) as ex: r=[x for x in ex.map(get,want) if x]
r=[x for x in r if x['cvss']>=7]
json.dump(r,open('cve_pool.json','w'),indent=0)
for p in('kev','nvd'):
    q=[x for x in r if x['pool']==p];print(p,len(q),sum('AV:N' in x['vector'] for x in q),sum(x['epss']>.1 for x in q),sum(x['has_v4'] for x in q))
