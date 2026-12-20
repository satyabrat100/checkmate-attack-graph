"""Rebuild data/cve_data.json: CVSS v3.x vector (NVD precedence rule), KEV and EPSS for the 30 study CVEs."""
import json, os, urllib.request
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'data')
from reference_network import HOST_CVES
cves = sorted({c for v in HOST_CVES.values() for c in v})
kev = {v['cveID']: v for v in json.load(open(os.path.join(D, 'kev_20260827.json')))['vulnerabilities']}
epss = json.load(open(os.path.join(D, 'epss_snapshots.json')))['2026-08-25']
RULE = (lambda e: e['type'] == 'Primary' and e['source'] == 'nvd@nist.gov', lambda e: e['source'] == 'nvd@nist.gov', lambda e: e['type'] == 'Primary', lambda e: True)
out = []
for c in cves:
    y, n = c.split('-')[1:]
    u = f'https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main/CVE-{y}/CVE-{y}-{n[:-2]}xx/{c}.json'
    m = json.loads(urllib.request.urlopen(u, timeout=40).read()); M = m['metrics']
    E = M.get('cvssMetricV31') or M.get('cvssMetricV30')
    p = next(e for r in RULE for e in E if r(e)); d = p['cvssData']
    out.append(dict(cve=c, cvss=d['baseScore'], vector=d['vectorString'], cvss_source=p['source'], has_v4='cvssMetricV40' in M, kev=c in kev,
                    ransomware=kev.get(c, {}).get('knownRansomwareCampaignUse') == 'Known', epss=epss[c], desc=m['descriptions'][0]['value'][:260]))
json.dump(out, open(os.path.join(D, 'cve_data_new.json'), 'w'), indent=1)
