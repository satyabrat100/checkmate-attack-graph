"""Generated and published topologies used in the generalisation study."""
import random, json
from model import *
POOL={r['cve']:r for r in json.load(open(os.path.join(DATA,'cve_pool.json')))}
def rand_controls(rng,cls,p=.5): return {k for k in APPLICABLE[cls] if rng.random()<p}
def tiered(seed,mix):
    """Random tiered enterprise network: edge, application, infrastructure, jewel tiers with lateral movement and cycles."""
    r=random.Random(seed);nE,nA,nI,nJ=r.randint(4,8),r.randint(5,11),r.randint(3,7),r.randint(3,5)
    E=[f'e{i}' for i in range(nE)];A=[f'a{i}' for i in range(nA)];I=[f'i{i}' for i in range(nI)];J={f'j{i}':float(r.randint(4,10)) for i in range(nJ)}
    ed=[('internet',e,r.choice(['web_request','network_service','remote_access'])) for e in E]
    link=lambda a,b,c:ed.append((a,b,c)) if a!=b and not any(x[0]==a and x[1]==b for x in ed) else None
    for e in E:
        for a in r.sample(A,r.randint(1,min(3,nA))): link(e,a,r.choice(['web_request','network_service','code_exec']))
        if r.random()<.2: link(e,r.choice(I),'identity')
    for a in A:
        for b in r.sample(I,r.randint(1,2)): link(a,b,r.choice(['identity','network_service','admin_pivot']))
        if r.random()<.5: link(a,r.choice(A),'network_service')
        if r.random()<.15: link(a,r.choice(list(J)),'data_access')
    for i in I:
        if r.random()<.7: link(i,r.choice(I),'identity')
        if r.random()<.2: link(i,r.choice(A),'admin_pivot')
    for j in J:
        for i in r.sample(I,min(nI,r.randint(1,3))): link(i,j,r.choice(['admin_pivot','hypervisor','data_access']))
    if mix=='A': src=dict(CVES);keys=sorted(src)
    else: src=POOL;keys=sorted(src)
    kv=[k for k in keys if src[k]['pool']=='kev'] if mix=='B' else None; nv=[k for k in keys if src[k]['pool']=='nvd'] if mix=='B' else None
    pick=(lambda:r.choice(keys)) if mix=='A' else (lambda:r.choice(kv if r.random()<.5 else nv))
    hc={h:sorted({pick() for _ in range(r.randint(1,3))}) for h in E+A+I}
    dep={(a,b):rand_controls(r,c) for a,b,c in ed}
    dj=[h for h in A+I if r.random()<.5]
    return build(ed,hc,dep,dj,J,src,OVERRIDE,())
def reassigned(seed):
    """Reference topology with the CVE labels permuted at random over the CVE-host slots."""
    r=random.Random(seed);cs=sorted(CVES);q=cs[:];r.shuffle(q);m=dict(zip(cs,q))
    return reference(host_cves={h:[m[c] for c in v] for h,v in HOST_CVES.items()})
def toyctf(seed):
    """Node and access graph of the CyberBattleSim 'toy CTF' sample; CVEs drawn at random, two per non-jewel node."""
    r=random.Random(seed);ed=[('internet','Website','web_request'),('Website','Directory','web_request'),('Directory','Website','web_request'),
     ('Website','GitHub','web_request'),('Directory','Sharepoint','web_request'),('Website','Monitor','identity'),('GitHub','AzureStorage','data_access'),
     ('Sharepoint','AzureRM','identity'),('Monitor','AzureRM','identity'),('AzureRM','AzureVM','admin_pivot')]
    H=['Website','Directory','GitHub','Sharepoint','Monitor'];cs=r.sample(sorted(c for c in CVES if grants_control(CVES[c],OVERRIDE)),10)
    hc={h:cs[2*i:2*i+2] for i,h in enumerate(H)}
    return build(ed,hc,{(a,b):rand_controls(r,c) for a,b,c in ed},['Website','Monitor'],{'AzureStorage':50.,'AzureRM':50.,'AzureVM':100.},CVES,OVERRIDE,())
