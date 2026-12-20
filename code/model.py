"""Checkmate model: CVSS/KEV/EPSS likelihood score, control model, AND/OR attack graph, inference."""
import json, os, ctypes as C, numpy as np
from dataclasses import dataclass, field, replace
HERE=os.path.dirname(os.path.abspath(__file__)); DATA=os.path.join(HERE,'..','data')
L=C.CDLL(os.path.join(HERE,'libengine.so'))
P=lambda a:a.ctypes.data_as(C.c_void_p)
L.mc.restype=C.c_double
AV={'N':.85,'A':.62,'L':.55,'P':.2};AC={'L':.77,'H':.44};UI={'N':.85,'R':.62}
PRU={'N':.85,'L':.62,'H':.27};PRC={'N':.85,'L':.68,'H':.50}

@dataclass
class Params:
    kK:float=.90; kR:float=.95; rho0:float=.35; q:float=.5
    mapping:str='cond'      # cond | full | ease_only | tau_only
    control_dep:str='indep' # indep | max
    controls:bool=True
    ctl:dict=None           # override {id:(D,C,R,T)}
    cw:dict=None

# id: (name, D3FEND techniques, tactic, mode, D, C, R, T); mode: prevent | detect | none
CONTROLS={
 'WAF':('WAF','D3-ITF, D3-MA, D3-CF','Isolate','prevent',.95,.85,.70,.90),
 'FW':('Firewall / ACL','D3-NTF, D3-ITF, D3-OTF','Isolate','prevent',1.,.90,.85,.95),
 'SEG':('Segmentation','D3-NI, D3-BDI','Isolate','prevent',.80,.75,.85,.90),
 'IPS':('Network IPS (inline)','D3-ITF, D3-NTF','Isolate','prevent',.90,.80,.75,.85),
 'EDR_P':('EDR (preventive)','D3-PT, D3-PS, D3-EI','Isolate','prevent',.85,.80,.75,.90),
 'EDR_D':('EDR (detective)','D3-PSA, D3-PLA, D3-SCA','Detect','detect',.85,.85,.80,.85),
 'AVAL':('AV / allowlisting','D3-EAL, D3-EDL, D3-FHRA','Harden','prevent',.70,.75,.70,.85),
 'MFA':('MFA','D3-MFA','Harden','prevent',.90,.90,.90,.95),
 'PAM':('PAM','D3-UAP, D3-CRO, D3-CTS','Harden','prevent',.75,.80,.85,.90),
 'IDM':('Identity monitoring','D3-DAM, D3-LAM, D3-UGLPA','Detect','detect',.90,.75,.70,.80),
 'DBF':('Database firewall','D3-DQSA, D3-RFAM','Isolate','prevent',.70,.80,.75,.85),
 'DLP':('DLP','D3-UDTA, D3-OTF, D3-PHDURA','Detect','detect',.65,.70,.65,.75),
 'CERT':('PKI / certificate','D3-CA, D3-CBAN, D3-CERO','Harden','prevent',.60,.70,.75,.80),
 'SESS':('Session management','D3-ST, D3-ANCI, D3-WSAM','Evict','detect',.70,.75,.80,.85),
 'HARD':('Platform hardening','D3-PH, D3-ACH, D3-SU','Harden','prevent',.80,.70,.75,.85)}
APPLICABLE={'web_request':['WAF','IPS','FW','SESS'],'network_service':['FW','IPS','SEG'],'remote_access':['MFA','FW','SESS','IDM'],
 'code_exec':['EDR_P','EDR_D','AVAL','HARD'],'priv_esc':['EDR_P','AVAL','HARD','EDR_D'],'identity':['IDM','PAM','MFA','CERT'],
 'admin_pivot':['PAM','MFA','SEG','AVAL'],'data_access':['DBF','DLP','SEG','PAM'],'hypervisor':['SEG','HARD','EDR_D']}

def vec(r): return dict(x.split(':') for x in r['vector'].split('/')[1:])
def e_hat(r):
    v=vec(r); return 8.22*AV[v['AV']]*AC[v['AC']]*(PRC if v['S']=='C' else PRU)[v['PR']]*UI[v['UI']]/(8.22*.85*.77*.85*.85)
def ease(r):
    """Conditional ease: AV and PR are preconditions enforced by the graph, so only AC and UI remain."""
    v=vec(r); return AC[v['AC']]*UI[v['UI']]/(.77*.85)
def tau(r,p):
    t=r['epss'] or 0.
    if r['kev']: t=max(t,p.kR if r['ransomware'] else p.kK)
    return min(1.,t)
def score(r,p):
    return {'cond':lambda:ease(r)*tau(r,p),'full':lambda:e_hat(r)*tau(r,p),'ease_only':lambda:ease(r),'cvss_only':lambda:e_hat(r),'tau_only':lambda:tau(r,p)}[p.mapping]()
def coverage(cls,dep,p):
    """(prevention, detection) coverage of a transition."""
    if not p.controls: return 0.,0.
    val=lambda k:float(np.prod((p.ctl or {}).get(k,CONTROLS[k][4:8])))
    pr=[val(k) for k in APPLICABLE[cls] if k in dep and CONTROLS[k][3]=='prevent']
    de=[val(k) for k in APPLICABLE[cls] if k in dep and CONTROLS[k][3]=='detect']
    if p.control_dep=='max': return max(pr,default=0.),max(de,default=0.)
    return 1-float(np.prod([1-x for x in pr])),1-float(np.prod([1-x for x in de]))

@dataclass
class Trans:
    pre:tuple; dst:str; cve:str; cls:str; dep:frozenset; src:str=None   # cve None -> trust / credential transition
@dataclass
class Net:
    states:list; jewels:dict; trans:list; cves:dict   # states[0]='internet'

class Graph:
    """A Net compiled with a Params."""
    def __init__(s,net,p=Params()):
        s.net,s.p=net,p; s.ix={x:i for i,x in enumerate(net.states)}; s.n=len(net.states); s.m=len(net.trans)
        s.labels=sorted({t.cve for t in net.trans if t.cve}); s.li={c:i for i,c in enumerate(s.labels)}; assert len(s.labels)<=64
        s.pre=np.array([sum(1<<s.ix[a] for a in t.pre) for t in net.trans],np.uint64)
        s.dst=np.array([s.ix[t.dst] for t in net.trans],np.int32)
        s.lab=np.array([s.li[t.cve] if t.cve else -1 for t in net.trans],np.int32)
        s.w=np.zeros(s.n)
        for j,w in (p.cw or net.jewels).items(): s.w[s.ix[j]]=w
        s.raw=np.array([score(net.cves[t.cve],p) if t.cve else p.rho0 for t in net.trans])
        cov=np.array([coverage(t.cls,t.dep,p) for t in net.trans]).reshape(-1,2); s.prev,s.det=cov[:,0],cov[:,1]
        s.keep=(1-s.prev)*(1-p.q*s.det); s.rho=s.raw*s.keep
        s.J=[s.ix[j] for j in net.jewels]; s.L=None
    def mask(s,S): return C.c_uint64(sum(1<<s.li[c] for c in S if c in s.li))
    def exact(s,S=(),W=22):
        out=np.zeros(s.n); r=L.exact(s.n,s.m,P(s.pre),P(s.dst),P(s.lab),P(s.rho),s.mask(S),P(out),W)
        if r<0: raise RuntimeError(r)
        return float(s.w@out),out
    def sample(s,nw=4096,seed=1,shared=False):
        s.nw=nw; s.L=np.zeros((s.m,nw),np.uint64); L.seed(C.c_uint64(seed))
        if shared:   # one exploit-success event per CVE, shared by every transition that uses it
            L.live(s.m,P(s.rho),P(s.lab),P(s.raw),P(s.keep),len(s.labels),nw,P(s.L))
        else: L.live(s.m,P(s.rho),None,None,None,0,nw,P(s.L))
        return s
    def mc(s,S=()):
        out=np.zeros(s.n); r=L.mc(s.n,s.m,P(s.pre),P(s.dst),P(s.lab),s.mask(S),P(s.w),s.nw,P(s.L),P(out)); return r,out
    def R(s,S=()): return s.mc(S)[0] if s.L is not None else s.exact(S)[0]
    def reachable(s,S=()):
        S=set(S);on={'internet'};ch=True
        while ch:
            ch=False
            for t,r in zip(s.net.trans,s.rho):
                if t.dst not in on and r>0 and not(t.cve in S) and all(a in on for a in t.pre): on.add(t.dst);ch=True
        return on
    def greedy(s,K,cand=None):
        cand=list(cand or s.labels);S=[]
        while len(S)<K and len(S)<len(cand):
            S.append(min((c for c in cand if c not in S),key=lambda c:(s.R(S+[c]),c)))
        return S
    def static(s): b=s.R();return sorted(s.labels,key=lambda c:(-(b-s.R([c])),c))
    def pmax(s,S=()):
        """Most-likely-route adversary: max over routes of the product of transition scores (AND = product)."""
        S=set(S);v=dict.fromkeys(s.net.states,0.);v['internet']=1.;ch=True
        while ch:
            ch=False
            for t,r in zip(s.net.trans,s.rho):
                if t.cve in S: continue
                x=r*np.prod([v[a] for a in t.pre])
                if x>v[t.dst]+1e-15: v[t.dst]=x;ch=True
        return sum(w*v[j] for j,w in s.net.jewels.items()),v
    def campaign(s,S=(),q=None,A=12,N=200000,seed=5):
        out=np.zeros(2); L.campaign(s.n,s.m,P(s.pre),P(s.dst),P(s.lab),s.mask(S),P(s.raw),P(s.raw*(1-s.prev)),P(s.det),C.c_double(s.p.q if q is None else q),A,P(s.w),C.c_long(N),C.c_uint64(seed),P(out)); return out

def topo(states,trans):
    """Topological order of the states, or None if cyclic."""
    inc={x:set() for x in states}
    for t in trans: inc[t.dst]|=set(t.pre)
    order=[];done=set()
    while len(order)<len(states):
        r=[x for x in states if x not in done and inc[x]<=done]
        if not r: return None
        order.append(r[0]);done.add(r[0])
    return order

# ---------------- construction rules -------------------------------------------------------------
def grants_control(r,override=None):
    if override and r['cve'] in override: return override[r['cve']]
    return vec(r)['I']=='H'
def build(edges,host_cves,deployed,domain_joined,jewels,cves,override=None,domain_admin=(),semantics=True):
    """edges: (src,dst,class).  Applies the pre/post-condition rules of Section 7.2.
    semantics=False reproduces the host-level reading without pre- and post-conditions."""
    T=[];hosts=[h for h in host_cves];U=set()
    av=lambda c:vec(cves[c])['AV']; pr=lambda c:vec(cves[c])['PR']
    if not semantics:
        for a,b,k in edges:
            for c in (host_cves.get(b) or [None]): T.append(Trans((a,),b,c,k,frozenset(deployed.get((a,b),())),a))
        return finish(T,['internet']+hosts+list(jewels),jewels,cves)
    lpe={h:[c for c in cs if av(c) in 'LP' and grants_control(cves[c],override)] for h,cs in host_cves.items()}
    lc={}
    for a,b,k in edges:
        dep=frozenset(deployed.get((a,b),()))
        if b in jewels: T.append(Trans((a,),b,None,k,dep,a));continue
        for c in host_cves.get(b,[]):
            if av(c) in 'LP' or not grants_control(cves[c],override): continue
            need=(a,) if pr(c)=='N' or a in domain_admin else (a,'domcred')
            T.append(Trans(need,b,c,k,dep,a))
        if lpe.get(b):
            if a in domain_admin: T.append(Trans((a,),b,None,'admin_pivot',dep,a))
            else:
                T.append(Trans((a,),b+':user',None,'remote_access',frozenset(),a));U.add(b);lc.setdefault(b,set()).update(dep)
    for b in sorted(U):
        for c in lpe[b]: T.append(Trans((b+':user',),b,c,'priv_esc',frozenset(lc[b]),b))
    for h in domain_joined:
        T.append(Trans((h+':user' if h in U else h,),'domcred',None,'identity',frozenset({'IDM'}),h))
    return finish(T,['internet']+hosts+[b+':user' for b in sorted(U)]+['domcred']+list(jewels),jewels,cves)
def finish(T,states,jewels,cves):
    """Drop states that cannot be reached, transitions out of them, and return edges into an ancestor that dominates their source."""
    while True:
        on={'internet'};ch=True
        while ch:
            ch=False
            for t in T:
                if t.dst not in on and all(a in on for a in t.pre): on.add(t.dst);ch=True
        T=[t for t in T if all(a in on for a in t.pre) and t.dst!='internet']
        # a transition is redundant when its source cannot be reached without its destination
        def reach(no):
            o={'internet'};c=True
            while c:
                c=False
                for t in T:
                    if t.dst not in o and t.dst!=no and all(a in o for a in t.pre): o.add(t.dst);c=True
            return o
        R={x:reach(x) for x in on if x!='internet'}
        T2=[t for t in T if all(a in R[t.dst] for a in t.pre)]
        if len(T2)==len(T): break
        T=T2
    st=[x for x in states if x in on or x in jewels]
    o=topo(st,T)
    return Net(o or st,dict(jewels),T,cves)

# ---------------- reference environment -----------------------------------------------------------
import reference_network as _rn
_ns=vars(_rn)
sh=lambda h:h.replace('-01','').replace('web-portal','web').replace('rdp-','').replace('pan-fw','pan-gp').replace('app-jboss','jboss')
JEWELS=dict(_ns['CROWN_JEWELS']); HOST_CVES={sh(h):v for h,v in _ns['HOST_CVES'].items()}
EDGES=[(sh(a),sh(b),c) for a,b,c in _ns['EDGES']]; DEPLOYED={(sh(a),sh(b)):v for (a,b),v in _ns['DEPLOYED'].items()}
HOST_COUNT={sh(h):v for h,v in _ns['HOST_COUNT'].items()}; REMEDIATION={sh(h):v for h,v in _ns['REMEDIATION'].items()}
DOMAIN_JOINED=['vpn-gw','mail','conf','jump']; DOMAIN_ADMIN=('dc','adcs')
CVES={r['cve']:r for r in json.load(open(os.path.join(DATA,'cve_data.json')))}
# analyst post-condition overrides where the CVSS impact triplet does not describe the attacker's gain
OVERRIDE={'CVE-2023-4966':True,'CVE-2023-21839':True,'CVE-2023-38545':False}
def cost(h):
    n=HOST_COUNT[h];hp,nc,ht,td,rb,prb=REMEDIATION[h]
    return dict(labour=n*hp*2400.,test=nc*ht*1800.,downtime=n*td*rb,risk=prb*4.5e6)
def cve_cost(c): return sum(sum(cost(h).values()) for h,v in HOST_CVES.items() if c in v)
def reference(semantics=True,host_cves=None,cves=None,override=OVERRIDE):
    return build(EDGES,host_cves or HOST_CVES,DEPLOYED,DOMAIN_JOINED,JEWELS,cves or CVES,override,DOMAIN_ADMIN,semantics)
