"""All results on the 18-host reference network. Writes results/case.json and CSV tables."""
import sys,time,itertools,csv,math
from strategies import *
from scipy.stats import kendalltau
OUT=os.path.join(HERE,'..','results');os.makedirs(OUT,exist_ok=True);res={};KM=8
net=reference();g=Graph(net);B,p=g.exact();pool=sorted(CVES);res['R']=B;res['p']={j:p[g.ix[j]] for j in net.jewels}
res['size']=dict(states=g.n,trans=g.m,labels=g.labels,paths=walks(net)[1])
# --- 1. host-level model: path noisy-OR against exact inference ------------------------------------
def v1graph():
    n=reference(semantics=False);h=Graph(n,Params(mapping='full'));cap={'Harden':1.,'Isolate':.95,'Detect':.5,'Evict':.3}
    app={**APPLICABLE};v=[]
    tac={k:CONTROLS[k][2] for k in CONTROLS};tac['IPS']='Detect'
    for t,r in zip(n.trans,h.raw): v.append(r*np.prod([1-min(float(np.prod(CONTROLS[k][4:8])),cap[tac[k]]) for k in app[t.cls] if k in t.dep]))
    h.rho=np.array(v);return h
h=v1graph()
adj={}
for t,r in zip(h.net.trans,h.rho): adj.setdefault(t.pre[0],[]).append((t.dst,t.cve,r))
def paths(S,D):
    q={j:1. for j in h.net.jewels};cnt=0
    def go(x,seen,k,pr):
        nonlocal cnt
        if x in q: q[x]*=1-pr;cnt+=1;return
        if k>=D: return
        for d,c,r in adj.get(x,[]):
            if d in seen or c in S: continue
            go(d,seen|{d},k+1,pr*r)
    go('internet',{'internet'},0,1.);pj={j:1-x for j,x in q.items()};return sum(h.net.jewels[j]*pj[j] for j in pj),pj,cnt
nB,nP,nc=paths(set(),9);eB,ep=h.exact();v={}
v['paths'],v['R_noisy'],v['R_exact']=nc,nB,eB;v['p_noisy']=nP;v['p_exact']={j:ep[h.ix[j]] for j in h.net.jewels}
v['depth']={D:paths(set(),D)[0::2] for D in (2,3,4,5,6,7,8,9,10,12)}
dn={c:nB-paths({c},9)[0] for c in h.labels};de={c:eB-h.R([c]) for c in h.labels}
v['tau_rank']=kendalltau([dn[c] for c in h.labels],[de[c] for c in h.labels]).statistic
def gr(f,K=8):
    S=[]
    while len(S)<K: S.append(min((c for c in h.labels if c not in S),key=lambda c:(f(S+[c]),c)))
    return S
gn=gr(lambda S:paths(set(S),9)[0]);ge=gr(h.R);v['greedy_noisy'],v['greedy_exact']=gn,ge
v['rr_noisy']=[100*(1-paths(set(gn[:k]),9)[0]/nB) for k in range(1,9)];v['rr_noisyorder_exact']=[100*(1-h.R(gn[:k])/eB) for k in range(1,9)];v['rr_exact']=[100*(1-h.R(ge[:k])/eB) for k in range(1,9)]
v['delta_noisy'],v['delta_exact']=dn,de
for nm,key in (('CVSS','CVSS'),('EPSS','EPSS'),('CVSS+KEV+EPSS','CVSS+KEV+EPSS')):
    o=severity(CVES,key,pool);v['sev_'+nm]=[[100*(1-paths(set(o[:k]),9)[0]/nB) for k in range(1,9)],[100*(1-h.R(o[:k])/eB) for k in range(1,9)]]
v['reach8']=sorted(set(h.net.jewels)-h.reachable(gn[:8]));v['reach6']=sorted(set(h.net.jewels)-h.reachable(gn[:6]))
res['v1']=v
# --- 2. inference check and cost --------------------------------------------------------------------
t=time.perf_counter();[g.exact() for _ in range(200)];te=(time.perf_counter()-t)/200
W=np.zeros(g.n);width=L.exact(g.n,g.m,P(g.pre),P(g.dst),P(g.lab),P(g.rho),C.c_uint64(0),P(W),22)
g.sample(16384,11);t=time.perf_counter();mR,mp=g.mc();tm=time.perf_counter()-t;g.L=None
res['inference']=dict(exact_ms=te*1e3,width=width,mc_ms=tm*1e3,mc_n=16384*64,mc_R=mR,mc_p={j:mp[g.ix[j]] for j in net.jewels})
# --- 3. ranking and strategies ----------------------------------------------------------------------
H=proj(net);depth=nx.single_source_shortest_path_length(H,'internet');w=walks(net)[0];d1={c:B-g.R([c]) for c in g.labels}
dep={c:min(depth[t.dst] for t in net.trans if t.cve==c) for c in g.labels};tr=Params()
res['rank']=[dict(cve=c,cvss=CVES[c]['cvss'],av=vec(CVES[c])['AV'],kev=CVES[c]['kev'],epss=CVES[c]['epss'],ease=ease(CVES[c]),tau=tau(CVES[c],tr),score=score(CVES[c],tr),depth=dep.get(c),paths=w.get(c,0),dR=d1.get(c,0.),cost=cve_cost(c),cut=sorted(set(net.jewels)-g.reachable([c]))) for c in sorted(pool,key=lambda c:(-d1.get(c,0),c))]
TOL=.01
def greedy_tie(K,tol=TOL):
    S=[]
    while len(S)<K:
        b=g.R(S);z={c:b-g.R(S+[c]) for c in g.labels if c not in S};m=max(z.values());S.append(min((c for c in z if z[c]>=m*(1-tol)),key=lambda c:(dep[c],-z[c],c)))
    return S
def greedy_prem(K,psi=.25,mu=.5):
    S=[]
    while len(S)<K:
        b=g.R(S);S.append(min((c for c in g.labels if c not in S),key=lambda c:(-round((b-g.R(S+[c]))*(1+psi*math.exp(-mu*(dep[c]-1))),14),c)))
    return S
G0=g.greedy(KM);CK=greedy_tie(KM)
nc_=len(g.labels);best=np.zeros(KM);arg=np.zeros(KM,np.uint64);cand=np.arange(nc_,dtype=np.int32)
t=time.perf_counter();L.optimum(g.n,g.m,P(g.pre),P(g.dst),P(g.lab),P(g.rho),P(g.w),P(cand),nc_,KM,22,P(best),P(arg));res['opt_s']=time.perf_counter()-t
opt=[[g.labels[i] for i in range(nc_) if int(a)>>i&1] for a in arg]
bag=Graph(net,Params(mapping='cvss_only',controls=False));rel=on_path(net)
ORD={'Checkmate (greedy)':CK,'Checkmate (static)':g.static()[:KM],'Max-likelihood route':max_path(g,KM),'BAG greedy, control- and threat-blind':bag.greedy(KM),
 'Path count':path_count(net,KM),'Betweenness':betweenness(net,KM),'Min-cut':min_cut(net,KM),'AssetRank':asset_rank(net,KM)}
SETS={k:[v_[:i] for i in range(1,KM+1)] for k,v_ in ORD.items()}
SETS['Optimum']=opt;SETS['GA on BAG (Poolsappasit-style)']=[sorted(ga(bag,k,seed=k)) for k in range(1,KM+1)];SETS['GA on Checkmate objective']=[sorted(ga(g,k,seed=k)) for k in range(1,KM+1)]
rng=random.Random(1);RND={}
for s in SEV:
    RND[s]=[severity(CVES,s,pool,rng)[:KM] for _ in range(200)]
    RND[s+', reachable only']=[severity(CVES,s,rel,rng)[:KM] for _ in range(200)]
shared=Graph(net).sample(8192,21,shared=True);pm0=g.pmax()[0];NC=1000000;c0=g.campaign(A=12,N=NC);c40=g.campaign(A=40,N=NC);res['campaign40']=c40.tolist();sh0=shared.R();h0=eB
v2perm=Graph(reference(override={c:True for c in CVES}))  # permissive post-conditions
perm0=v2perm.R();memo={}
def metrics(S):
    k=tuple(sorted(S))
    if k not in memo:
        c=g.campaign(S,A=12,N=NC);d=g.campaign(S,A=40,N=NC);memo[k]=[100*(1-g.R(S)/B),100*(1-g.pmax(S)[0]/pm0),100*(1-c[1]/c0[1]),100*(1-d[1]/c40[1]),100*(1-shared.R(S)/sh0),100*(1-v2perm.R(S)/perm0),len(set(net.jewels)-g.reachable(S))]
    return memo[k]
M={k:[metrics(x) if len(x) in(3,5,8) else [100*(1-g.R(x)/B)]+[0]*6 for x in v_] for k,v_ in SETS.items()}
for s,os_ in RND.items():
    RR=[[100*(1-g.R(o[:k])/B) for k in range(1,KM+1)] for o in os_]
    M[s]=np.mean([[metrics(o[:k]) if k in(3,5,8) else [0]*7 for k in range(1,KM+1)] for o in os_[:12]],0).tolist()
    for k in range(KM): M[s][k][0]=float(np.mean([r[k] for r in RR]))
    res.setdefault('tie_range',{})[s]=[[min(r[k] for r in RR),max(r[k] for r in RR)] for k in range(KM)]
res['metrics']=M;res['orders']=ORD;res['optimum']=opt;res['ga']={k:SETS[k] for k in SETS if k.startswith('GA')};res['greedy_pure']=G0
res['campaign0']=c0.tolist();res['pmax0']=pm0;res['shared0']=sh0;res['perm0']=perm0;res['on_path']=sorted(rel)
res['sev_orders']={s:severity(CVES,s,pool)[:KM] for s in SEV}
# --- 4. ablations: order chosen by a reduced model, scored by the full one ------------------------------
ab={'Full model':CK,'No re-evaluation (static)':g.static()[:KM],'No control model':Graph(net,Params(controls=False)).greedy(KM),'No threat term (ease only)':Graph(net,Params(mapping='ease_only')).greedy(KM),
 'No criticality weights':Graph(net,Params(cw={j:1. for j in net.jewels})).greedy(KM),'Proximity premium (psi=0.25) as multiplier':greedy_prem(KM),'No proximity tie-break':G0,'Reachability only (path count)':ORD['Path count']}
res['ablation']={k:dict(order=o,rr=[100*(1-g.R(o[:k_])/B) for k_ in range(1,KM+1)]) for k,o in ab.items()}
# alternative score mappings and control dependence, each with its own baseline
res['mapping']={}
base=set(CK)
for nm,q in {'Conditional ease x tau (used)':Params(),'Full CVSS exploitability x tau (AV and PR kept)':Params(mapping='full'),'tau only':Params(mapping='tau_only'),'CVSS exploitability only':Params(mapping='cvss_only'),'Fully dependent controls (max)':Params(control_dep='max'),'No interruption (q=0)':Params(q=0.),'Certain interruption (q=1)':Params(q=1.)}.items():
    x=Graph(net,q);b=x.R();o=x.greedy(KM);dx=[b-x.R([c]) for c in g.labels]
    res['mapping'][nm]=dict(R=b,order=o,tau=kendalltau(dx,[d1[c] for c in g.labels]).statistic,jac=len(set(o)&base)/len(set(o)|base),rr_nominal=100*(1-x.R(CK)/b),rr_own=100*(1-x.R(o)/b),rr_cvss=float(np.mean([100*(1-x.R(o_)/b) for o_ in RND['CVSS']])),rr_trip=float(np.mean([100*(1-x.R(o_)/b) for o_ in RND['CVSS+KEV+EPSS']])))
# --- 5. interruption sweep (detection) and ceiling sweep ---------------------------
res['qsweep']=[(q,Graph(net,Params(q=q)).R(),Graph(net,Params(q=q)).greedy(KM)) for q in np.linspace(0,1,11)]
def capsweep(L_):
    cap={'Harden':1.,'Isolate':.95,'Detect':L_,'Evict':.3};n=h.net;x=Graph(n,Params(mapping='full'));tac={k:CONTROLS[k][2] for k in CONTROLS};tac['IPS']='Detect'
    x.rho=np.array([r*np.prod([1-min(float(np.prod(CONTROLS[k][4:8])),cap[tac[k]]) for k in APPLICABLE[t.cls] if k in t.dep]) for t,r in zip(n.trans,x.raw)]);return x.R()
res['capsweep']={c:capsweep(c) for c in (.2,.3,.4,.45,.5,.6,.75,.95)}
# --- 6. cost budgets -----------------------------------------------------------------------------------------
costs={c:cve_cost(c) for c in pool};use=[c for c in g.labels if d1[c]>1e-12];T0=time.perf_counter()
tab=np.zeros(1<<len(use),np.float32);useT=sorted(use,key=lambda c:-d1[c])[:25];cd=np.array([g.li[c] for c in useT],np.int32)
L.table(g.n,g.m,P(g.pre),P(g.dst),P(g.lab),P(g.rho),P(g.w),P(cd),len(useT),22,P(tab),P(np.array([costs[c] for c in useT])),C.c_double(12e6));cs=np.zeros(1)
for c in useT: cs=np.concatenate([cs,cs+costs[c]])
tab=tab[:len(cs)];res['budget']={};res['budget_candidates']=len(useT);res['budget_omitted']=sorted(set(use)-set(useT))
def fill(o,Bu):
    S=[];s=0
    for c in o:
        if s+costs[c]<=Bu: S.append(c);s+=costs[c]
    return S
def ratio(Bu):
    S=[];s=0
    while True:
        b=g.R(S);z=[((b-g.R(S+[c]))/costs[c],c) for c in g.labels if c not in S and s+costs[c]<=Bu];z=[x for x in z if x[0]>1e-12]
        if not z: break
        c=max(z)[1];S.append(c);s+=costs[c]
    return S
def gain(Bu):
    S=[];s=0
    while True:
        b=g.R(S);z=[(b-g.R(S+[c]),c) for c in g.labels if c not in S and s+costs[c]<=Bu];z=[x for x in z if x[0]>1e-12]
        if not z: break
        c=max(z)[1];S.append(c);s+=costs[c]
    return S
for Bu in (1e6,2e6,3e6,5e6,8e6,12e6):
    ok=np.where(cs<=Bu)[0];i=ok[np.argmin(tab[ok])];oS=[useT[j] for j in range(len(useT)) if i>>j&1]
    a,b_=ratio(Bu),gain(Bu);ck=min((a,b_),key=g.R);rr=lambda S:100*(1-g.R(S)/B)
    res['budget'][int(Bu)]=dict(optimum=rr(oS),opt_set=oS,checkmate=rr(ck),set=ck,ratio=rr(a),gain=rr(b_),maxroute=rr(fill(max_path(g,20),Bu)),pathcount=rr(fill(path_count(net,20),Bu)),**{s:float(np.mean([rr(fill(severity(CVES,s,pool,rng),Bu)) for _ in range(40)])) for s in SEV})
res['cost']={c:costs[c] for c in pool}
# --- 7. EPSS snapshots ------------------------------------------------------------------------------------------
res['epss']={}
for d,e in json.load(open(os.path.join(DATA,'epss_snapshots.json'))).items():
    if len(e)<30 or e['CVE-2021-44228']==0: continue
    cv={c:{**r,'epss':e[c]} for c,r in CVES.items()};x=Graph(reference(cves=cv));b=x.R();o=x.greedy(KM)
    eo=[severity(cv,'EPSS',pool,rng)[:KM] for _ in range(50)]
    res['epss'][d]=dict(R=b,order=o,jac=len(set(o)&base)/len(set(o)|base),tau=kendalltau([b-x.R([c]) for c in g.labels],[d1[c] for c in g.labels]).statistic,rr_nominal=100*(1-x.R(CK)/b),rr_own=100*(1-x.R(o)/b),rr_epss=float(np.mean([100*(1-x.R(o_)/b) for o_ in eo])))
res['epss_dates']=list(res['epss'])
# --- 8. joint parameter perturbation -------------------------------------------------------------------------------
r=np.random.default_rng(2026);N=2000;S_={'Checkmate (nominal order)':CK,'Checkmate (static)':g.static()[:KM],'Max-likelihood route':ORD['Max-likelihood route'],'Min-cut':ORD['Min-cut'],'Path count':ORD['Path count'],'Betweenness':ORD['Betweenness'],'AssetRank':ORD['AssetRank']}
draw={(k,z):[] for k in list(S_)+list(SEV)+['Checkmate (re-run)'] for z in(3,5,8)};T=[];J8=[];J3=[];R_=[];first=[]
for n in range(N):
    kK=r.uniform(.6,1);ctl={k:tuple(np.clip(np.array(CONTROLS[k][4:8])*r.uniform(.7,1.3,4),0,.99)) for k in CONTROLS}
    q=Params(kK=kK,kR=r.uniform(kK,1),rho0=r.uniform(.15,.6),q=r.uniform(.1,.9),ctl=ctl,cw={j:w_*r.uniform(.6,1.4) for j,w_ in net.jewels.items()})
    x=Graph(net,q);b=x.R();R_.append(b);rr=lambda S:100*(1-x.R(S)/b)
    o=x.greedy(KM)
    for z in(3,5,8):
        for k,o_ in {**S_,**{s:RND[s][n%200] for s in SEV},'Checkmate (re-run)':o}.items(): draw[k,z].append(rr(o_[:z]))
    J8.append(len(set(o)&base)/len(set(o)|base));J3.append(len(set(o[:3])&set(CK[:3])));first.append(o[0]==CK[0])
    T.append(kendalltau([b-x.R([c]) for c in g.labels],[d1[c] for c in g.labels]).statistic)
Q=lambda a:[float(np.percentile(a,z)) for z in(2.5,50,97.5)]
ckn={z:np.array(draw['Checkmate (nominal order)',z]) for z in(3,5,8)}
res['sens']=dict(N=N,rr={f'{k}|{z}':Q(v_) for (k,z),v_ in draw.items()},win={f'{k}|{z}':float(np.mean(ckn[z]>np.array(v_)+1e-9)) for (k,z),v_ in draw.items()},tau=Q(T),jac8=Q(J8),top3=float(np.mean(J3)),first=float(np.mean(first)),R=Q(R_))
np.savez(os.path.join(OUT,'sens_draws.npz'),**{f'{k}|{z}'.replace('/','_'):np.array(v_) for (k,z),v_ in draw.items()},tau=T,jac=J8)
json.dump(res,open(os.path.join(OUT,'case.json'),'w'),indent=1,default=lambda o:o.item() if hasattr(o,'item') else str(o))
# --- supplementary CSVs
with open(os.path.join(OUT,'S1_transitions.csv'),'w',newline='') as f:
    q=csv.writer(f);q.writerow(['precondition_states','postcondition_state','cve','class','deployed_controls','score','prevention','detection','effective_score'])
    for t,a,b_,c,d in zip(net.trans,g.raw,g.prev,g.det,g.rho): q.writerow([' AND '.join(t.pre),t.dst,t.cve or 'trust',t.cls,' '.join(sorted(t.dep)),round(a,4),round(b_,4),round(c,4),round(d,4)])
with open(os.path.join(OUT,'S2_cost_inputs.csv'),'w',newline='') as f:
    q=csv.writer(f);q.writerow(['host','instances','patch_h','test_cycles','test_h','downtime_h','business_rate_inr_h','rollback_prob','labour','test','downtime','change_risk','total_inr','cves'])
    for h_ in HOST_CVES: c=cost(h_);q.writerow([h_,HOST_COUNT[h_],*REMEDIATION[h_],*[round(x) for x in c.values()],round(sum(c.values())),' '.join(HOST_CVES[h_])])
with open(os.path.join(OUT,'S3_vulnerabilities.csv'),'w',newline='') as f:
    q=csv.DictWriter(f,res['rank'][0].keys());q.writeheader();q.writerows(res['rank'])
print('done')
