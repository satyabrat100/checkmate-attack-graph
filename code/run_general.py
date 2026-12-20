"""Generalisation study: random tiered networks, CVE reassignment, CyberBattleSim toy CTF. argv: family start stop out"""
import sys,time,itertools
from strategies import *
from networks import *
fam,a,b,out=sys.argv[1],int(sys.argv[2]),int(sys.argv[3]),sys.argv[4];rows=[];skip=0
gen={'tieredA':lambda s:tiered(1000+s,'A'),'tieredB':lambda s:tiered(5000+s,'B'),'reassign':lambda s:reassigned(s),'toyctf':lambda s:toyctf(s)}[fam]
Ks=(1,3,5) if fam=='toyctf' else (3,5,8)
K=max(Ks)
for s in range(a,b):
    try: net=gen(s)
    except AssertionError: skip+=1;continue
    if len({t.cve for t in net.trans if t.cve})>64 or len(net.states)>62: skip+=1;continue
    g=Graph(net);g.sample(2048,100+s);e=Graph(net).sample(4096,900000+s);B,p=e.mc();rng=random.Random(s)
    n=64*4096
    if max(p[j] for j in e.J)*n<400: skip+=1;continue          # exposure too small to resolve by sampling
    rr=lambda S,x=e,b=B:100*(1-x.R(S)/b)
    allc={c for c in net.cves} if fam in('reassign',) else None
    sev_pool=allc or g.labels; rel=on_path(net)
    bag=Graph(net,Params(mapping='cvss_only',controls=False)).sample(2048,100+s)
    O={'Checkmate (greedy)':g.greedy(K),'Checkmate (static)':g.static(),'Max-likelihood route':max_path(g,K),'BAG greedy, control- and threat-blind':bag.greedy(K),'No control model':Graph(net,Params(controls=False)).sample(2048,100+s).greedy(K),'No threat term':Graph(net,Params(mapping='ease_only')).sample(2048,100+s).greedy(K),'Path count':path_count(net,K),'Betweenness':betweenness(net,K),'Min-cut':min_cut(net,K),'AssetRank':asset_rank(net,K)}
    r=dict(seed=s,states=g.n,trans=g.m,cves=len(g.labels),R=B,rr={k:[rr(o[:k_]) for k_ in Ks] for k,o in O.items()})
    for q in SEV:
        os_=[severity(net.cves,q,sev_pool,rng)[:K] for _ in range(5)];r['rr'][q]=[float(np.mean([rr(o[:k_]) for o in os_])) for k_ in Ks]
        os_=[severity(net.cves,q,rel,rng)[:K] for _ in range(5)];r['rr'][q+', reachable only']=[float(np.mean([rr(o[:k_]) for o in os_])) for k_ in Ks]
    # independent campaign metric and a control model drawn afresh (defender's estimates are wrong)
    M=Ks[1];c0=g.campaign(A=30,N=60000);f=lambda S:100*(1-g.campaign(S,A=30,N=60000)[1]/c0[1]);r['c0']=c0[1]
    r['camp']={k:f(O[k][:M]) for k in O};r['camp'].update({q:f(severity(net.cves,q,sev_pool,rng)[:M]) for q in SEV})
    R=np.random.default_rng(s);ctl={k:tuple(np.clip(np.array(CONTROLS[k][4:8])*R.uniform(.7,1.3,4),0,.99)) for k in CONTROLS};kK=R.uniform(.6,1)
    x=Graph(net,Params(kK=kK,kR=R.uniform(kK,1),rho0=R.uniform(.15,.6),q=R.uniform(.1,.9),ctl=ctl)).sample(4096,700000+s);xb=x.R()
    r['mis']={k:rr(O[k][:M],x,xb) for k in O};r['mis'].update({q:rr(severity(net.cves,q,sev_pool,rng)[:M],x,xb) for q in SEV})
    if s%5==0 and len(g.labels)<=45:      # exact best triple by enumeration
        g2=Graph(net).sample(1024,100+s);best=min(itertools.combinations(sorted(rel),3),key=lambda S:g2.R(S)) if len(rel)>=3 else None
        if best: r['opt3']=rr(best)
    r['reach']={k:len(set(net.jewels)&g.reachable())-len(set(net.jewels)&g.reachable(o[:K])) for k,o in O.items()}
    rows.append(r)
json.dump(dict(rows=rows,skip=skip,K=Ks),open(out,'w'),default=lambda o:o.item())
