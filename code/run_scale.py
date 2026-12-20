"""Cost of exact inference, Monte Carlo and path enumeration as layered acyclic networks grow."""
import time,random
from strategies import *
rows=[]
from networks import rand_controls
for nh,width in [(12,4),(24,5),(40,6),(56,7),(48,10),(48,12),(48,16)]:
    for s in range(12):
        r=random.Random(nh*100+s+1000*width);layers=[[f'h{i}' for i in range(k,min(nh,k+width))] for k in range(0,nh,width)]
        J={'j0':10.,'j1':8.,'j2':5.};ed=[('internet',h,'web_request') for h in layers[0]]
        for k in range(1,len(layers)):
            for h in layers[k]:
                for a in r.sample(layers[k-1],min(len(layers[k-1]),2)): ed.append((a,h,'network_service'))
                if k>1 and r.random()<.2: ed.append((r.choice(layers[k-2]),h,'identity'))
        for j in J:
            for h in r.sample(layers[-1]+layers[-2],2): ed.append((h,j,'data_access'))
        cs=[c for c in sorted(CVES) if vec(CVES[c])['AV']=='N' and vec(CVES[c])['PR']=='N' and vec(CVES[c])['I']=='H']
        hc={h:r.sample(cs,2) for l in layers for h in l}
        net=build(ed,hc,{(a,b):rand_controls(r,c,.6) for a,b,c in ed},[],J,CVES,None,());g=Graph(net)
        fw=np.zeros(g.n);W_=L.exact(g.n,g.m,P(g.pre),P(g.dst),P(g.lab),P(g.rho),C.c_uint64(0),P(fw),26)
        t=time.perf_counter()
        try: R=g.exact(W=26)[0];te=time.perf_counter()-t
        except RuntimeError: R=te=None
        g.sample(4096,1);t=time.perf_counter();M=g.R();tm=time.perf_counter()-t
        rows.append(dict(hosts=nh,width=width,states=g.n,trans=g.m,paths=walks(net,Lmax=40)[1],exact_ms=te and te*1e3,mc_ms=tm*1e3,R=R,mc=M,frontier=W_))
json.dump(rows,open(os.path.join(HERE,'..','results','scale.json'),'w'));print(len(rows))
