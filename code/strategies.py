"""Prioritisation strategies. Each returns an ordered list of CVEs."""
import random, math, numpy as np, networkx as nx
from model import *
kvc=lambda r:(r['kev'],r['cvss']); SEV={'CVSS':lambda r:r['cvss'],'CVSS+KEV':kvc,'EPSS':lambda r:r['epss'],'CVSS+KEV+EPSS':lambda r:(r['kev'],r['epss'],r['cvss'])}
def severity(cves,key,pool,rng=None):
    pool=sorted(pool)
    if rng: rng.shuffle(pool)
    return sorted(pool,key=lambda c:SEV[key](cves[c]),reverse=True)
def proj(net,S=()):
    """Host-level projection: one edge per transition from its source state."""
    H=nx.MultiDiGraph();H.add_nodes_from(net.states)
    for i,t in enumerate(net.trans):
        if t.cve not in S: H.add_edge(t.pre[0],t.dst,key=i,cve=t.cve)
    return H
def on_path(net):
    H=proj(net);f=nx.descendants(H,'internet')|{'internet'};b=set(net.jewels)
    for j in net.jewels: b|=nx.ancestors(H,j)
    return {t.cve for t in net.trans if t.cve and t.pre[0] in f and t.dst in b}
def walks(net,S=(),Lmax=12):
    """Number of Internet-to-jewel walks (<=Lmax transitions) through each CVE; equals the path count on a DAG."""
    E=[(t.pre[0],t.dst,t.cve) for t in net.trans if t.cve not in S]
    F=[{'internet':1}];B=[{j:1 for j in net.jewels}]
    for _ in range(Lmax):
        f={};b={}
        for a,d,c in E:
            if a in F[-1]: f[d]=f.get(d,0)+F[-1][a]
            if d in B[-1]: b[a]=b.get(a,0)+B[-1][d]
        F.append(f);B.append(b)
    cf={}
    for i in range(Lmax):
        for k,v in B[i].items(): cf.setdefault(k,[0]*Lmax)[i]=v
    out={}
    for a,d,c in E:
        if not c or d not in cf: continue
        s=0
        for i in range(Lmax):
            x=F[i].get(a,0)
            if x: s+=x*sum(cf[d][:Lmax-i])
        out[c]=out.get(c,0)+s
    total=sum(F[i].get(j,0) for i in range(Lmax+1) for j in net.jewels)
    return out,total
def path_count(net,K):
    S=[]
    while len(S)<K:
        w={c:v for c,v in walks(net,set(S))[0].items() if v>0}
        if not w: break
        S.append(min(w,key=lambda c:(-w[c],c)))
    return S
def betweenness(net,K):
    S=[]
    while len(S)<K:
        H=proj(net,set(S));D=nx.DiGraph()
        for u,v,k,d in H.edges(keys=True,data=True): D.add_edge(u,('x',k));D.add_edge(('x',k),v)
        if 'internet' not in D: break
        b=nx.betweenness_centrality_subset(D,['internet'],[j for j in net.jewels if j in D]);s={}
        for i,t in enumerate(net.trans):
            if t.cve and t.cve not in S: s[t.cve]=s.get(t.cve,0)+b.get(('x',i),0)
        s={c:v for c,v in s.items() if v>0}
        if not s: break
        S.append(min(s,key=lambda c:(-s[c],c)))
    return S
def min_cut(net,K):
    """Unweighted minimum exploit cut separating the entry from all jewels, ordered by path count; path count afterwards."""
    D=nx.DiGraph()
    for t in net.trans:
        if t.cve: D.add_edge(t.pre[0],(t.dst,t.cve,0));D.add_edge((t.dst,t.cve,0),(t.dst,t.cve,1),capacity=1);D.add_edge((t.dst,t.cve,1),t.dst)
        else: D.add_edge(t.pre[0],t.dst)
    for j in net.jewels: D.add_edge(j,'SINK')
    if 'internet' not in D or not nx.has_path(D,'internet','SINK'): return []
    _,(A,B)=nx.minimum_cut(D,'internet','SINK')
    cut={x[1] for x in A if isinstance(x,tuple) and x[2]==0 and (x[0],x[1],1) in B}
    S=[]
    while cut-set(S) and len(S)<K:
        w=walks(net,set(S))[0];c=min(cut-set(S),key=lambda c:(-w.get(c,0),c));S.append(c)
    if len(S)<K:
        while len(S)<K:
            w={c:v for c,v in walks(net,set(S))[0].items() if v>0}
            if not w:break
            S.append(min(w,key=lambda c:(-w[c],c)))
    return S
def asset_rank(net,K,d=.85):
    H=proj(net);R=nx.DiGraph()
    for i,t in enumerate(net.trans): R.add_edge(t.dst,('x',i));R.add_edge(('x',i),t.pre[0])
    w=net.jewels;T=sum(w.values());pr=nx.pagerank(R,alpha=d,personalization={j:w[j]/T for j in w if j in R},max_iter=500);s={}
    for i,t in enumerate(net.trans):
        if t.cve: s[t.cve]=s.get(t.cve,0)+pr[('x',i)]
    return sorted(s,key=lambda c:(-s[c],c))[:K]
def max_path(g,K):
    """Repeatedly patch the CVE that most lowers the weighted most-likely-route score."""
    S=[]
    while len(S)<K:
        b=g.pmax(S)[0]
        if b<=0: break
        S.append(min((c for c in g.labels if c not in S),key=lambda c:(g.pmax(S+[c])[0],c)))
    return S
def ga(g,K,seed=0,pop=60,gen=60):
    """Genetic search over K-subsets (single-objective form of Poolsappasit et al.)."""
    r=random.Random(seed);lab=g.labels;memo={}
    def f(x):
        if x not in memo: memo[x]=g.R(x)
        return memo[x]
    P=[frozenset(r.sample(lab,K)) for _ in range(pop)]
    for _ in range(gen):
        P=sorted(set(P),key=lambda x:(f(x),sorted(x)));E=P[:10];Q=list(E)
        while len(Q)<pop:
            a,b=r.choice(P[:30]),r.choice(P[:30]);u=sorted(a|b);c=set(r.sample(u,K)) 
            if r.random()<.4: c.remove(r.choice(sorted(c)));c.add(r.choice([x for x in lab if x not in c]))
            Q.append(frozenset(c))
        P=Q
    return min(P,key=lambda x:(f(x),sorted(x)))
