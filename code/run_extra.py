"""Proximity-multiplier check and path-wise noisy-OR on the privilege-state graph. Writes results/extra.json."""
import math
import networkx as nx
from scipy.stats import kendalltau
from strategies import *
from networks import reassigned
OUT = os.path.join(HERE, '..', 'results')


def select(g, psi=0., mu=.5, K=8):
    """Greedy order by dR * (1 + psi*exp(-mu*(d-1))); psi=0 is the pure reduction. One tie rule for both: CVE identifier."""
    d = nx.single_source_shortest_path_length(proj(g.net), 'internet')
    dep = {c: min(d.get(t.dst, 99) for t in g.net.trans if t.cve == c) for c in g.labels}
    S = []
    while len(S) < min(K, len(g.labels)):
        b = g.R(S)
        z = {c: round((b - g.R(S + [c])) * (1 + psi * math.exp(-mu * (dep[c] - 1))), 14) for c in g.labels if c not in S}
        S.append(min(z, key=lambda c: (-z[c], c)))
    return S


jac = lambda a, b: len(set(a) & set(b)) / len(set(a) | set(b))
res = {}
# --- 1. proximity multiplier -----------------------------------------------------------------------
g = Graph(reference()); B = g.R(); a = select(g); p = select(g, .25)
res['reference'] = dict(pure=a, premium=p, jaccard=jac(a, p), rr=[100 * (1 - g.R(x) / B) for x in (a, p)])
J, loss, same = [], [], 0
for s in range(500):
    n = reassigned(s); h = Graph(n).sample(2048, 100 + s); e = Graph(n).sample(4096, 900000 + s); b = e.R()
    x, y = select(h), select(h, .25)
    J.append(jac(x, y)); loss.append(100 * (e.R(y) - e.R(x)) / b); same += x == y
res['reassigned'] = dict(n=500, jaccard_mean=float(np.mean(J)), jaccard_median=float(np.median(J)), jaccard_p5=float(np.percentile(J, 5)),
                         jaccard_min=min(J), share_unchanged=float(np.mean(np.array(J) == 1)), same_order=same / 500,
                         rr_change=[float(-np.percentile(loss, q)) for q in (97.5, 50, 2.5)], rr_change_mean=float(-np.mean(loss)))
# --- 2. noisy-OR on the privilege-state graph ---------------------------------------------------------
# A path is a chain, so it cannot carry an AND-ed second precondition. The domain credential is therefore
# taken as held, for both methods; everything else is the full model.
net = reference()
T = [Trans((t.pre[0],), t.dst, t.cve, t.cls, t.dep, t.src) for t in net.trans if t.dst != 'domcred']
m = finish(T, [x for x in net.states if x != 'domcred'], net.jewels, net.cves); g = Graph(m); adj = {}
for t, r in zip(m.trans, g.rho): adj.setdefault(t.pre[0], []).append((t.dst, t.cve, r))


def noisy(S=()):
    k = {j: 1. for j in m.jewels}; c = 0; st = [('internet', 1.)]
    while st:
        x, q = st.pop()
        if x in k: k[x] *= 1 - q; c += 1; continue
        st += [(d, q * r) for d, v, r in adj.get(x, []) if v not in S]
    return sum(w * (1 - k[j]) for j, w in m.jewels.items()), {j: 1 - k[j] for j in k}, c


def greedy(f, K=8):
    S = []
    while len(S) < K: S.append(min((v for v in g.labels if v not in S), key=lambda v: (f(S + [v]), v)))
    return S


nB, nP, cnt = noisy(); eB, eP = g.exact()
dn = {v: nB - noisy({v})[0] for v in g.labels}; de = {v: eB - g.R([v]) for v in g.labels}
on, oe = greedy(lambda S: noisy(set(S))[0]), greedy(g.R); Ks = (1, 3, 5, 8); rk = lambda d: sorted(d, key=lambda v: (-d[v], v))
res['noisy_full'] = dict(paths=cnt, R_noisy=nB, R_exact=eB, ratio=nB / eB, ratio_jewel={j: nP[j] / eP[g.ix[j]] for j in nP},
    tau=kendalltau([dn[v] for v in g.labels], [de[v] for v in g.labels]).statistic, rank_noisy=rk(dn), rank_exact=rk(de), order_noisy=on, order_exact=oe, jaccard8=jac(on, oe),
    rr_noisy=[100 * (1 - noisy(set(on[:k]))[0] / nB) for k in Ks], rr_noisy_exact=[100 * (1 - g.R(on[:k]) / eB) for k in Ks], rr_exact=[100 * (1 - g.R(oe[:k]) / eB) for k in Ks])
json.dump(res, open(os.path.join(OUT, 'extra.json'), 'w'), indent=1, default=lambda o: o.item())
print(json.dumps(res, indent=0, default=lambda o: o.item())[:4000])
