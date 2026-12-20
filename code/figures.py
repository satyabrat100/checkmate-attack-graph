"""Figures of the paper, drawn from results/*.json."""
import json,os,sys,numpy as np,matplotlib;matplotlib.use('Agg');import matplotlib.pyplot as plt
from strategies import *
R=os.path.join(HERE,'..','results');F=os.path.join(HERE,'..','figures');os.makedirs(F,exist_ok=True)
r=json.load(open(R+'/case.json'));CK='#B2182B';GR='#6B6B6B'
plt.rcParams.update({'font.size':8,'axes.spines.top':False,'axes.spines.right':False,'axes.titlesize':9,'axes.titlelocation':'left','axes.labelsize':8.5,'xtick.labelsize':8,'ytick.labelsize':8,'legend.frameon':False,'legend.fontsize':8,'savefig.dpi':300,'font.family':'DejaVu Sans'})
FIG={}
def save(fig,n): fig.savefig(f'{F}/{n}.png',bbox_inches='tight',pad_inches=.05);FIG[n]=fig
# --- Figure 1: state graph
net=reference();g=Graph(net)
pos={'internet':(0,4.2),'lb':(1.2,8.4),'web':(2.9,7.5),'pan-gp':(1.45,5.35),'vpn-gw':(1.45,4.25),'mail':(1.4,3.1),'bastion':(1.4,1.9),'mft':(1.2,.7),'api-gw':(4.1,8.7),'jboss':(4.2,6.4),'weblogic':(5.7,8.2),'conf':(5.0,5.1),'domcred':(4.8,2.95),'jump:user':(3.1,1.95),'dc':(6.3,4.0),'adcs':(7.5,5.6),'vcenter':(8.0,3.9),'print':(6.3,6.5),'jump':(7.7,2.4),'file':(6.6,1.2),'rpt-dw':(9.5,8.2),'cbs-db':(9.5,4.7),'pay-sw':(9.5,3.2),'cust-pii':(9.5,.3)}
fig,ax=plt.subplots(figsize=(7.2,4.5));seen=set()
for t in net.trans:
    a=t.pre[0];k=(a,t.dst,bool(t.cve))
    if k in seen: continue
    seen.add(k);ax.annotate('',pos[t.dst],pos[a],arrowprops=dict(arrowstyle='-|>',lw=.8,color='#44617B' if t.cve else '#9A9A9A',ls='-' if t.cve else (0,(4,2)),shrinkA=13,shrinkB={'vcenter':24,'weblogic':27,'domcred':27,'cbs-db':20,'pay-sw':20,'rpt-dw':20,'cust-pii':22,'vpn-gw':22,'pan-gp':18,'jump:user':20}.get(t.dst,14),mutation_scale=8),zorder=1)
for a,b in {('domcred',t.dst) for t in net.trans if len(t.pre)>1}:
    ax.annotate('',pos[b],pos[a],arrowprops=dict(arrowstyle='-|>',lw=.9,color='#B35806',ls=':',shrinkA=13,shrinkB=13,mutation_scale=8),zorder=1)
nm={'jump:user':'jump\n(user)','jump':'jump\n(priv.)','domcred':'domain\ncredential','internet':'Internet'}
for s,(x,y) in pos.items():
    c='#F4C7C3' if s=='internet' else '#F6DC9B' if s in net.jewels else '#FBE3CC' if s=='domcred' else '#E9EEF3'
    ax.text(x,y,nm.get(s,s),ha='center',va='center',fontsize=8,zorder=3,bbox=dict(boxstyle='round,pad=.3',fc=c,ec='#444',lw=.7))
from matplotlib.lines import Line2D
ax.legend(handles=[Line2D([],[],color='#44617B',label='exploit transition'),Line2D([],[],color='#9A9A9A',ls='--',label='trust / credential transition'),Line2D([],[],color='#B35806',ls=':',label='additional AND prerequisite')],loc='upper center',bbox_to_anchor=(.5,-.0),ncol=3)
ax.set_xlim(-.5,10);ax.set_ylim(-.1,9.1);ax.axis('off');save(fig,'fig1')
# --- Figure 2: path noisy-OR against exact inference
v=r['v1'];fig,ax=plt.subplots(1,2,figsize=(7.2,3.0),width_ratios=[1,1.25]);J=['cust-pii','cbs-db','rpt-dw','pay-sw']
for i,j in enumerate(J):
    a,b=v['p_exact'][j],v['p_noisy'][j];ax[0].plot([a,b],[i,i],color='#BBB',lw=2,zorder=1);ax[0].plot(a,i,'o',color=CK,ms=6);ax[0].plot(b,i,'s',color='#44617B',ms=6);ax[0].text(b+.004,i,f'×{b/a:.1f}',va='center',fontsize=8)
ax[0].plot([],[],'o',color=CK,label='exact');ax[0].plot([],[],'s',color='#44617B',label='noisy-OR over paths');ax[0].legend(loc='upper center',bbox_to_anchor=(.45,-.2),ncol=2)
ax[0].set_yticks(range(4),J);ax[0].invert_yaxis();ax[0].set_xlim(0,.125);ax[0].set_xlabel('compromise score p(c)');ax[0].set_title('a  Shared edges are counted repeatedly')
de,dn=v['delta_exact'],v['delta_noisy'];top=sorted(de,key=lambda c:-de[c])[:10];rk=lambda d:{c:i+1 for i,c in enumerate(sorted(d,key=lambda c:-d[c]))};re_,rn=rk(de),rk(dn)
U=sorted(set(top)|set(sorted(dn,key=lambda c:-dn[c])[:10]),key=lambda c:re_[c]);ax[1].set_ylim(max(max(rn[c],re_[c]) for c in U)+.8,.3)
for c in U:
    hi=abs(re_[c]-rn[c])>=3;ax[1].plot([0,1],[rn[c],re_[c]],'-o',color=CK if hi else '#9AA7B2',lw=1.4,ms=4)
    ax[1].text(-.04,rn[c],f'{c[4:]}  {rn[c]}',ha='right',va='center',fontsize=7.5);ax[1].text(1.04,re_[c],f'{re_[c]}  {c[4:]}',va='center',fontsize=7.5)
ax[1].set_xlim(-.55,1.55);ax[1].set_xticks([0,1],['rank, noisy-OR','rank, exact']);ax[1].set_yticks([]);[ax[1].spines[s].set_visible(False) for s in('left','bottom')];ax[1].tick_params(length=0);ax[1].set_title('b  The single-fix ranking changes');save(fig,'fig2')
# --- Figure 3: RR@K
ST=[('Optimum','Optimum (exhaustive)','k','--','',1.3),('Checkmate (greedy)','Checkmate (greedy)',CK,'-','o',2.2),('BAG greedy, control- and threat-blind','BAG greedy, control-\nand threat-blind','#B35806','-','v',1.2),('Max-likelihood route','Max-likelihood route','#1B7837','-','^',1.2),('Betweenness','Betweenness','#2166AC','-','s',1.2),('Path count','Path count','#67A9CF','-','D',1.2),('Min-cut','Min-cut','#762A83','-','P',1.2),('CVSS','CVSS',GR,'-','x',1.2),('CVSS+KEV+EPSS','CVSS+KEV+EPSS','#A0A0A0','--','+',1.2)]
fig,ax=plt.subplots(figsize=(4.6,3.6));K=range(0,9)
for k,l,c,ls,m,w in ST: ax.plot(K,[0]+[x[0] for x in r['metrics'][k]],color=c,ls=ls,marker=m,ms=4.5,lw=w,label=l,zorder=5 if 'Check' in k else 3)
ax.set_xlabel('number of vulnerabilities remediated, K');ax.set_ylabel('reduction in exposure score (%)');ax.set_ylim(0,103);ax.legend(loc='center left',bbox_to_anchor=(1.01,.5));save(fig,'fig3')
# --- Figure 4: gaps over generated networks
fam=[('reassign','Reference topology,\nCVEs reassigned'),('tieredA','Random tiered,\nstudy CVEs'),('tieredB','Random tiered,\nNVD/KEV sample'),('toyctf','CyberBattleSim\ntoy CTF')]
cmp_=[('CVSS','CVSS'),('EPSS','EPSS'),('CVSS+KEV+EPSS','CVSS+KEV+EPSS'),('Path count','Path count'),('Betweenness','Betweenness'),('Min-cut','Min-cut'),('AssetRank','AssetRank'),('BAG greedy, control- and threat-blind','BAG, control- and\nthreat-blind'),('Max-likelihood route','Max-likelihood route'),('Checkmate (static)','Checkmate, static')]
fig,ax=plt.subplots(1,4,figsize=(7.4,3.9),sharey=True)
for a,(f,t) in zip(ax,fam):
    D=json.load(open(f'{R}/gen_{f}.json'));q=D['rows'];ck=np.array([x['rr']['Checkmate (greedy)'][1] for x in q])
    B_=[ck-np.array([x['rr'][k][1] for x in q]) for k,_ in cmp_]
    b=a.boxplot(B_,orientation='horizontal',whis=(5,95),showfliers=False,widths=.6,patch_artist=True,medianprops=dict(color=CK,lw=2))
    for p in b['boxes']: p.set(facecolor='#DCE4EB',edgecolor='#44617B')
    a.axvline(0,color='k',lw=.8);a.set_title(f'{t}\nK = {D["K"][1]}, n = {len(q)}',fontsize=8);a.set_xlim(-30,104);a.set_xticks([0,50,100])
ax[0].set_yticks(range(1,11),[l for _,l in cmp_]);ax[0].invert_yaxis();fig.supxlabel('Checkmate (greedy) minus strategy: exposure-score reduction, percentage points',fontsize=8.5,y=.0);fig.tight_layout(w_pad=.6);save(fig,'fig4')
# --- Figure 5: sensitivity and budget
s=r['sens']['rr'];o=[('Checkmate (nominal order)','Checkmate'),('AssetRank','AssetRank'),('Checkmate (static)','Checkmate, static'),('Max-likelihood route','Max-likelihood route'),('Betweenness','Betweenness'),('Min-cut','Min-cut'),('Path count','Path count'),('CVSS+KEV','CVSS+KEV'),('CVSS','CVSS'),('CVSS+KEV+EPSS','CVSS+KEV+EPSS'),('EPSS','EPSS')]
fig,ax=plt.subplots(1,2,figsize=(7.4,3.3),width_ratios=[1,1.1])
for i,(k,l) in enumerate(o):
    a,m,b=s[k+'|5'];c=CK if k.startswith('Checkmate (nom') else '#44617B';ax[0].plot([a,b],[i,i],color=c,lw=2);ax[0].plot(m,i,'o',color=c,ms=5)
ax[0].set_yticks(range(len(o)),[l for _,l in o]);ax[0].invert_yaxis();ax[0].set_xlim(0,100);ax[0].set_xlabel('exposure-score reduction at K = 5 (%)');ax[0].set_title('a  2,000 joint parameter draws')
bd=r['budget'];X=[int(k)/1e6 for k in bd]
for k,l,c,ls,m in [('optimum','Optimum','k','--',''),('checkmate','Checkmate (cost-aware)',CK,'-','o'),('maxroute','Max-likelihood route','#1B7837','-','^'),('CVSS','CVSS',GR,'-','x'),('CVSS+KEV+EPSS','CVSS+KEV+EPSS','#A0A0A0','--','+'),('pathcount','Path count','#67A9CF','-','D')]: ax[1].plot(X,[bd[b][k] for b in bd],color=c,ls=ls,marker=m,ms=4.5,label=l,lw=2 if k=='checkmate' else 1.2)
ax[1].set_ylim(0,103);ax[1].set_xlim(0,12.5);ax[1].set_xlabel('remediation budget (₹ million)');ax[1].set_ylabel('exposure-score reduction (%)');ax[1].set_title('b  Equal monetary budgets');ax[1].legend(loc='center left',bbox_to_anchor=(1.0,.5));fig.tight_layout();save(fig,'fig5')
