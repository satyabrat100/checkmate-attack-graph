// Exact frontier inference, bit-parallel Monte Carlo and a campaign simulator
// for monotone AND/OR attack graphs. gcc -O3 -march=native -shared -fPIC
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
typedef uint64_t u64;
// Transitions t=0..m-1: pre[t] = bitmask of required states (all must hold), dst[t], lab[t] = CVE index or -1
// --- exact: states 0..n-1 in topological order, state 0 is the entry. -----------------------------
// returns P(state v true) for every state. Requires acyclic graph. W=frontier width (returned by plan)
#define MAXN 64
typedef struct{int n,m,W;int slot[MAXN],last[MAXN];int cnt[MAXN];int *in[MAXN];u64 *sm;}Plan;
static int popc(u64 x){return __builtin_popcountll(x);}
int exact(int n,int m,const u64*pre,const int*dst,const int*lab,const double*rho,u64 banned,double*out,int Wmax){
  int last[MAXN];for(int i=0;i<n;i++)last[i]=-1;
  for(int t=0;t<m;t++)for(int s=0;s<n;s++)if(pre[t]>>s&1){ if(s>=dst[t])return -1; if(dst[t]>last[s])last[s]=dst[t];}
  int slot[MAXN],used=1,W=1;slot[0]=0;out[0]=1;
  size_t cap=(size_t)1<<Wmax; double*c=calloc(cap,8); c[1]=1;
  int *T=malloc(m*sizeof(int));u64 *sm=malloc(m*8);
  for(int v=1;v<n;v++){
    int k=0;for(int t=0;t<m;t++)if(dst[t]==v&&!(lab[t]>=0&&(banned>>lab[t]&1))&&rho[t]>0){u64 q=0;for(int s=0;s<n;s++)if(pre[t]>>s&1)q|=(u64)1<<slot[s];sm[k]=q;T[k++]=t;}
    int keep=last[v]>=0; int b=0;
    if(keep){while(used>>b&1)b++; if(b>=Wmax){free(c);free(T);free(sm);return -2;} if(b+1>W)W=b+1; slot[v]=b;}
    size_t sz=(size_t)1<<W; double p=0;
    for(size_t x=0;x<sz;x++){double w=c[x]; if(w==0||(keep&&(x>>b&1)))continue;
      double q=1;for(int i=0;i<k;i++)if((x&sm[i])==sm[i])q*=1-rho[T[i]];
      p+=w*(1-q); if(keep){c[x]=w*q;c[x|((size_t)1<<b)]=w*(1-q);} }
    out[v]=p; if(keep)used|=1<<b;
    for(int s=0;s<v;s++)if(last[s]==v){int q=slot[s];size_t Q=(size_t)1<<q;for(size_t x=0;x<sz;x++)if(x&Q&&c[x]!=0){c[x^Q]+=c[x];c[x]=0;}used&=~(1<<q);}
  }
  free(c);free(T);free(sm);return W;
}
// exhaustive optimum: minimise sum w*p over all K-subsets of cand, for each K=1..Kmax
void optimum(int n,int m,const u64*pre,const int*dst,const int*lab,const double*rho,const double*w,const int*cand,int nc,int Kmax,int Wmax,double*best,u64*arg){
  double p[MAXN];
  for(int K=1;K<=Kmax;K++){best[K-1]=1e18;int idx[64];for(int i=0;i<K;i++)idx[i]=i;
    while(1){u64 b=0;for(int i=0;i<K;i++)b|=(u64)1<<cand[idx[i]];
      exact(n,m,pre,dst,lab,rho,b,p,Wmax);double r=0;for(int s=0;s<n;s++)r+=w[s]*p[s];
      if(r<best[K-1]-1e-15){best[K-1]=r;arg[K-1]=b;}
      int i=K-1;while(i>=0&&idx[i]==nc-K+i)i--;if(i<0)break;idx[i]++;for(int j=i+1;j<K;j++)idx[j]=idx[j-1]+1;}}
}
// all-subset exposure table for the candidate set (2^nc), used for knapsack optimum
void table(int n,int m,const u64*pre,const int*dst,const int*lab,const double*rho,const double*w,const int*cand,int nc,int Wmax,float*R,const double*cost,double cmax){
  double p[MAXN];
  for(u64 x=0;x<((u64)1<<nc);x++){double cc=0;for(int i=0;i<nc;i++)if(x>>i&1)cc+=cost[i];if(cc>cmax){R[x]=1e9f;continue;}u64 b=0;for(int i=0;i<nc;i++)if(x>>i&1)b|=(u64)1<<cand[i];exact(n,m,pre,dst,lab,rho,b,p,Wmax);double r=0;for(int s=0;s<n;s++)r+=w[s]*p[s];R[x]=r;}
}
// --- bit-parallel Monte Carlo ----------------------------------------------------------------------
static u64 S[4];static inline u64 rotl(u64 x,int k){return(x<<k)|(x>>(64-k));}
static inline u64 nxt(){u64 r=rotl(S[1]*5,7)*9,t=S[1]<<17;S[2]^=S[0];S[3]^=S[1];S[1]^=S[2];S[0]^=S[3];S[2]^=t;S[3]=rotl(S[3],45);return r;}
void seed(u64 s){for(int i=0;i<4;i++){s+=0x9e3779b97f4a7c15ull;u64 z=s;z=(z^(z>>30))*0xbf58476d1ce4e5b9ull;z=(z^(z>>27))*0x94d049bb133111ebull;S[i]=z^(z>>31);}}
static inline double uni(){return(nxt()>>11)*0x1.0p-53;}
// words of Bernoulli(p) bits, built from the 32-bit binary expansion of p
static void bern(double p,u64*o,int nw){uint32_t q=p>=1?0xffffffffu:(uint32_t)(p*4294967296.0);
  if(p>=1){memset(o,255,nw*8);return;} if(p<=0){memset(o,0,nw*8);return;}
  int tz=__builtin_ctz(q|0x80000000u);
  for(int i=0;i<nw;i++){u64 x=0;for(int b=tz;b<32;b++){u64 r=nxt();x=(q>>b&1)?(x|r):(x&r);}o[i]=x;}}
// live[m*nw]: transition live bits. If grp[t]>=0 the exploit event a[t] is shared by all transitions of that group.
void live(int m,const double*rho,const int*grp,const double*a,const double*b,int ng,int nw,u64*L){
  if(!grp){for(int t=0;t<m;t++)bern(rho[t],L+(size_t)t*nw,nw);return;}
  u64*G=malloc((size_t)(ng>0?ng:1)*nw*8);char*done=calloc(ng+1,1);
  for(int t=0;t<m;t++)if(grp[t]>=0&&!done[grp[t]]){bern(a[t],G+(size_t)grp[t]*nw,nw);done[grp[t]]=1;}
  for(int t=0;t<m;t++){u64*l=L+(size_t)t*nw;if(grp[t]<0)bern(rho[t],l,nw);else{bern(b[t],l,nw);u64*g=G+(size_t)grp[t]*nw;for(int i=0;i<nw;i++)l[i]&=g[i];}}
  free(G);free(done);}
// reachability to fixpoint; works on cyclic graphs. returns weighted exposure, p[] per state
double mc(int n,int m,const u64*pre,const int*dst,const int*lab,u64 banned,const double*w,int nw,const u64*L,double*p){
  static __thread u64*X=0;static __thread size_t cap=0;if(cap<(size_t)n*nw){free(X);cap=(size_t)n*nw;X=aligned_alloc(64,(cap*8+63)/64*64);}
  memset(X,0,(size_t)n*nw*8);memset(X,255,nw*8);
  for(int it=0;it<n;it++){u64 ch=0;for(int t=0;t<m;t++){if(lab[t]>=0&&(banned>>lab[t]&1))continue;
      u64*d=X+(size_t)dst[t]*nw;const u64*l=L+(size_t)t*nw;u64 q=pre[t];int s1=__builtin_ctzll(q);q&=q-1;const u64*a=X+(size_t)s1*nw;u64 c=0;
      if(!q){for(int i=0;i<nw;i++){u64 z=d[i]|(a[i]&l[i]);c|=z^d[i];d[i]=z;}}
      else{const u64*b=X+(size_t)__builtin_ctzll(q)*nw;for(int i=0;i<nw;i++){u64 z=d[i]|(a[i]&b[i]&l[i]);c|=z^d[i];d[i]=z;}}
      ch|=c;} if(!ch)break;}
  double r=0;for(int s=0;s<n;s++){if(w[s]==0&&!p)continue;long k=0;u64*x=X+(size_t)s*nw;for(int i=0;i<nw;i++)k+=popc(x[i]);double q=k/(64.0*nw);if(p)p[s]=q;r+=w[s]*q;}return r;}
// --- campaign simulator ------------------------------------------------------------------------------
// Attacker holds a set of states, repeatedly tries an untried enabled transition chosen with probability
// proportional to pick[t]; success prob succ[t]; each attempt is detected with prob det[t], and a detected
// campaign is evicted as a whole with prob q before the next attempt. At most A attempts.
void campaign(int n,int m,const u64*pre,const int*dst,const int*lab,u64 banned,const double*pick,const double*succ,const double*det,double q,int A,const double*w,long N,u64 sd,double*out){
  seed(sd);double any=0,loss=0;
  for(long r=0;r<N;r++){u64 st=1,tried[4]={0,0,0,0};double l=0;int hit=0;
    for(int a=0;a<A;a++){double tot=0;int e[256],k=0;
      for(int t=0;t<m;t++){if((lab[t]>=0&&(banned>>lab[t]&1))||(tried[t>>6]>>(t&63)&1)||(st>>dst[t]&1)||(pre[t]&~st))continue;e[k++]=t;tot+=pick[t];}
      if(!k||tot<=0)break;double u=uni()*tot;int t=e[k-1];for(int i=0;i<k;i++){u-=pick[e[i]];if(u<=0){t=e[i];break;}}
      tried[t>>6]|=(u64)1<<(t&63);
      if(uni()<succ[t]){st|=(u64)1<<dst[t];if(w[dst[t]]>0){l+=w[dst[t]];hit=1;}}
      if(uni()<det[t]*q)break;}
    any+=hit;loss+=l;}
  out[0]=any/N;out[1]=loss/N;}
