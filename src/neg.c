/* NIP-77 negentropy, protocol version 0x61.
 *
 * The reconciled set (timestamp,id records sorted, plus
 * prefix sums of ids for O(1) range fingerprints) is cached
 * per filter and shared between sessions; it is rebuilt only
 * when the store version changes. A session therefore costs
 * no scan and no sort after the first one.
 */
#include "neg.h"
#include "buf.h"
#include "hex.h"
#include "search.h"
#include "sha256.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define NEG_VERSION 0x61
#define IDLIST_THRESHOLD 16
#define BUCKETS 16

typedef struct {
  int64_t ts;
  uint8_t id[32];
} record;

typedef struct neg_set {
  record *recs;
  size_t n;
  uint32_t *sums; /* (n+1)*8 limbs, prefix sums mod 2^256 */
  char *key;
  uint64_t version;
  int refs;
  struct neg_set *next;
} neg_set;

static pthread_mutex_t cache_mu=PTHREAD_MUTEX_INITIALIZER;
static neg_set *cache_head=NULL;

struct neg_session {
  neg_set *set;
  char **sent; /* "from->to" bound keys already sent as IdList */
  int nsent, capsent;
};

static int record_cmp(const void *a,const void *b){
  const record *ra=a,*rb=b;
  if(ra->ts!=rb->ts) return ra->ts<rb->ts?-1:1;
  return memcmp(ra->id,rb->id,32);
}

/* NIP-50 terms live in the content, not the metadata.
 * Read lock held. */
static int neg_search_ok(store *s,const filter *f,int32_t idx){
  if(!f->search) return 1;
  size_t rawlen; int32_t pin;
  const char *raw=store_get_raw_borrow_idx(s,idx,&rawlen,&pin);
  if(!raw) return 0;
  int ok=search_score_raw(f->search,raw,rawlen)>0;
  store_raw_release(s,raw,pin);
  return ok;
}
static neg_set *set_build(store *s,const filter *f,const char *key,
                          uint64_t version,const viewer *viewer){
  neg_set *set=calloc(1,sizeof(neg_set));
  set->key=strdup(key);
  set->version=version;
  set->refs=1;
  int64_t now=(int64_t)time(NULL);
  size_t cap=0;
  store_rdlock(s);
  /* Drive candidates from the RAM index vectors (tag, then
   * author, then kind) instead of a disk iterator: a cold
   * iterator seek over many SST files, worse while compaction
   * runs after ingest, cost tens of ms to build a tiny set and
   * dominated neg_light_90 (100 sessions, first build per
   * recipient). RAM vectors cost microseconds at any time. */
  const int32_t **vecs=NULL; size_t *vlens=NULL; int nvecs=0;
  if(f->ntags>0){
    vecs=calloc(f->tags[0].nvals?f->tags[0].nvals:1,sizeof(int32_t*));
    vlens=calloc(f->tags[0].nvals?f->tags[0].nvals:1,sizeof(size_t));
    for(int i=0;i<f->tags[0].nvals;i++)
      vecs[nvecs]=store_index_tag(s,f->tags[0].name,
                                   f->tags[0].vals[i],&vlens[nvecs]),
      nvecs++;
  } else if(f->nauthors>0){
    vecs=calloc(f->nauthors,sizeof(int32_t*));
    vlens=calloc(f->nauthors,sizeof(size_t));
    for(int i=0;i<f->nauthors;i++){
      uint8_t pub[32];
      if(hex_decode(f->authors[i],strlen(f->authors[i]),pub,32)==0)
        vecs[nvecs]=store_index_author(s,pub,&vlens[nvecs]),nvecs++;
    }
    if(!nvecs){ free(vecs); free(vlens); vecs=NULL; vlens=NULL; }
  } else if(f->nkinds){
    vecs=calloc(f->nkinds,sizeof(int32_t*));
    vlens=calloc(f->nkinds,sizeof(size_t));
    for(int i=0;i<f->nkinds;i++)
      vecs[nvecs]=store_index_kind(s,f->kinds[i],&vlens[nvecs]),nvecs++;
  }
  if(vecs){
    size_t nmeta; const meta *metas=store_metas(s,&nmeta);
    for(int i=0;i<nvecs;i++){
      for(size_t j=0;j<vlens[i];j++){
        const meta *m=&metas[vecs[i][j]];
        if(!filter_match(f,m,now)||!privacy_visible(viewer,m)||
           !neg_search_ok(s,f,vecs[i][j])) continue;
        if(set->n==cap){
          cap=cap?cap*2:1024;
          set->recs=realloc(set->recs,cap*sizeof(record));
        }
        set->recs[set->n].ts=m->created;
        memcpy(set->recs[set->n].id,m->id,32);
        set->n++;
      }
    }
    free(vecs); free(vlens);
  } else {
    size_t nmeta;
    const meta *metas=store_metas(s,&nmeta);
    for(size_t i=0;i<nmeta;i++){
      if(!filter_match(f,&metas[i],now)||
         !privacy_visible(viewer,&metas[i])||
         !neg_search_ok(s,f,(int32_t)i)) continue;
      if(set->n==cap){
        cap=cap?cap*2:4096;
        set->recs=realloc(set->recs,cap*sizeof(record));
      }
      set->recs[set->n].ts=metas[i].created;
      memcpy(set->recs[set->n].id,metas[i].id,32);
      set->n++;
    }
  }
  store_rdunlock(s);
  qsort(set->recs,set->n,sizeof(record),record_cmp);
  /* dedupe exact */
  size_t w=0;
  for(size_t i=0;i<set->n;i++){
    if(w&&record_cmp(&set->recs[w-1],&set->recs[i])==0) continue;
    set->recs[w++]=set->recs[i];
  }
  set->n=w;
  set->sums=calloc((set->n+1)*8,sizeof(uint32_t));
  for(size_t i=0;i<set->n;i++){
    uint64_t carry=0;
    for(int limb=0;limb<8;limb++){
      uint32_t word;
      memcpy(&word,set->recs[i].id+limb*4,4);
      /* id bytes are big-endian hex order; the protocol sums
       * ids as little-endian integers of the byte string, so
       * limb bytes are taken in order. On little-endian hosts
       * memcpy gives exactly that. */
      uint64_t total=(uint64_t)set->sums[i*8+limb]+word+carry;
      set->sums[(i+1)*8+limb]=(uint32_t)total;
      carry=total>>32;
    }
  }
  return set;
}

static void set_unref(neg_set *set){
  pthread_mutex_lock(&cache_mu);
  if(--set->refs==0){
    neg_set **pp=&cache_head;
    while(*pp&&*pp!=set) pp=&(*pp)->next;
    if(*pp) *pp=set->next;
    pthread_mutex_unlock(&cache_mu);
    free(set->recs); free(set->sums); free(set->key); free(set);
    return;
  }
  pthread_mutex_unlock(&cache_mu);
}

neg_session *neg_open(store *s,const filter *f,const char *filter_key,
                      const viewer *viewer){
  uint64_t version=store_version(s);
  pthread_mutex_lock(&cache_mu);
  neg_set *set=NULL;
  for(neg_set *p=cache_head;p;p=p->next){
    if(p->version==version&&!strcmp(p->key,filter_key)){ set=p; break; }
  }
  if(set) set->refs++;
  pthread_mutex_unlock(&cache_mu);
  if(!set){
    set=set_build(s,f,filter_key,version,viewer);
    pthread_mutex_lock(&cache_mu);
    /* drop stale entries for this key */
    neg_set **pp=&cache_head;
    while(*pp){
      if(!strcmp((*pp)->key,filter_key)&&(*pp)->version!=version){
        neg_set *dead=*pp; *pp=dead->next;
        if(--dead->refs==0){
          free(dead->recs); free(dead->sums); free(dead->key); free(dead);
        }
      } else pp=&(*pp)->next;
    }
    set->next=cache_head; cache_head=set;
    pthread_mutex_unlock(&cache_mu);
  }
  neg_session *ns=calloc(1,sizeof(neg_session));
  ns->set=set;
  return ns;
}

void neg_close(neg_session *ns){
  if(!ns) return;
  for(int i=0;i<ns->nsent;i++) free(ns->sent[i]);
  free(ns->sent);
  set_unref(ns->set);
  free(ns);
}

/* ---- varint: base-128, most significant group first ---- */
static void buf_varint(buf *b,uint64_t n){
  uint8_t groups[10]; int g=0;
  groups[g++]=n&0x7f; n>>=7;
  while(n){ groups[g++]=n&0x7f; n>>=7; }
  for(int i=g-1;i>=0;i--)
    buf_addc(b,groups[i]|(i?0x80:0));
}
typedef struct { const uint8_t *p; size_t len,pos; int err; } reader;
static uint64_t read_varint(reader *r){
  uint64_t v=0;
  for(int i=0;i<10;i++){
    if(r->pos>=r->len){ r->err=1; return 0; }
    uint8_t byte=r->p[r->pos++];
    if(v>(UINT64_MAX>>7)){ r->err=1; return 0; }
    v=(v<<7)|(byte&0x7f);
    if(!(byte&0x80)) return v;
  }
  r->err=1; return 0;
}

/* Fingerprint of recs[from..to): sum ids mod 2^256 (prefix
 * subtraction), serialize sum LE + count varint, sha256,
 * first 16 bytes. */
static void range_fingerprint(neg_set *set,size_t from,size_t to,
                              uint8_t out[16]){
  uint8_t data[40];
  int64_t borrow=0;
  for(int limb=0;limb<8;limb++){
    int64_t diff=(int64_t)set->sums[to*8+limb]-
                 (int64_t)set->sums[from*8+limb]-borrow;
    uint32_t val=(uint32_t)diff;
    borrow=diff<0?1:0;
    memcpy(data+limb*4,&val,4);
  }
  buf b; buf_init(&b);
  buf_add(&b,data,32);
  buf_varint(&b,to-from);
  uint8_t hash[32]; sha256(b.p,b.len,hash);
  buf_free(&b);
  memcpy(out,hash,16);
}

typedef struct {
  int64_t ts;      /* -1 = infinity */
  uint8_t prefix[32];
  int plen;
} bound;

static int bound_cmp(const bound *a,const bound *b){
  if(a->ts<0||b->ts<0){
    if(a->ts==b->ts){
      int n=a->plen<b->plen?a->plen:b->plen;
      int c=memcmp(a->prefix,b->prefix,n);
      if(c) return c;
      return a->plen-b->plen;
    }
    return a->ts<0?1:-1;
  }
  if(a->ts!=b->ts) return a->ts<b->ts?-1:1;
  int n=a->plen<b->plen?a->plen:b->plen;
  int c=memcmp(a->prefix,b->prefix,n);
  if(c) return c;
  return a->plen-b->plen;
}

/* First index whose record is >= bound. */
static size_t lower_bound(neg_set *set,const bound *b){
  size_t lo=0,hi=set->n;
  while(lo<hi){
    size_t mid=(lo+hi)/2;
    record *r=&set->recs[mid];
    int less;
    if(b->ts<0) less=1;
    else if(r->ts!=b->ts) less=r->ts<b->ts;
    else less=memcmp(r->id,b->prefix,b->plen)<0;
    if(less) lo=mid+1; else hi=mid;
  }
  return lo;
}

typedef struct {
  bound bound;
  int mode;
  uint8_t *payload; size_t plen;
} out_range;

static void buf_bound(buf *b,const bound *bd,int64_t *prev_ts){
  if(bd->ts<0) buf_varint(b,0);
  else {
    buf_varint(b,(uint64_t)(1+bd->ts-*prev_ts));
    *prev_ts=bd->ts;
  }
  buf_varint(b,bd->plen);
  buf_add(b,bd->prefix,bd->plen);
}

static char *bound_key(const bound *from,const bound *to){
  char *s=malloc(200);
  char fh[65],th[65];
  hex_encode(from->prefix,from->plen,fh);
  hex_encode(to->prefix,to->plen,th);
  snprintf(s,200,"%lld:%s->%lld:%s",
           (long long)from->ts,fh,(long long)to->ts,th);
  return s;
}
static int sent_contains(neg_session *ns,const char *key){
  for(int i=0;i<ns->nsent;i++) if(!strcmp(ns->sent[i],key)) return 1;
  return 0;
}
static void sent_add(neg_session *ns,char *key){
  if(ns->nsent==ns->capsent){
    ns->capsent=ns->capsent?ns->capsent*2:16;
    ns->sent=realloc(ns->sent,ns->capsent*sizeof(char*));
  }
  ns->sent[ns->nsent++]=key;
}

char *neg_reconcile(neg_session *ns,const char *msg_hex,int *err){
  *err=0;
  size_t hexlen=strlen(msg_hex);
  if(hexlen%2){ *err=1; return NULL; }
  size_t mlen=hexlen/2;
  uint8_t *msg=malloc(mlen?mlen:1);
  for(size_t i=0;i<mlen;i++){
    if(hex_decode(msg_hex+i*2,2,msg+i,1)){ free(msg); *err=1; return NULL; }
  }
  if(mlen==0){ free(msg); *err=1; return NULL; }
  if(msg[0]!=NEG_VERSION){
    free(msg);
    char *reply=malloc(3);
    snprintf(reply,3,"%02x",NEG_VERSION);
    return reply;
  }
  if(mlen==1){ free(msg); return NULL; }

  neg_set *set=ns->set;
  buf out; buf_init(&out);
  buf_addc(&out,NEG_VERSION);
  int64_t prev_out_ts=0;
  int all_skip=1;

  reader r={msg,mlen,1,0};
  bound prev={0,{0},0};
  int64_t prev_ts=0;
  int bad=0;
  while(r.pos<r.len&&!bad){
    uint64_t delta=read_varint(&r);
    bound bd; memset(&bd,0,sizeof bd);
    if(delta==0) bd.ts=-1;
    else { bd.ts=prev_ts+(int64_t)delta-1; prev_ts=bd.ts; }
    uint64_t plen=read_varint(&r);
    if(plen>32||r.pos+plen>r.len){ bad=1; break; }
    bd.plen=(int)plen;
    memcpy(bd.prefix,r.p+r.pos,plen); r.pos+=plen;
    if(bound_cmp(&bd,&prev)<0){ bad=1; break; }
    uint64_t mode=read_varint(&r);
    if(r.err){ bad=1; break; }
    size_t from=lower_bound(set,&prev);
    size_t to=lower_bound(set,&bd);
    if(mode==0){ /* Skip */
      buf_bound(&out,&bd,&prev_out_ts);
      buf_varint(&out,0);
    } else if(mode==1){ /* Fingerprint */
      all_skip=0;
      if(r.pos+16>r.len){ bad=1; break; }
      const uint8_t *their_fp=r.p+r.pos; r.pos+=16;
      uint8_t my_fp[16];
      range_fingerprint(set,from,to,my_fp);
      if(!memcmp(my_fp,their_fp,16)){
        buf_bound(&out,&bd,&prev_out_ts);
        buf_varint(&out,0);
      } else if(to-from<=IDLIST_THRESHOLD){
        buf_bound(&out,&bd,&prev_out_ts);
        buf_varint(&out,2);
        buf_varint(&out,to-from);
        for(size_t i=from;i<to;i++) buf_add(&out,set->recs[i].id,32);
        sent_add(ns,bound_key(&prev,&bd));
      } else {
        size_t per=(to-from+BUCKETS-1)/BUCKETS;
        size_t i=from;
        while(i<to){
          size_t j=i+per>to?to:i+per;
          bound sub;
          if(j==to) sub=bd;
          else {
            record *pr=&set->recs[j-1],*cu=&set->recs[j];
            memset(&sub,0,sizeof sub);
            sub.ts=cu->ts;
            if(cu->ts==pr->ts){
              int k=0;
              while(cu->id[k]==pr->id[k]) k++;
              sub.plen=k+1;
              memcpy(sub.prefix,cu->id,k+1);
            }
          }
          uint8_t fp[16];
          range_fingerprint(set,i,j,fp);
          buf_bound(&out,&sub,&prev_out_ts);
          buf_varint(&out,1);
          buf_add(&out,fp,16);
          i=j;
        }
      }
    } else if(mode==2){ /* IdList */
      all_skip=0;
      uint64_t count=read_varint(&r);
      if(r.err||count>(r.len-r.pos)/32){ bad=1; break; }
      const uint8_t *their_ids=r.p+r.pos;
      r.pos+=count*32;
      /* Equal sets? Compare sorted local ids with theirs as sets:
       * count equal and every local id present in theirs.
       * Their list is small in the split protocol; when the
       * range is huge and count differs, answer IdList only
       * if we have not sent it for this range. */
      int equal=0;
      if(count==to-from){
        equal=1;
        /* both sorted by (ts,id) locally; theirs by id only in
         * practice, so use a hash probe via binary search on a
         * sorted copy when count is large. */
        uint8_t (*sorted)[32]=malloc((count?count:1)*32);
        memcpy(sorted,their_ids,count*32);
        extern int nostrc_memcmp32(const void*,const void*);
        qsort(sorted,count,32,nostrc_memcmp32);
        for(size_t i=from;i<to&&equal;i++){
          if(!bsearch(set->recs[i].id,sorted,count,32,nostrc_memcmp32))
            equal=0;
        }
        free(sorted);
      }
      char *key=bound_key(&prev,&bd);
      if(equal||sent_contains(ns,key)){
        buf_bound(&out,&bd,&prev_out_ts);
        buf_varint(&out,0);
        free(key);
      } else {
        buf_bound(&out,&bd,&prev_out_ts);
        buf_varint(&out,2);
        buf_varint(&out,to-from);
        for(size_t i=from;i<to;i++) buf_add(&out,set->recs[i].id,32);
        sent_add(ns,key);
      }
    } else bad=1;
    prev=bd;
    if(bd.ts<0&&r.pos<r.len) bad=1;
  }
  free(msg);
  if(bad||r.err){ buf_free(&out); *err=1; return NULL; }
  if(all_skip){ buf_free(&out); return NULL; }
  char *hex=malloc(out.len*2+1);
  hex_encode((uint8_t*)out.p,out.len,hex);
  buf_free(&out);
  return hex;
}

int nostrc_memcmp32(const void *a,const void *b){ return memcmp(a,b,32); }
