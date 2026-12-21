/* Store: LevelDB persistence + in-RAM metadata and counters.
 *
 * LevelDB keys (raw stored once, in the covering created
 * index; every other index is keys only). Raw by id resolves
 * through the RAM meta (id -> created) to the c key:
 *   c<inv_created><id>             -> raw JSON (covering)
 *   k<kind><inv_created><id>       -> ""
 *   a<pubkey><inv_created><id>     -> ""
 *   t<name><value>\0<inv_created><id> -> ""  (1-char tags)
 *   x<id>                          -> pubkey (NIP-09 tombstone)
 *   v<pubkey>                      -> vanish ts (NIP-62)
 * inv_created is big-endian (INT64_MAX - created_at), so a
 * forward scan is newest first.
 *
 * Metadata (id, pubkey, created, kind, tags) lives in RAM,
 * rebuilt from LevelDB at open. COUNT reads prebuilt counters;
 * negentropy reads the metadata array. No per-query scans of
 * raw JSON.
 */
#include "store.h"
#include "hex.h"
#include <leveldb/c.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ---- small open-addressing hash map: byte key -> int64 ---- */
typedef struct {
  uint8_t *key; size_t klen; int64_t val; int used;
} hentry;
typedef struct { hentry *e; size_t cap, n; } hmap;

static uint64_t hash_bytes(const uint8_t *p,size_t n){
  uint64_t h=1469598103934665603ULL;
  for(size_t i=0;i<n;i++){h^=p[i];h*=1099511628211ULL;}
  return h;
}
static void hmap_init(hmap *m){m->e=NULL;m->cap=m->n=0;}
static hentry *hmap_slot(hmap *m,const uint8_t *key,size_t klen,int create){
  if(!m->cap){
    if(!create) return NULL;
    m->cap=1024; m->e=calloc(m->cap,sizeof(hentry));
  }
  if(create && (m->n+1)*10>m->cap*7){
    hentry *old=m->e; size_t ocap=m->cap;
    m->cap*=2; m->e=calloc(m->cap,sizeof(hentry)); m->n=0;
    for(size_t i=0;i<ocap;i++) if(old[i].used){
      hentry *s=hmap_slot(m,old[i].key,old[i].klen,1);
      s->val=old[i].val; free(old[i].key);
    }
    free(old);
  }
  size_t mask=m->cap-1;
  size_t i=hash_bytes(key,klen)&mask;
  while(m->e[i].used){
    if(m->e[i].klen==klen&&!memcmp(m->e[i].key,key,klen)) return &m->e[i];
    i=(i+1)&mask;
  }
  if(!create) return NULL;
  m->e[i].used=1; m->e[i].klen=klen;
  m->e[i].key=malloc(klen); memcpy(m->e[i].key,key,klen);
  m->e[i].val=0; m->n++;
  return &m->e[i];
}
static int64_t hmap_get(hmap *m,const uint8_t *key,size_t klen,int64_t dflt){
  hentry *e=hmap_slot(m,key,klen,0);
  return e?e->val:dflt;
}
static void hmap_add(hmap *m,const uint8_t *key,size_t klen,int64_t delta){
  hmap_slot(m,key,klen,1)->val+=delta;
}
static void hmap_set(hmap *m,const uint8_t *key,size_t klen,int64_t val){
  hmap_slot(m,key,klen,1)->val=val;
}

typedef struct { int32_t *v; size_t n, cap; } idxvec;

struct store {
  leveldb_t *db;
  leveldb_options_t *opts;
  leveldb_readoptions_t *ropts;
  leveldb_writeoptions_t *wopts;
  pthread_rwlock_t lock;
  meta *metas; size_t nmeta, capmeta;
  hmap by_id;        /* id -> meta index */
  hmap coord;        /* "kind:pubhex:d" -> meta index */
  hmap tombstone;    /* id -> 1 */
  hmap vanish;       /* pub -> ts */
  hmap cnt_kind;     /* kind(4) -> count */
  hmap cnt_author;   /* pub -> count */
  hmap cnt_authorkind;/* pub+kind(4) -> count */
  hmap cnt_tag;      /* name+value -> count */
  hmap cnt_kind_tag; /* kind(4)+name+value -> count */
  idxvec *vecs; size_t nvecs, capvecs;
  hmap idx_tag;      /* name+value -> vec index */
  hmap idx_kind;     /* kind(4) -> vec index */
  hmap idx_author;   /* pub -> vec index */
  long total;
  /* raw cache: FIFO eviction queue of meta indices */
  pthread_mutex_t cache_mu;
  size_t cache_bytes;
  int32_t *cache_q; size_t cache_q_head, cache_q_tail, cache_q_cap;
  uint64_t version;
  int64_t min_expiration; /* smallest expiration seen, 0 = none */
};

static void put_be64(uint8_t *p,uint64_t v){
  for(int i=0;i<8;i++) p[i]=(v>>(56-8*i))&0xff;
}
static void put_be32(uint8_t *p,uint32_t v){
  for(int i=0;i<4;i++) p[i]=(v>>(24-8*i))&0xff;
}
static uint64_t inv_created(int64_t created){
  return (uint64_t)(INT64_MAX-created);
}

/* Build the index keys for a meta/event shape. cb(key,klen,is_covering) */
typedef void (*key_cb)(void *ctx,const char *key,size_t klen,int covering);
static void each_index_key(const uint8_t id[32],const uint8_t pub[32],
                           int64_t created,int kind,
                           tagv *tags,int ntags,
                           key_cb cb,void *ctx){
  char key[1024];
  /* c<inv><id> */
  key[0]='c'; put_be64((uint8_t*)key+1,inv_created(created));
  memcpy(key+9,id,32); cb(ctx,key,41,1);
  /* k<kind><inv><id> */
  key[0]='k'; put_be32((uint8_t*)key+1,(uint32_t)kind);
  put_be64((uint8_t*)key+5,inv_created(created));
  memcpy(key+13,id,32); cb(ctx,key,45,0);
  /* a<pub><inv><id> */
  key[0]='a'; memcpy(key+1,pub,32);
  put_be64((uint8_t*)key+33,inv_created(created));
  memcpy(key+41,id,32); cb(ctx,key,73,0);
  /* t<name><value>\0<inv><id> for 1-char tag names */
  for(int i=0;i<ntags;i++){
    if(strlen(tags[i].name)!=1) continue;
    size_t vl=strlen(tags[i].value);
    if(vl>800) continue;
    key[0]='t'; key[1]=tags[i].name[0];
    memcpy(key+2,tags[i].value,vl);
    key[2+vl]=0;
    put_be64((uint8_t*)key+3+vl,inv_created(created));
    memcpy(key+11+vl,id,32);
    cb(ctx,key,43+vl,0);
  }
}

typedef struct {
  leveldb_writebatch_t *batch;
  const char *raw; size_t rawlen;
  int del;
} batch_ctx;
static void batch_cb(void *vctx,const char *key,size_t klen,int covering){
  batch_ctx *c=vctx;
  if(c->del) leveldb_writebatch_delete(c->batch,key,klen);
  else if(covering) leveldb_writebatch_put(c->batch,key,klen,c->raw,c->rawlen);
  else leveldb_writebatch_put(c->batch,key,klen,"",0);
}

static void counters_add(store *s,const meta *m,int64_t delta){
  uint8_t k4[4]; put_be32(k4,(uint32_t)m->kind);
  hmap_add(&s->cnt_kind,k4,4,delta);
  hmap_add(&s->cnt_author,m->pub,32,delta);
  uint8_t ak[36]; memcpy(ak,m->pub,32); memcpy(ak+32,k4,4);
  hmap_add(&s->cnt_authorkind,ak,36,delta);
  for(int i=0;i<m->ntags;i++){
    if(strlen(m->tags[i].name)!=1) continue;
    size_t vl=strlen(m->tags[i].value);
    uint8_t tk_stack[256], kt_stack[260];
    uint8_t *tk=vl+1<=sizeof tk_stack?tk_stack:malloc(vl+1);
    tk[0]=m->tags[i].name[0];
    memcpy(tk+1,m->tags[i].value,vl);
    hmap_add(&s->cnt_tag,tk,vl+1,delta);
    if(tk!=tk_stack) free(tk);
    uint8_t *kt=vl+5<=sizeof kt_stack?kt_stack:malloc(vl+5);
    put_be32(kt,(uint32_t)m->kind); kt[4]=m->tags[i].name[0];
    memcpy(kt+5,m->tags[i].value,vl);
    hmap_add(&s->cnt_kind_tag,kt,vl+5,delta);
    if(kt!=kt_stack) free(kt);
  }
  s->total+=delta;
}

/* ---- RAM index vectors ---- */
static void idx_add(store *s,hmap *m,const uint8_t *key,size_t klen,
                    int32_t meta_idx){
  int64_t vi=hmap_get(m,key,klen,-1);
  if(vi<0){
    if(s->nvecs==s->capvecs){
      s->capvecs=s->capvecs?s->capvecs*2:1024;
      s->vecs=realloc(s->vecs,s->capvecs*sizeof(idxvec));
    }
    vi=(int64_t)s->nvecs++;
    s->vecs[vi].v=NULL; s->vecs[vi].n=s->vecs[vi].cap=0;
    hmap_set(m,key,klen,vi);
  }
  idxvec *vec=&s->vecs[vi];
  if(vec->n==vec->cap){
    vec->cap=vec->cap?vec->cap*2:4;
    vec->v=realloc(vec->v,vec->cap*sizeof(int32_t));
  }
  vec->v[vec->n++]=meta_idx;
}
static void index_add(store *s,const meta *m,int32_t meta_idx){
  uint8_t k4[4]; put_be32(k4,(uint32_t)m->kind);
  idx_add(s,&s->idx_kind,k4,4,meta_idx);
  idx_add(s,&s->idx_author,m->pub,32,meta_idx);
  for(int i=0;i<m->ntags;i++){
    if(strlen(m->tags[i].name)!=1) continue;
    size_t vl=strlen(m->tags[i].value);
    uint8_t tk_stack[256];
    uint8_t *tk=vl+1<=sizeof tk_stack?tk_stack:malloc(vl+1);
    tk[0]=m->tags[i].name[0];
    memcpy(tk+1,m->tags[i].value,vl);
    idx_add(s,&s->idx_tag,tk,vl+1,meta_idx);
    if(tk!=tk_stack) free(tk);
  }
}
static const int32_t *index_get(store *s,hmap *m,const uint8_t *key,
                                size_t klen,size_t *count){
  int64_t vi=hmap_get(m,key,klen,-1);
  if(vi<0){ *count=0; return NULL; }
  *count=s->vecs[vi].n;
  return s->vecs[vi].v;
}
const int32_t *store_index_tag(store *s,char name,const char *value,
                               size_t *count){
  size_t vl=strlen(value);
  uint8_t *tk=malloc(vl+1); tk[0]=name; memcpy(tk+1,value,vl);
  const int32_t *r=index_get(s,&s->idx_tag,tk,vl+1,count);
  free(tk);
  return r;
}
const int32_t *store_index_kind(store *s,int kind,size_t *count){
  uint8_t k4[4]; put_be32(k4,(uint32_t)kind);
  return index_get(s,&s->idx_kind,k4,4,count);
}
const int32_t *store_index_author(store *s,const uint8_t pub[32],
                                  size_t *count){
  return index_get(s,&s->idx_author,pub,32,count);
}

static char *coord_key(int kind,const uint8_t pub[32],const char *d,size_t *len){
  char pubhex[65]; hex_encode(pub,32,pubhex);
  size_t dl=strlen(d);
  char *key=malloc(80+dl);
  int n=snprintf(key,80+dl,"%d:%s:%s",kind,pubhex,d);
  *len=n;
  return key;
}

static meta *meta_new_slot(store *s){
  if(s->nmeta==s->capmeta){
    s->capmeta=s->capmeta?s->capmeta*2:4096;
    s->metas=realloc(s->metas,s->capmeta*sizeof(meta));
  }
  meta *m=&s->metas[s->nmeta++];
  memset(m,0,sizeof(*m));
  return m;
}

static void meta_fill(meta *m,const event *ev){
  memcpy(m->id,ev->id,32); memcpy(m->pub,ev->pub,32);
  m->created=ev->created; m->kind=ev->kind;
  m->expiration=ev->expiration;
  m->ntags=ev->ntags;
  m->tags=calloc(ev->ntags?ev->ntags:1,sizeof(tagv));
  for(int i=0;i<ev->ntags;i++){
    m->tags[i].name=strdup(ev->tags[i].name);
    m->tags[i].value=strdup(ev->tags[i].value);
  }
}

/* Caller holds write lock. */
static void meta_delete(store *s,meta *m,leveldb_writebatch_t *batch){
  if(m->deleted) return;
  m->deleted=1;
  if(m->raw_cache&&!m->raw_refs){
    s->cache_bytes-=m->raw_cache_len;
    free(m->raw_cache); m->raw_cache=NULL; m->raw_cache_len=0;
  }
  /* pinned: store_raw_release frees it when refs drop */
  batch_ctx c={batch,NULL,0,1};
  each_index_key(m->id,m->pub,m->created,m->kind,m->tags,m->ntags,batch_cb,&c);
  counters_add(s,m,-1);
}

static int64_t now_sec(void){ return (int64_t)time(NULL); }

store *store_open(const char *dir){
  store *s=calloc(1,sizeof(store));
  pthread_rwlock_init(&s->lock,NULL);
  pthread_mutex_init(&s->cache_mu,NULL);
  hmap_init(&s->by_id); hmap_init(&s->coord);
  hmap_init(&s->tombstone); hmap_init(&s->vanish);
  hmap_init(&s->cnt_kind); hmap_init(&s->cnt_author);
  hmap_init(&s->cnt_authorkind); hmap_init(&s->cnt_tag);
  hmap_init(&s->cnt_kind_tag);
  hmap_init(&s->idx_tag); hmap_init(&s->idx_kind);
  hmap_init(&s->idx_author);
  s->opts=leveldb_options_create();
  leveldb_options_set_create_if_missing(s->opts,1);
  leveldb_options_set_write_buffer_size(s->opts,256<<20);
  leveldb_cache_t *cache=leveldb_cache_create_lru(256<<20);
  leveldb_options_set_cache(s->opts,cache);
  leveldb_options_set_compression(s->opts,leveldb_snappy_compression);
  s->ropts=leveldb_readoptions_create();
  s->wopts=leveldb_writeoptions_create();
  leveldb_writeoptions_set_sync(s->wopts,0);
  char *err=NULL;
  s->db=leveldb_open(s->opts,dir,&err);
  if(!s->db){ fprintf(stderr,"leveldb open: %s\n",err?err:"?"); free(s); return NULL; }
  /* Rebuild RAM state: tombstones, vanish, then events. */
  leveldb_iterator_t *it=leveldb_create_iterator(s->db,s->ropts);
  for(leveldb_iter_seek(it,"x",1);leveldb_iter_valid(it);leveldb_iter_next(it)){
    size_t klen; const char *k=leveldb_iter_key(it,&klen);
    if(klen!=33||k[0]!='x') break;
    hmap_set(&s->tombstone,(const uint8_t*)k+1,32,1);
  }
  for(leveldb_iter_seek(it,"v",1);leveldb_iter_valid(it);leveldb_iter_next(it)){
    size_t klen,vlen; const char *k=leveldb_iter_key(it,&klen);
    if(klen!=33||k[0]!='v') break;
    const char *v=leveldb_iter_value(it,&vlen);
    if(vlen==8){
      uint64_t ts=0; for(int i=0;i<8;i++) ts=(ts<<8)|(uint8_t)v[i];
      hmap_set(&s->vanish,(const uint8_t*)k+1,32,(int64_t)ts);
    }
  }
  for(leveldb_iter_seek(it,"c",1);leveldb_iter_valid(it);leveldb_iter_next(it)){
    size_t klen,vlen; const char *k=leveldb_iter_key(it,&klen);
    if(klen!=41||k[0]!='c') break;
    const char *v=leveldb_iter_value(it,&vlen);
    yyjson_doc *doc=yyjson_read(v,vlen,0);
    if(!doc) continue;
    event ev;
    if(event_parse(yyjson_doc_get_root(doc),&ev)==0){
      meta *m=meta_new_slot(s);
      meta_fill(m,&ev);
      size_t idx=s->nmeta-1;
      hmap_set(&s->by_id,m->id,32,(int64_t)idx);
      counters_add(s,m,1);
      index_add(s,m,(int32_t)idx);
      if(m->expiration>0&&(!s->min_expiration||m->expiration<s->min_expiration))
        s->min_expiration=m->expiration;
      if(event_is_replaceable(m->kind)||event_is_addressable(m->kind)){
        size_t clen; char *ck=coord_key(m->kind,m->pub,
          event_is_addressable(m->kind)?ev.dtag:"",&clen);
        int64_t prev=hmap_get(&s->coord,(uint8_t*)ck,clen,-1);
        if(prev<0) hmap_set(&s->coord,(uint8_t*)ck,clen,(int64_t)idx);
        else {
          meta *pm=&s->metas[prev];
          if(m->created>pm->created||
             (m->created==pm->created&&memcmp(m->id,pm->id,32)<0)){
            pm->deleted=1; counters_add(s,pm,-1);
            hmap_set(&s->coord,(uint8_t*)ck,clen,(int64_t)idx);
          } else { m->deleted=1; counters_add(s,m,-1); }
        }
        free(ck);
      }
      event_free(&ev);
    }
    yyjson_doc_free(doc);
  }
  leveldb_iter_destroy(it);
  return s;
}

void store_close(store *s){
  if(!s) return;
  leveldb_close(s->db);
  free(s);
}
long store_count(store *s){
  pthread_rwlock_rdlock(&s->lock);
  long n=s->total;
  pthread_rwlock_unlock(&s->lock);
  return n;
}
uint64_t store_version(store *s){
  pthread_rwlock_rdlock(&s->lock);
  uint64_t v=s->version;
  pthread_rwlock_unlock(&s->lock);
  return v;
}
void store_rdlock(store *s){ pthread_rwlock_rdlock(&s->lock); }
void store_rdunlock(store *s){ pthread_rwlock_unlock(&s->lock); }
const meta *store_metas(store *s,size_t *count){
  *count=s->nmeta; return s->metas;
}
const meta *store_meta_by_id(store *s,const uint8_t id[32]){
  int64_t idx=hmap_get(&s->by_id,id,32,-1);
  if(idx<0) return NULL;
  const meta *m=&s->metas[idx];
  return m->deleted?NULL:m;
}
int store_has_id(store *s,const uint8_t id[32]){
  pthread_rwlock_rdlock(&s->lock);
  int has=store_meta_by_id(s,id)!=NULL;
  pthread_rwlock_unlock(&s->lock);
  return has;
}
/* RAM raw cache budget: 128 MB. At 32 MB exact_ids_100
 * (100 random ids over ~165 MB of raw in the 100k bench)
 * hit ~20% and paid a ~3.6 us LevelDB get per event;
 * 128 MB measured get_raw 318 -> ~200 us per 100 and
 * exact_ids_100 ~1,660 -> ~2,900/s warm in relay-bench.
 * 192 MB measured no better. Populated on query misses
 * only, never on insert, so a bulk ingest of gift wraps
 * cannot thrash it. */
#define RAW_CACHE_BUDGET (128u<<20)
/* Caller holds the read lock (meta lookup). Borrowed raw
 * is pinned: eviction and deletion skip pinned entries,
 * so a writev batch can point iovecs straight at the
 * cache entry with zero copies on a hit. */
const char *store_get_raw_borrow(store *s,const uint8_t id[32],
                                 size_t *len,int32_t *pin){
  *pin=-1;
  const meta *cm=store_meta_by_id(s,id);
  if(!cm) return NULL;
  meta *m=(meta*)cm;
  int32_t idx=(int32_t)(m-s->metas);
  pthread_mutex_lock(&s->cache_mu);
  if(m->raw_cache){
    m->raw_refs++;
    *len=m->raw_cache_len; *pin=idx;
    const char *raw=m->raw_cache;
    pthread_mutex_unlock(&s->cache_mu);
    return raw;
  }
  pthread_mutex_unlock(&s->cache_mu);
  char key[41]; key[0]='c';
  put_be64((uint8_t*)key+1,inv_created(m->created));
  memcpy(key+9,id,32);
  char *err=NULL;
  char *v=leveldb_get(s->db,s->ropts,key,41,len,&err);
  if(err) free(err);
  if(!v) return NULL;
  if(*len>=RAW_CACHE_BUDGET) return v; /* owned, pin=-1 */
  pthread_mutex_lock(&s->cache_mu);
  if(m->raw_cache){ /* another thread cached it first */
    m->raw_refs++;
    *len=m->raw_cache_len; *pin=idx;
    const char *raw=m->raw_cache;
    pthread_mutex_unlock(&s->cache_mu);
    free(v);
    return raw;
  }
  if(!m->deleted){
    /* FIFO eviction, skipping pinned entries (requeued). */
    size_t scan=s->cache_q_tail-s->cache_q_head;
    while(s->cache_bytes+*len>RAW_CACHE_BUDGET&&scan--){
      int32_t victim=s->cache_q[s->cache_q_head++];
      if(victim<0||(size_t)victim>=s->nmeta) continue;
      meta *vm=&s->metas[victim];
      if(!vm->raw_cache) continue;
      if(vm->raw_refs){
        if(s->cache_q_tail==s->cache_q_cap){
          s->cache_q_cap=s->cache_q_cap?s->cache_q_cap*2:4096;
          s->cache_q=realloc(s->cache_q,
                              s->cache_q_cap*sizeof(int32_t));
        }
        s->cache_q[s->cache_q_tail++]=victim;
        continue;
      }
      s->cache_bytes-=vm->raw_cache_len;
      free(vm->raw_cache); vm->raw_cache=NULL; vm->raw_cache_len=0;
    }
    if(s->cache_q_head==s->cache_q_tail)
      s->cache_q_head=s->cache_q_tail=0;
    if(s->cache_bytes+*len<=RAW_CACHE_BUDGET){
      /* adopt the LevelDB buffer as the cache entry: the
       * only copy on a miss is LevelDB's own */
      m->raw_cache=v; m->raw_cache_len=*len;
      s->cache_bytes+=*len;
      if(s->cache_q_tail==s->cache_q_cap){
        if(s->cache_q_head>0){
          memmove(s->cache_q,s->cache_q+s->cache_q_head,
                  (s->cache_q_tail-s->cache_q_head)*sizeof(int32_t));
          s->cache_q_tail-=s->cache_q_head; s->cache_q_head=0;
        } else {
          s->cache_q_cap=s->cache_q_cap?s->cache_q_cap*2:4096;
          s->cache_q=realloc(s->cache_q,
                              s->cache_q_cap*sizeof(int32_t));
        }
      }
      s->cache_q[s->cache_q_tail++]=idx;
      m->raw_refs++;
      *pin=idx;
      pthread_mutex_unlock(&s->cache_mu);
      return v;
    }
  }
  pthread_mutex_unlock(&s->cache_mu);
  return v; /* owned, pin=-1 */
}
void store_raw_release(store *s,const char *raw,int32_t pin){
  if(pin<0){ free((void*)raw); return; }
  pthread_mutex_lock(&s->cache_mu);
  if((size_t)pin<s->nmeta){
    meta *m=&s->metas[pin];
    if(m->raw_refs>0) m->raw_refs--;
    if(!m->raw_refs&&m->deleted&&m->raw_cache){
      s->cache_bytes-=m->raw_cache_len;
      free(m->raw_cache); m->raw_cache=NULL; m->raw_cache_len=0;
    }
  }
  pthread_mutex_unlock(&s->cache_mu);
}
char *store_get_raw(store *s,const uint8_t id[32],size_t *len){
  int32_t pin;
  const char *raw=store_get_raw_borrow(s,id,len,&pin);
  if(!raw) return NULL;
  if(pin<0) return (char*)raw;
  char *copy=malloc(*len);
  memcpy(copy,raw,*len);
  store_raw_release(s,raw,pin);
  return copy;
}
long store_counter_total(store *s){ return s->total; }
long store_counter_kind(store *s,int kind){
  uint8_t k4[4]; put_be32(k4,(uint32_t)kind);
  return hmap_get(&s->cnt_kind,k4,4,0);
}
long store_counter_author(store *s,const uint8_t pub[32]){
  return hmap_get(&s->cnt_author,pub,32,0);
}
long store_counter_author_kind(store *s,const uint8_t pub[32],int kind){
  uint8_t ak[36]; memcpy(ak,pub,32); put_be32(ak+32,(uint32_t)kind);
  return hmap_get(&s->cnt_authorkind,ak,36,0);
}
long store_counter_tag(store *s,char name,const char *value){
  size_t vl=strlen(value);
  uint8_t *tk=malloc(vl+1); tk[0]=name; memcpy(tk+1,value,vl);
  long n=hmap_get(&s->cnt_tag,tk,vl+1,0);
  free(tk);
  return n;
}
long store_counter_kind_tag(store *s,int kind,char name,const char *value){
  size_t vl=strlen(value);
  uint8_t *kt=malloc(vl+5);
  put_be32(kt,(uint32_t)kind); kt[4]=name;
  memcpy(kt+5,value,vl);
  long n=hmap_get(&s->cnt_kind_tag,kt,vl+5,0);
  free(kt);
  return n;
}
int store_has_expired(store *s,int64_t now){
  return s->min_expiration>0 && s->min_expiration<=now;
}

/* NIP-09 / NIP-62 side effects, write lock held, batch open. */
static void apply_deletion(store *s,const event *ev,leveldb_writebatch_t *batch){
  for(int i=0;i<ev->ntags;i++){
    if(!strcmp(ev->tags[i].name,"e")){
      uint8_t target[32];
      if(hex_decode(ev->tags[i].value,strlen(ev->tags[i].value),target,32))
        continue;
      int64_t idx=hmap_get(&s->by_id,target,32,-1);
      if(idx>=0){
        meta *m=&s->metas[idx];
        if(!m->deleted&&!memcmp(m->pub,ev->pub,32))
          meta_delete(s,m,batch);
      }
      /* Tombstone so the event cannot come back. */
      hmap_set(&s->tombstone,target,32,1);
      char key[33]; key[0]='x'; memcpy(key+1,target,32);
      leveldb_writebatch_put(batch,key,33,(const char*)ev->pub,32);
    } else if(!strcmp(ev->tags[i].name,"a")){
      /* kind:pubkey:d coordinate */
      int kind; char pubhex[65]; const char *d="";
      char *copy=strdup(ev->tags[i].value);
      char *c1=strchr(copy,':');
      if(c1){
        *c1=0; kind=atoi(copy);
        char *c2=strchr(c1+1,':');
        if(c2){ *c2=0; d=c2+1; }
        snprintf(pubhex,sizeof pubhex,"%s",c1+1);
        uint8_t pub[32];
        if(hex_decode(pubhex,strlen(pubhex),pub,32)==0
           &&!memcmp(pub,ev->pub,32)){
          size_t clen; char *ck=coord_key(kind,pub,d,&clen);
          int64_t idx=hmap_get(&s->coord,(uint8_t*)ck,clen,-1);
          if(idx>=0) meta_delete(s,&s->metas[idx],batch);
          free(ck);
        }
      }
      free(copy);
    }
  }
}
static void apply_vanish(store *s,const event *ev,leveldb_writebatch_t *batch){
  int64_t prev=hmap_get(&s->vanish,ev->pub,32,0);
  if(ev->created>prev){
    hmap_set(&s->vanish,ev->pub,32,ev->created);
    char key[33]; key[0]='v'; memcpy(key+1,ev->pub,32);
    char val[8]; put_be64((uint8_t*)val,(uint64_t)ev->created);
    leveldb_writebatch_put(batch,key,33,val,8);
  }
  for(size_t i=0;i<s->nmeta;i++){
    meta *m=&s->metas[i];
    if(!m->deleted&&!memcmp(m->pub,ev->pub,32)&&m->created<=ev->created)
      meta_delete(s,m,batch);
  }
}

/* Write lock held, batch open; caller writes the batch. */
static enum insert_result insert_locked(store *s,const event *ev,
                                const char *raw,size_t rawlen,
                                leveldb_writebatch_t *batch){
  enum insert_result res=INS_INSERTED;
  if(hmap_get(&s->tombstone,ev->id,32,0)){ res=INS_REJECTED; goto out; }
  int64_t vanish_ts=hmap_get(&s->vanish,ev->pub,32,0);
  if(vanish_ts&&ev->created<=vanish_ts&&ev->kind!=62){
    res=INS_REJECTED; goto out;
  }
  int64_t existing=hmap_get(&s->by_id,ev->id,32,-1);
  if(existing>=0&&!s->metas[existing].deleted){
    res=INS_DUPLICATE; goto out;
  }
  if(ev->expiration>0&&ev->expiration<=now_sec()){
    res=INS_REJECTED; goto out;
  }
  /* Replaceable / addressable: keep only the newest. */
  char *ck=NULL; size_t clen=0;
  if(event_is_replaceable(ev->kind)||event_is_addressable(ev->kind)){
    ck=coord_key(ev->kind,ev->pub,
                 event_is_addressable(ev->kind)?ev->dtag:"",&clen);
    int64_t prev=hmap_get(&s->coord,(uint8_t*)ck,clen,-1);
    if(prev>=0&&!s->metas[prev].deleted){
      meta *pm=&s->metas[prev];
      if(ev->created<pm->created||
         (ev->created==pm->created&&memcmp(ev->id,pm->id,32)>0)){
        free(ck);
        res=INS_SUPERSEDED; goto out;
      }
      meta_delete(s,pm,batch);
    }
  }
  batch_ctx c={batch,raw,rawlen,0};
  each_index_key(ev->id,ev->pub,ev->created,ev->kind,ev->tags,ev->ntags,
                 batch_cb,&c);
  meta *m=meta_new_slot(s);
  meta_fill(m,ev);
  size_t idx=s->nmeta-1;
  hmap_set(&s->by_id,m->id,32,(int64_t)idx);
  if(ck){ hmap_set(&s->coord,(uint8_t*)ck,clen,(int64_t)idx); free(ck); }
  counters_add(s,m,1);
  index_add(s,m,(int32_t)idx);
  if(m->expiration>0&&(!s->min_expiration||m->expiration<s->min_expiration))
    s->min_expiration=m->expiration;
  if(ev->kind==5) apply_deletion(s,ev,batch);
  if(ev->kind==62) apply_vanish(s,ev,batch);
out:
  return res;
}

enum insert_result store_insert(store *s,const event *ev,
                                const char *raw,size_t rawlen){
  insert_item item={(event*)ev,raw,rawlen,INS_INSERTED};
  store_insert_batch(s,&item,1);
  return item.res;
}

/* Group commit: many events, one lock, one LevelDB write.
 * Sequential semantics inside the batch are preserved. */
void store_insert_batch(store *s,insert_item *items,int n){
  pthread_rwlock_wrlock(&s->lock);
  leveldb_writebatch_t *batch=leveldb_writebatch_create();
  int wrote=0;
  for(int i=0;i<n;i++){
    items[i].res=insert_locked(s,items[i].ev,items[i].raw,
                               items[i].rawlen,batch);
    if(items[i].res==INS_INSERTED) wrote=1;
  }
  if(wrote){
    char *err=NULL;
    leveldb_write(s->db,s->wopts,batch,&err);
    if(err){ fprintf(stderr,"leveldb write: %s\n",err); free(err); }
    s->version++;
  }
  leveldb_writebatch_destroy(batch);
  pthread_rwlock_unlock(&s->lock);
}

/* ---- index streams ---- */
struct stream {
  store *s;
  leveldb_iterator_t *it;
  char *prefix; size_t plen;
  char *seek; size_t seeklen; /* prefix + inv_created(until) */
  int started, done;
  size_t id_off;      /* offset of id inside key */
  size_t created_off; /* offset of inv_created inside key */
};
static stream *stream_new(store *s,const char *prefix,size_t plen,
                          size_t created_off,size_t id_off,int64_t until){
  stream *st=calloc(1,sizeof(stream));
  st->s=s; st->plen=plen;
  st->prefix=malloc(plen); memcpy(st->prefix,prefix,plen);
  st->created_off=created_off; st->id_off=id_off;
  if(until>0){
    /* inv_created(until) is the first key at or before
     * until in newest-first order. */
    st->seeklen=plen+8;
    st->seek=malloc(st->seeklen);
    memcpy(st->seek,prefix,plen);
    put_be64((uint8_t*)st->seek+plen,inv_created(until));
  }
  st->it=leveldb_create_iterator(s->db,s->ropts);
  return st;
}
stream *store_stream_created(store *s,int64_t until){
  return stream_new(s,"c",1,1,9,until);
}
stream *store_stream_kind(store *s,int kind,int64_t until){
  char p[5]; p[0]='k'; put_be32((uint8_t*)p+1,(uint32_t)kind);
  return stream_new(s,p,5,5,13,until);
}
stream *store_stream_author(store *s,const uint8_t pub[32],int64_t until){
  char p[33]; p[0]='a'; memcpy(p+1,pub,32);
  return stream_new(s,p,33,33,41,until);
}
stream *store_stream_tag(store *s,char name,const char *value,int64_t until){
  size_t vl=strlen(value);
  char *p=malloc(vl+3);
  p[0]='t'; p[1]=name; memcpy(p+2,value,vl); p[2+vl]=0;
  stream *st=stream_new(s,p,vl+3,vl+3,vl+11,until);
  free(p);
  return st;
}
int stream_next(stream *st,uint8_t id[32],int64_t *created,
                const char **raw,size_t *rawlen){
  if(st->done) return 0;
  if(!st->started){
    if(st->seek) leveldb_iter_seek(st->it,st->seek,st->seeklen);
    else leveldb_iter_seek(st->it,st->prefix,st->plen);
    st->started=1;
  } else leveldb_iter_next(st->it);
  if(!leveldb_iter_valid(st->it)){ st->done=1; return 0; }
  size_t klen; const char *k=leveldb_iter_key(st->it,&klen);
  if(klen<st->plen||memcmp(k,st->prefix,st->plen)){ st->done=1; return 0; }
  uint64_t inv=0;
  for(int i=0;i<8;i++) inv=(inv<<8)|(uint8_t)k[st->created_off+i];
  *created=(int64_t)(INT64_MAX-(int64_t)inv);
  memcpy(id,k+st->id_off,32);
  if(st->prefix[0]=='c'){
    *raw=leveldb_iter_value(st->it,rawlen);
  } else { *raw=NULL; *rawlen=0; }
  return 1;
}
void stream_close(stream *st){
  leveldb_iter_destroy(st->it);
  free(st->prefix); free(st->seek); free(st);
}
