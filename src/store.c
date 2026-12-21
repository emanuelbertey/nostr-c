/* Store: append-only log mapped with mmap + in-RAM
 * metadata and counters.
 *
 * Each event is stored once as a log record:
 *   [u32 payload len][u8 state][u8 type][u16 reserved]
 *   [payload]
 * Type 1 = raw event JSON, 2 = tombstone (id+pubkey),
 * 3 = vanish (pubkey+ts). State 1 = live, 0 = deleted:
 * deletion flips that one byte in the mapping and moves
 * nothing; indexes skip deleted metas. RAM index vectors
 * hold meta indices, and each meta holds the record
 * offset+length, so fetching raw JSON is a direct pointer
 * into the mapping, no key lookup and no raw cache.
 * Compaction at open rewrites the log when deleted
 * records are most of it. Metadata, counters and index
 * vectors live in RAM, rebuilt by scanning the log. */
#include "store.h"
#include "hex.h"
#include "options.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <errno.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <direct.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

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

/* RAM index vector: main run [0,sorted_n) plus a small
 * sorted tail [sorted_n,n), both newest-first. Inserts go
 * into the tail (binary search + memmove of at most
 * IDX_TAIL_MAX entries); a full tail merges into the main
 * run, so insert stays amortized O(n/IDX_TAIL_MAX) moves
 * instead of O(n) for a fully sorted vector, and REQ
 * merges two sorted runs with no scan. */
#define IDX_TAIL_MAX 256
typedef struct { int32_t *v; size_t n, cap, sorted_n; } idxvec;

struct store {
#ifdef _WIN32
  void *fh; /* HANDLE */
  void *mh; /* HANDLE */
#else
  int fd;
#endif
  char *map;
  size_t map_cap;
  size_t log_len;
  char *dir;
  pthread_rwlock_t lock;
  meta *metas; size_t nmeta, capmeta;
  hmap by_id;        /* id -> meta index */
  hmap coord;        /* "kind:pubhex:d" -> meta index */
  hmap tombstone;    /* id+pub -> 1 */
  hmap coord_tomb;   /* coord key -> deletion ts */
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
  hmap idx_author_kind; /* pub+kind(4) -> vec index */
  idxvec idx_all;    /* every meta, newest-first */
  /* Lock-free id set for the duplicate fast path: verify
   * threads probe it without the store rwlock. Taking the
   * read lock per EVENT queued every verify thread behind
   * the writer's group-commit batch (measured 261 us of
   * wall time per event in fanout, vs ~1 us uncontended).
   * Slots: 0 empty, 1 present, 2 deleted. Only the writer
   * (write lock held) adds or marks; readers load the
   * table pointer once. Retired tables after a grow are
   * kept so in-flight readers stay valid. */
  struct idslot { int state; uint8_t id[32]; } *idset;
  size_t idset_cap, idset_n;
  struct idslot **idset_retired; size_t idset_nretired;
  int building;      /* open-time rebuild: append, sort once */
  long total;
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
/* Newest-first order: created_at desc, then id asc (the
 * order). */
static int meta_order(store *s,int32_t a,int32_t b){
  const meta *ma=&s->metas[a],*mb=&s->metas[b];
  if(ma->created!=mb->created) return ma->created>mb->created?-1:1;
  return memcmp(ma->id,mb->id,32);
}
static void idxvec_reserve(idxvec *vec,size_t need){
  if(vec->cap<need){
    vec->cap=vec->cap?vec->cap*2:4;
    while(vec->cap<need) vec->cap*=2;
    vec->v=realloc(vec->v,vec->cap*sizeof(int32_t));
  }
}
static void idxvec_merge_tail(store *s,idxvec *vec){
  if(vec->sorted_n==vec->n) return;
  int32_t *tmp=malloc(vec->n*sizeof(int32_t));
  size_t a=0,b=vec->sorted_n,w=0;
  while(a<vec->sorted_n&&b<vec->n)
    tmp[w++]=meta_order(s,vec->v[a],vec->v[b])<=0?vec->v[a++]:vec->v[b++];
  while(a<vec->sorted_n) tmp[w++]=vec->v[a++];
  while(b<vec->n) tmp[w++]=vec->v[b++];
  memcpy(vec->v,tmp,vec->n*sizeof(int32_t));
  free(tmp);
  vec->sorted_n=vec->n;
}
static void idxvec_add(store *s,idxvec *vec,int32_t meta_idx){
  idxvec_reserve(vec,vec->n+1);
  if(s->building){ vec->v[vec->n++]=meta_idx; return; }
  /* insertion into the sorted tail */
  size_t lo=vec->sorted_n,hi=vec->n;
  while(lo<hi){
    size_t mid=lo+(hi-lo)/2;
    if(meta_order(s,vec->v[mid],meta_idx)<=0) lo=mid+1;
    else hi=mid;
  }
  memmove(vec->v+lo+1,vec->v+lo,(vec->n-lo)*sizeof(int32_t));
  vec->v[lo]=meta_idx;
  vec->n++;
  if(vec->n-vec->sorted_n>IDX_TAIL_MAX) idxvec_merge_tail(s,vec);
}
/* Bottom-up mergesort for the open-time rebuild. */
static void idxvec_sort(store *s,idxvec *vec){
  if(vec->n<2){ vec->sorted_n=vec->n; return; }
  int32_t *tmp=malloc(vec->n*sizeof(int32_t));
  for(size_t width=1;width<vec->n;width*=2){
    for(size_t lo=0;lo<vec->n;lo+=2*width){
      size_t mid=lo+width<vec->n?lo+width:vec->n;
      size_t hi=lo+2*width<vec->n?lo+2*width:vec->n;
      size_t a=lo,b=mid,w=lo;
      while(a<mid&&b<hi)
        tmp[w++]=meta_order(s,vec->v[a],vec->v[b])<=0?vec->v[a++]:vec->v[b++];
      while(a<mid) tmp[w++]=vec->v[a++];
      while(b<hi) tmp[w++]=vec->v[b++];
    }
    memcpy(vec->v,tmp,vec->n*sizeof(int32_t));
  }
  free(tmp);
  vec->sorted_n=vec->n;
}
static idxvec *idx_slot(store *s,hmap *m,const uint8_t *key,size_t klen){
  int64_t vi=hmap_get(m,key,klen,-1);
  if(vi<0){
    if(s->nvecs==s->capvecs){
      s->capvecs=s->capvecs?s->capvecs*2:1024;
      s->vecs=realloc(s->vecs,s->capvecs*sizeof(idxvec));
    }
    vi=(int64_t)s->nvecs++;
    s->vecs[vi].v=NULL; s->vecs[vi].n=s->vecs[vi].cap=0;
    s->vecs[vi].sorted_n=0;
    hmap_set(m,key,klen,vi);
  }
  return &s->vecs[vi];
}
static void idx_add(store *s,hmap *m,const uint8_t *key,size_t klen,
                    int32_t meta_idx){
  /* idx_slot may realloc s->vecs; take the pointer after. */
  idxvec *vec=idx_slot(s,m,key,klen);
  idxvec_add(s,vec,meta_idx);
}
static void index_add(store *s,const meta *m,int32_t meta_idx){
  uint8_t k4[4]; put_be32(k4,(uint32_t)m->kind);
  idxvec_add(s,&s->idx_all,meta_idx);
  idx_add(s,&s->idx_kind,k4,4,meta_idx);
  idx_add(s,&s->idx_author,m->pub,32,meta_idx);
  uint8_t ak[36]; memcpy(ak,m->pub,32); memcpy(ak+32,k4,4);
  idx_add(s,&s->idx_author_kind,ak,36,meta_idx);
  for(int i=0;i<m->ntags;i++){
    if(strlen(m->tags[i].name)!=1) continue;
    /* same tag twice on one event indexes once */
    int dup=0;
    for(int j=0;j<i;j++)
      if(!strcmp(m->tags[j].name,m->tags[i].name)&&
         !strcmp(m->tags[j].value,m->tags[i].value)){ dup=1; break; }
    if(dup) continue;
    size_t vl=strlen(m->tags[i].value);
    uint8_t tk_stack[256];
    uint8_t *tk=vl+1<=sizeof tk_stack?tk_stack:malloc(vl+1);
    tk[0]=m->tags[i].name[0];
    memcpy(tk+1,m->tags[i].value,vl);
    idx_add(s,&s->idx_tag,tk,vl+1,meta_idx);
    if(tk!=tk_stack) free(tk);
  }
}
static int ramvec_get(store *s,hmap *m,const uint8_t *key,size_t klen,
                      ramvec *out){
  int64_t vi=hmap_get(m,key,klen,-1);
  if(vi<0){ out->v=NULL; out->sorted_n=out->n=0; return 0; }
  out->v=s->vecs[vi].v;
  out->sorted_n=s->vecs[vi].sorted_n;
  out->n=s->vecs[vi].n;
  return 1;
}
int store_ramvec_all(store *s,ramvec *out){
  out->v=s->idx_all.v;
  out->sorted_n=s->idx_all.sorted_n;
  out->n=s->idx_all.n;
  return 1;
}
int store_ramvec_tag(store *s,char name,const char *value,ramvec *out){
  size_t vl=strlen(value);
  uint8_t tk_stack[256];
  uint8_t *tk=vl+1<=sizeof tk_stack?tk_stack:malloc(vl+1);
  tk[0]=name; memcpy(tk+1,value,vl);
  int r=ramvec_get(s,&s->idx_tag,tk,vl+1,out);
  if(tk!=tk_stack) free(tk);
  return r;
}
int store_ramvec_kind(store *s,int kind,ramvec *out){
  uint8_t k4[4]; put_be32(k4,(uint32_t)kind);
  return ramvec_get(s,&s->idx_kind,k4,4,out);
}
int store_ramvec_author(store *s,const uint8_t pub[32],ramvec *out){
  return ramvec_get(s,&s->idx_author,pub,32,out);
}
int store_ramvec_author_kind(store *s,const uint8_t pub[32],int kind,
                             ramvec *out){
  uint8_t ak[36]; memcpy(ak,pub,32); put_be32(ak+32,(uint32_t)kind);
  return ramvec_get(s,&s->idx_author_kind,ak,36,out);
}
static const int32_t *index_get(store *s,hmap *m,const uint8_t *key,
                                size_t klen,size_t *count){
  ramvec rv;
  if(!ramvec_get(s,m,key,klen,&rv)){ *count=0; return NULL; }
  *count=rv.n;
  return rv.v;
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
    m->tags[i].extra=strdup(ev->tags[i].extra?ev->tags[i].extra:"");
    m->tags[i].extra2=strdup(ev->tags[i].extra2?ev->tags[i].extra2:"");
    m->tags[i].nelems=ev->tags[i].nelems;
    /* Hashtags index lowercase (NIP-24): #t bitcoin finds
     * a "Bitcoin" t tag. Raw JSON keeps the original. */
    if(!strcmp(m->tags[i].name,"t"))
      for(char *u=m->tags[i].value;*u;u++)
        if(*u>='A'&&*u<='Z') *u+=32;
  }
}


typedef struct idslot idslot;
static size_t idset_probe(idslot *tab,size_t cap,const uint8_t id[32],
                          int *found){
  size_t mask=cap-1;
  size_t i=hash_bytes(id,32)&mask;
  for(;;){
    int st=__atomic_load_n(&tab[i].state,__ATOMIC_ACQUIRE);
    if(st==0){ *found=0; return i; }
    if(!memcmp(tab[i].id,id,32)){ *found=st; return i; }
    i=(i+1)&mask;
  }
}
static void idset_grow(store *s){
  size_t ncap=s->idset_cap?s->idset_cap*2:32768;
  idslot *nt=calloc(ncap,sizeof(idslot));
  idslot *old=__atomic_load_n(&s->idset,__ATOMIC_ACQUIRE);
  if(old){
    for(size_t i=0;i<s->idset_cap;i++){
      int st=__atomic_load_n(&old[i].state,__ATOMIC_ACQUIRE);
      if(!st) continue;
      int found;
      size_t j=idset_probe(nt,ncap,old[i].id,&found);
      memcpy(nt[j].id,old[i].id,32);
      __atomic_store_n(&nt[j].state,st,__ATOMIC_RELEASE);
    }
    s->idset_retired=realloc(s->idset_retired,
      (s->idset_nretired+1)*sizeof(idslot*));
    s->idset_retired[s->idset_nretired++]=old;
  }
  s->idset_cap=ncap;
  __atomic_store_n(&s->idset,nt,__ATOMIC_RELEASE);
}
/* Writer only (write lock or open). */
static void idset_add(store *s,const uint8_t id[32]){
  if(!s->idset_cap||(s->idset_n+1)*10>s->idset_cap*7)
    idset_grow(s);
  int found;
  size_t i=idset_probe(s->idset,s->idset_cap,id,&found);
  if(found==1) return;
  if(found==0) s->idset_n++;
  memcpy(s->idset[i].id,id,32);
  __atomic_store_n(&s->idset[i].state,1,__ATOMIC_RELEASE);
}
static void idset_mark_deleted(store *s,const uint8_t id[32]){
  /* Current table plus retired ones a reader may hold.
   * Retired[i] had cap = current >> (nretired - i). */
  if(s->idset){
    int found;
    size_t i=idset_probe(s->idset,s->idset_cap,id,&found);
    if(found==1)
      __atomic_store_n(&s->idset[i].state,2,__ATOMIC_RELEASE);
  }
  for(size_t t=0;t<s->idset_nretired;t++){
    size_t cap=s->idset_cap>>(s->idset_nretired-t);
    int found;
    size_t i=idset_probe(s->idset_retired[t],cap,id,&found);
    if(found==1)
      __atomic_store_n(&s->idset_retired[t][i].state,2,
                       __ATOMIC_RELEASE);
  }
}
static int idset_contains(store *s,const uint8_t id[32]){
  idslot *tab=__atomic_load_n(&s->idset,__ATOMIC_ACQUIRE);
  if(!tab) return 0;
  /* Cap is set before the pointer is published on grow,
   * so a changed pointer means the cap read may belong
   * to the other table: reload both. */
  size_t cap=s->idset_cap;
  if(__atomic_load_n(&s->idset,__ATOMIC_ACQUIRE)!=tab){
    tab=__atomic_load_n(&s->idset,__ATOMIC_ACQUIRE);
    cap=s->idset_cap;
  }
  int found;
  idset_probe(tab,cap,id,&found);
  return found==1;
}

/* ---- append-only log ---- */
/* ---- log file mapping, per platform ---- */
static int log_mkdir(const char *dir){
#ifdef _WIN32
  return _mkdir(dir);
#else
  return mkdir(dir,0755);
#endif
}
static int log_open_file(store *s,const char *path,size_t *fsize){
#ifdef _WIN32
  HANDLE fh=CreateFileA(path,GENERIC_READ|GENERIC_WRITE,
    FILE_SHARE_READ,NULL,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
  if(fh==INVALID_HANDLE_VALUE) return -1;
  LARGE_INTEGER sz;
  if(!GetFileSizeEx(fh,&sz)){ CloseHandle(fh); return -1; }
  s->fh=fh; s->mh=NULL;
  *fsize=(size_t)sz.QuadPart;
  return 0;
#else
  s->fd=open(path,O_CREAT|O_RDWR,0644);
  if(s->fd<0) return -1;
  struct stat st;
  if(fstat(s->fd,&st)) return -1;
  *fsize=(size_t)st.st_size;
  return 0;
#endif
}
static int log_map(store *s,size_t cap){
#ifdef _WIN32
  HANDLE mh=CreateFileMappingA(s->fh,NULL,PAGE_READWRITE,
    (DWORD)(cap>>32),(DWORD)(cap&0xffffffff),NULL);
  if(!mh) return -1;
  char *nm=MapViewOfFile(mh,FILE_MAP_ALL_ACCESS,0,0,cap);
  if(!nm){ CloseHandle(mh); return -1; }
  if(s->map) UnmapViewOfFile(s->map);
  if(s->mh) CloseHandle(s->mh);
  s->mh=mh; s->map=nm; s->map_cap=cap;
  return 0;
#else
  if(ftruncate(s->fd,(off_t)cap)) return -1;
  char *nm=mmap(NULL,cap,PROT_READ|PROT_WRITE,MAP_SHARED,s->fd,0);
  if(nm==MAP_FAILED) return -1;
  if(s->map) munmap(s->map,s->map_cap);
  s->map=nm; s->map_cap=cap;
  madvise(s->map,cap,MADV_HUGEPAGE);
  return 0;
#endif
}
static void log_unmap(store *s){
  if(!s->map) return;
#ifdef _WIN32
  FlushViewOfFile(s->map,s->log_len);
  UnmapViewOfFile(s->map);
  if(s->mh) CloseHandle(s->mh);
  s->mh=NULL;
#else
  msync(s->map,s->log_len,MS_SYNC);
  munmap(s->map,s->map_cap);
#endif
  s->map=NULL;
}
static void log_close_file(store *s,int truncate_to_len){
#ifdef _WIN32
  if(s->fh){
    if(truncate_to_len){
      LARGE_INTEGER pos; pos.QuadPart=(LONGLONG)s->log_len;
      SetFilePointerEx(s->fh,pos,NULL,FILE_BEGIN);
      SetEndOfFile(s->fh);
    }
    CloseHandle(s->fh);
    s->fh=NULL;
  }
#else
  if(s->fd>=0){
    if(truncate_to_len&&ftruncate(s->fd,(off_t)s->log_len)){}
    close(s->fd);
    s->fd=-1;
  }
#endif
}
static int log_rename_replace(const char *from,const char *to){
#ifdef _WIN32
  return MoveFileExA(from,to,MOVEFILE_REPLACE_EXISTING)?0:-1;
#else
  return rename(from,to);
#endif
}

#define LOG_HDR 8
#define LOG_EVENT 1
#define LOG_TOMBSTONE 2
#define LOG_VANISH 3
#define LOG_COORD_TOMBSTONE 4
static int log_reserve(store *s,size_t need){
  if(s->log_len+need<=s->map_cap) return 0;
  size_t ncap=s->map_cap?s->map_cap:16u<<20;
  while(ncap<s->log_len+need) ncap*=2;
  return log_map(s,ncap);
}
/* Append one record; returns header offset or -1.
 * Caller holds the write lock (or is opening). The bytes
 * land in the mapping; writeback is the kernel's, the
 * same durability class as the previous store with sync
 * writes off. Close msyncs and truncates to log_len. */
static int64_t log_append(store *s,int type,const void *payload,
                          size_t len){
  if(log_reserve(s,LOG_HDR+len)) return -1;
  size_t off=s->log_len;
  uint32_t l32=(uint32_t)len;
  memcpy(s->map+off,&l32,4);
  s->map[off+4]=1; /* state: live */
  s->map[off+5]=(char)type;
  s->map[off+6]=0; s->map[off+7]=0;
  memcpy(s->map+off+LOG_HDR,payload,len);
  s->log_len+=LOG_HDR+len;
  return (int64_t)off;
}

/* Caller holds write lock. Deletion flips the state byte
 * in the log and nothing moves. */
static void meta_delete(store *s,meta *m){
  if(m->deleted) return;
  m->deleted=1;
  idset_mark_deleted(s,m->id);
  if(s->map) s->map[m->log_off+4]=0;
  counters_add(s,m,-1);
}

static int64_t now_sec(void){ return (int64_t)time(NULL); }

static store *store_open_internal(const char *dir,int allow_compact){
  store *s=calloc(1,sizeof(store));
  pthread_rwlock_init(&s->lock,NULL);
  hmap_init(&s->by_id); hmap_init(&s->coord);
  hmap_init(&s->tombstone); hmap_init(&s->coord_tomb);
  hmap_init(&s->vanish);
  hmap_init(&s->cnt_kind); hmap_init(&s->cnt_author);
  hmap_init(&s->cnt_authorkind); hmap_init(&s->cnt_tag);
  hmap_init(&s->cnt_kind_tag);
  hmap_init(&s->idx_tag); hmap_init(&s->idx_kind);
  hmap_init(&s->idx_author); hmap_init(&s->idx_author_kind);
  s->dir=strdup(dir);
  log_mkdir(dir);
  char path[1024];
  snprintf(path,sizeof path,"%s/events.log",dir);
  size_t fsize=0;
  if(log_open_file(s,path,&fsize)){
    fprintf(stderr,"log open failed\n");
    free(s); return NULL;
  }
  size_t cap=16u<<20;
  while(cap<fsize) cap*=2;
  if(log_map(s,cap)){ free(s); return NULL; }
  /* Scan records in append order, rebuilding RAM state.
   * A torn tail (crash mid-append) stops the scan and is
   * overwritten by later appends. */
  s->building=1;
  size_t off=0, garbage=0;
  while(off+LOG_HDR<=fsize){
    uint32_t len; memcpy(&len,s->map+off,4);
    int state=(uint8_t)s->map[off+4];
    int type=(uint8_t)s->map[off+5];
    if(len>64u<<20||off+LOG_HDR+len>fsize) break;
    const char *payload=s->map+off+LOG_HDR;
    if(type==LOG_TOMBSTONE&&len==64){
      hmap_set(&s->tombstone,(const uint8_t*)payload,64,1);
      int64_t idx=hmap_get(&s->by_id,(const uint8_t*)payload,32,-1);
      if(idx>=0&&!s->metas[idx].deleted&&
         !memcmp(s->metas[idx].pub,payload+32,32)){
        s->metas[idx].deleted=1;
        counters_add(s,&s->metas[idx],-1);
      }
      garbage+=LOG_HDR+len;
    } else if(type==LOG_VANISH&&len==40){
      uint64_t ts=0;
      for(int i=0;i<8;i++) ts=(ts<<8)|(uint8_t)payload[32+i];
      int64_t prev=hmap_get(&s->vanish,(const uint8_t*)payload,32,0);
      if((int64_t)ts>prev)
        hmap_set(&s->vanish,(const uint8_t*)payload,32,(int64_t)ts);
      for(size_t i=0;i<s->nmeta;i++){
        meta *m=&s->metas[i];
        if(m->deleted||m->created>(int64_t)ts||m->kind==62) continue;
        int own=!memcmp(m->pub,payload,32);
        int wrap=0;
        if(m->kind==1059)
          for(int t=0;t<m->ntags;t++){
            uint8_t p[32];
            if(!strcmp(m->tags[t].name,"p")&&
               !hex_decode(m->tags[t].value,strlen(m->tags[t].value),p,32)&&
               !memcmp(p,payload,32)) wrap=1;
          }
        if(own||wrap){
          m->deleted=1; counters_add(s,m,-1);
        }
      }
      garbage+=LOG_HDR+len;
    } else if(type==LOG_COORD_TOMBSTONE&&len>8){
      uint64_t ts=0;
      for(int i=0;i<8;i++) ts=(ts<<8)|(uint8_t)payload[i];
      int64_t prev=hmap_get(&s->coord_tomb,
                            (const uint8_t*)payload+8,len-8,0);
      if((int64_t)ts>prev)
        hmap_set(&s->coord_tomb,(const uint8_t*)payload+8,len-8,
                 (int64_t)ts);
      garbage+=LOG_HDR+len;
    } else if(type==LOG_EVENT){
      yyjson_doc *doc=yyjson_read(payload,len,0);
      if(doc){
        event ev;
        if(event_parse(yyjson_doc_get_root(doc),&ev)==0){
          meta *m=meta_new_slot(s);
          meta_fill(m,&ev);
          m->log_off=off; m->log_len=len;
          size_t idx=s->nmeta-1;
          hmap_set(&s->by_id,m->id,32,(int64_t)idx);
          index_add(s,m,(int32_t)idx);
          if(state==0){
            m->deleted=1;
            garbage+=LOG_HDR+len;
          } else {
            counters_add(s,m,1);
            if(m->expiration>0&&
               (!s->min_expiration||m->expiration<s->min_expiration))
              s->min_expiration=m->expiration;
            if(event_is_replaceable(m->kind)||
               event_is_addressable(m->kind)){
              size_t clen; char *ck=coord_key(m->kind,m->pub,
                event_is_addressable(m->kind)?ev.dtag:"",&clen);
              int64_t prev=hmap_get(&s->coord,(uint8_t*)ck,clen,-1);
              if(prev<0||s->metas[prev].deleted)
                hmap_set(&s->coord,(uint8_t*)ck,clen,(int64_t)idx);
              else {
                meta *pm=&s->metas[prev];
                if(m->created>pm->created||
                   (m->created==pm->created&&
                    memcmp(m->id,pm->id,32)<0)){
                  pm->deleted=1; counters_add(s,pm,-1);
                  s->map[pm->log_off+4]=0;
                  garbage+=LOG_HDR+pm->log_len;
                  hmap_set(&s->coord,(uint8_t*)ck,clen,(int64_t)idx);
                } else {
                  m->deleted=1; counters_add(s,m,-1);
                  s->map[m->log_off+4]=0;
                  garbage+=LOG_HDR+len;
                }
              }
              free(ck);
            }
          }
          event_free(&ev);
        }
        yyjson_doc_free(doc);
      }
    } else break;
    off+=LOG_HDR+len;
  }
  s->log_len=off;
  /* Compaction: deleted records are most of the log.
   * Rewrite live events plus tombstone/vanish records to
   * a fresh log, then rescan it. Runs at open only, so
   * no reader can hold a pointer into the old mapping. */
  if(allow_compact&&off>(16u<<20)&&garbage*2>off){
    char tmp[1024];
    snprintf(tmp,sizeof tmp,"%s/events.log.tmp",dir);
    FILE *tf=fopen(tmp,"wb");
    if(tf){
      for(size_t i=0;i<s->nmeta;i++){
        meta *m=&s->metas[i];
        if(m->deleted) continue;
        if(fwrite(s->map+m->log_off,1,LOG_HDR+m->log_len,tf)!=LOG_HDR+m->log_len) break;
      }
      for(size_t o=0;o+LOG_HDR<=off;){
        uint32_t len; memcpy(&len,s->map+o,4);
        int type=(uint8_t)s->map[o+5];
        if(type!=LOG_EVENT)
          if(fwrite(s->map+o,1,LOG_HDR+len,tf)!=LOG_HDR+len) break;
        o+=LOG_HDR+len;
      }
      fflush(tf);
#ifndef _WIN32
      fsync(fileno(tf));
#endif
      fclose(tf);
      log_unmap(s);
      log_close_file(s,0);
      log_rename_replace(tmp,path);
      /* Reopen from scratch; the old shell's RAM state is
       * leaked, bounded by this rare compaction. */
      return store_open_internal(dir,0);
    }
  }
  idxvec_sort(s,&s->idx_all);
  for(size_t i=0;i<s->nvecs;i++) idxvec_sort(s,&s->vecs[i]);
  for(size_t i=0;i<s->nmeta;i++){
    idset_add(s,s->metas[i].id);
    if(s->metas[i].deleted) idset_mark_deleted(s,s->metas[i].id);
  }
  s->building=0;
  return s;
}
store *store_open(const char *dir){
  return store_open_internal(dir,1);
}

void store_close(store *s){
  if(!s) return;
  log_unmap(s);
  log_close_file(s,1);
  free(s->dir);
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
  /* Lock-free: see idset comment in struct store. */
  return idset_contains(s,id);
}
/* Borrowed raw points straight into the log mapping at
 * the meta's offset: no lookup, no copy, no cache to
 * miss. Caller holds the read lock, which also keeps the
 * mapping stable against a grow remap under the write
 * lock. pin is the meta index; release is a no-op for
 * pinned borrows and frees owned copies (pin < 0). */
const char *store_get_raw_borrow(store *s,const uint8_t id[32],
                                 size_t *len,int32_t *pin){
  *pin=-1;
  const meta *cm=store_meta_by_id(s,id);
  if(!cm) return NULL;
  return store_get_raw_borrow_idx(s,(int32_t)(cm-s->metas),len,pin);
}
const char *store_get_raw_borrow_idx(store *s,int32_t idx,
                                     size_t *len,int32_t *pin){
  *pin=-1;
  if(idx<0||(size_t)idx>=s->nmeta) return NULL;
  meta *m=&s->metas[idx];
  if(m->deleted) return NULL;
  *len=m->log_len;
  *pin=idx;
  return s->map+m->log_off+LOG_HDR;
}
void store_raw_release(store *s,const char *raw,int32_t pin){
  (void)s;
  if(pin<0) free((void*)raw);
}
char *store_get_raw(store *s,const uint8_t id[32],size_t *len){
  int32_t pin;
  const char *raw=store_get_raw_borrow(s,id,len,&pin);
  if(!raw) return NULL;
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

/* A gift wrap (1059) may be deleted by its recipient: the
 * wrap author is a throwaway key, so NIP-09 author-only
 * deletion would make wraps undeletable (NIP-59). */
static int meta_is_wrap_for(const meta *m,const uint8_t pub[32]){
  if(m->kind!=1059) return 0;
  for(int t=0;t<m->ntags;t++){
    uint8_t p[32];
    if(!strcmp(m->tags[t].name,"p")&&
       !hex_decode(m->tags[t].value,strlen(m->tags[t].value),p,32)&&
       !memcmp(p,pub,32)) return 1;
  }
  return 0;
}

/* NIP-09 / NIP-62 side effects, write lock held. */
static void apply_deletion(store *s,const event *ev){
  for(int i=0;i<ev->ntags;i++){
    if(!strcmp(ev->tags[i].name,"e")){
      uint8_t target[32];
      if(hex_decode(ev->tags[i].value,strlen(ev->tags[i].value),target,32))
        continue;
      int64_t idx=hmap_get(&s->by_id,target,32,-1);
      const uint8_t *tomb_pub=ev->pub;
      if(idx>=0){
        meta *m=&s->metas[idx];
        if(!m->deleted&&(!memcmp(m->pub,ev->pub,32)||
                          meta_is_wrap_for(m,ev->pub))){
          meta_delete(s,m);
          /* Recipient-deleted wrap: tombstone under the
           * wrap author's key so republishing the same
           * wrap is rejected too. */
          tomb_pub=m->pub;
        }
      }
      /* Tombstone so the event cannot come back. Keyed
       * by id+author: a foreign deletion request must
       * not block the real author's event. */
      uint8_t rec[64];
      memcpy(rec,target,32); memcpy(rec+32,tomb_pub,32);
      hmap_set(&s->tombstone,rec,64,1);
      log_append(s,LOG_TOMBSTONE,rec,64);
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
          if(idx>=0) meta_delete(s,&s->metas[idx]);
          /* Coordinate tombstone: versions at or before
           * the deletion cannot come back; a newer
           * version may be published again (NIP-09). */
          int64_t prev=hmap_get(&s->coord_tomb,(uint8_t*)ck,clen,0);
          if(ev->created>prev){
            hmap_set(&s->coord_tomb,(uint8_t*)ck,clen,ev->created);
            char *rec=malloc(8+clen);
            put_be64((uint8_t*)rec,(uint64_t)ev->created);
            memcpy(rec+8,ck,clen);
            log_append(s,LOG_COORD_TOMBSTONE,rec,8+clen);
            free(rec);
          }
          free(ck);
        }
      }
      free(copy);
    }
  }
}
static int vanish_applies_here(const event *ev){
  /* NIP-62: ALL_RELAYS, or this relay's own URL
   * (public_url option, else NOSTRC_URL). A vanish
   * naming another relay is
   * stored but does not delete anything here. */
  const char *relay=event_tag_value(ev,"relay");
  if(!relay) return 0;
  if(!strcmp(relay,"ALL_RELAYS")) return 1;
  const char *own=options_public_url();
  if(!own) own=getenv("NOSTRC_URL");
  if(!own||!own[0]) return 0;
  size_t la=strlen(relay),lb=strlen(own);
  while(la&&relay[la-1]=='/') la--;
  while(lb&&own[lb-1]=='/') lb--;
  return la==lb&&!strncmp(relay,own,la);
}
static void apply_vanish(store *s,const event *ev){
  if(!vanish_applies_here(ev)) return;
  int64_t prev=hmap_get(&s->vanish,ev->pub,32,0);
  if(ev->created>prev){
    hmap_set(&s->vanish,ev->pub,32,ev->created);
    uint8_t rec[40];
    memcpy(rec,ev->pub,32);
    put_be64(rec+32,(uint64_t)ev->created);
    log_append(s,LOG_VANISH,rec,40);
  }
  for(size_t i=0;i<s->nmeta;i++){
    meta *m=&s->metas[i];
    if(m->deleted||m->created>ev->created||m->kind==62) continue;
    int own=!memcmp(m->pub,ev->pub,32);
    int wrap=0;
    if(m->kind==1059)
      for(int t=0;t<m->ntags;t++){
        uint8_t p[32];
        if(!strcmp(m->tags[t].name,"p")&&
           !hex_decode(m->tags[t].value,strlen(m->tags[t].value),p,32)&&
           !memcmp(p,ev->pub,32)) wrap=1;
      }
    if(own||wrap) meta_delete(s,m);
  }
}

/* Write lock held. */
static enum insert_result insert_locked(store *s,const event *ev,
                                const char *raw,size_t rawlen){
  enum insert_result res=INS_INSERTED;
  {
    uint8_t tk[64];
    memcpy(tk,ev->id,32); memcpy(tk+32,ev->pub,32);
    if(hmap_get(&s->tombstone,tk,64,0)){ res=INS_REJECTED; goto out; }
  }
  /* NIP-09: deleting somebody else's event is rejected
   * outright, the kind 5 itself is not stored. */
  if(ev->kind==5){
    for(int i=0;i<ev->ntags;i++){
      if(!strcmp(ev->tags[i].name,"e")){
        uint8_t target[32];
        if(hex_decode(ev->tags[i].value,strlen(ev->tags[i].value),
                      target,32)) continue;
        int64_t idx=hmap_get(&s->by_id,target,32,-1);
        if(idx>=0&&memcmp(s->metas[idx].pub,ev->pub,32)&&
           !meta_is_wrap_for(&s->metas[idx],ev->pub)){
          res=INS_REJECTED_DELETE; goto out;
        }
      } else if(!strcmp(ev->tags[i].name,"a")){
        const char *v=ev->tags[i].value;
        const char *c1=strchr(v,':');
        if(c1&&strlen(c1+1)>=64){
          uint8_t pub[32];
          if(!hex_decode(c1+1,64,pub,32)&&memcmp(pub,ev->pub,32)){
            res=INS_REJECTED_DELETE; goto out;
          }
        }
      }
    }
  }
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
    int64_t tomb=hmap_get(&s->coord_tomb,(uint8_t*)ck,clen,0);
    if(tomb&&ev->created<=tomb){
      free(ck);
      res=INS_REJECTED; goto out;
    }
    int64_t prev=hmap_get(&s->coord,(uint8_t*)ck,clen,-1);
    if(prev>=0&&!s->metas[prev].deleted){
      meta *pm=&s->metas[prev];
      if(ev->created<pm->created||
         (ev->created==pm->created&&memcmp(ev->id,pm->id,32)>0)){
        free(ck);
        res=INS_SUPERSEDED; goto out;
      }
      meta_delete(s,pm);
    }
  }
  int64_t off=log_append(s,LOG_EVENT,raw,rawlen);
  if(off<0){ res=INS_REJECTED; goto out; }
  meta *m=meta_new_slot(s);
  meta_fill(m,ev);
  m->log_off=(uint64_t)off;
  m->log_len=(uint32_t)rawlen;
  size_t idx=s->nmeta-1;
  hmap_set(&s->by_id,m->id,32,(int64_t)idx);
  idset_add(s,m->id);
  if(ck){ hmap_set(&s->coord,(uint8_t*)ck,clen,(int64_t)idx); free(ck); }
  counters_add(s,m,1);
  index_add(s,m,(int32_t)idx);
  if(m->expiration>0&&(!s->min_expiration||m->expiration<s->min_expiration))
    s->min_expiration=m->expiration;
  if(ev->kind==5) apply_deletion(s,ev);
  if(ev->kind==62) apply_vanish(s,ev);
out:
  return res;
}

enum insert_result store_insert(store *s,const event *ev,
                                const char *raw,size_t rawlen){
  insert_item item={(event*)ev,raw,rawlen,INS_INSERTED};
  store_insert_batch(s,&item,1);
  return item.res;
}

/* Group commit: many events, one lock, sequential
 * semantics inside the batch preserved. Appends land in
 * the mapping; no per-batch write syscall. */
void store_insert_batch(store *s,insert_item *items,int n){
  pthread_rwlock_wrlock(&s->lock);
  /* Reserve once for the whole batch so the mapping does
   * not remap mid-batch. */
  size_t need=0;
  for(int i=0;i<n;i++) need+=LOG_HDR+items[i].rawlen+64;
  log_reserve(s,need);
  int wrote=0;
  for(int i=0;i<n;i++){
    items[i].res=insert_locked(s,items[i].ev,items[i].raw,
                               items[i].rawlen);
    if(items[i].res==INS_INSERTED) wrote=1;
  }
  if(wrote) s->version++;
  pthread_rwlock_unlock(&s->lock);
}

/* Delete one stored event by id (NIP-86 banevent). The
 * log record's state byte flips, like a NIP-09 deletion;
 * the management list keeps the event from returning. */
void store_delete_id(store *s,const uint8_t id[32]){
  pthread_rwlock_wrlock(&s->lock);
  int64_t idx=hmap_get(&s->by_id,id,32,-1);
  if(idx>=0&&!s->metas[idx].deleted){
    meta_delete(s,&s->metas[idx]);
    s->version++;
  }
  pthread_rwlock_unlock(&s->lock);
}
