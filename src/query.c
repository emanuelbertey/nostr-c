/* REQ execution: merge ordered index streams newest-first,
 * stop at the filter limit. No full scans when an index can
 * drive the query. */
#include "query.h"
#include "hex.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
  uint8_t id[32];
  int64_t created;
  char *raw;
  size_t rawlen;
} result;

typedef struct { result *r; size_t n, cap; } results;
static void results_push(results *rs,const uint8_t id[32],int64_t created,
                         const char *raw,size_t rawlen){
  if(rs->n==rs->cap){
    rs->cap=rs->cap?rs->cap*2:128;
    rs->r=realloc(rs->r,rs->cap*sizeof(result));
  }
  result *r=&rs->r[rs->n++];
  memcpy(r->id,id,32); r->created=created;
  r->raw=malloc(rawlen+1); memcpy(r->raw,raw,rawlen); r->raw[rawlen]=0;
  r->rawlen=rawlen;
}

static void results_push_owned(results *rs,const uint8_t id[32],
                               int64_t created,char *raw,size_t rawlen){
  if(rs->n==rs->cap){
    rs->cap=rs->cap?rs->cap*2:128;
    rs->r=realloc(rs->r,rs->cap*sizeof(result));
  }
  result *r=&rs->r[rs->n++];
  memcpy(r->id,id,32); r->created=created;
  r->raw=raw; r->rawlen=rawlen;
}

/* tiny id set for dedupe */
typedef struct { uint8_t (*slots)[32]; uint8_t *used; size_t cap; } idset;
static void idset_init(idset *s,size_t cap){
  s->cap=cap; s->slots=calloc(cap,32); s->used=calloc(cap,1);
}
static int idset_add(idset *s,const uint8_t id[32]){
  uint64_t h; memcpy(&h,id,8);
  size_t i=(h*11400714819323198485ULL)>>(64-16);
  i&=s->cap-1;
  while(s->used[i]){
    if(!memcmp(s->slots[i],id,32)) return 0;
    i=(i+1)&(s->cap-1);
  }
  s->used[i]=1; memcpy(s->slots[i],id,32);
  return 1;
}
static void idset_free(idset *s){free(s->slots);free(s->used);}

typedef struct {
  stream *st;
  uint8_t id[32];
  int64_t created;
  const char *raw;
  size_t rawlen;
  int live;
} cursor;

static void cursor_advance(cursor *c){
  c->live=stream_next(c->st,c->id,&c->created,&c->raw,&c->rawlen);
}

static int all_full_hex(char **list,int n){
  for(int i=0;i<n;i++) if(strlen(list[i])!=64) return 0;
  return n>0;
}

/* One filter, read lock held. */
static void query_filter(store *s,const filter *f,int64_t now,results *out,
                         event_sink sink,void *sink_ctx){
  int limit=f->limit<0?500:(f->limit>5000?5000:f->limit);
  if(limit==0) return;
  (void)out;
  int emitted=0;
  if(f->nids&&all_full_hex(f->ids,f->nids)){
    for(int i=0;i<f->nids&&emitted<limit;i++){
      uint8_t id[32];
      if(hex_decode(f->ids[i],64,id,32)) continue;
      const meta *m=store_meta_by_id(s,id);
      if(!m||!filter_match_skip(f,m,now,FILTER_SKIP_IDS)) continue;
      size_t rawlen; int32_t pin;
      const char *raw=store_get_raw_borrow(s,id,&rawlen,&pin);
      if(raw){
        if(sink) sink(sink_ctx,id,raw,rawlen,pin);
        else {
          char *copy=malloc(rawlen); memcpy(copy,raw,rawlen);
          store_raw_release(s,raw,pin);
          results_push_owned(out,id,m->created,copy,rawlen);
        }
        emitted++;
      }
    }
    return;
  }
  /* Choose driving streams. */
  cursor *cursors=NULL; int nc=0; int skip=0;
  if(f->ntags>0){
    const filter_tag *t=&f->tags[0];
    cursors=calloc(t->nvals?t->nvals:1,sizeof(cursor));
    for(int i=0;i<t->nvals;i++)
      cursors[nc++].st=store_stream_tag(s,t->name,t->vals[i],f->until);
  } else if(f->nauthors&&all_full_hex(f->authors,f->nauthors)){
    skip=FILTER_SKIP_AUTHORS;
    cursors=calloc(f->nauthors,sizeof(cursor));
    for(int i=0;i<f->nauthors;i++){
      uint8_t pub[32]; hex_decode(f->authors[i],64,pub,32);
      cursors[nc++].st=store_stream_author(s,pub,f->until);
    }
  } else if(f->nkinds){
    cursors=calloc(f->nkinds,sizeof(cursor));
    for(int i=0;i<f->nkinds;i++)
      cursors[nc++].st=store_stream_kind(s,f->kinds[i],f->until);
  } else {
    cursors=calloc(1,sizeof(cursor));
    cursors[nc++].st=store_stream_created(s,f->until);
  }
  for(int i=0;i<nc;i++) cursor_advance(&cursors[i]);
  /* Dedupe set sized to the page, not a fixed 2 MB calloc
   * with hash slots scattered over it per query. */
  size_t seen_cap=1024;
  while(seen_cap<(size_t)limit*4) seen_cap*=2;
  idset seen; idset_init(&seen,seen_cap);
  while(emitted<limit){
    /* pick newest head; tie: smallest id */
    int best=-1;
    for(int i=0;i<nc;i++){
      if(!cursors[i].live) continue;
      if(f->since&&cursors[i].created<f->since){
        cursors[i].live=0; continue;
      }
      if(best<0||cursors[i].created>cursors[best].created||
         (cursors[i].created==cursors[best].created&&
          memcmp(cursors[i].id,cursors[best].id,32)<0))
        best=i;
    }
    if(best<0) break;
    cursor *c=&cursors[best];
    uint8_t id[32]; memcpy(id,c->id,32);
    int64_t created=c->created;
    if(f->until&&created>f->until){ cursor_advance(c); continue; }
    if(!idset_add(&seen,id)){ cursor_advance(c); continue; }
    const meta *m=store_meta_by_id(s,id);
    if(!m||!filter_match_skip(f,m,now,skip)){ cursor_advance(c); continue; }
    if(sink){
      /* Borrow pinned raw (cache hit = zero copies) so the
       * sink can batch iovecs and writev them; iterator
       * bytes would die on cursor_advance. */
      size_t rawlen; int32_t pin;
      const char *raw=store_get_raw_borrow(s,id,&rawlen,&pin);
      cursor_advance(c);
      if(!raw) continue;
      sink(sink_ctx,id,raw,rawlen,pin);
    } else if(c->raw){
      results_push(out,id,created,c->raw,c->rawlen);
      cursor_advance(c);
    } else {
      size_t rawlen;
      char *raw=store_get_raw(s,id,&rawlen);
      cursor_advance(c);
      if(!raw) continue;
      results_push(out,id,created,raw,rawlen);
      free(raw);
    }
    emitted++;
  }
  idset_free(&seen);
  for(int i=0;i<nc;i++) stream_close(cursors[i].st);
  free(cursors);
}

static int result_cmp(const void *a,const void *b){
  const result *ra=a,*rb=b;
  if(ra->created!=rb->created) return ra->created<rb->created?1:-1;
  return memcmp(ra->id,rb->id,32);
}

void query_run(store *s,filter *filters,int nfilters,
               event_sink sink,void *ctx){
  int64_t now=(int64_t)time(NULL);
  results out={0};
  /* Fast path: one filter without ids already comes out of
   * the index merge newest-first; emit without copying or
   * sorting. */
  if(nfilters==1&&!filters[0].nids){
    store_rdlock(s);
    query_filter(s,&filters[0],now,NULL,sink,ctx);
    store_rdunlock(s);
    return;
  }
  store_rdlock(s);
  for(int i=0;i<nfilters;i++)
    query_filter(s,&filters[i],now,&out,NULL,NULL);
  store_rdunlock(s);
  if(out.n>1){
    qsort(out.r,out.n,sizeof(result),result_cmp);
    /* dedupe adjacent after sort */
    size_t w=0;
    for(size_t i=0;i<out.n;i++){
      if(w&&!memcmp(out.r[w-1].id,out.r[i].id,32)){ free(out.r[i].raw); continue; }
      out.r[w++]=out.r[i];
    }
    out.n=w;
  }
  for(size_t i=0;i<out.n;i++){
    sink(ctx,out.r[i].id,out.r[i].raw,out.r[i].rawlen,-1);
    free(out.r[i].raw);
  }
  free(out.r);
}
