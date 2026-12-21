/* REQ execution: merge RAM index vectors newest-first,
 * stop at the filter limit. The driving index is the
 * smallest candidate set among tag / author / author+kind
 * / kind / all; raw JSON is a pointer into the log mapping. No iterator, no seek, no id hash lookup per
 * result: cursors hold meta indices directly. */
#include "query.h"
#include "hex.h"
#include "search.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
  uint8_t id[32];
  int64_t created;
  char *raw;
  size_t rawlen;
  int score; /* NIP-50 relevance, 0 for plain filters */
} result;

typedef struct { result *r; size_t n, cap; } results;
static void results_push_owned(results *rs,const uint8_t id[32],
                               int64_t created,char *raw,size_t rawlen,
                               int score){
  if(rs->n==rs->cap){
    rs->cap=rs->cap?rs->cap*2:128;
    rs->r=realloc(rs->r,rs->cap*sizeof(result));
  }
  result *r=&rs->r[rs->n++];
  memcpy(r->id,id,32); r->created=created;
  r->raw=raw; r->rawlen=rawlen; r->score=score;
}
/* Relevance first (NIP-50), then newest, then id: the
 * same order plain results use once scores tie. */
static int result_rank_cmp(const void *a,const void *b){
  const result *ra=a,*rb=b;
  if(ra->score!=rb->score) return ra->score<rb->score?1:-1;
  if(ra->created!=rb->created) return ra->created<rb->created?1:-1;
  return memcmp(ra->id,rb->id,32);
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

/* Cursor over one RAM index vector: two newest-first
 * runs (main + tail) merged by head comparison. */
typedef struct {
  const meta *metas;
  ramvec rv;
  size_t pos_main, pos_tail;
  int32_t head; /* meta index, -1 when exhausted */
  int head_from_tail;
} cursor;

static int idx_newer(const meta *metas,int32_t a,int32_t b){
  const meta *ma=&metas[a],*mb=&metas[b];
  if(ma->created!=mb->created) return ma->created>mb->created;
  return memcmp(ma->id,mb->id,32)<0;
}
static void cursor_refresh(cursor *c){
  int has_main=c->pos_main<c->rv.sorted_n;
  int has_tail=c->pos_tail<c->rv.n;
  if(!has_main&&!has_tail){ c->head=-1; return; }
  if(has_main&&has_tail){
    int32_t a=c->rv.v[c->pos_main],b=c->rv.v[c->pos_tail];
    c->head_from_tail=idx_newer(c->metas,b,a);
    c->head=c->head_from_tail?b:a;
  } else if(has_main){
    c->head_from_tail=0; c->head=c->rv.v[c->pos_main];
  } else {
    c->head_from_tail=1; c->head=c->rv.v[c->pos_tail];
  }
}
/* First position in [lo,hi) with created <= until. */
static size_t run_seek_until(const meta *metas,size_t lo,size_t hi,
                             const int32_t *v,int64_t until){
  while(lo<hi){
    size_t mid=lo+(hi-lo)/2;
    if(metas[v[mid]].created>until) lo=mid+1;
    else hi=mid;
  }
  return lo;
}
static void cursor_init(cursor *c,const meta *metas,ramvec rv,
                        int64_t until){
  c->metas=metas;
  c->rv=rv;
  c->pos_main=0;
  c->pos_tail=rv.sorted_n;
  if(until>0){
    c->pos_main=run_seek_until(metas,0,rv.sorted_n,rv.v,until);
    c->pos_tail=run_seek_until(metas,rv.sorted_n,rv.n,rv.v,until);
  }
  cursor_refresh(c);
}
static void cursor_advance(cursor *c){
  if(c->head_from_tail) c->pos_tail++;
  else c->pos_main++;
  cursor_refresh(c);
}

static int all_full_hex(char **list,int n){
  for(int i=0;i<n;i++) if(strlen(list[i])!=64) return 0;
  return n>0;
}

/* Candidate driving set: vectors + what they guarantee. */
typedef struct {
  ramvec *vecs; int n, cap;
  size_t total;
  int skip;
  int dup_possible; /* tag values can share an event */
} candset;
static void cand_push(candset *cs,ramvec rv){
  if(cs->n==cs->cap){
    cs->cap=cs->cap?cs->cap*2:8;
    cs->vecs=realloc(cs->vecs,cs->cap*sizeof(ramvec));
  }
  cs->vecs[cs->n++]=rv;
  cs->total+=rv.n;
}

/* NIP-50: search results are collected, ranked by
 * relevance and only then cut to the limit, so a search
 * filter cannot stream newest-first like a plain one.
 * Collection is capped; past the cap the ranking covers
 * the newest matches seen so far. */
#define SEARCH_COLLECT_CAP 50000
static void emit_ranked(results *ranked,int limit,results *out,
                        event_sink sink,void *sink_ctx,
                        int *has_more){
  if(ranked->n>1)
    qsort(ranked->r,ranked->n,sizeof(result),result_rank_cmp);
  size_t n=ranked->n;
  if(n>(size_t)limit){ n=(size_t)limit; if(has_more) *has_more=1; }
  for(size_t i=0;i<n;i++){
    result *r=&ranked->r[i];
    if(sink){ sink(sink_ctx,r->id,r->raw,r->rawlen,-1); free(r->raw); }
    else results_push_owned(out,r->id,r->created,r->raw,
                            r->rawlen,r->score);
  }
  for(size_t i=n;i<ranked->n;i++) free(ranked->r[i].raw);
  free(ranked->r);
  ranked->r=NULL; ranked->n=ranked->cap=0;
}

/* One filter, read lock held. */
static void query_filter(store *s,const filter *f,int64_t now,results *out,
                         const viewer *viewer,
                         event_sink sink,void *sink_ctx,int *has_more){
  int limit=f->limit<0?500:(f->limit>5000?5000:f->limit);
  if(limit==0) return;
  int emitted=0;
  results ranked={0};
  size_t nmeta;
  const meta *metas=store_metas(s,&nmeta);
  if(f->nids&&all_full_hex(f->ids,f->nids)){
    for(int i=0;i<f->nids;i++){
      uint8_t id[32];
      if(hex_decode(f->ids[i],64,id,32)) continue;
      const meta *m=store_meta_by_id(s,id);
      if(!m||!filter_match_skip(f,m,now,FILTER_SKIP_IDS)||
         !privacy_visible(viewer,m)) continue;
      if(!f->search&&emitted>=limit){
        if(has_more) *has_more=1; break;
      }
      size_t rawlen; int32_t pin;
      const char *raw=store_get_raw_borrow_idx(
          s,(int32_t)(m-metas),&rawlen,&pin);
      if(raw){
        if(f->search){
          int score=search_score_raw(f->search,raw,rawlen);
          if(score){
            char *copy=malloc(rawlen); memcpy(copy,raw,rawlen);
            results_push_owned(&ranked,id,m->created,copy,
                               rawlen,score);
          }
          store_raw_release(s,raw,pin);
        } else if(sink) sink(sink_ctx,id,raw,rawlen,pin);
        else {
          char *copy=malloc(rawlen); memcpy(copy,raw,rawlen);
          store_raw_release(s,raw,pin);
          results_push_owned(out,id,m->created,copy,rawlen,0);
        }
        emitted++;
      }
    }
    if(f->search)
      emit_ranked(&ranked,limit,out,sink,sink_ctx,has_more);
    return;
  }
  /* Build candidate driving sets, keep the smallest. */
  candset best={0};
  int have_best=0;
  candset sets[4]; int nsets=0;
  if(f->ntags>0){
    candset *cs=&sets[nsets]; memset(cs,0,sizeof(*cs));
    cs->dup_possible=1;
    const filter_tag *t=&f->tags[0];
    for(int i=0;i<t->nvals;i++){
      int dup=0;
      for(int j=0;j<i;j++) if(!strcmp(t->vals[j],t->vals[i])) dup=1;
      if(dup) continue;
      ramvec rv;
      if(store_ramvec_tag(s,t->name,t->vals[i],&rv)) cand_push(cs,rv);
    }
    nsets++;
  }
  if(f->nauthors&&all_full_hex(f->authors,f->nauthors)){
    candset *cs=&sets[nsets]; memset(cs,0,sizeof(*cs));
    cs->skip=FILTER_SKIP_AUTHORS|(f->nkinds?FILTER_SKIP_KINDS:0);
    for(int i=0;i<f->nauthors;i++){
      int dup=0;
      for(int j=0;j<i;j++) if(!strcmp(f->authors[j],f->authors[i])) dup=1;
      if(dup) continue;
      uint8_t pub[32]; hex_decode(f->authors[i],64,pub,32);
      if(f->nkinds){
        for(int k=0;k<f->nkinds;k++){
          int kdup=0;
          for(int j=0;j<k;j++) if(f->kinds[j]==f->kinds[k]) kdup=1;
          if(kdup) continue;
          ramvec rv;
          if(store_ramvec_author_kind(s,pub,f->kinds[k],&rv))
            cand_push(cs,rv);
        }
      } else {
        ramvec rv;
        if(store_ramvec_author(s,pub,&rv)) cand_push(cs,rv);
      }
    }
    nsets++;
  }
  if(f->nkinds){
    candset *cs=&sets[nsets]; memset(cs,0,sizeof(*cs));
    cs->skip=FILTER_SKIP_KINDS;
    for(int i=0;i<f->nkinds;i++){
      int dup=0;
      for(int j=0;j<i;j++) if(f->kinds[j]==f->kinds[i]) dup=1;
      if(dup) continue;
      ramvec rv;
      if(store_ramvec_kind(s,f->kinds[i],&rv)) cand_push(cs,rv);
    }
    nsets++;
  }
  {
    candset *cs=&sets[nsets]; memset(cs,0,sizeof(*cs));
    ramvec rv;
    store_ramvec_all(s,&rv);
    cand_push(cs,rv);
    nsets++;
  }
  for(int i=0;i<nsets;i++){
    if(!have_best||sets[i].total<best.total){
      free(best.vecs);
      best=sets[i];
      have_best=1;
    } else free(sets[i].vecs);
  }
  int nc=best.n;
  cursor *cursors=calloc(nc?nc:1,sizeof(cursor));
  for(int i=0;i<nc;i++) cursor_init(&cursors[i],metas,best.vecs[i],f->until);
  /* Dedupe only when the driving set can repeat an event
   * (tag values); kind/author/author+kind/all partition
   * the events, and duplicate filter keys were dropped
   * above. The set is sized to the page. */
  idset seen; int use_seen=best.dup_possible&&nc>1;
  if(use_seen){
    size_t seen_cap=1024;
    while(seen_cap<(size_t)limit*4) seen_cap*=2;
    idset_init(&seen,seen_cap);
  }
  int32_t last_idx=-1;
  for(;;){
    int bestc=-1;
    for(int i=0;i<nc;i++){
      if(cursors[i].head<0) continue;
      if(f->since&&metas[cursors[i].head].created<f->since){
        cursors[i].head=-1; continue;
      }
      if(bestc<0||idx_newer(metas,cursors[i].head,cursors[bestc].head))
        bestc=i;
    }
    if(bestc<0) break;
    cursor *c=&cursors[bestc];
    int32_t idx=c->head;
    const meta *m=&metas[idx];
    cursor_advance(c);
    if(idx==last_idx) continue;
    if(use_seen&&!idset_add(&seen,m->id)) continue;
    if(!filter_match_skip(f,m,now,best.skip)||
       !privacy_visible(viewer,m)) continue;
    if(!f->search&&emitted>=limit){
      if(has_more) *has_more=1; break;
    }
    size_t rawlen; int32_t pin;
    const char *raw=store_get_raw_borrow_idx(s,idx,&rawlen,&pin);
    if(!raw) continue;
    last_idx=idx;
    if(f->search){
      int score=search_score_raw(f->search,raw,rawlen);
      if(score){
        char *copy=malloc(rawlen); memcpy(copy,raw,rawlen);
        results_push_owned(&ranked,m->id,m->created,copy,
                           rawlen,score);
        if(ranked.n>=SEARCH_COLLECT_CAP){
          store_raw_release(s,raw,pin);
          if(has_more) *has_more=1;
          break;
        }
      }
      store_raw_release(s,raw,pin);
    } else if(sink){
      sink(sink_ctx,m->id,raw,rawlen,pin);
    } else {
      char *copy=malloc(rawlen); memcpy(copy,raw,rawlen);
      store_raw_release(s,raw,pin);
      results_push_owned(out,m->id,m->created,copy,rawlen,0);
    }
    emitted++;
  }
  if(f->search)
    emit_ranked(&ranked,limit,out,sink,sink_ctx,has_more);
  if(use_seen) idset_free(&seen);
  free(cursors);
  free(best.vecs);
}

static int result_cmp(const void *a,const void *b){
  /* Multi-filter union: search hits keep their relevance
   * order ahead of plain newest-first results. */
  return result_rank_cmp(a,b);
}

void query_run(store *s,filter *filters,int nfilters,
               const viewer *viewer,event_sink sink,void *ctx,
               int *has_more){
  if(has_more) *has_more=0;
  int64_t now=(int64_t)time(NULL);
  results out={0};
  /* Fast path: one filter without ids already comes out of
   * the index merge newest-first; emit without copying or
   * sorting. */
  if(nfilters==1&&!filters[0].nids){
    store_rdlock(s);
    query_filter(s,&filters[0],now,NULL,viewer,sink,ctx,has_more);
    store_rdunlock(s);
    return;
  }
  store_rdlock(s);
  for(int i=0;i<nfilters;i++)
    query_filter(s,&filters[i],now,&out,viewer,NULL,NULL,has_more);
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
