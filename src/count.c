/* NIP-45 COUNT. */
#include "count.h"
#include "hex.h"
#include "search.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int all_full_hex(char **list,int n){
  for(int i=0;i<n;i++) if(strlen(list[i])!=64) return 0;
  return n>0;
}

/* NIP-50: content terms are not in the metadata, so a
 * search filter checks the raw event. Read lock held. */
static int search_ok(store *s,const filter *f,size_t idx){
  if(!f->search) return 1;
  size_t rawlen; int32_t pin;
  const char *raw=store_get_raw_borrow_idx(s,(int32_t)idx,
                                          &rawlen,&pin);
  if(!raw) return 0;
  int ok=search_score_raw(f->search,raw,rawlen)>0;
  store_raw_release(s,raw,pin);
  return ok;
}

static long count_one(store *s,const filter *f,int64_t now,
                      const viewer *viewer){
  /* Fast counters cannot apply private visibility or
   * search terms. */
  int simple=!f->since&&!f->until&&!f->search&&
             !store_has_expired(s,now)&&
             !privacy_filter_may_match_private(f);
  if(simple){
    if(!f->nids&&!f->nauthors&&!f->nkinds&&!f->ntags)
      return store_counter_total(s);
    if(f->nkinds&&!f->nids&&!f->nauthors&&!f->ntags){
      long n=0;
      for(int i=0;i<f->nkinds;i++) n+=store_counter_kind(s,f->kinds[i]);
      return n;
    }
    if(f->nauthors&&all_full_hex(f->authors,f->nauthors)&&!f->nids&&!f->ntags){
      long n=0;
      for(int i=0;i<f->nauthors;i++){
        uint8_t pub[32]; hex_decode(f->authors[i],64,pub,32);
        if(f->nkinds){
          for(int k=0;k<f->nkinds;k++)
            n+=store_counter_author_kind(s,pub,f->kinds[k]);
        } else n+=store_counter_author(s,pub);
      }
      return n;
    }
    if(f->ntags==1&&f->nkinds&&!f->nids&&!f->nauthors){
      long n=0;
      for(int k=0;k<f->nkinds;k++)
        for(int i=0;i<f->tags[0].nvals;i++)
          n+=store_counter_kind_tag(s,f->kinds[k],f->tags[0].name,
                                    f->tags[0].vals[i]);
      return n;
    }
    if(f->ntags==1&&!f->nids&&!f->nauthors&&!f->nkinds){
      long n=0;
      for(int i=0;i<f->tags[0].nvals;i++)
        n+=store_counter_tag(s,f->tags[0].name,f->tags[0].vals[i]);
      return n;
    }
    if(f->nids&&all_full_hex(f->ids,f->nids)&&!f->nauthors&&!f->nkinds&&!f->ntags){
      long n=0;
      for(int i=0;i<f->nids;i++){
        uint8_t id[32];
        if(hex_decode(f->ids[i],64,id,32)) continue;
        const meta *m=store_meta_by_id(s,id);
        if(m&&filter_match(f,m,now)&&privacy_visible(viewer,m)) n++;
      }
      return n;
    }
  }
  size_t nmeta;
  const meta *metas=store_metas(s,&nmeta);
  long n=0;
  for(size_t i=0;i<nmeta;i++)
    if(filter_match(f,&metas[i],now)&&
       privacy_visible(viewer,&metas[i])&&search_ok(s,f,i)) n++;
  return n;
}

long count_run(store *s,filter *filters,int nfilters,
               const viewer *viewer){
  int64_t now=(int64_t)time(NULL);
  long total=0;
  store_rdlock(s);
  if(nfilters==1){
    total=count_one(s,&filters[0],now,viewer);
  } else {
    /* OR across filters without double counting (NIP-45). */
    size_t nmeta;
    const meta *metas=store_metas(s,&nmeta);
    for(size_t i=0;i<nmeta;i++){
      if(!privacy_visible(viewer,&metas[i])) continue;
      for(int f=0;f<nfilters;f++)
        if(filter_match(&filters[f],&metas[i],now)&&
           search_ok(s,&filters[f],i)){ total++; break; }
    }
  }
  store_rdunlock(s);
  return total;
}
