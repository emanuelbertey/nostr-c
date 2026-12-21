/* NIP-01 filters. */
#include "filter.h"
#include "hex.h"
#include <stdlib.h>
#include <string.h>

static char *xstrndup(const char *s,size_t n){
  char *p=malloc(n+1); memcpy(p,s,n); p[n]=0; return p;
}
static int parse_str_list(yyjson_val *v,char ***out,int *nout){
  *out=NULL; *nout=0;
  if(!v) return 0;
  if(!yyjson_is_arr(v)) return -1;
  size_t n=yyjson_arr_size(v);
  if(n>10000) return -1;
  *out=calloc(n?n:1,sizeof(char*));
  size_t i,max; yyjson_val *el;
  yyjson_arr_foreach(v,i,max,el){
    if(!yyjson_is_str(el)) return -1;
    (*out)[(*nout)++]=xstrndup(yyjson_get_str(el),yyjson_get_len(el));
  }
  return 0;
}

static int list_all_hex64(char **list,int n){
  for(int i=0;i<n;i++) if(!is_hex64(list[i],strlen(list[i]))) return 0;
  return 1;
}
static void lower_in_place(char *u){
  for(;*u;u++) if(*u>='A'&&*u<='Z') *u+=32;
}

int filter_parse(yyjson_val *obj,filter *f){
  memset(f,0,sizeof(*f));
  f->limit=-1;
  if(!yyjson_is_obj(obj)) return -1;
  f->has_ids=yyjson_obj_get(obj,"ids")!=NULL;
  f->has_authors=yyjson_obj_get(obj,"authors")!=NULL;
  if(parse_str_list(yyjson_obj_get(obj,"ids"),&f->ids,&f->nids)) goto bad;
  if(parse_str_list(yyjson_obj_get(obj,"authors"),&f->authors,&f->nauthors)) goto bad;
  if(!list_all_hex64(f->ids,f->nids)||
     !list_all_hex64(f->authors,f->nauthors)) goto bad;
  yyjson_val *kinds=yyjson_obj_get(obj,"kinds");
  f->has_kinds=kinds!=NULL;
  if(kinds){
    if(!yyjson_is_arr(kinds)) goto bad;
    size_t n=yyjson_arr_size(kinds);
    f->kinds=calloc(n?n:1,sizeof(int));
    size_t i,max; yyjson_val *el;
    yyjson_arr_foreach(kinds,i,max,el){
      if(!yyjson_is_int(el)) goto bad;
      int64_t kv=yyjson_get_sint(el);
      if(kv<0||kv>65535) goto bad;
      f->kinds[f->nkinds++]=(int)kv;
    }
  }
  yyjson_val *since=yyjson_obj_get(obj,"since");
  yyjson_val *until=yyjson_obj_get(obj,"until");
  yyjson_val *limit=yyjson_obj_get(obj,"limit");
  if(since){ if(!yyjson_is_int(since)) goto bad; f->since=yyjson_get_sint(since); }
  if(until){ if(!yyjson_is_int(until)) goto bad; f->until=yyjson_get_sint(until); }
  if(limit){
    if(!yyjson_is_int(limit)) goto bad;
    int64_t l=yyjson_get_sint(limit);
    f->limit=l<0?0:(l>5000?5000:(int)l);
  }
  yyjson_val *search=yyjson_obj_get(obj,"search");
  if(search){
    if(!yyjson_is_str(search)||yyjson_get_len(search)>256) goto bad;
    f->search=xstrndup(yyjson_get_str(search),yyjson_get_len(search));
  }
  /* #x tag filters: exactly one letter (NIP-01/12). */
  size_t i,max; yyjson_val *key,*val;
  yyjson_obj_foreach(obj,i,max,key,val){
    const char *ks=yyjson_get_str(key);
    size_t kl=yyjson_get_len(key);
    if(kl>=1&&ks[0]=='#'){
      int letter=kl==2&&((ks[1]>='a'&&ks[1]<='z')||
                         (ks[1]>='A'&&ks[1]<='Z'));
      if(!letter){ filter_free(f); return -2; }
      if(f->ntags>=FILTER_MAX_TAGS) goto bad;
      filter_tag *t=&f->tags[f->ntags];
      t->name=ks[1];
      if(parse_str_list(val,&t->vals,&t->nvals)) goto bad;
      if((t->name=='e'||t->name=='p')&&
         !list_all_hex64(t->vals,t->nvals)) goto bad;
      /* Hashtags are indexed lowercase (NIP-24). */
      if(t->name=='t')
        for(int v=0;v<t->nvals;v++) lower_in_place(t->vals[v]);
      f->ntags++;
    }
  }
  return 0;
bad:
  filter_free(f);
  return -1;
}

void filter_free(filter *f){
  for(int i=0;i<f->nids;i++) free(f->ids[i]);
  for(int i=0;i<f->nauthors;i++) free(f->authors[i]);
  free(f->ids); free(f->authors); free(f->kinds); free(f->search);
  for(int i=0;i<f->ntags;i++){
    for(int j=0;j<f->tags[i].nvals;j++) free(f->tags[i].vals[j]);
    free(f->tags[i].vals);
  }
  memset(f,0,sizeof(*f));
  f->limit=-1;
}

static int hex_prefix_match(char **list,int n,const uint8_t bytes[32]){
  char hex[65]; hex_encode(bytes,32,hex);
  for(int i=0;i<n;i++){
    size_t l=strlen(list[i]);
    if(l<=64&&!strncmp(hex,list[i],l)) return 1;
  }
  return 0;
}

int filter_match(const filter *f,const meta *m,int64_t now){
  return filter_match_skip(f,m,now,0);
}
int filter_match_skip(const filter *f,const meta *m,int64_t now,int skip){
  if(m->deleted) return 0;
  if(m->expiration>0&&m->expiration<=now) return 0;
  /* Cheapest discriminators first: kind, time, tags, then
   * hex prefix checks. Fanout tests this against every
   * subscription for every event. */
  if(f->has_kinds&&!f->nkinds) return 0;
  if(f->has_ids&&!f->nids) return 0;
  if(f->has_authors&&!f->nauthors) return 0;
  if(!(skip&FILTER_SKIP_KINDS)&&f->nkinds){
    int ok=0;
    for(int i=0;i<f->nkinds;i++) if(f->kinds[i]==m->kind){ok=1;break;}
    if(!ok) return 0;
  }
  if(f->since&&m->created<f->since) return 0;
  if(f->until&&m->created>f->until) return 0;
  for(int i=0;i<f->ntags;i++){
    const filter_tag *t=&f->tags[i];
    int ok=0;
    for(int j=0;j<m->ntags&&!ok;j++){
      if(strlen(m->tags[j].name)==1&&m->tags[j].name[0]==t->name){
        for(int v=0;v<t->nvals;v++){
          if(t->name=='t'){
            /* Hashtag values compare lowercase (NIP-24). */
            const char *a=m->tags[j].value,*b=t->vals[v];
            size_t x=0;
            while(a[x]&&b[x]){
              char ca=a[x],cb=b[x];
              if(ca>='A'&&ca<='Z') ca+=32;
              if(cb>='A'&&cb<='Z') cb+=32;
              if(ca!=cb) break;
              x++;
            }
            if(!a[x]&&!b[x]){ok=1;break;}
          } else if(!strcmp(m->tags[j].value,t->vals[v])){ok=1;break;}
        }
      }
    }
    if(!ok) return 0;
  }
  if(!(skip&FILTER_SKIP_AUTHORS)&&f->nauthors&&!hex_prefix_match(f->authors,f->nauthors,m->pub)) return 0;
  if(!(skip&FILTER_SKIP_IDS)&&f->nids&&!hex_prefix_match(f->ids,f->nids,m->id)) return 0;
  return 1;
}
