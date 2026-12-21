/* Private-kind visibility (see privacy.h). */
#include "privacy.h"
#include "groups.h"
#include "hex.h"
#include "options.h"
#include <stdlib.h>
#include <string.h>

int privacy_is_private_kind(int kind){
  switch(kind){
    case 4: case 78: case 1059: case 1234: case 10013:
    case 21059: case 23194: case 23195: case 23196:
    case 23197: case 24133: case 30078: case 31234:
      return 1;
    default:
      return 0;
  }
}
static int owner_only(int kind){
  return kind==78||kind==30078||kind==31234||kind==1234||
         kind==10013;
}
int privacy_asks_private(filter *filters,int nfilters){
  /* private_events=0: no auth-required gate at all. */
  if(!options_private_events()) return 0;
  for(int i=0;i<nfilters;i++)
    for(int k=0;k<filters[i].nkinds;k++)
      if(privacy_is_private_kind(filters[i].kinds[k])) return 1;
  return 0;
}
int privacy_asks_public(filter *filters,int nfilters){
  for(int i=0;i<nfilters;i++){
    if(!filters[i].has_kinds) return 1;
    for(int k=0;k<filters[i].nkinds;k++)
      if(!privacy_is_private_kind(filters[i].kinds[k])) return 1;
  }
  return 0;
}
int privacy_filter_may_match_private(const filter *f){
  /* A #h filter can match private-group events, whose
   * visibility also depends on the viewer (NIP-29). */
  for(int i=0;i<f->ntags;i++)
    if(f->tags[i].name=='h') return 1;
  if(!f->has_kinds) return options_private_events();
  if(!options_private_events()) return 0;
  for(int k=0;k<f->nkinds;k++)
    if(privacy_is_private_kind(f->kinds[k])) return 1;
  return 0;
}
static int viewer_has(const viewer *v,const uint8_t pub[32]){
  if(!v) return 0;
  for(int i=0;i<v->n;i++)
    if(!memcmp(v->pubs[i],pub,32)) return 1;
  return 0;
}
int privacy_event_visible(const viewer *v,int kind,
                          const uint8_t pub[32],
                          const tagv *tags,int ntags){
  if(!groups_visible(v?v->pubs:NULL,v?v->n:0,kind,tags,ntags))
    return 0;
  /* private_events=0 serves private kinds to anyone;
   * private groups above stay gated. */
  if(!options_private_events()) return 1;
  if(!privacy_is_private_kind(kind)) return 1;
  if(owner_only(kind)) return viewer_has(v,pub);
  if(kind==4&&viewer_has(v,pub)) return 1;
  /* Recipient kinds: an authenticated p tag. */
  for(int i=0;i<ntags;i++){
    if(strcmp(tags[i].name,"p")) continue;
    uint8_t p[32];
    if(!hex_decode(tags[i].value,strlen(tags[i].value),p,32)&&
       viewer_has(v,p)) return 1;
  }
  return 0;
}
int privacy_visible(const viewer *v,const meta *m){
  return privacy_event_visible(v,m->kind,m->pub,m->tags,m->ntags);
}
void viewer_free(viewer *v){
  free(v->pubs); v->pubs=NULL; v->n=0;
}
