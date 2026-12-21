/* Event parsing and verification (NIP-01). JSON via yyjson,
 * Schnorr via libsecp256k1. */
#include "event.h"
#include "buf.h"
#include "hex.h"
#include "sha256.h"
#include <secp256k1.h>
#include <secp256k1_schnorrsig.h>
#include <secp256k1_extrakeys.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

int event_is_ephemeral(int kind){ return kind>=20000 && kind<30000; }
int event_is_replaceable(int kind){
  return kind==0 || kind==3 || (kind>=10000 && kind<20000);
}
int event_is_addressable(int kind){ return kind>=30000 && kind<40000; }

static char *xstrndup(const char *s,size_t n){
  char *p=malloc(n+1); memcpy(p,s,n); p[n]=0; return p;
}

int event_parse(yyjson_val *obj,event *ev){
  memset(ev,0,sizeof(*ev));
  ev->expiration=-1; ev->dtag="";
  if(!yyjson_is_obj(obj)) return -1;
  yyjson_val *id=yyjson_obj_get(obj,"id");
  yyjson_val *pub=yyjson_obj_get(obj,"pubkey");
  yyjson_val *created=yyjson_obj_get(obj,"created_at");
  yyjson_val *kind=yyjson_obj_get(obj,"kind");
  yyjson_val *tags=yyjson_obj_get(obj,"tags");
  yyjson_val *content=yyjson_obj_get(obj,"content");
  yyjson_val *sig=yyjson_obj_get(obj,"sig");
  if(!yyjson_is_str(id)||!yyjson_is_str(pub)||!yyjson_is_str(sig)||
     !yyjson_is_str(content)||!yyjson_is_arr(tags)) return -1;
  if(!yyjson_is_int(created)||!yyjson_is_int(kind)) return -1;
  if(hex_decode(yyjson_get_str(id),yyjson_get_len(id),ev->id,32)) return -1;
  if(hex_decode(yyjson_get_str(pub),yyjson_get_len(pub),ev->pub,32)) return -1;
  if(hex_decode(yyjson_get_str(sig),yyjson_get_len(sig),ev->sig,64)) return -1;
  ev->created=yyjson_get_sint(created);
  int64_t k=yyjson_get_sint(kind);
  if(k<0||k>65535) return -1;
  ev->kind=(int)k;
  size_t n=yyjson_arr_size(tags);
  if(n>10000) return -1;
  ev->tags=calloc(n?n:1,sizeof(tagv));
  size_t i,max; yyjson_val *tag;
  yyjson_arr_foreach(tags,i,max,tag){
    if(!yyjson_is_arr(tag)||yyjson_arr_size(tag)==0) goto bad;
    yyjson_val *name=yyjson_arr_get(tag,0);
    if(!yyjson_is_str(name)) goto bad;
    yyjson_val *val=yyjson_arr_size(tag)>1?yyjson_arr_get(tag,1):NULL;
    if(val&&!yyjson_is_str(val)) goto bad;
    ev->tags[ev->ntags].name=xstrndup(yyjson_get_str(name),yyjson_get_len(name));
    ev->tags[ev->ntags].value=val?xstrndup(yyjson_get_str(val),yyjson_get_len(val)):xstrndup("",0);
    ev->ntags++;
  }
  for(int t=0;t<ev->ntags;t++){
    if(!strcmp(ev->tags[t].name,"expiration"))
      ev->expiration=strtoll(ev->tags[t].value,NULL,10);
    else if(!strcmp(ev->tags[t].name,"-"))
      ev->is_protected=1;
    else if(!strcmp(ev->tags[t].name,"d"))
      ev->dtag=ev->tags[t].value;
  }
  return 0;
bad:
  event_free(ev);
  return -1;
}

void event_free(event *ev){
  for(int i=0;i<ev->ntags;i++){free(ev->tags[i].name);free(ev->tags[i].value);}
  free(ev->tags); ev->tags=NULL; ev->ntags=0;
}

const char *event_tag_value(const event *ev,const char *name){
  for(int i=0;i<ev->ntags;i++)
    if(!strcmp(ev->tags[i].name,name)) return ev->tags[i].value;
  return NULL;
}

/* JSON string escaping exactly as NIP-01 id serialization. */
static void buf_json_string(buf *b,const char *s,size_t len){
  buf_addc(b,'"');
  for(size_t i=0;i<len;i++){
    unsigned char c=s[i];
    switch(c){
      case '"': buf_adds(b,"\\\""); break;
      case '\\': buf_adds(b,"\\\\"); break;
      case '\n': buf_adds(b,"\\n"); break;
      case '\r': buf_adds(b,"\\r"); break;
      case '\t': buf_adds(b,"\\t"); break;
      case '\b': buf_adds(b,"\\b"); break;
      case '\f': buf_adds(b,"\\f"); break;
      default:
        if(c<0x20){ char tmp[8]; snprintf(tmp,sizeof tmp,"\\u%04x",c); buf_adds(b,tmp); }
        else buf_addc(b,c);
    }
  }
  buf_addc(b,'"');
}

static secp256k1_context *secp_ctx(void){
  static secp256k1_context *ctx=NULL;
  static pthread_once_t once=PTHREAD_ONCE_INIT;
  /* libsecp256k1 contexts are safe for concurrent verify. */
  extern void nostrc_secp_init(void);
  pthread_once(&once,nostrc_secp_init);
  (void)ctx;
  extern secp256k1_context *nostrc_secp_context;
  return nostrc_secp_context;
}
secp256k1_context *nostrc_secp_context=NULL;
void nostrc_secp_init(void){
  nostrc_secp_context=secp256k1_context_create(SECP256K1_CONTEXT_VERIFY);
}

int event_check_id(yyjson_val *obj,const event *ev){
  /* id = sha256([0,pubkey,created_at,kind,tags,content]) */
  buf b; buf_init(&b);
  char pubhex[65]; hex_encode(ev->pub,32,pubhex);
  char tmp[64];
  buf_adds(&b,"[0,\""); buf_adds(&b,pubhex); buf_adds(&b,"\",");
  snprintf(tmp,sizeof tmp,"%lld,%d,",(long long)ev->created,ev->kind);
  buf_adds(&b,tmp);
  yyjson_val *tags=yyjson_obj_get(obj,"tags");
  size_t i,max; yyjson_val *tag;
  buf_addc(&b,'[');
  yyjson_arr_foreach(tags,i,max,tag){
    if(i) buf_addc(&b,',');
    buf_addc(&b,'[');
    size_t j,jmax; yyjson_val *el;
    yyjson_arr_foreach(tag,j,jmax,el){
      if(j) buf_addc(&b,',');
      if(!yyjson_is_str(el)){buf_free(&b);return -1;}
      buf_json_string(&b,yyjson_get_str(el),yyjson_get_len(el));
    }
    buf_addc(&b,']');
  }
  buf_adds(&b,"],");
  yyjson_val *content=yyjson_obj_get(obj,"content");
  buf_json_string(&b,yyjson_get_str(content),yyjson_get_len(content));
  buf_addc(&b,']');
  uint8_t hash[32]; sha256(b.p,b.len,hash); buf_free(&b);
  return memcmp(hash,ev->id,32)?-1:0;
}
int event_verify_sig(const event *ev){
  secp256k1_xonly_pubkey xonly;
  if(!secp256k1_xonly_pubkey_parse(secp_ctx(),&xonly,ev->pub)) return -1;
  if(!secp256k1_schnorrsig_verify(secp_ctx(),ev->sig,ev->id,32,&xonly))
    return -1;
  return 0;
}

int event_verify(yyjson_val *obj,const event *ev){
  if(event_check_id(obj,ev)) return -1;
  return event_verify_sig(ev);
}
