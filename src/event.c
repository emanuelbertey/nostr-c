/* Event parsing and verification (NIP-01). JSON via yyjson,
 * Schnorr via libsecp256k1. */
#include "event.h"
#include "validate.h"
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
    yyjson_val *extra=yyjson_arr_size(tag)>2?yyjson_arr_get(tag,2):NULL;
    if(extra&&!yyjson_is_str(extra)) goto bad;
    yyjson_val *extra2=yyjson_arr_size(tag)>3?yyjson_arr_get(tag,3):NULL;
    if(extra2&&!yyjson_is_str(extra2)) goto bad;
    /* Every tag element must be a string (NIP-01). */
    size_t j,jmax; yyjson_val *el;
    yyjson_arr_foreach(tag,j,jmax,el)
      if(!yyjson_is_str(el)) goto bad;
    ev->tags[ev->ntags].name=xstrndup(yyjson_get_str(name),yyjson_get_len(name));
    ev->tags[ev->ntags].value=val?xstrndup(yyjson_get_str(val),yyjson_get_len(val)):xstrndup("",0);
    ev->tags[ev->ntags].extra=extra?xstrndup(yyjson_get_str(extra),yyjson_get_len(extra)):xstrndup("",0);
    ev->tags[ev->ntags].extra2=extra2?xstrndup(yyjson_get_str(extra2),yyjson_get_len(extra2)):xstrndup("",0);
    ev->tags[ev->ntags].nelems=(int)yyjson_arr_size(tag);
    /* Keep every element: imeta fields, participant proofs
     * and the like live past the fourth element. */
    ev->tags[ev->ntags].elems=
      calloc(yyjson_arr_size(tag),sizeof(char*));
    yyjson_arr_foreach(tag,j,jmax,el)
      ev->tags[ev->ntags].elems[j]=
        xstrndup(yyjson_get_str(el),yyjson_get_len(el));
    ev->ntags++;
  }
  ev->content=xstrndup(yyjson_get_str(content),yyjson_get_len(content));
  for(int t=0;t<ev->ntags;t++){
    if(!strcmp(ev->tags[t].name,"expiration"))
      ev->expiration=strtoll(ev->tags[t].value,NULL,10);
    else if(!strcmp(ev->tags[t].name,"-"))
      ev->is_protected=1;
    else if(!strcmp(ev->tags[t].name,"d")&&!ev->dtag[0])
      ev->dtag=ev->tags[t].value; /* first d wins */
  }
  return 0;
bad:
  event_free(ev);
  return -1;
}

void event_free(event *ev){
  for(int i=0;i<ev->ntags;i++){
    free(ev->tags[i].name);free(ev->tags[i].value);
    free(ev->tags[i].extra);free(ev->tags[i].extra2);
    if(ev->tags[i].elems){
      for(int j=0;j<ev->tags[i].nelems;j++)
        free(ev->tags[i].elems[j]);
      free(ev->tags[i].elems);
    }
  }
  free(ev->tags); ev->tags=NULL; ev->ntags=0;
  free(ev->content); ev->content=NULL;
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
int schnorr_verify32(const uint8_t pub[32],
                     const uint8_t msg[32],
                     const uint8_t sig[64]){
  secp256k1_xonly_pubkey xonly;
  if(!secp256k1_xonly_pubkey_parse(secp_ctx(),&xonly,pub)) return -1;
  if(!secp256k1_schnorrsig_verify(secp_ctx(),sig,msg,32,&xonly))
    return -1;
  return 0;
}
int event_verify_sig(const event *ev){
  return schnorr_verify32(ev->pub,ev->id,ev->sig);
}

int event_verify(yyjson_val *obj,const event *ev){
  if(event_check_id(obj,ev)) return -1;
  return event_verify_sig(ev);
}

/* ---- NIP-65 / NIP-66 tag validation ---- */
static int is_ws_url(const char *u){
  size_t n=strlen(u);
  if(!strncmp(u,"wss://",6)) return n>6&&!strchr(u,' ');
  if(!strncmp(u,"ws://",5)) return n>5&&!strchr(u,' ');
  return 0;
}
static int relay_is_hex64(const char *u){
  if(strlen(u)!=64) return 0;
  for(int i=0;i<64;i++){
    char c=u[i];
    if(!((c>='0'&&c<='9')||(c>='a'&&c<='f'))) return 0;
  }
  return 1;
}
static int is_uint(const char *u,long long max){
  if(!*u) return 0;
  long long v=0;
  for(const char *p=u;*p;p++){
    if(*p<'0'||*p>'9') return 0;
    v=v*10+(*p-'0');
    if(v>max) return 0;
  }
  return 1;
}
static int is_geohash(const char *u){
  /* Base32 geohash alphabet: 0-9 and b-z minus a,i,l,o. */
  if(!*u) return 0;
  for(const char *p=u;*p;p++){
    char c=*p;
    if(c>='0'&&c<='9') continue;
    if(c>='b'&&c<='z'&&c!='i'&&c!='l'&&c!='o') continue;
    return 0;
  }
  return 1;
}
static int is_lower_word(const char *u){
  if(!*u) return 0;
  for(const char *p=u;*p;p++){
    char c=*p;
    if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-')) return 0;
  }
  return 1;
}
static int content_is_json_object(const char *content){
  if(!content||!content[0]) return 0;
  yyjson_doc *doc=yyjson_read(content,strlen(content),0);
  if(!doc) return 0;
  int ok=yyjson_is_obj(yyjson_doc_get_root(doc));
  yyjson_doc_free(doc);
  return ok;
}
int event_validate_relay_kinds(const event *ev,const char **reason){
  *reason="";
  if(validate_kinds(ev,reason)) return -1;
  /* Expiration shape (NIP-40): a non-numeric expiration
   * tag is malformed, not "never expires". */
  for(int i=0;i<ev->ntags;i++){
    if(!strcmp(ev->tags[i].name,"expiration")&&
       !is_uint(ev->tags[i].value,4102444800LL)){
      *reason="invalid: malformed expiration tag (NIP-40)";
      return -1;
    }
  }
  if(ev->kind==3){
    /* NIP-02 follow list: empty content, p tags are
     * hex64 pubkeys, no duplicates, relay hint (third
     * element) when present is a ws/wss URL. */
    if(ev->content&&ev->content[0]){
      *reason="invalid: follow list content must be empty (NIP-02)";
      return -1;
    }
    for(int i=0;i<ev->ntags;i++){
      if(strcmp(ev->tags[i].name,"p")) continue;
      if(!relay_is_hex64(ev->tags[i].value)){
        *reason="invalid: follow list p tag is not a pubkey (NIP-02)";
        return -1;
      }
      if(ev->tags[i].extra[0]&&!is_ws_url(ev->tags[i].extra)){
        *reason="invalid: follow list relay hint is not ws/wss (NIP-02)";
        return -1;
      }
      for(int j=0;j<i;j++)
        if(!strcmp(ev->tags[j].name,"p")&&
           !strcmp(ev->tags[j].value,ev->tags[i].value)){
          *reason="invalid: follow list repeats a pubkey (NIP-02)";
          return -1;
        }
    }
    return 0;
  }
  if(ev->kind==0){
    /* NIP-24 profile metadata: JSON object content with
     * typed fields when present. */
    if(!content_is_json_object(ev->content)){
      *reason="invalid: profile content is not a JSON object (NIP-24)";
      return -1;
    }
    yyjson_doc *doc=yyjson_read(ev->content,strlen(ev->content),0);
    yyjson_val *root=yyjson_doc_get_root(doc);
    const char *url_fields[]={"website","picture","banner",NULL};
    for(int i=0;url_fields[i];i++){
      yyjson_val *v=yyjson_obj_get(root,url_fields[i]);
      if(v&&(!yyjson_is_str(v)||
             (strncmp(yyjson_get_str(v),"https://",8)&&
              strncmp(yyjson_get_str(v),"http://",7)))){
        *reason="invalid: profile URL field is not http(s) (NIP-24)";
        yyjson_doc_free(doc);
        return -1;
      }
    }
    yyjson_val *bot=yyjson_obj_get(root,"bot");
    if(bot&&!yyjson_is_bool(bot)){
      *reason="invalid: profile bot field is not a boolean (NIP-24)";
      yyjson_doc_free(doc);
      return -1;
    }
    yyjson_val *bday=yyjson_obj_get(root,"birthday");
    if(bday){
      int ok=yyjson_is_obj(bday);
      long year=0,month=0,day=0;
      if(ok){
        yyjson_val *y=yyjson_obj_get(bday,"year");
        yyjson_val *m=yyjson_obj_get(bday,"month");
        yyjson_val *d=yyjson_obj_get(bday,"day");
        if(y){ if(yyjson_is_int(y)) year=yyjson_get_sint(y); else ok=0; }
        if(m){ if(yyjson_is_int(m)) month=yyjson_get_sint(m); else ok=0; }
        if(d){ if(yyjson_is_int(d)) day=yyjson_get_sint(d); else ok=0; }
        if(month&&(month<1||month>12)) ok=0;
        if(day&&(day<1||day>31)) ok=0;
        if(ok&&month&&day){
          static const int mdays[]={31,29,31,30,31,30,31,31,30,31,30,31};
          int maxd=mdays[month-1];
          if(month==2&&year&&
             !((year%4==0&&year%100!=0)||year%400==0)) maxd=28;
          if(day>maxd) ok=0;
        }
      }
      if(!ok){
        *reason="invalid: profile birthday is not a real date (NIP-24)";
        yyjson_doc_free(doc);
        return -1;
      }
    }
    yyjson_doc_free(doc);
    return 0;
  }
  if(ev->kind==1){
    /* NIP-24 r tag on notes: an http(s) reference URL. */
    for(int i=0;i<ev->ntags;i++){
      if(strcmp(ev->tags[i].name,"r")) continue;
      const char *u=ev->tags[i].value;
      if(strncmp(u,"https://",8)&&strncmp(u,"http://",7)){
        *reason="invalid: r tag is not an http(s) URL (NIP-24)";
        return -1;
      }
    }
    return 0;
  }
  if(ev->kind==62){
    /* NIP-62 vanish: a relay tag naming ALL_RELAYS or
     * one relay URL is required. */
    const char *relay=event_tag_value(ev,"relay");
    if(!relay||(strcmp(relay,"ALL_RELAYS")&&!is_ws_url(relay))){
      *reason="invalid: vanish needs a relay tag (NIP-62)";
      return -1;
    }
    return 0;
  }
  if(ev->kind==30078&&!ev->dtag[0]){
    *reason="invalid: app data without d tag (NIP-78)";
    return -1;
  }
  if(ev->kind==6&&ev->content&&ev->content[0]=='{'){
    /* NIP-70: a repost must not embed a protected event. */
    yyjson_doc *doc=yyjson_read(ev->content,strlen(ev->content),0);
    if(doc){
      yyjson_val *tags=yyjson_obj_get(yyjson_doc_get_root(doc),"tags");
      size_t i,max; yyjson_val *tag;
      if(yyjson_is_arr(tags))
        yyjson_arr_foreach(tags,i,max,tag){
          yyjson_val *name=yyjson_is_arr(tag)?yyjson_arr_get(tag,0):NULL;
          if(yyjson_is_str(name)&&yyjson_get_len(name)==1&&
             yyjson_get_str(name)[0]=='-'){
            *reason="invalid: repost embeds a protected event (NIP-70)";
            yyjson_doc_free(doc);
            return -1;
          }
        }
      yyjson_doc_free(doc);
    }
    return 0;
  }
  if(ev->kind==10002){
    /* NIP-65 relay list: at least one r tag, relay URL
     * value, optional read/write marker (no marker =
     * both), no repeated relay, empty content.
     * Replaceable storage is generic. */
    if(ev->content&&ev->content[0]){
      *reason="invalid: relay list (NIP-65): content must be empty";
      return -1;
    }
    int nr=0;
    for(int i=0;i<ev->ntags;i++){
      if(strcmp(ev->tags[i].name,"r")) continue;
      nr++;
      if(!is_ws_url(ev->tags[i].value)){
        *reason="invalid: relay list (NIP-65): r tag is not a relay URL";
        return -1;
      }
      const char *marker=ev->tags[i].extra;
      if(marker[0]&&strcmp(marker,"read")&&strcmp(marker,"write")){
        *reason="invalid: relay list (NIP-65): marker must be read or write";
        return -1;
      }
      for(int j=0;j<i;j++){
        if(strcmp(ev->tags[j].name,"r")) continue;
        const char *a=ev->tags[j].value,*b=ev->tags[i].value;
        size_t la=strlen(a),lb=strlen(b);
        while(la&&a[la-1]=='/') la--;
        while(lb&&b[lb-1]=='/') lb--;
        if(la==lb&&!strncmp(a,b,la)){
          *reason="invalid: relay list (NIP-65): relay repeated";
          return -1;
        }
      }
    }
    if(!nr){
      *reason="invalid: relay list (NIP-65): without r tags";
      return -1;
    }
    return 0;
  }
  if(ev->kind==10166){
    /* NIP-66 monitor announcement (replaceable). */
    int seen=0;
    for(int i=0;i<ev->ntags;i++){
      const char *name=ev->tags[i].name;
      const char *value=ev->tags[i].value;
      if(!strcmp(name,"frequency")){
        seen=1;
        if(!is_uint(value,31536000)||!strcmp(value,"0")){
          *reason="invalid: monitor (NIP-66): frequency";
          return -1;
        }
      } else if(!strcmp(name,"timeout")){
        /* ["timeout", scope, ms] per spec; the reversed
         * ["timeout", ms, scope] is also accepted. */
        const char *ms=is_uint(value,3600000)?value:ev->tags[i].extra;
        const char *scope=is_uint(value,3600000)?ev->tags[i].extra:value;
        if(!is_uint(ms,3600000)){
          *reason="invalid: monitor (NIP-66): timeout";
          return -1;
        }
        if(scope[0]&&!is_lower_word(scope)){
          *reason="invalid: monitor (NIP-66): timeout scope";
          return -1;
        }
      } else if(!strcmp(name,"c")){
        if(!is_lower_word(value)){
          *reason="invalid: monitor (NIP-66): check name";
          return -1;
        }
      } else if(!strcmp(name,"g")){
        if(!is_geohash(value)){
          *reason="invalid: monitor (NIP-66): geohash";
          return -1;
        }
      }
    }
    if(!seen){
      *reason="invalid: monitor (NIP-66): announcement without frequency";
      return -1;
    }
    return 0;
  }
  if(ev->kind==30166){
    /* NIP-66 relay discovery (addressable by d = relay
     * URL, or hex pubkey for relays without a URL). */
    if(!ev->dtag[0]||(!is_ws_url(ev->dtag)&&!relay_is_hex64(ev->dtag))){
      *reason="invalid: discovery (NIP-66): d tag must be a relay URL";
      return -1;
    }
    if(ev->content&&ev->content[0]&&
       !content_is_json_object(ev->content)){
      *reason="invalid: discovery (NIP-66): content is not JSON";
      return -1;
    }
    for(int i=0;i<ev->ntags;i++){
      const char *name=ev->tags[i].name;
      const char *value=ev->tags[i].value;
      if(!strcmp(name,"rtt-open")||!strcmp(name,"rtt-read")||
         !strcmp(name,"rtt-write")){
        if(!is_uint(value,3600000)){
          *reason="invalid: discovery (NIP-66): rtt value";
          return -1;
        }
      } else if(!strcmp(name,"n")){
        if(strcmp(value,"clearnet")&&strcmp(value,"tor")&&
           strcmp(value,"i2p")&&strcmp(value,"loki")){
          *reason="invalid: discovery (NIP-66): network type";
          return -1;
        }
      } else if(!strcmp(name,"N")){
        if(!is_uint(value,10000)){
          *reason="invalid: discovery (NIP-66): NIP number";
          return -1;
        }
      } else if(!strcmp(name,"R")){
        const char *v=value[0]=='!'?value+1:value;
        if(strcmp(v,"auth")&&strcmp(v,"writes")&&
           strcmp(v,"pow")&&strcmp(v,"payment")){
          *reason="invalid: discovery (NIP-66): requirement";
          return -1;
        }
      } else if(!strcmp(name,"k")){
        const char *v=value[0]=='!'?value+1:value;
        if(!is_uint(v,65535)){
          *reason="invalid: discovery (NIP-66): kind value";
          return -1;
        }
      } else if(!strcmp(name,"g")){
        if(!is_geohash(value)){
          *reason="invalid: discovery (NIP-66): geohash";
          return -1;
        }
      } else if(!strcmp(name,"T")||!strcmp(name,"t")){
        if(!value[0]){
          *reason="invalid: discovery (NIP-66): type/topic";
          return -1;
        }
      }
    }
    return 0;
  }
  return 0;
}
