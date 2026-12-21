/* Shape validation, fifth group: NIP-15 marketplace
 * (30017/30018/30019/30020/1021/1022), NIP-28 public chat
 * channels (40/41/42/43/44), NIP-69 peer-to-peer orders
 * (38383), NIP-82 software applications (32267/3063/30063/
 * 30267/30509/10067). See validate.h. */
#include "validate.h"
#include "vhelp.h"
#include <stdlib.h>

#define FAIL(msg) do{ *reason=(msg); return -1; }while(0)

/* Unsigned decimal: digits with at most one dot, digit on
 * both sides of the dot. */
static int is_decimal(const char *u){
  int digits=0,dot=0,after=0;
  for(;*u;u++){
    if(*u>='0'&&*u<='9'){ digits++; if(dot) after++; }
    else if(*u=='.'&&!dot&&digits) dot=1;
    else return 0;
  }
  return digits>0&&(!dot||after>0);
}
static int is_signed_decimal(const char *u){
  if(*u=='-'||*u=='+') u++;
  return is_decimal(u);
}
static int is_geohash(const char *u){
  if(!*u) return 0;
  for(;*u;u++)
    if(!strchr("0123456789bcdefghjkmnpqrstuvwxyz",*u))
      return 0;
  return 1;
}
static int one_of(const char *u,const char *const *set){
  for(int i=0;set[i];i++) if(!strcmp(u,set[i])) return 1;
  return 0;
}
/* Content parses as a JSON array: a private list shipped in
 * plain text instead of encrypted (NIP-51 style lists). */
static int content_is_plain_list(const char *content){
  if(!content) return 0;
  while(*content==' '||*content=='\t'||*content=='\n'||
        *content=='\r') content++;
  if(*content!='[') return 0;
  yyjson_doc *doc=yyjson_read(content,strlen(content),0);
  if(!doc) return 0;
  int ok=yyjson_is_arr(yyjson_doc_get_root(doc));
  yyjson_doc_free(doc);
  return ok;
}

/* ---- NIP-15 marketplace ---- */

static int check_market(const event *ev,const char **reason){
  yyjson_doc *doc=yyjson_read(ev->content,strlen(ev->content),0);
  yyjson_val *root=doc?yyjson_doc_get_root(doc):NULL;
  if(!root||!yyjson_is_obj(root)){
    if(doc) yyjson_doc_free(doc);
    FAIL("invalid: marketplace content is not a JSON object "
         "(NIP-15)");
  }
  yyjson_val *id=yyjson_obj_get(root,"id");
  yyjson_val *name=yyjson_obj_get(root,"name");
  int ok=1;
  if(ev->kind!=30019){
    /* Stall/product/auction: the d tag repeats the id. */
    if(!id||!yyjson_is_str(id)||!yyjson_get_str(id)[0]||
       strcmp(yyjson_get_str(id),ev->dtag)) ok=0;
    if(!name||!yyjson_is_str(name)||
       !vh_trimmed_nonempty(yyjson_get_str(name))) ok=0;
  }
  if(ok&&ev->kind==30017){
    yyjson_val *cur=yyjson_obj_get(root,"currency");
    yyjson_val *ship=yyjson_obj_get(root,"shipping");
    if(!cur||!yyjson_is_str(cur)||!yyjson_get_str(cur)[0])
      ok=0;
    if(!ship||!yyjson_is_arr(ship)||
       yyjson_arr_size(ship)==0) ok=0;
    if(ok){
      size_t i,n; yyjson_val *zone;
      yyjson_arr_foreach(ship,i,n,zone){
        if(!yyjson_is_obj(zone)){ ok=0; break; }
        yyjson_val *zid=yyjson_obj_get(zone,"id");
        yyjson_val *cost=yyjson_obj_get(zone,"cost");
        yyjson_val *regions=yyjson_obj_get(zone,"regions");
        if(!zid||!yyjson_is_str(zid)||!yyjson_get_str(zid)[0]||
           !cost||!yyjson_is_num(cost)||
           yyjson_get_num(cost)<0||
           !regions||!yyjson_is_arr(regions)||
           yyjson_arr_size(regions)==0){ ok=0; break; }
      }
    }
  }else if(ok&&ev->kind==30018){
    yyjson_val *stall=yyjson_obj_get(root,"stall_id");
    yyjson_val *cur=yyjson_obj_get(root,"currency");
    yyjson_val *price=yyjson_obj_get(root,"price");
    yyjson_val *qty=yyjson_obj_get(root,"quantity");
    if(!stall||!yyjson_is_str(stall)||
       !yyjson_get_str(stall)[0]) ok=0;
    if(!cur||!yyjson_is_str(cur)||!yyjson_get_str(cur)[0])
      ok=0;
    if(!price||!yyjson_is_num(price)||
       yyjson_get_num(price)<0) ok=0;
    if(qty&&!yyjson_is_null(qty)&&
       (!yyjson_is_int(qty)||yyjson_get_sint(qty)<0)) ok=0;
  }else if(ok&&ev->kind==30019){
    yyjson_val *merchants=yyjson_obj_get(root,"merchants");
    if(!ev->dtag[0]) ok=0;
    if(name&&(!yyjson_is_str(name)||
              !vh_trimmed_nonempty(yyjson_get_str(name))))
      ok=0;
    if(!merchants||!yyjson_is_arr(merchants)||
       yyjson_arr_size(merchants)==0) ok=0;
    if(ok){
      size_t i,n; yyjson_val *m;
      yyjson_arr_foreach(merchants,i,n,m)
        if(!yyjson_is_str(m)||!vh_hex64(yyjson_get_str(m))){
          ok=0; break;
        }
    }
  }else if(ok&&ev->kind==30020){
    yyjson_val *stall=yyjson_obj_get(root,"stall_id");
    yyjson_val *bid=yyjson_obj_get(root,"starting_bid");
    yyjson_val *dur=yyjson_obj_get(root,"duration");
    if(!stall||!yyjson_is_str(stall)||
       !yyjson_get_str(stall)[0]) ok=0;
    if(!bid||!yyjson_is_num(bid)||yyjson_get_num(bid)<0)
      ok=0;
    if(dur&&(!yyjson_is_int(dur)||yyjson_get_sint(dur)<=0))
      ok=0;
  }
  yyjson_doc_free(doc);
  if(!ok)
    FAIL("invalid: marketplace event shape (NIP-15)");
  return 0;
}

/* ---- NIP-28 public chat ---- */

/* Channel metadata object: name required, picture http(s)
 * when non-empty. Returns 0 ok, -1 invalid. */
static int check_channel_meta(const event *ev,
                              const char **reason){
  yyjson_doc *doc=yyjson_read(ev->content,strlen(ev->content),0);
  yyjson_val *root=doc?yyjson_doc_get_root(doc):NULL;
  int ok=root&&yyjson_is_obj(root);
  if(ok){
    yyjson_val *name=yyjson_obj_get(root,"name");
    yyjson_val *about=yyjson_obj_get(root,"about");
    yyjson_val *pic=yyjson_obj_get(root,"picture");
    if(!name||!yyjson_is_str(name)||
       !vh_trimmed_nonempty(yyjson_get_str(name))) ok=0;
    if(about&&!yyjson_is_str(about)) ok=0;
    if(pic&&(!yyjson_is_str(pic)||
             (yyjson_get_str(pic)[0]&&
              !vh_http_url(yyjson_get_str(pic))))) ok=0;
  }
  if(doc) yyjson_doc_free(doc);
  if(!ok)
    FAIL("invalid: channel metadata shape (NIP-28)");
  return 0;
}

/* ---- NIP-69 peer-to-peer orders ---- */

static int check_order(const event *ev,const char **reason){
  if(ev->content[0])
    FAIL("invalid: order content must be empty (NIP-69)");
  if(!ev->dtag[0])
    FAIL("invalid: order without a d tag (NIP-69)");
  static const char *const sides[]={"buy","sell",NULL};
  static const char *const states[]=
    {"pending","canceled","in-progress","success","expired",
     NULL};
  static const char *const networks[]=
    {"mainnet","testnet","signet","regtest",NULL};
  static const char *const layers[]=
    {"lightning","onchain","liquid",NULL};
  const tagv *k=vh_first(ev,"k"),*f=vh_first(ev,"f"),
             *s=vh_first(ev,"s"),*amt=vh_first(ev,"amt"),
             *fa=vh_first(ev,"fa"),*pm=vh_first(ev,"pm"),
             *exp_at=vh_first(ev,"expires_at"),
             *exp=vh_first(ev,"expiration"),
             *y=vh_first(ev,"y"),*z=vh_first(ev,"z");
  if(!k||!one_of(k->value,sides))
    FAIL("invalid: order k is not buy or sell (NIP-69)");
  if(!f||strlen(f->value)!=3)
    FAIL("invalid: order f is not a currency code (NIP-69)");
  for(int i=0;i<3;i++)
    if(f->value[i]<'A'||f->value[i]>'Z')
      FAIL("invalid: order f is not uppercase (NIP-69)");
  if(!s||!one_of(s->value,states))
    FAIL("invalid: order s is not a known state (NIP-69)");
  if(!amt||!vh_uint(amt->value,999999999999999LL,NULL))
    FAIL("invalid: order amt is not an integer (NIP-69)");
  if(!fa||fa->nelems<2||fa->nelems>3||!fa->elems)
    FAIL("invalid: order without a fa amount (NIP-69)");
  {
    double lo=0,hi=0;
    for(int i=1;i<fa->nelems;i++){
      if(!is_decimal(fa->elems[i])||
         strtod(fa->elems[i],NULL)<=0)
        FAIL("invalid: order fa is not a positive amount "
             "(NIP-69)");
      if(i==1) lo=strtod(fa->elems[i],NULL);
      else hi=strtod(fa->elems[i],NULL);
    }
    if(fa->nelems==3&&hi<lo)
      FAIL("invalid: order fa range is inverted (NIP-69)");
  }
  if(!pm||pm->nelems<2||!pm->elems)
    FAIL("invalid: order without payment methods (NIP-69)");
  {
    /* Methods may be separate elements or comma-joined;
     * repeats (any case) are malformed. */
    char seen[32][64]; int nseen=0;
    for(int i=1;i<pm->nelems;i++){
      const char *p=pm->elems[i];
      for(;;){
        while(*p==' ') p++;
        const char *comma=strchr(p,',');
        size_t n=comma?(size_t)(comma-p):strlen(p);
        while(n&&p[n-1]==' ') n--;
        if(!n||n>=64||nseen>=32)
          FAIL("invalid: order pm method shape (NIP-69)");
        char tok[64];
        for(size_t j=0;j<n;j++)
          tok[j]=(char)tolower((unsigned char)p[j]);
        tok[n]=0;
        for(int j=0;j<nseen;j++)
          if(!strcmp(seen[j],tok))
            FAIL("invalid: order pm method repeated "
                 "(NIP-69)");
        memcpy(seen[nseen++],tok,n+1);
        if(!comma) break;
        p=comma+1;
      }
    }
  }
  long long exp_at_v,exp_v;
  if(!exp_at||!vh_uint(exp_at->value,99999999999LL,&exp_at_v))
    FAIL("invalid: order without expires_at (NIP-69)");
  if(!exp||!vh_uint(exp->value,99999999999LL,&exp_v))
    FAIL("invalid: order without expiration (NIP-69)");
  if(exp_v<exp_at_v)
    FAIL("invalid: order expiration is before expires_at "
         "(NIP-69)");
  if(!y||!y->value[0])
    FAIL("invalid: order without a y platform tag (NIP-69)");
  if(!z||strcmp(z->value,"order"))
    FAIL("invalid: order z tag is not \"order\" (NIP-69)");
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"premium")){
      if(!is_signed_decimal(t->value))
        FAIL("invalid: order premium is not a number "
             "(NIP-69)");
    }else if(!strcmp(t->name,"rating")){
      yyjson_doc *doc=yyjson_read(t->value,strlen(t->value),0);
      int ok=doc&&yyjson_is_obj(yyjson_doc_get_root(doc));
      if(doc) yyjson_doc_free(doc);
      if(!ok)
        FAIL("invalid: order rating is not a JSON object "
             "(NIP-69)");
    }else if(!strcmp(t->name,"source")){
      if(!vh_http_url(t->value))
        FAIL("invalid: order source is not an http(s) URL "
             "(NIP-69)");
    }else if(!strcmp(t->name,"network")){
      if(!one_of(t->value,networks))
        FAIL("invalid: order network is unknown (NIP-69)");
    }else if(!strcmp(t->name,"layer")){
      if(!one_of(t->value,layers))
        FAIL("invalid: order layer is unknown (NIP-69)");
    }else if(!strcmp(t->name,"name")){
      if(!vh_trimmed_nonempty(t->value))
        FAIL("invalid: order name is empty (NIP-69)");
    }else if(!strcmp(t->name,"g")){
      if(!is_geohash(t->value))
        FAIL("invalid: order g tag is not a geohash "
             "(NIP-69)");
    }else if(!strcmp(t->name,"bond")){
      if(!vh_uint(t->value,999999999999999LL,NULL))
        FAIL("invalid: order bond is not an integer "
             "(NIP-69)");
    }
  }
  return 0;
}

/* ---- NIP-82 software applications ---- */

static int is_platform(const char *u){
  static const char *const platforms[]={
    "android-arm64-v8a","android-armeabi-v7a","android-x86",
    "android-x86_64","ios-arm64","macos-arm64",
    "macos-x86_64","windows-x86_64","windows-arm64",
    "linux-x86_64","linux-aarch64","linux-armv7l",
    "linux-riscv64",NULL};
  return one_of(u,platforms);
}
static int check_platforms(const event *ev,
                           const char **reason,int required){
  int n=0;
  for(int i=0;i<ev->ntags;i++)
    if(!strcmp(ev->tags[i].name,"f")){
      n++;
      if(!is_platform(ev->tags[i].value))
        FAIL("invalid: unknown platform identifier (NIP-82)");
    }
  if(required&&!n)
    FAIL("invalid: no platform f tag (NIP-82)");
  return 0;
}

static int check_software(const event *ev,const char **reason){
  switch(ev->kind){
  case 32267: { /* application listing */
    if(!ev->dtag[0])
      FAIL("invalid: application without a d tag (NIP-82)");
    const tagv *name=vh_first(ev,"name");
    if(!name||!vh_trimmed_nonempty(name->value))
      FAIL("invalid: application without a name (NIP-82)");
    if(check_platforms(ev,reason,1)) return -1;
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"icon")||!strcmp(t->name,"image")||
         !strcmp(t->name,"url")){
        if(!vh_http_url(t->value))
          FAIL("invalid: application link is not http(s) "
               "(NIP-82)");
      }else if(!strcmp(t->name,"repository")){
        if(!vh_git_url(t->value))
          FAIL("invalid: application repository is not a "
               "git URL (NIP-82)");
      }else if(!strcmp(t->name,"a")){
        if(vh_coord(t->value,NULL,NULL)<0)
          FAIL("invalid: application a tag is not a "
               "coordinate (NIP-82)");
        if(t->extra[0]&&!vh_ws_url(t->extra))
          FAIL("invalid: application a hint is not ws/wss "
               "(NIP-82)");
      }else if(!strcmp(t->name,"license")||
               !strcmp(t->name,"summary")||
               !strcmp(t->name,"t")){
        if(!vh_trimmed_nonempty(t->value))
          FAIL("invalid: empty application tag (NIP-82)");
      }
    }
    return 0;
  }
  case 3063: { /* software asset */
    const tagv *i_tag=vh_first(ev,"i"),*x=vh_first(ev,"x"),
               *version=vh_first(ev,"version"),
               *m=vh_first(ev,"m");
    if(!i_tag||!i_tag->value[0]||strchr(i_tag->value,' '))
      FAIL("invalid: asset without an application id "
           "(NIP-82)");
    if(!x||!vh_hex64(x->value))
      FAIL("invalid: asset x is not a hash (NIP-82)");
    if(!version||!version->value[0]||
       strchr(version->value,' '))
      FAIL("invalid: asset without a version (NIP-82)");
    if(!m||!strchr(m->value,'/')||strchr(m->value,' '))
      FAIL("invalid: asset m is not a MIME type (NIP-82)");
    /* A generic archive says nothing about how to install
     * the asset; the type must name the package format. */
    if(!strcmp(m->value,"application/zip")||
       !strcmp(m->value,"application/octet-stream"))
      FAIL("invalid: asset m is a generic type (NIP-82)");
    if(check_platforms(ev,reason,1)) return -1;
    int android=0;
    for(int i=0;i<ev->ntags;i++)
      if(!strcmp(ev->tags[i].name,"f")&&
         !strncmp(ev->tags[i].value,"android-",8))
        android=1;
    int apk=!strcmp(m->value,
                    "application/vnd.android.package-archive");
    if(android||apk){
      const tagv *vc=vh_first(ev,"version_code");
      if(!vc||!vh_uint(vc->value,9999999999LL,NULL))
        FAIL("invalid: Android asset without version_code "
             "(NIP-82)");
    }
    if(apk){
      const tagv *hash=vh_first(ev,"apk_certificate_hash");
      if(!hash||!vh_hex64(hash->value))
        FAIL("invalid: APK without certificate hash "
             "(NIP-82)");
    }
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"url")&&!vh_http_url(t->value))
        FAIL("invalid: asset url is not http(s) (NIP-82)");
      if(!strcmp(t->name,"size")&&
         !vh_uint(t->value,999999999999999LL,NULL))
        FAIL("invalid: asset size is not an integer "
             "(NIP-82)");
      if(!strcmp(t->name,"supported_nip")&&
         !vh_uint(t->value,65535,NULL))
        FAIL("invalid: supported_nip is not a number "
             "(NIP-82)");
    }
    return 0;
  }
  case 30063: { /* release */
    const tagv *i_tag=vh_first(ev,"i"),
               *version=vh_first(ev,"version");
    if(!i_tag||!i_tag->value[0])
      FAIL("invalid: release without an application id "
           "(NIP-82)");
    if(!version||!version->value[0])
      FAIL("invalid: release without a version (NIP-82)");
    /* d is "app-id@version" so a release is addressable by
     * the pair it names. */
    size_t need=strlen(i_tag->value)+1+strlen(version->value);
    if(strlen(ev->dtag)!=need||
       strncmp(ev->dtag,i_tag->value,strlen(i_tag->value))||
       ev->dtag[strlen(i_tag->value)]!='@'||
       strcmp(ev->dtag+strlen(i_tag->value)+1,version->value))
      FAIL("invalid: release d is not app@version (NIP-82)");
    if(check_platforms(ev,reason,0)) return -1;
    int assets=0;
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"e")){
        assets++;
        if(!vh_hex64(t->value))
          FAIL("invalid: release e is not an asset id "
               "(NIP-82)");
        if(t->extra[0]&&!vh_ws_url(t->extra))
          FAIL("invalid: release e hint is not ws/wss "
               "(NIP-82)");
      }else if(!strcmp(t->name,"c")&&!t->value[0]){
        FAIL("invalid: release channel is empty (NIP-82)");
      }
    }
    if(!assets)
      FAIL("invalid: release without asset e tags (NIP-82)");
    return 0;
  }
  case 30267: { /* application set */
    if(!ev->dtag[0])
      FAIL("invalid: application set without a d tag "
           "(NIP-82)");
    if(check_platforms(ev,reason,0)) return -1;
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"a")){
        if(vh_coord(t->value,NULL,NULL)!=32267)
          FAIL("invalid: set a tag is not an application "
               "listing (NIP-82)");
        if(t->extra[0]&&!vh_ws_url(t->extra))
          FAIL("invalid: set a hint is not ws/wss (NIP-82)");
      }else if(!strcmp(t->name,"title")&&
               !vh_trimmed_nonempty(t->value)){
        FAIL("invalid: set title is empty (NIP-82)");
      }
    }
    return 0;
  }
  case 30509: { /* certificate ownership proof */
    if(!vh_hex64(ev->dtag))
      FAIL("invalid: proof d is not a certificate hash "
           "(NIP-82)");
    const tagv *sig=vh_first(ev,"signature"),
               *expiry=vh_first(ev,"expiry");
    if(!sig||vh_b64_len(sig->value)!=64)
      FAIL("invalid: proof signature is not 64-byte base64 "
           "(NIP-82)");
    long long until;
    if(!expiry||!vh_uint(expiry->value,99999999999LL,&until)||
       until<=ev->created)
      FAIL("invalid: proof expiry is not in the future "
           "(NIP-82)");
    return 0;
  }
  case 10067: { /* relay catalog for applications */
    if(content_is_plain_list(ev->content))
      FAIL("invalid: private catalog relays in plain text "
           "(NIP-82)");
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(strcmp(t->name,"r")) continue;
      if(!vh_ws_url(t->value))
        FAIL("invalid: catalog relay is not ws/wss (NIP-82)");
      if(t->extra[0]&&strcmp(t->extra,"read")&&
         strcmp(t->extra,"write"))
        FAIL("invalid: catalog relay marker is not read or "
             "write (NIP-82)");
    }
    return 0;
  }
  default:
    return 1;
  }
}

/* ---- dispatch ---- */

int validate_kinds5(const event *ev,const char **reason){
  switch(ev->kind){
  case 30017: case 30018: case 30019: case 30020:
    return check_market(ev,reason);
  case 1021: { /* NIP-15 auction bid */
    const tagv *e=vh_first(ev,"e");
    if(!e||!vh_hex64(e->value))
      FAIL("invalid: bid without an auction e tag (NIP-15)");
    if(!vh_uint(ev->content,999999999999999LL,NULL))
      FAIL("invalid: bid amount is not an integer (NIP-15)");
    return 0;
  }
  case 1022: { /* NIP-15 bid confirmation */
    int bids=0;
    for(int i=0;i<ev->ntags;i++)
      if(!strcmp(ev->tags[i].name,"e")){
        bids++;
        if(!vh_hex64(ev->tags[i].value))
          FAIL("invalid: confirmation e is not an id "
               "(NIP-15)");
      }
    if(bids<2)
      FAIL("invalid: confirmation needs bid and auction e "
           "tags (NIP-15)");
    yyjson_doc *doc=yyjson_read(ev->content,
                                strlen(ev->content),0);
    yyjson_val *root=doc?yyjson_doc_get_root(doc):NULL;
    yyjson_val *status=root&&yyjson_is_obj(root)?
      yyjson_obj_get(root,"status"):NULL;
    int ok=status&&yyjson_is_str(status)&&
      (!strcmp(yyjson_get_str(status),"winner")||
       !strcmp(yyjson_get_str(status),"loser"));
    if(doc) yyjson_doc_free(doc);
    if(!ok)
      FAIL("invalid: confirmation status is not winner or "
           "loser (NIP-15)");
    return 0;
  }
  case 40: /* NIP-28 channel creation */
    return check_channel_meta(ev,reason);
  case 41: { /* NIP-28 channel metadata update */
    const tagv *e=vh_first(ev,"e");
    if(!e||!vh_hex64(e->value))
      FAIL("invalid: channel update without a channel e "
           "tag (NIP-28)");
    if(e->extra[0]&&!vh_ws_url(e->extra))
      FAIL("invalid: channel update hint is not ws/wss "
           "(NIP-28)");
    return check_channel_meta(ev,reason);
  }
  case 42: { /* NIP-28 channel message */
    const tagv *root=NULL,*reply=NULL;
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"e")){
        if(!vh_hex64(t->value))
          FAIL("invalid: channel message e is not an id "
               "(NIP-28)");
        if(t->extra[0]&&!vh_ws_url(t->extra))
          FAIL("invalid: channel message hint is not ws/wss "
               "(NIP-28)");
        if(!strcmp(t->extra2,"root")){
          if(root)
            FAIL("invalid: channel message with two root "
                 "tags (NIP-28)");
          root=t;
        }else if(!strcmp(t->extra2,"reply")){
          if(reply)
            FAIL("invalid: channel message with two reply "
                 "tags (NIP-28)");
          reply=t;
        }else
          FAIL("invalid: channel message e tag is not "
               "marked root or reply (NIP-28)");
      }else if(!strcmp(t->name,"p")){
        if(!vh_hex64(t->value))
          FAIL("invalid: channel message p is not a pubkey "
               "(NIP-28)");
      }
    }
    if(!root)
      FAIL("invalid: channel message without a root channel "
           "tag (NIP-28)");
    if(reply&&!strcmp(reply->value,root->value))
      FAIL("invalid: channel message reply is the channel "
           "itself (NIP-28)");
    return 0;
  }
  case 43: { /* NIP-28 hide message */
    const tagv *e=vh_first(ev,"e");
    if(!e||!vh_hex64(e->value))
      FAIL("invalid: hide without a message e tag (NIP-28)");
    if(ev->content[0]){
      yyjson_doc *doc=yyjson_read(ev->content,
                                  strlen(ev->content),0);
      int ok=doc&&yyjson_is_obj(yyjson_doc_get_root(doc));
      if(doc) yyjson_doc_free(doc);
      if(!ok)
        FAIL("invalid: hide content is not a JSON object "
             "(NIP-28)");
    }
    return 0;
  }
  case 44: { /* NIP-28 mute user */
    if(vh_count(ev,"p")!=1||
       !vh_hex64(vh_first(ev,"p")->value))
      FAIL("invalid: mute needs exactly one p tag (NIP-28)");
    return 0;
  }
  case 38383: /* NIP-69 order */
    return check_order(ev,reason);
  case 32267: case 3063: case 30063: case 30267:
  case 30509: case 10067: /* NIP-82 */
    return check_software(ev,reason);
  default:
    return 1; /* not handled here */
  }
}
