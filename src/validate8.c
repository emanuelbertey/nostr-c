/* Shape validation, eighth group: NIP-60 Cashu wallet
 * (17375 wallet, 7375 token, 7376 history, 7374 quote),
 * NIP-61 nutzaps (10019 info, 9321 nutzap), NIP-87 ecash
 * mint discovery (38000 recommendation, 38172 Cashu and
 * 38173 Fedimint announcements), NIP-90 data vending
 * machines (5000-5999 requests, 6000-6999 results, 7000
 * feedback) and NIP-96 HTTP file storage server list
 * (10096). See validate.h. */
#include "validate.h"
#include "vhelp.h"
#include <stdlib.h>

#define FAIL(msg) do{ *reason=(msg); return -1; }while(0)

/* Compressed secp256k1 point: 02/03 prefix + 64 hex. */
static int is_point66(const char *u){
  return strlen(u)==66&&(u[0]=='0')&&(u[1]=='2'||u[1]=='3')&&
         vh_hexn(u+2,64);
}
static int is_lower_word(const char *u){
  if(!*u) return 0;
  for(const char *p=u;*p;p++)
    if(!((*p>='a'&&*p<='z')||(*p>='0'&&*p<='9')||*p=='-'||*p=='_'))
      return 0;
  return 1;
}
static int dup_tag_value(const event *ev,int i){
  for(int j=0;j<i;j++)
    if(!strcmp(ev->tags[j].name,ev->tags[i].name)&&
       !strcmp(ev->tags[j].value,ev->tags[i].value)) return 1;
  return 0;
}
/* Comma-separated list, no spaces, no repeats; each item
 * accepted by ok(item,len). */
static int comma_list(const char *s,int (*ok)(const char *,size_t)){
  if(!*s) return 0;
  const char *p=s;
  while(*p){
    const char *cm=strchr(p,',');
    size_t n=cm?(size_t)(cm-p):strlen(p);
    if(!n||!ok(p,n)) return 0;
    for(const char *q=s;q<p;){
      const char *qc=strchr(q,',');
      size_t qn=qc?(size_t)(qc-q):strlen(q);
      if(qn==n&&!strncmp(q,p,n)) return 0;
      if(!qc) break;
      q=qc+1;
    }
    if(!cm) break;
    p=cm+1;
    if(!*p) return 0;
  }
  return 1;
}
static int comma_uint(const char *t,size_t n){
  if(!n||(n>1&&t[0]=='0')) return 0;
  for(size_t i=0;i<n;i++) if(t[i]<'0'||t[i]>'9') return 0;
  return 1;
}
static int comma_word(const char *t,size_t n){
  if(!n) return 0;
  for(size_t i=0;i<n;i++){
    char c=t[i];
    if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'||c=='_'))
      return 0;
  }
  return 1;
}
static int content_json_object_or_empty(const char *content){
  if(!content[0]) return 1;
  yyjson_doc *doc=yyjson_read(content,strlen(content),0);
  if(!doc) return 0;
  int ok=yyjson_is_obj(yyjson_doc_get_root(doc));
  yyjson_doc_free(doc);
  return ok;
}

/* ---- NIP-60 Cashu wallet ---- */

static int validate_cashu_wallet(const event *ev,
                                 const char **reason){
  if(ev->kind!=17375&&ev->kind!=7375&&ev->kind!=7376&&
     ev->kind!=7374) return 1;
  /* Wallet, token, history and quote contents are always
   * NIP-44 ciphertext to the owner: plaintext here would
   * publish the proofs and the wallet private key. */
  if(!vh_nip44_payload(ev->content))
    FAIL("invalid: content is not NIP-44 encrypted (NIP-60)");
  switch(ev->kind){
  case 17375: /* wallet: privkey and mints stay inside */
    for(int i=0;i<ev->ntags;i++){
      const char *n=ev->tags[i].name;
      if(!strcmp(n,"privkey")||!strcmp(n,"mint"))
        FAIL("invalid: wallet secret in a public tag (NIP-60)");
    }
    return 0;
  case 7375: /* token: proofs stay inside */
    for(int i=0;i<ev->ntags;i++){
      const char *n=ev->tags[i].name;
      if(!strcmp(n,"proof")||!strcmp(n,"del")||!strcmp(n,"mint"))
        FAIL("invalid: token data in a public tag (NIP-60)");
    }
    return 0;
  case 7376: { /* history: only redeemed nutzaps are public */
    int redeemed=0;
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"e")){
        if(!vh_hex64(t->value)||strcmp(t->extra2,"redeemed"))
          FAIL("invalid: history e tag is not a redeemed "
               "nutzap (NIP-60)");
        if(t->extra[0]&&!vh_ws_url(t->extra))
          FAIL("invalid: history relay hint is not ws/wss "
               "(NIP-60)");
        redeemed++;
      }else if(!strcmp(t->name,"p")){
        if(!vh_hex64(t->value))
          FAIL("invalid: history p tag is not a pubkey (NIP-60)");
      }
    }
    if(vh_count(ev,"p")&&!redeemed)
      FAIL("invalid: history p tag without a redeemed "
           "nutzap (NIP-60)");
    return 0;
  }
  case 7374: { /* quote: mint and expiration are public */
    const tagv *mint=vh_first(ev,"mint");
    if(vh_count(ev,"mint")!=1||!vh_http_url(mint->value))
      FAIL("invalid: quote needs one mint URL (NIP-60)");
    if(vh_count(ev,"expiration")!=1)
      FAIL("invalid: quote needs one expiration tag (NIP-60)");
    return 0;
  }
  }
  return 1;
}

/* ---- NIP-61 nutzaps ---- */

/* One Cashu proof locked P2PK to a wallet key. On success
 * lock_out (67 bytes) gets the lock point. */
static int proof_lock(const char *json,char lock_out[67]){
  yyjson_doc *doc=yyjson_read(json,strlen(json),0);
  if(!doc) return 0;
  yyjson_val *root=yyjson_doc_get_root(doc);
  int ok=yyjson_is_obj(root);
  yyjson_val *amount=ok?yyjson_obj_get(root,"amount"):NULL;
  yyjson_val *c=ok?yyjson_obj_get(root,"C"):NULL;
  yyjson_val *id=ok?yyjson_obj_get(root,"id"):NULL;
  yyjson_val *secret=ok?yyjson_obj_get(root,"secret"):NULL;
  ok=ok&&yyjson_is_int(amount)&&yyjson_get_sint(amount)>0&&
     yyjson_is_str(c)&&is_point66(yyjson_get_str(c))&&
     yyjson_is_str(id)&&yyjson_get_len(id)>=8&&
     yyjson_get_len(id)<=64&&!(yyjson_get_len(id)%2)&&
     vh_hexn(yyjson_get_str(id),yyjson_get_len(id))&&
     yyjson_is_str(secret);
  yyjson_val *dleq=ok?yyjson_obj_get(root,"dleq"):NULL;
  if(ok&&dleq){
    const char *fields[]={"e","s","r",NULL};
    ok=yyjson_is_obj(dleq);
    for(int i=0;ok&&fields[i];i++){
      yyjson_val *v=yyjson_obj_get(dleq,fields[i]);
      ok=yyjson_is_str(v)&&vh_hex64(yyjson_get_str(v));
    }
  }
  if(ok){
    const char *s=yyjson_get_str(secret);
    yyjson_doc *sdoc=yyjson_read(s,strlen(s),0);
    yyjson_val *arr=sdoc?yyjson_doc_get_root(sdoc):NULL;
    ok=yyjson_is_arr(arr)&&yyjson_arr_size(arr)==2;
    yyjson_val *kind=ok?yyjson_arr_get(arr,0):NULL;
    yyjson_val *body=ok?yyjson_arr_get(arr,1):NULL;
    ok=ok&&yyjson_is_str(kind)&&
       !strcmp(yyjson_get_str(kind),"P2PK")&&yyjson_is_obj(body);
    yyjson_val *nonce=ok?yyjson_obj_get(body,"nonce"):NULL;
    yyjson_val *data=ok?yyjson_obj_get(body,"data"):NULL;
    ok=ok&&yyjson_is_str(nonce)&&nonce&&
       yyjson_get_len(nonce)>0&&
       yyjson_is_str(data)&&is_point66(yyjson_get_str(data));
    if(ok) memcpy(lock_out,yyjson_get_str(data),67);
    if(sdoc) yyjson_doc_free(sdoc);
  }
  yyjson_doc_free(doc);
  return ok;
}

static int validate_nutzap(const event *ev,const char **reason){
  if(ev->kind==10019){ /* nutzap info */
    if(ev->content[0])
      FAIL("invalid: nutzap info content must be empty (NIP-61)");
    if(!vh_count(ev,"mint"))
      FAIL("invalid: nutzap info without a mint (NIP-61)");
    const tagv *pub=vh_first(ev,"pubkey");
    if(vh_count(ev,"pubkey")!=1||
       !(vh_hex64(pub->value)||is_point66(pub->value)))
      FAIL("invalid: nutzap info needs one wallet pubkey "
           "(NIP-61)");
    /* The P2PK wallet key must not be the identity key:
     * proofs locked to it would link the two. */
    char author[65]; vh_author(ev,author);
    const char *wallet=pub->value+(strlen(pub->value)==66?2:0);
    if(!strcmp(wallet,author))
      FAIL("invalid: wallet pubkey is the identity key (NIP-61)");
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"relay")){
        if(!vh_ws_url(t->value)||dup_tag_value(ev,i))
          FAIL("invalid: nutzap relay tag shape (NIP-61)");
      }else if(!strcmp(t->name,"mint")){
        if(!vh_http_url(t->value)||dup_tag_value(ev,i))
          FAIL("invalid: nutzap mint tag shape (NIP-61)");
        for(int e=2;e<t->nelems;e++)
          if(!is_lower_word(t->elems[e]))
            FAIL("invalid: nutzap mint unit shape (NIP-61)");
      }
    }
    return 0;
  }
  if(ev->kind==9321){ /* nutzap */
    if(!vh_count(ev,"proof"))
      FAIL("invalid: nutzap without proofs (NIP-61)");
    char lock[67]="";
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(strcmp(t->name,"proof")) continue;
      char this_lock[67];
      if(!proof_lock(t->value,this_lock))
        FAIL("invalid: proof is not P2PK locked (NIP-61)");
      if(lock[0]&&strcmp(lock,this_lock))
        FAIL("invalid: proofs locked to different keys (NIP-61)");
      memcpy(lock,this_lock,67);
      if(dup_tag_value(ev,i))
        FAIL("invalid: nutzap repeats a proof (NIP-61)");
    }
    const tagv *u=vh_first(ev,"u");
    if(vh_count(ev,"u")!=1||!vh_http_url(u->value))
      FAIL("invalid: nutzap needs one mint URL (NIP-61)");
    const tagv *p=vh_first(ev,"p");
    if(vh_count(ev,"p")!=1||!vh_hex64(p->value))
      FAIL("invalid: nutzap needs one recipient (NIP-61)");
    const tagv *unit=vh_first(ev,"unit");
    if(vh_count(ev,"unit")>1||
       (unit&&!is_lower_word(unit->value)))
      FAIL("invalid: nutzap unit shape (NIP-61)");
    const tagv *e=vh_first(ev,"e");
    if(vh_count(ev,"e")>1||(e&&!vh_hex64(e->value)))
      FAIL("invalid: nutzap e tag shape (NIP-61)");
    if(e&&e->extra[0]&&!vh_ws_url(e->extra))
      FAIL("invalid: nutzap relay hint is not ws/wss (NIP-61)");
    const tagv *k=vh_first(ev,"k");
    long long kv;
    if(k&&(!e||!vh_uint(k->value,65535,&kv)))
      FAIL("invalid: nutzap k tag without its e tag (NIP-61)");
    const tagv *a=vh_first(ev,"a");
    if(a&&vh_coord(a->value,NULL,NULL)<0)
      FAIL("invalid: nutzap a tag is not a coordinate (NIP-61)");
    return 0;
  }
  return 1;
}

/* ---- NIP-87 ecash mint discovery ---- */

static int fedimint_invite(const char *u){
  if(strncmp(u,"fed11",5)||!u[5]) return 0;
  for(const char *p=u+5;*p;p++)
    if(!((*p>='a'&&*p<='z')||(*p>='0'&&*p<='9'))) return 0;
  return 1;
}
static int mint_url_for(int kind,const char *u){
  return kind==38172?vh_http_url(u):fedimint_invite(u);
}
static int mint_d_for(int kind,const char *d){
  return kind==38172?is_point66(d):vh_hex64(d);
}
static const char *mint_marker(int kind){
  return kind==38172?"cashu":"fedimint";
}

static int validate_mint_discovery(const event *ev,
                                   const char **reason){
  if(ev->kind==38172||ev->kind==38173){ /* announcement */
    int kind=ev->kind;
    const tagv *d=vh_first(ev,"d");
    if(vh_count(ev,"d")!=1||!mint_d_for(kind,d->value))
      FAIL("invalid: mint announcement d tag shape (NIP-87)");
    if(!vh_count(ev,"u"))
      FAIL("invalid: mint announcement without a u tag (NIP-87)");
    if(!content_json_object_or_empty(ev->content))
      FAIL("invalid: mint metadata is not a JSON object "
           "(NIP-87)");
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"u")){
        if(!mint_url_for(kind,t->value)||dup_tag_value(ev,i))
          FAIL("invalid: mint u tag shape (NIP-87)");
        if(t->extra[0]&&strcmp(t->extra,mint_marker(kind)))
          FAIL("invalid: mint u marker for the other kind "
               "(NIP-87)");
      }else if(!strcmp(t->name,"nuts")){
        if(kind!=38172||!comma_list(t->value,comma_uint))
          FAIL("invalid: mint nuts list shape (NIP-87)");
      }else if(!strcmp(t->name,"modules")){
        if(kind!=38173||!comma_list(t->value,comma_word))
          FAIL("invalid: mint modules list shape (NIP-87)");
      }else if(!strcmp(t->name,"n")){
        static const char *nets[]=
          {"mainnet","testnet","signet","regtest",NULL};
        int ok=0;
        for(int j=0;nets[j];j++) if(!strcmp(t->value,nets[j])) ok=1;
        if(!ok||vh_count(ev,"n")!=1)
          FAIL("invalid: mint network tag shape (NIP-87)");
      }
    }
    return 0;
  }
  if(ev->kind==38000){ /* recommendation */
    const tagv *k=vh_first(ev,"k");
    long long kind=0;
    if(vh_count(ev,"k")!=1||!vh_uint(k->value,65535,&kind)||
       (kind!=38172&&kind!=38173))
      FAIL("invalid: recommendation k tag shape (NIP-87)");
    const tagv *d=vh_first(ev,"d");
    if(vh_count(ev,"d")!=1||!mint_d_for((int)kind,d->value))
      FAIL("invalid: recommendation d tag shape (NIP-87)");
    if(!vh_count(ev,"u")&&!vh_count(ev,"a"))
      FAIL("invalid: recommendation without u or a (NIP-87)");
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"u")){
        if(!mint_url_for((int)kind,t->value)||dup_tag_value(ev,i))
          FAIL("invalid: recommended mint u tag shape (NIP-87)");
        if(t->extra[0]&&strcmp(t->extra,mint_marker((int)kind)))
          FAIL("invalid: recommended mint u marker (NIP-87)");
      }else if(!strcmp(t->name,"a")){
        const char *coord_d=NULL;
        long long coord_kind=vh_coord(t->value,NULL,&coord_d);
        if(coord_kind!=kind||strcmp(coord_d,d->value))
          FAIL("invalid: recommendation a tag points elsewhere "
               "(NIP-87)");
        if(t->extra[0]&&!vh_ws_url(t->extra))
          FAIL("invalid: recommendation relay hint is not "
               "ws/wss (NIP-87)");
        if(t->extra2[0]&&strcmp(t->extra2,mint_marker((int)kind)))
          FAIL("invalid: recommendation a marker (NIP-87)");
      }
    }
    return 0;
  }
  return 1;
}

/* ---- NIP-90 data vending machines ---- */

/* NIP-04 payload: base64 ciphertext plus "?iv=" and a
 * base64 16-byte IV (encrypted DVM jobs use it). */
static int is_nip04_payload(const char *content){
  const char *iv=strstr(content,"?iv=");
  if(!iv) return 0;
  char head[8192];
  size_t n=(size_t)(iv-content);
  if(n>=sizeof head) return 0;
  memcpy(head,content,n); head[n]=0;
  long ct=vh_b64_len(head);
  long ivn=vh_b64_len(iv+4);
  return ct>=16&&ct%16==0&&ivn==16;
}
static int mime_type(const char *u){
  const char *slash=strchr(u,'/');
  if(!slash||slash==u||!slash[1]) return 0;
  for(const char *p=u;*p;p++){
    if(p==slash) continue;
    char c=*p;
    if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||
         (c>='0'&&c<='9')||strchr("!#$&^_.+-",c))) return 0;
  }
  return !strchr(slash+1,'/');
}
static int dvm_input(const tagv *t){
  if(t->nelems<3||!t->value[0]) return 0;
  if(!strcmp(t->extra,"url")) return vh_http_url(t->value);
  if(!strcmp(t->extra,"text")) return 1;
  if(!strcmp(t->extra,"event")||!strcmp(t->extra,"job")){
    if(!vh_hex64(t->value)) return 0;
    return !t->extra2[0]||vh_ws_url(t->extra2);
  }
  return 0;
}

static int validate_dvm(const event *ev,const char **reason){
  int encrypted=vh_count(ev,"encrypted")>0;
  if(vh_count(ev,"encrypted")>1)
    FAIL("invalid: repeated encrypted tag (NIP-90)");
  if(ev->kind>=5000&&ev->kind<6000){ /* job request */
    if(encrypted){
      if(!is_nip04_payload(ev->content))
        FAIL("invalid: encrypted job content shape (NIP-90)");
      if(vh_count(ev,"i"))
        FAIL("invalid: encrypted job leaks an i tag (NIP-90)");
      const tagv *p=vh_first(ev,"p");
      if(vh_count(ev,"p")!=1||!vh_hex64(p->value))
        FAIL("invalid: encrypted job needs one provider (NIP-90)");
    }else if(ev->content[0]){
      FAIL("invalid: job request content must be empty or "
           "encrypted (NIP-90)");
    }
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      long long v;
      if(!strcmp(t->name,"i")){
        if(!dvm_input(t))
          FAIL("invalid: job input tag shape (NIP-90)");
      }else if(!strcmp(t->name,"output")){
        if(vh_count(ev,"output")!=1||!mime_type(t->value))
          FAIL("invalid: job output is not a MIME type (NIP-90)");
      }else if(!strcmp(t->name,"param")){
        if(t->nelems<3||!t->value[0])
          FAIL("invalid: job param tag shape (NIP-90)");
      }else if(!strcmp(t->name,"bid")){
        if(vh_count(ev,"bid")!=1||
           !vh_uint(t->value,9007199254740991LL,&v))
          FAIL("invalid: job bid is not an amount (NIP-90)");
      }else if(!strcmp(t->name,"relays")){
        if(t->nelems<2) FAIL("invalid: job relays tag empty "
                              "(NIP-90)");
        for(int e=1;e<t->nelems;e++)
          if(!vh_ws_url(t->elems[e]))
            FAIL("invalid: job relay is not ws/wss (NIP-90)");
      }else if(!strcmp(t->name,"p")){
        if(!vh_hex64(t->value)||dup_tag_value(ev,i))
          FAIL("invalid: job provider tag shape (NIP-90)");
      }
    }
    return 0;
  }
  if(ev->kind>=6000&&ev->kind<7000){ /* job result */
    const tagv *e=vh_first(ev,"e");
    if(vh_count(ev,"e")!=1||!vh_hex64(e->value))
      FAIL("invalid: job result needs one e tag (NIP-90)");
    if(e->extra[0]&&!vh_ws_url(e->extra))
      FAIL("invalid: job result relay hint is not ws/wss "
           "(NIP-90)");
    const tagv *p=vh_first(ev,"p");
    if(vh_count(ev,"p")!=1||!vh_hex64(p->value))
      FAIL("invalid: job result needs one customer (NIP-90)");
    if(encrypted){
      if(!is_nip04_payload(ev->content)||vh_count(ev,"i"))
        FAIL("invalid: encrypted result shape (NIP-90)");
    }
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      long long v;
      if(!strcmp(t->name,"amount")){
        if(vh_count(ev,"amount")!=1||
           !vh_uint(t->value,9007199254740991LL,&v)||v<=0)
          FAIL("invalid: job amount shape (NIP-90)");
      }else if(!strcmp(t->name,"i")){
        if(!dvm_input(t))
          FAIL("invalid: result input tag shape (NIP-90)");
      }else if(!strcmp(t->name,"request")){
        yyjson_doc *doc=yyjson_read(t->value,strlen(t->value),0);
        yyjson_val *root=doc?yyjson_doc_get_root(doc):NULL;
        yyjson_val *rk=yyjson_is_obj(root)?
          yyjson_obj_get(root,"kind"):NULL;
        yyjson_val *rid=yyjson_is_obj(root)?
          yyjson_obj_get(root,"id"):NULL;
        int ok=yyjson_is_int(rk)&&
               yyjson_get_sint(rk)==ev->kind-1000&&
               yyjson_is_str(rid)&&vh_hex64(yyjson_get_str(rid));
        if(doc) yyjson_doc_free(doc);
        if(!ok)
          FAIL("invalid: embedded request is not the job "
               "request kind (NIP-90)");
      }
    }
    return 0;
  }
  if(ev->kind==7000){ /* job feedback */
    const tagv *status=vh_first(ev,"status");
    static const char *states[]={"payment-required","processing",
      "error","success","partial",NULL};
    int ok=0;
    if(status) for(int j=0;states[j];j++)
      if(!strcmp(status->value,states[j])) ok=1;
    if(vh_count(ev,"status")!=1||!ok)
      FAIL("invalid: feedback status shape (NIP-90)");
    const tagv *e=vh_first(ev,"e");
    if(vh_count(ev,"e")!=1||!vh_hex64(e->value))
      FAIL("invalid: feedback needs one e tag (NIP-90)");
    const tagv *p=vh_first(ev,"p");
    if(vh_count(ev,"p")!=1||!vh_hex64(p->value))
      FAIL("invalid: feedback needs one customer (NIP-90)");
    const tagv *amount=vh_first(ev,"amount");
    long long v;
    if(amount&&(vh_count(ev,"amount")!=1||
       !vh_uint(amount->value,9007199254740991LL,&v)||v<=0))
      FAIL("invalid: feedback amount shape (NIP-90)");
    if(!strcmp(status->value,"payment-required")&&!amount)
      FAIL("invalid: payment-required without an amount "
           "(NIP-90)");
    return 0;
  }
  return 1;
}

/* ---- NIP-96 HTTP file storage ---- */

static int server_url(const char *u){
  const char *host=NULL;
  if(!strncmp(u,"https://",8)) host=u+8;
  else if(!strncmp(u,"http://",7)) host=u+7;
  else return 0;
  if(!*host||*host=='/'||strchr(u,' ')||strchr(u,'?')||
     strchr(u,'#')) return 0;
  const char *slash=strchr(host,'/');
  size_t hlen=slash?(size_t)(slash-host):strlen(host);
  if(!hlen) return 0;
  /* No credentials in the authority. */
  for(size_t i=0;i<hlen;i++) if(host[i]=='@') return 0;
  return 1;
}
static int same_server(const char *a,const char *b){
  size_t na=strlen(a),nb=strlen(b);
  while(na>1&&a[na-1]=='/') na--;
  while(nb>1&&b[nb-1]=='/') nb--;
  return na==nb&&!strncasecmp(a,b,na);
}

static int validate_file_storage(const event *ev,
                                 const char **reason){
  if(ev->kind!=10096) return 1;
  if(ev->content[0])
    FAIL("invalid: server list content must be empty (NIP-96)");
  if(!vh_count(ev,"server"))
    FAIL("invalid: server list without a server (NIP-96)");
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(strcmp(t->name,"server")) continue;
    if(!server_url(t->value))
      FAIL("invalid: server is not an http(s) URL (NIP-96)");
    for(int j=0;j<i;j++)
      if(!strcmp(ev->tags[j].name,"server")&&
         same_server(ev->tags[j].value,t->value))
        FAIL("invalid: server list repeats a server (NIP-96)");
  }
  return 0;
}

int validate_kinds8(const event *ev,const char **reason){
  int r;
  if((r=validate_cashu_wallet(ev,reason))!=1) return r;
  if((r=validate_nutzap(ev,reason))!=1) return r;
  if((r=validate_mint_discovery(ev,reason))!=1) return r;
  if((r=validate_dvm(ev,reason))!=1) return r;
  return validate_file_storage(ev,reason);
}
