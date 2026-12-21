/* Shape validation, seventh group: NIP-47 wallet connect
 * (13194 info, 23194 request, 23195 response, 23196/23197
 * notifications), NIP-57 zaps (9734 request is never relayed,
 * 9735 receipt checked against its BOLT11 invoice and the
 * embedded zap request, zap split tags on any kind) and
 * NIP-75 zap goals (9041, goal tags on any kind).
 * NIP-55 is a client-side signer protocol: nothing for a
 * relay to validate, it is only declared in NIP-11.
 * See validate.h. */
#include "validate.h"
#include "vhelp.h"
#include "sha256.h"
#include "hex.h"
#include <stdlib.h>

#define FAIL(msg) do{ *reason=(msg); return -1; }while(0)

/* ---- small helpers ---- */

/* Strict base64 decoded length of s[0..n), or -1. */
static long b64_len_n(const char *s,size_t n){
  if(n==0||n%4) return -1;
  size_t pad=0;
  if(s[n-1]=='=') pad++;
  if(n>1&&s[n-2]=='=') pad++;
  for(size_t i=0;i<n;i++){
    char c=s[i];
    if((c>='A'&&c<='Z')||(c>='a'&&c<='z')||
       (c>='0'&&c<='9')||c=='+'||c=='/') continue;
    if(c=='='&&i>=n-pad) continue;
    return -1;
  }
  return (long)(n/4*3-pad);
}
/* NIP-04 payload: base64 ciphertext (whole AES blocks)
 * plus "?iv=" and a base64 16-byte IV. */
static int is_nip04_payload(const char *content){
  const char *iv=strstr(content,"?iv=");
  if(!iv) return 0;
  long ct=b64_len_n(content,(size_t)(iv-content));
  long ivn=b64_len_n(iv+4,strlen(iv+4));
  return ct>=16&&ct%16==0&&ivn==16;
}
/* Space-separated tokens, each accepted by ok(token,len).
 * At least one token, single spaces, no repeats. */
static int token_list(const char *s,
                      int (*ok)(const char *,size_t)){
  if(!*s) return 0;
  const char *p=s;
  while(*p){
    const char *sp=strchr(p,' ');
    size_t n=sp?(size_t)(sp-p):strlen(p);
    if(!n||!ok(p,n)) return 0;
    /* no repeated token */
    for(const char *q=s;q<p;){
      const char *qs=strchr(q,' ');
      size_t qn=qs?(size_t)(qs-q):strlen(q);
      if(qn==n&&!strncmp(q,p,n)) return 0;
      if(!qs) break;
      q=qs+1;
    }
    if(!sp) break;
    p=sp+1;
    if(!*p) return 0;
  }
  return 1;
}
static int token_is(const char *t,size_t n,const char *word){
  return strlen(word)==n&&!strncmp(t,word,n);
}
static int positive_decimal(const char *u){
  int digits=0,dot=0,after=0,nonzero=0;
  for(;*u;u++){
    if(*u>='0'&&*u<='9'){
      digits++; if(dot) after++;
      if(*u!='0') nonzero=1;
    }else if(*u=='.'&&!dot&&digits) dot=1;
    else return 0;
  }
  return digits>0&&(!dot||after>0)&&nonzero;
}

/* ---- generic tags: zap splits (NIP-57), goal (NIP-75) ---- */

int validate_generic7(const event *ev,const char **reason){
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"zap")){
      /* ["zap", pubkey, relay?, weight?] */
      if(t->nelems<2||t->nelems>4||!vh_hex64(t->value))
        FAIL("invalid: zap split tag shape (NIP-57)");
      if(t->nelems>=3&&t->extra[0]&&!vh_ws_url(t->extra))
        FAIL("invalid: zap split relay is not ws/wss (NIP-57)");
      if(t->nelems>=4&&!positive_decimal(t->extra2))
        FAIL("invalid: zap split weight is not positive "
             "(NIP-57)");
    }else if(!strcmp(t->name,"goal")){
      /* ["goal", goal event id, relay?] */
      if(t->nelems<2||t->nelems>3||!vh_hex64(t->value))
        FAIL("invalid: goal tag is not an event id (NIP-75)");
      if(t->nelems>=3&&t->extra[0]&&!vh_ws_url(t->extra))
        FAIL("invalid: goal relay hint is not ws/wss (NIP-75)");
    }
  }
  return 0;
}

/* ---- NIP-47 wallet connect ---- */

static int capability_token(const char *t,size_t n){
  if(!n) return 0;
  for(size_t i=0;i<n;i++){
    char c=t[i];
    if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='_'))
      return 0;
  }
  return 1;
}
static int encryption_token(const char *t,size_t n){
  return token_is(t,n,"nip44_v2")||token_is(t,n,"nip04");
}
static int extension_token(const char *t,size_t n){
  if(n!=2) return 0;
  for(int i=0;i<2;i++){
    char c=t[i];
    if(!((c>='0'&&c<='9')||(c>='a'&&c<='f'))) return 0;
  }
  return 1;
}
static int notification_token(const char *t,size_t n){
  return token_is(t,n,"payment_received")||
         token_is(t,n,"payment_sent");
}

static int check_wallet_info(const event *ev,const char **reason){
  /* Content: space-separated capability names. Unknown
   * names stay allowed so new methods do not break old
   * relays; the shape is what is checked. */
  if(!token_list(ev->content,capability_token))
    FAIL("invalid: wallet info content is not a capability "
         "list (NIP-47)");
  static const struct { const char *name;
                        int (*ok)(const char *,size_t); }
  lists[]={{"encryption",encryption_token},
           {"extensions",extension_token},
           {"notifications",notification_token},{NULL,NULL}};
  for(int i=0;lists[i].name;i++){
    if(vh_count(ev,lists[i].name)>1)
      FAIL("invalid: wallet info repeats a tag (NIP-47)");
    const tagv *t=vh_first(ev,lists[i].name);
    if(t&&!token_list(t->value,lists[i].ok))
      FAIL("invalid: wallet info tag value is not a known "
           "list (NIP-47)");
  }
  return 0;
}

static int check_wallet_event(const event *ev,const char **reason){
  const tagv *p=vh_first(ev,"p");
  if(vh_count(ev,"p")!=1||!vh_hex64(p->value))
    FAIL("invalid: wallet event needs exactly one p tag "
         "(NIP-47)");
  if(vh_count(ev,"encryption")>1)
    FAIL("invalid: wallet event repeats the encryption tag "
         "(NIP-47)");
  const tagv *enc=vh_first(ev,"encryption");
  if(enc&&strcmp(enc->value,"nip44_v2")&&
     strcmp(enc->value,"nip04"))
    FAIL("invalid: wallet encryption scheme is unknown "
         "(NIP-47)");
  if(ev->kind==23195){
    const tagv *e=vh_first(ev,"e");
    if(vh_count(ev,"e")!=1||!vh_hex64(e->value))
      FAIL("invalid: wallet response needs exactly one e "
           "tag naming the request (NIP-47)");
  }
  /* The payload must match the declared scheme. With no
   * encryption tag the legacy default is NIP-04, but
   * responses/notifications in the wild omit the tag with
   * a NIP-44 payload, so either encrypted shape passes;
   * plain text never does. */
  int nip44=vh_nip44_payload(ev->content);
  int nip04=is_nip04_payload(ev->content);
  if(enc&&!strcmp(enc->value,"nip44_v2")&&!nip44)
    FAIL("invalid: wallet content is not a NIP-44 payload "
         "(NIP-47)");
  if(enc&&!strcmp(enc->value,"nip04")&&!nip04)
    FAIL("invalid: wallet content is not a NIP-04 payload "
         "(NIP-47)");
  if(!enc&&!nip44&&!nip04)
    FAIL("invalid: wallet content is not encrypted (NIP-47)");
  return 0;
}

/* ---- NIP-57 zaps ---- */

static const char bech32_charset[]=
  "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
static int bech32_value(char c){
  const char *p=strchr(bech32_charset,c);
  return p?(int)(p-bech32_charset):-1;
}
/* Bech32 (BIP-173) checksum over hrp + data values. */
static int bech32_checksum_ok(const char *hrp,size_t hrp_len,
                              const int *data,size_t ndata){
  uint32_t chk=1;
  static const uint32_t gen[5]=
    {0x3b6a57b2u,0x26508e6du,0x1ea119fau,0x3d4233ddu,
     0x2a1462b3u};
  for(int pass=0;pass<3;pass++){
    size_t n=pass==2?ndata:hrp_len;
    for(size_t i=0;i<n;i++){
      int v=pass==0?(hrp[i]>>5):pass==1?(hrp[i]&31):data[i];
      if(pass==1&&i==0){ /* separator zero between halves */
        uint32_t top=chk>>25;
        chk=((chk&0x1ffffffu)<<5);
        for(int j=0;j<5;j++) if((top>>j)&1) chk^=gen[j];
      }
      uint32_t top=chk>>25;
      chk=((chk&0x1ffffffu)<<5)^(uint32_t)v;
      for(int j=0;j<5;j++) if((top>>j)&1) chk^=gen[j];
    }
  }
  return chk==1;
}
/* Split a bech32 string: lowercases into buf, verifies the
 * checksum, returns data values (checksum stripped) count
 * or -1. hrp_out points into buf, NUL-terminated. */
static long bech32_split(const char *s,char *buf,size_t cap,
                         char **hrp_out,int *data,size_t dcap){
  size_t n=strlen(s);
  if(n<8||n>=cap) return -1;
  int lower=0,upper=0;
  for(size_t i=0;i<n;i++){
    char c=s[i];
    if(c>='a'&&c<='z') lower=1;
    else if(c>='A'&&c<='Z') upper=1;
    else if(c<'!'||c>'~') return -1;
    buf[i]=(char)(c>='A'&&c<='Z'?c+32:c);
  }
  buf[n]=0;
  if(lower&&upper) return -1;
  char *sep=strrchr(buf,'1');
  if(!sep||sep==buf) return -1;
  size_t hrp_len=(size_t)(sep-buf);
  size_t dlen=n-hrp_len-1;
  /* data holds the values plus the 6 checksum values */
  if(dlen<6||dlen>dcap) return -1;
  int *all=data;
  for(size_t i=0;i<dlen;i++){
    int v=bech32_value(sep[1+i]);
    if(v<0) return -1;
    all[i]=v;
  }
  if(!bech32_checksum_ok(buf,hrp_len,all,dlen)) return -1;
  *sep=0;
  *hrp_out=buf;
  return (long)(dlen-6);
}
/* Decode 52 five-bit values to 32 bytes (4 padding bits). */
static int decode_hash_field(const int *v,uint8_t out[32]){
  uint32_t acc=0;
  int bits=0;
  size_t o=0;
  for(int i=0;i<52;i++){
    acc=(acc<<5)|(uint32_t)v[i];
    bits+=5;
    while(bits>=8){
      bits-=8;
      if(o<32) out[o++]=(uint8_t)(acc>>bits);
    }
  }
  return o==32&&bits==4&&(acc&0xfu)==0;
}

typedef struct {
  long long amount_msat; /* -1 when the invoice has none */
  uint8_t payment_hash[32];
  uint8_t description_hash[32];
} bolt11_info;

/* Parse and verify a BOLT11 invoice: bech32 checksum, HRP
 * amount, tagged fields, payment hash (p) and description
 * hash (h) present exactly once. The signature tail is
 * shape-checked by length only; the zap receipt rules do
 * not ask the relay to verify the invoice signature. */
static int parse_bolt11(const char *s,bolt11_info *out){
  char buf[8192];
  int data[4096];
  char *hrp=NULL;
  long nd=bech32_split(s,buf,sizeof buf,&hrp,data,
                       sizeof data/sizeof data[0]);
  if(nd<7+104) return 0;
  /* HRP: ln<currency>[amount[multiplier]] */
  if(strncmp(hrp,"ln",2)) return 0;
  const char *p=hrp+2;
  static const char *currencies[]=
    {"bcrt","bc","tbs","tb","sb",NULL};
  int cur=0;
  for(int i=0;currencies[i];i++){
    size_t cl=strlen(currencies[i]);
    if(!strncmp(p,currencies[i],cl)){ p+=cl; cur=1; break; }
  }
  if(!cur) return 0;
  out->amount_msat=-1;
  if(*p){
    long long amount=0;
    int digits=0;
    while(*p>='0'&&*p<='9'){
      amount=amount*10+(*p-'0');
      if(amount>210000000000LL) return 0;
      p++; digits++;
    }
    if(!digits) return 0;
    /* Millisatoshis per HRP unit: 1 BTC = 10^11 msat. */
    if(!*p){
      if(amount>21000000LL) return 0;
      out->amount_msat=amount*100000000000LL;
    }else if(p[1]){
      return 0;
    }else if(*p=='m'){
      out->amount_msat=amount*100000000LL;
    }else if(*p=='u'){
      out->amount_msat=amount*100000LL;
    }else if(*p=='n'){
      out->amount_msat=amount*100LL;
    }else if(*p=='p'){
      if(amount%10) return 0; /* sub-millisatoshi */
      out->amount_msat=amount/10;
    }else return 0;
    if(out->amount_msat<=0) return 0;
  }
  /* Tagged fields between timestamp and signature. */
  long end=nd-104;
  long pos=7;
  int have_p=0,have_h=0;
  while(pos<end){
    if(pos+3>end) return 0;
    int type=data[pos];
    long flen=data[pos+1]*32L+data[pos+2];
    pos+=3;
    if(flen<0||pos+flen>end) return 0;
    if(type==1||type==23){
      if(flen!=52) return 0;
      uint8_t *dst=type==1?out->payment_hash
                          :out->description_hash;
      if((type==1&&have_p)||(type==23&&have_h)) return 0;
      if(!decode_hash_field(data+pos,dst)) return 0;
      if(type==1) have_p=1; else have_h=1;
    }else if(type==13){
      return 0; /* plain description: a zap needs the hash */
    }
    pos+=flen;
  }
  return pos==end&&have_p&&have_h;
}

static int check_zap_receipt(const event *ev,const char **reason){
  if(ev->content[0])
    FAIL("invalid: zap receipt content must be empty "
         "(NIP-57)");
  static const char *singles[]=
    {"bolt11","description","p","P","e","a","preimage",
     "anon",NULL};
  for(int i=0;singles[i];i++)
    if(vh_count(ev,singles[i])>1)
      FAIL("invalid: zap receipt repeats a tag (NIP-57)");
  const tagv *bolt11=vh_first(ev,"bolt11");
  const tagv *desc=vh_first(ev,"description");
  const tagv *p=vh_first(ev,"p");
  const tagv *big_p=vh_first(ev,"P");
  const tagv *e=vh_first(ev,"e");
  const tagv *a=vh_first(ev,"a");
  const tagv *preimage=vh_first(ev,"preimage");
  if(!bolt11||!bolt11->value[0])
    FAIL("invalid: zap receipt without a bolt11 tag (NIP-57)");
  if(!desc||!desc->value[0])
    FAIL("invalid: zap receipt without a description tag "
         "(NIP-57)");
  if(!p||!vh_hex64(p->value))
    FAIL("invalid: zap receipt p tag is not a pubkey (NIP-57)");
  if(big_p&&!vh_hex64(big_p->value))
    FAIL("invalid: zap receipt P tag is not a pubkey (NIP-57)");
  if(e&&!vh_hex64(e->value))
    FAIL("invalid: zap receipt e tag is not an event id "
         "(NIP-57)");
  if(a){
    long long ak=vh_coord(a->value,NULL,NULL);
    if(ak<30000||ak>=40000)
      FAIL("invalid: zap receipt a tag is not addressable "
           "(NIP-57)");
    if(a->extra[0]&&!vh_ws_url(a->extra))
      FAIL("invalid: zap receipt a hint is not ws/wss "
           "(NIP-57)");
  }
  bolt11_info inv;
  if(!parse_bolt11(bolt11->value,&inv))
    FAIL("invalid: zap receipt bolt11 invoice is malformed "
         "(NIP-57)");
  uint8_t hash[32];
  sha256(desc->value,strlen(desc->value),hash);
  if(memcmp(hash,inv.description_hash,32))
    FAIL("invalid: zap description does not hash to the "
         "invoice description hash (NIP-57)");
  if(preimage){
    uint8_t pre[32];
    if(!vh_hex64(preimage->value)||
       hex_decode(preimage->value,64,pre,32))
      FAIL("invalid: zap preimage is not 32 bytes of hex "
           "(NIP-57)");
    sha256(pre,32,hash);
    if(memcmp(hash,inv.payment_hash,32))
      FAIL("invalid: zap preimage does not hash to the "
           "invoice payment hash (NIP-57)");
  }
  /* The description is the zap request itself. */
  yyjson_doc *doc=yyjson_read(desc->value,strlen(desc->value),0);
  yyjson_val *root=doc?yyjson_doc_get_root(doc):NULL;
  const char *bad=NULL;
  if(!root||!yyjson_is_obj(root))
    bad="invalid: zap description is not an event (NIP-57)";
  yyjson_val *kind=bad?NULL:yyjson_obj_get(root,"kind");
  yyjson_val *pubkey=bad?NULL:yyjson_obj_get(root,"pubkey");
  yyjson_val *tags=bad?NULL:yyjson_obj_get(root,"tags");
  if(!bad&&(!yyjson_is_int(kind)||yyjson_get_sint(kind)!=9734))
    bad="invalid: zap description is not a kind 9734 "
        "request (NIP-57)";
  if(!bad&&(!yyjson_is_str(pubkey)||
            !vh_hex64(yyjson_get_str(pubkey))))
    bad="invalid: zap request pubkey shape (NIP-57)";
  if(!bad&&!yyjson_is_arr(tags))
    bad="invalid: zap request tags shape (NIP-57)";
  const char *req_p=NULL,*req_e=NULL,*req_a=NULL;
  long long req_amount=-1;
  int have_relays=0;
  if(!bad){
    size_t ti,tmax;
    yyjson_val *tag;
    yyjson_arr_foreach(tags,ti,tmax,tag){
      if(!yyjson_is_arr(tag)||yyjson_arr_size(tag)<1||
         !yyjson_is_str(yyjson_arr_get(tag,0))){
        bad="invalid: zap request tag shape (NIP-57)";
        break;
      }
      const char *name=yyjson_get_str(yyjson_arr_get(tag,0));
      yyjson_val *v1=yyjson_arr_get(tag,1);
      const char *val=v1&&yyjson_is_str(v1)?
        yyjson_get_str(v1):NULL;
      if(!strcmp(name,"relays")){
        if(have_relays||yyjson_arr_size(tag)<2){
          bad="invalid: zap request relays tag shape (NIP-57)";
          break;
        }
        have_relays=1;
        for(size_t j=1;j<yyjson_arr_size(tag);j++){
          yyjson_val *r=yyjson_arr_get(tag,j);
          if(!yyjson_is_str(r)||
             !vh_ws_url(yyjson_get_str(r))){
            bad="invalid: zap request relay is not ws/wss "
                "(NIP-57)";
            break;
          }
        }
        if(bad) break;
      }else if(!strcmp(name,"amount")){
        if(req_amount>=0||!val||
           !vh_uint(val,1000000000000000LL,&req_amount)||
           req_amount<=0){
          bad="invalid: zap request amount tag shape (NIP-57)";
          break;
        }
      }else if(!strcmp(name,"lnurl")){
        char buf[4096]; int data[2048]; char *hrp=NULL;
        if(!val||bech32_split(val,buf,sizeof buf,&hrp,data,
                              sizeof data/sizeof data[0])<0||
           strcmp(hrp,"lnurl")){
          bad="invalid: zap request lnurl tag shape (NIP-57)";
          break;
        }
      }else if(!strcmp(name,"p")){
        if(req_p||!val||!vh_hex64(val)){
          bad="invalid: zap request p tag shape (NIP-57)";
          break;
        }
        req_p=val;
      }else if(!strcmp(name,"e")){
        if(req_e||!val||!vh_hex64(val)){
          bad="invalid: zap request e tag shape (NIP-57)";
          break;
        }
        req_e=val;
      }else if(!strcmp(name,"a")){
        long long ak=val?vh_coord(val,NULL,NULL):-1;
        if(req_a||ak<30000||ak>=40000){
          bad="invalid: zap request a tag shape (NIP-57)";
          break;
        }
        req_a=val;
      }
    }
  }
  if(!bad&&!have_relays)
    bad="invalid: zap request without a relays tag (NIP-57)";
  if(!bad&&!req_p)
    bad="invalid: zap request without a p tag (NIP-57)";
  if(!bad&&strcmp(req_p,p->value))
    bad="invalid: zap receipt p tag differs from the "
        "request (NIP-57)";
  if(!bad&&big_p&&strcmp(big_p->value,yyjson_get_str(pubkey)))
    bad="invalid: zap receipt P tag differs from the "
        "request author (NIP-57)";
  if(!bad&&((req_e&&(!e||strcmp(req_e,e->value)))||
            (!req_e&&e)))
    bad="invalid: zap receipt e tag differs from the "
        "request (NIP-57)";
  if(!bad&&((req_a&&(!a||strcmp(req_a,a->value)))||
            (!req_a&&a)))
    bad="invalid: zap receipt a tag differs from the "
        "request (NIP-57)";
  if(!bad&&req_amount>=0&&inv.amount_msat!=req_amount)
    bad="invalid: zap invoice amount differs from the "
        "request amount (NIP-57)";
  if(doc) yyjson_doc_free(doc);
  if(bad) FAIL(bad);
  return 0;
}

/* ---- NIP-75 zap goals ---- */

static int check_goal(const event *ev,const char **reason){
  if(!vh_trimmed_nonempty(ev->content))
    FAIL("invalid: zap goal without a description (NIP-75)");
  static const char *singles[]=
    {"relays","amount","closed_at","image","summary",NULL};
  for(int i=0;singles[i];i++)
    if(vh_count(ev,singles[i])>1)
      FAIL("invalid: zap goal repeats a tag (NIP-75)");
  const tagv *relays=vh_first(ev,"relays");
  if(!relays||relays->nelems<2||!relays->elems)
    FAIL("invalid: zap goal without a relays tag (NIP-75)");
  for(int i=1;i<relays->nelems;i++){
    if(!vh_ws_url(relays->elems[i]))
      FAIL("invalid: zap goal relay is not ws/wss (NIP-75)");
    for(int j=1;j<i;j++)
      if(!strcmp(relays->elems[i],relays->elems[j]))
        FAIL("invalid: zap goal repeats a relay (NIP-75)");
  }
  const tagv *amount=vh_first(ev,"amount");
  long long amount_v;
  if(!amount||!vh_uint(amount->value,1000000000000000LL,
                       &amount_v)||amount_v<=0)
    FAIL("invalid: zap goal amount is not a positive "
         "integer of millisatoshis (NIP-75)");
  const tagv *closed=vh_first(ev,"closed_at");
  long long closed_v;
  if(closed&&(!vh_uint(closed->value,4102444800LL,&closed_v)||
              closed_v<=0))
    FAIL("invalid: zap goal closed_at is not a timestamp "
         "(NIP-75)");
  const tagv *image=vh_first(ev,"image");
  if(image&&!vh_http_url(image->value))
    FAIL("invalid: zap goal image is not an http(s) URL "
         "(NIP-75)");
  const tagv *summary=vh_first(ev,"summary");
  if(summary&&!vh_trimmed_nonempty(summary->value))
    FAIL("invalid: zap goal summary is empty (NIP-75)");
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"r")){
      if(!vh_http_url(t->value))
        FAIL("invalid: zap goal r tag is not an http(s) URL "
             "(NIP-75)");
    }else if(!strcmp(t->name,"a")){
      long long ak=vh_coord(t->value,NULL,NULL);
      if(ak<30000||ak>=40000)
        FAIL("invalid: zap goal a tag is not addressable "
             "(NIP-75)");
      if(t->extra[0]&&!vh_ws_url(t->extra))
        FAIL("invalid: zap goal a hint is not ws/wss "
             "(NIP-75)");
    }else if(!strcmp(t->name,"p")){
      if(!vh_hex64(t->value))
        FAIL("invalid: zap goal p tag is not a pubkey "
             "(NIP-75)");
    }
  }
  return 0;
}

/* ---- dispatch ---- */

int validate_kinds7(const event *ev,const char **reason){
  switch(ev->kind){
  case 13194: /* NIP-47 wallet info */
    return check_wallet_info(ev,reason);
  case 23194: case 23195: case 23196: case 23197:
    return check_wallet_event(ev,reason);
  case 9734: /* NIP-57 zap request: sent to the LNURL
              * callback, never published to a relay */
    FAIL("invalid: a zap request goes to the LNURL "
         "callback, not to a relay (NIP-57)");
  case 9735: /* NIP-57 zap receipt */
    return check_zap_receipt(ev,reason);
  case 9041: /* NIP-75 zap goal */
    return check_goal(ev,reason);
  default:
    return 1; /* not handled here */
  }
}
