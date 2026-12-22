/* Per-kind / per-tag shape validation. See validate.h.
 * A relay need not police event shapes, but declaring a NIP
 * whose events it stores malformed is worse: clients then
 * meet broken events they cannot use. Each rule here is the
 * shape the corresponding NIP defines for its kind/tags. */
#include "validate.h"
#include "options.h"
#include "hex.h"
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define FAIL(msg) do{ *reason=(msg); return -1; }while(0)

static int is_hex64_str(const char *u){
  if(strlen(u)!=64) return 0;
  for(int i=0;i<64;i++){
    char c=u[i];
    if(!((c>='0'&&c<='9')||(c>='a'&&c<='f'))) return 0;
  }
  return 1;
}
static int is_uint_str(const char *u,long long max,long long *out){
  if(!*u) return 0;
  long long v=0;
  for(const char *p=u;*p;p++){
    if(*p<'0'||*p>'9') return 0;
    v=v*10+(*p-'0');
    if(v>max) return 0;
  }
  if(out) *out=v;
  return 1;
}
static int is_ws_url(const char *u){
  size_t n=strlen(u);
  if(!strncmp(u,"wss://",6)) return n>6&&!strchr(u,' ');
  if(!strncmp(u,"ws://",5)) return n>5&&!strchr(u,' ');
  return 0;
}
static int is_http_url(const char *u){
  const char *host=NULL;
  if(!strncmp(u,"https://",8)) host=u+8;
  else if(!strncmp(u,"http://",7)) host=u+7;
  else return 0;
  if(!*host||*host=='/'||strchr(u,' ')) return 0;
  return 1;
}
static int trimmed_nonempty(const char *u){
  for(;*u;u++) if(!isspace((unsigned char)*u)) return 1;
  return 0;
}
static int has_control(const char *u){
  for(;*u;u++) if((unsigned char)*u<0x20) return 1;
  return 0;
}
static int count_tag(const event *ev,const char *name){
  int n=0;
  for(int i=0;i<ev->ntags;i++)
    if(!strcmp(ev->tags[i].name,name)) n++;
  return n;
}
static const tagv *first_tag(const event *ev,const char *name){
  for(int i=0;i<ev->ntags;i++)
    if(!strcmp(ev->tags[i].name,name)) return &ev->tags[i];
  return NULL;
}
/* Addressable coordinate "kind:pubkey:d". Returns kind or -1;
 * pub_out (65 bytes) gets the pubkey when non-NULL. */
static long long parse_coord(const char *v,char *pub_out){
  const char *c1=strchr(v,':');
  if(!c1||c1==v) return -1;
  char kbuf[16];
  size_t kl=(size_t)(c1-v);
  if(kl>=sizeof kbuf) return -1;
  memcpy(kbuf,v,kl); kbuf[kl]=0;
  long long kind;
  if(!is_uint_str(kbuf,65535,&kind)) return -1;
  if(strlen(c1+1)<65||c1[65]!=':') return -1;
  char pub[65]; memcpy(pub,c1+1,64); pub[64]=0;
  if(!is_hex64_str(pub)) return -1;
  if(pub_out) memcpy(pub_out,pub,65);
  return kind;
}

/* Strict base64: alphabet, padding only at the end, length a
 * multiple of 4. Decodes into out (cap bytes); returns length
 * or -1. out may be NULL to only validate/count. */
static long b64_decode(const char *s,size_t n,uint8_t *out,size_t cap){
  if(n==0||n%4) return -1;
  size_t pad=0;
  if(s[n-1]=='=') pad++;
  if(n>1&&s[n-2]=='=') pad++;
  long total=(long)(n/4*3-pad);
  if(out&&(size_t)total>cap) return -1;
  size_t o=0;
  for(size_t i=0;i<n;i+=4){
    int v[4];
    for(int j=0;j<4;j++){
      char c=s[i+j];
      if(c>='A'&&c<='Z') v[j]=c-'A';
      else if(c>='a'&&c<='z') v[j]=c-'a'+26;
      else if(c>='0'&&c<='9') v[j]=c-'0'+52;
      else if(c=='+') v[j]=62;
      else if(c=='/') v[j]=63;
      else if(c=='='&&i+4==n&&j>=2) v[j]=0;
      else return -1;
    }
    uint8_t b[3]={(uint8_t)(v[0]<<2|v[1]>>4),
                  (uint8_t)(v[1]<<4|v[2]>>2),
                  (uint8_t)(v[2]<<6|v[3])};
    for(int j=0;j<3&&o<(size_t)total;j++){
      if(out) out[o]=b[j];
      o++;
    }
  }
  return total;
}
/* NIP-44 v2 payload: version byte 2, 32-byte nonce, padded
 * ciphertext (>=32), 32-byte MAC. */
static int is_nip44_payload(const char *content){
  uint8_t head[8];
  long n=b64_decode(content,strlen(content),NULL,0);
  if(n<97) return 0;
  /* decode just the first group for the version byte */
  char first[5]; memcpy(first,content,4); first[4]=0;
  if(b64_decode(first,4,head,sizeof head)!=3) return 0;
  return head[0]==2;
}

/* ---- generic tags ---- */
static int validate_generic_tags(const event *ev,const char **reason){
  int n_subject=0,n_alt=0,n_cw=0;
  /* NIP-32 namespaces on any kind: when L tags declare
   * namespaces, every l tag must name one of them; with
   * no L tag the namespace is implicitly "ugc". */
  int has_L=count_tag(ev,"L")>0;
  /* Kind 1337 (NIP-C0) uses l for the code language, not
   * a label, so the namespace rule does not apply there. */
  if(ev->kind==1337) has_L=0;
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"L")&&!t->value[0])
      FAIL("invalid: label namespace is empty (NIP-32)");
    if(strcmp(t->name,"l")||!has_L) continue;
    int declared=0;
    for(int j=0;j<ev->ntags;j++)
      if(!strcmp(ev->tags[j].name,"L")&&t->extra[0]&&
         !strcmp(ev->tags[j].value,t->extra)) declared=1;
    if(!declared)
      FAIL("invalid: label namespace not declared by an "
           "L tag (NIP-32)");
  }
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"emoji")){
      /* NIP-30: ["emoji", shortcode, image URL, set coord?] */
      if(t->nelems<3||t->nelems>4)
        FAIL("invalid: emoji tag shape (NIP-30)");
      if(!t->value[0])
        FAIL("invalid: emoji shortcode is empty (NIP-30)");
      for(const char *p=t->value;*p;p++){
        char c=*p;
        if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||
             (c>='0'&&c<='9')||c=='_'||c=='-'))
          FAIL("invalid: emoji shortcode characters (NIP-30)");
      }
      if(!is_http_url(t->extra))
        FAIL("invalid: emoji image is not an http(s) URL (NIP-30)");
      if(t->nelems==4&&t->extra2[0]&&parse_coord(t->extra2,NULL)!=30030)
        FAIL("invalid: emoji set coordinate is not kind 30030 (NIP-30)");
      for(int j=0;j<i;j++)
        if(!strcmp(ev->tags[j].name,"emoji")&&
           !strcmp(ev->tags[j].value,t->value))
          FAIL("invalid: emoji shortcode repeated (NIP-30)");
    } else if(!strcmp(t->name,"subject")){
      /* NIP-14: one subject, plain text value only. */
      if(++n_subject>1)
        FAIL("invalid: more than one subject tag (NIP-14)");
      if(t->nelems!=2||!trimmed_nonempty(t->value)||
         has_control(t->value))
        FAIL("invalid: subject tag shape (NIP-14)");
    } else if(!strcmp(t->name,"alt")){
      /* NIP-31: one alt summary, plain text value only. */
      if(++n_alt>1)
        FAIL("invalid: more than one alt tag (NIP-31)");
      if(t->nelems!=2||!trimmed_nonempty(t->value)||
         has_control(t->value))
        FAIL("invalid: alt tag shape (NIP-31)");
    } else if(!strcmp(t->name,"content-warning")){
      /* NIP-36: one warning, optional non-empty reason. */
      if(++n_cw>1)
        FAIL("invalid: more than one content-warning tag (NIP-36)");
      if(t->nelems>2||(t->nelems==2&&!trimmed_nonempty(t->value)))
        FAIL("invalid: content-warning tag shape (NIP-36)");
    } else if(!strcmp(t->name,"q")&&ev->kind!=9){
      /* NIP-18 quote: event id or addressable coordinate.
       * Kind 9 replies are NIP-C7 and checked there. */
      if(!is_hex64_str(t->value)&&parse_coord(t->value,NULL)<0)
        FAIL("invalid: q tag is not an event id or coordinate (NIP-18)");
    }
  }
  return 0;
}

/* Embedded event JSON in a repost: kind/id must match the
 * e tag; a protected embedded event is NIP-70. Returns 0 ok,
 * 1 no embedded object, -1 invalid. */
static int check_embedded(const event *ev,const char *e_id,
                          long long want_kind,const char **reason){
  if(!ev->content||!ev->content[0]) return 1;
  yyjson_doc *doc=yyjson_read(ev->content,strlen(ev->content),0);
  if(!doc) FAIL("invalid: repost content is not an event (NIP-18)");
  yyjson_val *root=yyjson_doc_get_root(doc);
  yyjson_val *id=yyjson_obj_get(root,"id");
  yyjson_val *kind=yyjson_obj_get(root,"kind");
  yyjson_val *tags=yyjson_obj_get(root,"tags");
  int bad=!yyjson_is_obj(root)||!yyjson_is_str(id)||
          !yyjson_is_int(kind);
  int prot=0;
  if(yyjson_is_arr(tags)){
    size_t i,max; yyjson_val *tag;
    yyjson_arr_foreach(tags,i,max,tag){
      yyjson_val *name=yyjson_is_arr(tag)?yyjson_arr_get(tag,0):NULL;
      if(yyjson_is_str(name)&&yyjson_get_len(name)==1&&
         yyjson_get_str(name)[0]=='-') prot=1;
    }
  }
  if(prot){
    yyjson_doc_free(doc);
    FAIL("invalid: repost embeds a protected event (NIP-70)");
  }
  if(bad||strcmp(yyjson_get_str(id),e_id)||
     (want_kind>=0&&yyjson_get_sint(kind)!=want_kind)){
    yyjson_doc_free(doc);
    FAIL("invalid: embedded event does not match the e tag (NIP-18)");
  }
  yyjson_doc_free(doc);
  return 0;
}

/* ---- NIP-03 OpenTimestamps ---- */
typedef struct { const uint8_t *p; size_t n,pos; int bitcoin; int nodes; } ots;
static int ots_varuint(ots *o,uint64_t *out){
  uint64_t v=0; int shift=0;
  for(;;){
    if(o->pos>=o->n||shift>63) return -1;
    uint8_t b=o->p[o->pos++];
    v|=(uint64_t)(b&0x7f)<<shift;
    if(!(b&0x80)) break;
    shift+=7;
  }
  *out=v; return 0;
}
static int ots_skip_varbytes(ots *o){
  uint64_t len;
  if(ots_varuint(o,&len)) return -1;
  if(len>o->n-o->pos) return -1;
  o->pos+=(size_t)len;
  return 0;
}
static int ots_node(ots *o,int depth);
static int ots_branch(ots *o,int depth){
  if(o->pos>=o->n||++o->nodes>10000) return -1;
  uint8_t op=o->p[o->pos++];
  if(op==0x00){
    /* attestation: 8-byte tag + varbytes payload */
    if(o->n-o->pos<8) return -1;
    static const uint8_t btc[8]={0x05,0x88,0x96,0x0d,0x73,0xd7,0x19,0x01};
    if(!memcmp(o->p+o->pos,btc,8)) o->bitcoin=1;
    o->pos+=8;
    return ots_skip_varbytes(o);
  }
  if(op==0xf0||op==0xf1){ /* append / prepend */
    if(ots_skip_varbytes(o)) return -1;
  } else if(op!=0x08&&op!=0x02&&op!=0x03&&op!=0x67&&op!=0x69){
    return -1; /* sha256/sha1/ripemd160/keccak/reverse */
  }
  return ots_node(o,depth+1);
}
static int ots_node(ots *o,int depth){
  if(depth>64) return -1;
  while(o->pos<o->n&&o->p[o->pos]==0xff){
    o->pos++;
    if(ots_branch(o,depth)) return -1;
  }
  return ots_branch(o,depth);
}
static int validate_ots(const event *ev,const char **reason){
  const tagv *e=first_tag(ev,"e");
  const tagv *k=first_tag(ev,"k");
  long long kv;
  if(!e||!is_hex64_str(e->value)||!k||!is_uint_str(k->value,65535,&kv))
    FAIL("invalid: attestation needs e and k tags (NIP-03)");
  size_t cap=strlen(ev->content)/4*3+3;
  uint8_t *raw=malloc(cap);
  long n=b64_decode(ev->content,strlen(ev->content),raw,cap);
  static const uint8_t magic[31]={
    0x00,'O','p','e','n','T','i','m','e','s','t','a','m','p','s',0x00,
    0x00,'P','r','o','o','f',0x00,0xbf,0x89,0xe2,0xe8,0x84,0xe8,0x92,0x94};
  int ok=0;
  if(n>(long)sizeof magic&&!memcmp(raw,magic,sizeof magic)){
    ots o={raw,(size_t)n,sizeof magic,0,0};
    uint64_t version;
    uint8_t digest[32];
    if(!ots_varuint(&o,&version)&&version==1&&
       o.pos<o.n&&o.p[o.pos]==0x08){
      o.pos++;
      if(o.n-o.pos>=32&&
         !hex_decode(e->value,64,digest,32)&&
         !memcmp(o.p+o.pos,digest,32)){
        o.pos+=32;
        ok=!ots_node(&o,0)&&o.pos==o.n&&o.bitcoin;
      }
    }
  }
  free(raw);
  if(!ok)
    FAIL("invalid: content is not a Bitcoin OpenTimestamps proof "
         "of the e event (NIP-03)");
  return 0;
}

/* ---- NIP-39 external identities ---- */
static int proof_ok(const char *platform,const char *proof){
  if(!proof[0]) return 0;
  if(!strcmp(platform,"github")){
    for(const char *p=proof;*p;p++){
      char c=*p;
      if(!((c>='0'&&c<='9')||(c>='a'&&c<='f'))) return 0;
    }
    return 1;
  }
  if(!strcmp(platform,"twitter")||!strcmp(platform,"mastodon")){
    for(const char *p=proof;*p;p++)
      if(*p<'0'||*p>'9') return 0;
    return 1;
  }
  if(!strcmp(platform,"telegram")){
    const char *slash=strrchr(proof,'/');
    return slash&&slash!=proof&&
           is_uint_str(slash+1,999999999999LL,NULL);
  }
  if(!strcmp(platform,"discord")){
    int parts=0;
    const char *p=proof;
    for(;;){
      const char *slash=strchr(p,'/');
      char buf[32];
      size_t len=slash?(size_t)(slash-p):strlen(p);
      if(!len||len>=sizeof buf) return 0;
      memcpy(buf,p,len); buf[len]=0;
      if(!is_uint_str(buf,999999999999999999LL,NULL)) return 0;
      parts++;
      if(!slash) break;
      p=slash+1;
    }
    return parts==3;
  }
  return 1; /* unknown platform: any non-empty proof */
}
static int validate_identities(const event *ev,const char **reason){
  if(ev->content&&ev->content[0])
    FAIL("invalid: identity list content must be empty (NIP-39)");
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(strcmp(t->name,"i")) continue;
    const char *colon=strchr(t->value,':');
    if(!colon||colon==t->value||!colon[1]||t->nelems<3)
      FAIL("invalid: identity claim shape (NIP-39)");
    char platform[64];
    size_t pl=(size_t)(colon-t->value);
    if(pl>=sizeof platform)
      FAIL("invalid: identity platform (NIP-39)");
    memcpy(platform,t->value,pl); platform[pl]=0;
    for(size_t j=0;j<pl;j++){
      char c=platform[j];
      if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'))
        FAIL("invalid: identity platform is not lowercase (NIP-39)");
    }
    if(!proof_ok(platform,t->extra))
      FAIL("invalid: identity proof shape (NIP-39)");
    for(int j=0;j<i;j++){
      const tagv *u=&ev->tags[j];
      if(strcmp(u->name,"i")) continue;
      /* same claim, case-insensitive */
      const char *a=u->value,*b=t->value;
      int same=1;
      while(*a&&*b){
        if(tolower((unsigned char)*a)!=tolower((unsigned char)*b)){
          same=0; break;
        }
        a++; b++;
      }
      if(same&&!*a&&!*b)
        FAIL("invalid: identity claim repeated (NIP-39)");
    }
  }
  return 0;
}

int validate_kinds(const event *ev,const char **reason){
  *reason="";
  if(validate_generic_tags(ev,reason)) return -1;
  if(validate_generic6(ev,reason)) return -1;
  if(validate_generic7(ev,reason)) return -1;
  if(validate_generic9(ev,reason)) return -1;
  if((ev->kind==1||ev->kind==17)&&
     validate_external(ev,reason)) return -1;
  const tagv *e=first_tag(ev,"e");
  const tagv *p=first_tag(ev,"p");
  char author_hex[65]; hex_encode(ev->pub,32,author_hex);

  switch(ev->kind){
  case 4: /* NIP-04 legacy DM */
    if(count_tag(ev,"p")!=1||!is_hex64_str(p->value))
      FAIL("invalid: DM needs exactly one p tag (NIP-04)");
    if(p->extra[0]&&!is_ws_url(p->extra))
      FAIL("invalid: DM relay hint is not ws/wss (NIP-04)");
    for(int i=0;i<ev->ntags;i++){
      const char *n=ev->tags[i].name;
      if(strcmp(n,"p")&&strcmp(n,"e")&&strcmp(n,"expiration"))
        FAIL("invalid: DM tag leaks metadata (NIP-04)");
    }
    {
      const char *iv=strstr(ev->content,"?iv=");
      long ct=iv?b64_decode(ev->content,(size_t)(iv-ev->content),
                            NULL,0):-1;
      long ivn=iv?b64_decode(iv+4,strlen(iv+4),NULL,0):-1;
      if(ct<16||ct%16||ivn!=16)
        FAIL("invalid: DM content is not base64 ciphertext "
             "with ?iv= (NIP-04)");
    }
    return 0;
  case 6: /* NIP-18 repost of a kind 1 note */
    if(!e||!is_hex64_str(e->value))
      FAIL("invalid: repost needs an e tag (NIP-18)");
    if(e->extra[0]&&!is_ws_url(e->extra))
      FAIL("invalid: repost relay hint is not ws/wss (NIP-18)");
    if(check_embedded(ev,e->value,1,reason)<0) return -1;
    return 0;
  case 16: { /* NIP-18 generic repost */
    const tagv *k=first_tag(ev,"k");
    long long kv;
    if(!e||!is_hex64_str(e->value))
      FAIL("invalid: generic repost needs an e tag (NIP-18)");
    if(e->extra[0]&&!is_ws_url(e->extra))
      FAIL("invalid: generic repost relay hint is not ws/wss (NIP-18)");
    if(!k||!is_uint_str(k->value,65535,&kv)||kv==1)
      FAIL("invalid: generic repost needs a k tag other than 1 (NIP-18)");
    const tagv *a=first_tag(ev,"a");
    if(a&&parse_coord(a->value,NULL)!=kv)
      FAIL("invalid: generic repost a tag kind differs from k (NIP-18)");
    int emb=check_embedded(ev,e->value,kv,reason);
    if(emb<0) return -1;
    if(kv>=30000&&kv<40000&&!a&&emb==1)
      FAIL("invalid: generic repost of an addressable event "
           "needs an a tag or the embedded event (NIP-18)");
    return 0;
  }
  case 7: { /* NIP-25 reaction */
    const tagv *a=first_tag(ev,"a");
    const tagv *t=first_tag(ev,"t");
    if(e&&!is_hex64_str(e->value))
      FAIL("invalid: reaction e tag is not an event id (NIP-25)");
    if(!e&&!(a&&parse_coord(a->value,NULL)>=0)&&
       !(t&&t->value[0]))
      FAIL("invalid: reaction needs an e, a or t tag (NIP-25)");
    const char *c=ev->content;
    size_t len=strlen(c);
    if(len>=3&&c[0]==':'&&c[len-1]==':'){
      int found=0;
      for(int i=0;i<ev->ntags;i++)
        if(!strcmp(ev->tags[i].name,"emoji")&&
           strlen(ev->tags[i].value)==len-2&&
           !strncmp(ev->tags[i].value,c+1,len-2)) found=1;
      if(!found)
        FAIL("invalid: custom emoji reaction without its "
             "emoji tag (NIP-25)");
    }
    return 0;
  }
  case 17: { /* NIP-25 external reaction */
    const tagv *i=first_tag(ev,"i");
    const tagv *k=first_tag(ev,"k");
    if(!i||!i->value[0]||!k||!k->value[0])
      FAIL("invalid: external reaction needs i and k tags (NIP-25)");
    return 0;
  }
  case 8: { /* NIP-58 badge award */
    const tagv *a=first_tag(ev,"a");
    char pub[65];
    if(!a||parse_coord(a->value,pub)!=30009)
      FAIL("invalid: badge award needs a 30009 a tag (NIP-58)");
    if(strcmp(pub,author_hex))
      FAIL("invalid: badge award issuer is not the badge "
           "definition author (NIP-58)");
    int np=0;
    for(int i=0;i<ev->ntags;i++)
      if(!strcmp(ev->tags[i].name,"p")){
        np++;
        if(!is_hex64_str(ev->tags[i].value))
          FAIL("invalid: badge award p tag is not a pubkey (NIP-58)");
      }
    if(!np)
      FAIL("invalid: badge award without p tags (NIP-58)");
    return 0;
  }
  case 13: /* NIP-59 seal: never published on its own */
    FAIL("invalid: a seal must not be published alone (NIP-59)");
  case 1040:
    return validate_ots(ev,reason);
  case 10008: case 30008: { /* NIP-58 profile badges / set */
    if(ev->kind==30008&&!ev->dtag[0])
      FAIL("invalid: badge set without d tag (NIP-58)");
    int pending=0;
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"a")){
        if(pending)
          FAIL("invalid: badge a tag without its award e tag (NIP-58)");
        if(parse_coord(t->value,NULL)==30009) pending=1;
      } else if(!strcmp(t->name,"e")){
        if(!is_hex64_str(t->value))
          FAIL("invalid: badge award e tag is not an event id (NIP-58)");
        pending=0;
      }
    }
    if(pending)
      FAIL("invalid: badge a tag without its award e tag (NIP-58)");
    return 0;
  }
  case 10011:
    return validate_identities(ev,reason);
  case 1059: case 21059: /* NIP-59 gift wrap */
    if(count_tag(ev,"p")!=1||!is_hex64_str(p->value))
      FAIL("invalid: gift wrap needs exactly one p tag (NIP-59)");
    if(!options_dev_mode()&&!is_nip44_payload(ev->content))
      FAIL("invalid: gift wrap content is not a NIP-44 "
           "payload (NIP-59)");
    return 0;
  case 24133: /* NIP-46 remote signing */
    if(count_tag(ev,"p")!=1||!is_hex64_str(p->value))
      FAIL("invalid: remote-signing event needs exactly one "
           "p tag (NIP-46)");
    if(!strcmp(p->value,author_hex))
      FAIL("invalid: remote-signing p tag is the author (NIP-46)");
    for(int i=0;i<ev->ntags;i++)
      if(strcmp(ev->tags[i].name,"p"))
        FAIL("invalid: remote-signing tag leaks metadata (NIP-46)");
    if(!is_nip44_payload(ev->content))
      FAIL("invalid: remote-signing content is not a NIP-44 "
           "payload (NIP-46)");
    return 0;
  case 30009: /* NIP-58 badge definition */
    if(!ev->dtag[0])
      FAIL("invalid: badge definition without d tag (NIP-58)");
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if((!strcmp(t->name,"image")||!strcmp(t->name,"thumb"))&&
         !is_http_url(t->value))
        FAIL("invalid: badge image is not an http(s) URL (NIP-58)");
    }
    return 0;
  case 30030: /* NIP-30 emoji set */
    if(!ev->dtag[0])
      FAIL("invalid: emoji set without d tag (NIP-30)");
    return 0;
  case 30315: { /* NIP-38 user status */
    if(!ev->dtag[0])
      FAIL("invalid: status without d tag (NIP-38)");
    int links=0;
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"r")){
        links++;
        const char *colon=strchr(t->value,':');
        int ok=colon&&colon!=t->value&&colon[1]&&
               !strchr(t->value,' ')&&
               islower((unsigned char)t->value[0]);
        if(ok)
          for(const char *q=t->value;q<colon;q++){
            char c=*q;
            if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||
                 c=='+'||c=='-'||c=='.')) ok=0;
          }
        if(!ok)
          FAIL("invalid: status r tag is not a URI (NIP-38)");
      } else if(!strcmp(t->name,"p")){
        links++;
        if(!is_hex64_str(t->value))
          FAIL("invalid: status p tag is not a pubkey (NIP-38)");
      }
    }
    if(links>1)
      FAIL("invalid: status with more than one link tag (NIP-38)");
    return 0;
  }
  default: {
    int r=validate_kinds2(ev,reason);
    if(r!=1) return r;
    r=validate_kinds3(ev,reason);
    if(r!=1) return r;
    /* Tenth group before NIP-22 comments: geocache
     * archived logs (1111) are NIP-CC, the rest of the
     * comments fall through to validate4.c. */
    r=validate_kinds10(ev,reason);
    if(r!=1) return r;
    r=validate_kinds4(ev,reason);
    if(r!=1) return r;
    r=validate_kinds5(ev,reason);
    if(r!=1) return r;
    r=validate_kinds6(ev,reason);
    if(r!=1) return r;
    r=validate_kinds7(ev,reason);
    if(r!=1) return r;
    /* Ninth group before DVM kinds: the 5128 site
     * snapshot sits inside the 5000-5999 job range. */
    r=validate_kinds9(ev,reason);
    if(r!=1) return r;
    r=validate_kinds8(ev,reason);
    return r==1?0:r;
  }
  }
}
