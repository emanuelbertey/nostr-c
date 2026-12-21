/* Shape validation, tenth group: NIP-C0 code snippets
 * (1337), NIP-C7 chat messages (9), NIP-CC geocaching
 * (37516 treasure, 7516 found log, 7517 verification,
 * 37517 collection, archived 1111 logs), NIP-CD slash
 * commands (31992 definition, 10992 installed list) and
 * NIP-F4 podcasts (10154 metadata, 54 episode, 10064
 * authored, 10054 favorites). See validate.h. */
#include "validate.h"
#include "vhelp.h"
#include <stdlib.h>

#define FAIL(msg) do{ *reason=(msg); return -1; }while(0)

static int no_space(const char *u){
  if(!*u) return 0;
  for(const char *p=u;*p;p++)
    if((unsigned char)*p<=0x20) return 0;
  return 1;
}
static int lower_token(const char *u){
  if(!(*u>='a'&&*u<='z')) return 0;
  for(const char *p=u;*p;p++)
    if(!((*p>='a'&&*p<='z')||(*p>='0'&&*p<='9')||
         *p=='-'||*p=='_')) return 0;
  return 1;
}
static int http_url_strict(const char *u){
  const char *host=NULL;
  if(!strncmp(u,"https://",8)) host=u+8;
  else if(!strncmp(u,"http://",7)) host=u+7;
  else return 0;
  if(!*host||*host=='/'||!no_space(u)) return 0;
  for(const char *p=host;*p&&*p!='/'&&*p!='?'&&*p!='#';p++)
    if(*p=='@') return 0;
  return 1;
}
static int dup_value(const event *ev,int i){
  for(int j=0;j<i;j++)
    if(!strcmp(ev->tags[j].name,ev->tags[i].name)&&
       !strcmp(ev->tags[j].value,ev->tags[i].value)) return 1;
  return 0;
}
static int one_of(const char *u,const char *const *set){
  for(int i=0;set[i];i++) if(!strcmp(u,set[i])) return 1;
  return 0;
}

/* ---- bech32 (NIP-19 entities inside NIP-CC tags) ---- */

/* Decode a bech32 string with the wanted hrp into out;
 * returns the byte length or -1. */
static int bech32_decode(const char *s,const char *hrp,
                         uint8_t *out,size_t cap){
  static const char *charset="qpzry9x8gf2tvdw0s3jn54khce6mua7l";
  const char *sep=strrchr(s,'1');
  if(!sep||sep==s) return -1;
  size_t hrp_len=(size_t)(sep-s);
  if(hrp_len!=strlen(hrp)||strncmp(s,hrp,hrp_len)) return -1;
  size_t n=strlen(sep+1);
  if(n<6) return -1;
  uint32_t polymod=1;
  /* hrp expand */
  for(size_t i=0;i<hrp_len;i++){
    uint32_t top=polymod>>25;
    polymod=((polymod&0x1ffffff)<<5)^(uint32_t)(s[i]>>5);
    static const uint32_t gen[5]=
      {0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3};
    for(int j=0;j<5;j++) if((top>>j)&1) polymod^=gen[j];
  }
  {
    uint32_t top=polymod>>25;
    polymod=((polymod&0x1ffffff)<<5);
    static const uint32_t gen[5]=
      {0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3};
    for(int j=0;j<5;j++) if((top>>j)&1) polymod^=gen[j];
  }
  for(size_t i=0;i<hrp_len;i++){
    uint32_t top=polymod>>25;
    polymod=((polymod&0x1ffffff)<<5)^(uint32_t)(s[i]&31);
    static const uint32_t gen[5]=
      {0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3};
    for(int j=0;j<5;j++) if((top>>j)&1) polymod^=gen[j];
  }
  int acc=0,bits=0;
  size_t olen=0;
  for(size_t i=0;i<n;i++){
    const char *hit=strchr(charset,sep[1+i]);
    if(!hit) return -1;
    int v=(int)(hit-charset);
    uint32_t top=polymod>>25;
    polymod=((polymod&0x1ffffff)<<5)^(uint32_t)v;
    static const uint32_t gen[5]=
      {0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3};
    for(int j=0;j<5;j++) if((top>>j)&1) polymod^=gen[j];
    if(i+6>=n) continue; /* checksum tail */
    acc=(acc<<5)|v; bits+=5;
    if(bits>=8){
      bits-=8;
      if(olen>=cap) return -1;
      out[olen++]=(uint8_t)(acc>>bits);
    }
  }
  if(polymod!=1) return -1;
  if(bits>=5||((acc<<(8-bits))&0xff)) return -1;
  return (int)olen;
}

/* ---- NIP-C0 code snippets ---- */

static int language_name(const char *u){
  if(!(*u>='a'&&*u<='z')) return 0;
  for(const char *p=u;*p;p++)
    if(!((*p>='a'&&*p<='z')||(*p>='0'&&*p<='9')||
         *p=='+'||*p=='#'||*p=='-'||*p=='.')) return 0;
  return 1;
}
static int validate_snippet(const event *ev,const char **reason){
  if(ev->kind!=1337) return 1;
  if(!vh_trimmed_nonempty(ev->content))
    FAIL("invalid: code snippet content is empty (NIP-C0)");
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"l")){
      /* On a snippet l is the language, not a NIP-32
       * label; validate.c exempts this kind there. */
      if(vh_count(ev,"l")!=1||!language_name(t->value))
        FAIL("invalid: snippet language is not a lowercase "
             "language name (NIP-C0)");
    }else if(!strcmp(t->name,"extension")){
      if(vh_count(ev,"extension")!=1||!lower_token(t->value))
        FAIL("invalid: snippet extension has a dot or is "
             "not lowercase (NIP-C0)");
    }else if(!strcmp(t->name,"name")||
             !strcmp(t->name,"description")||
             !strcmp(t->name,"runtime")){
      if(vh_count(ev,t->name)!=1||
         !vh_trimmed_nonempty(t->value))
        FAIL("invalid: snippet name/description/runtime "
             "shape (NIP-C0)");
    }else if(!strcmp(t->name,"license")){
      if(!no_space(t->value)||dup_value(ev,i))
        FAIL("invalid: snippet license repeated or empty "
             "(NIP-C0)");
      if(t->extra[0]&&!http_url_strict(t->extra))
        FAIL("invalid: snippet license reference is not an "
             "http(s) URL (NIP-C0)");
    }else if(!strcmp(t->name,"dep")){
      if(!vh_trimmed_nonempty(t->value)||dup_value(ev,i))
        FAIL("invalid: snippet dependency repeated or "
             "empty (NIP-C0)");
    }else if(!strcmp(t->name,"repo")){
      if(vh_count(ev,"repo")!=1)
        FAIL("invalid: snippet repeats the repo tag (NIP-C0)");
      if(http_url_strict(t->value)){
        if(t->extra[0])
          FAIL("invalid: snippet repo URL takes no relay "
               "hint (NIP-C0)");
      }else if(vh_coord(t->value,NULL,NULL)==30617){
        if(t->extra[0]&&!vh_ws_url(t->extra))
          FAIL("invalid: snippet repo relay hint is not "
               "ws/wss (NIP-C0)");
      }else{
        FAIL("invalid: snippet repo is not an http(s) URL "
             "or a repository coordinate (NIP-C0)");
      }
    }
  }
  return 0;
}

/* ---- NIP-C7 chat messages ---- */

static int validate_chat(const event *ev,const char **reason){
  if(ev->kind!=9) return 1;
  if(!vh_trimmed_nonempty(ev->content))
    FAIL("invalid: chat message content is empty (NIP-C7)");
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"q")){
      if(!vh_hex64(t->value))
        FAIL("invalid: chat reply q tag is not a message "
             "id (NIP-C7)");
      if(t->extra[0]&&!vh_ws_url(t->extra))
        FAIL("invalid: chat reply relay hint is not ws/wss "
             "(NIP-C7)");
      if(t->extra2[0]&&!vh_hex64(t->extra2))
        FAIL("invalid: chat reply author is not a pubkey "
             "(NIP-C7)");
    }else if(!strcmp(t->name,"h")){
      if(!t->value[0]||dup_value(ev,i))
        FAIL("invalid: chat channel h tag shape (NIP-C7)");
    }
  }
  return 0;
}

/* ---- NIP-CC geocaching ---- */

static int geohash_ok(const char *u){
  if(!*u) return 0;
  for(const char *p=u;*p;p++)
    if(!strchr("0123456789bcdefghjkmnpqrstuvwxyz",*p))
      return 0;
  return 1;
}
/* Every g tag is a prefix of the longest one: the set
 * names one place at several precisions. */
static int geohash_chain(const event *ev){
  for(int i=0;i<ev->ntags;i++){
    if(strcmp(ev->tags[i].name,"g")) continue;
    if(!geohash_ok(ev->tags[i].value)) return 0;
    for(int j=0;j<ev->ntags;j++){
      if(strcmp(ev->tags[j].name,"g")) continue;
      const char *a=ev->tags[i].value,*b=ev->tags[j].value;
      size_t na=strlen(a),nb=strlen(b);
      if(na<=nb&&strncmp(b,a,na)) return 0;
    }
  }
  return 1;
}
static int rating_ok(const char *u){
  /* 1 to 5, half steps allowed: "1", "2.5", "5". */
  if(u[0]<'1'||u[0]>'5') return 0;
  if(!u[1]) return 1;
  return u[0]<'5'&&!strcmp(u+1,".5");
}
static int validate_treasure(const event *ev,
                             const char **reason){
  if(ev->kind!=37516) return 1;
  const tagv *d=vh_first(ev,"d");
  const tagv *name=vh_first(ev,"name");
  if(vh_count(ev,"d")!=1||!d->value[0])
    FAIL("invalid: treasure needs one d tag (NIP-CC)");
  if(vh_count(ev,"name")!=1||!vh_trimmed_nonempty(name->value))
    FAIL("invalid: treasure needs one name tag (NIP-CC)");
  if(!vh_count(ev,"g")||!geohash_chain(ev))
    FAIL("invalid: treasure geohashes are missing or not "
         "prefixes of one place (NIP-CC)");
  static const char *const sizes[]=
    {"micro","small","regular","large","other",NULL};
  int first_to_find=0;
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"D")||!strcmp(t->name,"T")){
      if(vh_count(ev,t->name)!=1||!rating_ok(t->value))
        FAIL("invalid: treasure difficulty/terrain rating "
             "is not 1 to 5 (NIP-CC)");
    }else if(!strcmp(t->name,"S")){
      if(vh_count(ev,"S")!=1||!one_of(t->value,sizes))
        FAIL("invalid: treasure size shape (NIP-CC)");
    }else if(!strcmp(t->name,"mission")){
      if(vh_count(ev,"mission")!=1||
         !vh_trimmed_nonempty(t->value))
        FAIL("invalid: treasure mission shape (NIP-CC)");
    }else if(!strcmp(t->name,"image")){
      if(vh_count(ev,"image")!=1||!http_url_strict(t->value))
        FAIL("invalid: treasure image is not an http(s) "
             "URL (NIP-CC)");
    }else if(!strcmp(t->name,"r")){
      if(!vh_ws_url(t->value))
        FAIL("invalid: treasure preferred relay is not "
             "ws/wss (NIP-CC)");
    }else if(!strcmp(t->name,"verification")){
      if(vh_count(ev,"verification")!=1||!vh_hex64(t->value))
        FAIL("invalid: treasure verification key shape "
             "(NIP-CC)");
    }else if(!strcmp(t->name,"n")){
      if(!strcmp(t->value,"first-to-find")) first_to_find=1;
    }else if(!strcmp(t->name,"hint")){
      if(vh_count(ev,"hint")!=1||
         !vh_trimmed_nonempty(t->value))
        FAIL("invalid: treasure hint shape (NIP-CC)");
    }
  }
  if(first_to_find&&!vh_count(ev,"verification"))
    FAIL("invalid: first-to-find treasure without a "
         "verification key (NIP-CC)");
  const tagv *f=vh_first(ev,"F");
  if(f&&(!first_to_find||vh_count(ev,"F")!=1||
         !vh_hex64(f->value)))
    FAIL("invalid: first finder F tag without a "
         "first-to-find treasure (NIP-CC)");
  return 0;
}
/* A verification event (7517), standalone or embedded in
 * a found log: content names the finder by npub, the a
 * tag is "<finder hex>:<naddr of the treasure>". When
 * coord is non-NULL the naddr must name that treasure
 * and the finder must be finder_hex. */
static int verification_shape(yyjson_val *root,
                              const char *finder_hex,
                              const char *coord){
  event emb;
  if(event_parse(root,&emb)) return 0;
  int ok=emb.kind==7517&&event_verify(root,&emb)==0;
  char author[65]; vh_author(&emb,author);
  const tagv *a=ok?vh_first(&emb,"a"):NULL;
  ok=ok&&vh_count(&emb,"a")==1&&a&&strlen(a->value)>65&&
     a->value[64]==':';
  char finder[65]="";
  if(ok){
    memcpy(finder,a->value,64); finder[64]=0;
    ok=vh_hex64(finder);
  }
  static const char *prefix="Geocache verification for ";
  size_t plen=strlen(prefix);
  uint8_t raw[512];
  int n=-1;
  if(ok&&!strncmp(emb.content,prefix,plen))
    n=bech32_decode(emb.content+plen,"npub",raw,32);
  if(ok){
    char npub_hex[65]="";
    if(n==32) hex_encode(raw,32,npub_hex);
    ok=n==32&&!strcmp(npub_hex,finder);
  }
  if(ok&&finder_hex) ok=!strcmp(finder,finder_hex);
  n=ok?bech32_decode(a->value+65,"naddr",raw,sizeof raw):-1;
  if(ok&&n>0){
    /* TLV: 0 = d, 2 = author, 3 = kind (big-endian). */
    char dbuf[256]="",pub[65]=""; long long kind=-1;
    int pos=0,tlv_ok=1;
    while(pos+2<=n){
      int type=raw[pos],len=raw[pos+1];
      if(pos+2+len>n){ tlv_ok=0; break; }
      if(type==0&&len<(int)sizeof dbuf){
        memcpy(dbuf,raw+pos+2,(size_t)len); dbuf[len]=0;
      }else if(type==2&&len==32){
        hex_encode(raw+pos+2,32,pub);
      }else if(type==3&&len==4){
        kind=((long long)raw[pos+2]<<24)|
             ((long long)raw[pos+3]<<16)|
             ((long long)raw[pos+4]<<8)|raw[pos+5];
      }
      pos+=2+len;
    }
    ok=tlv_ok&&pos==n&&kind==37516&&pub[0]&&dbuf[0];
    if(ok&&coord){
      char cpub[65]; const char *cd=NULL;
      ok=vh_coord(coord,cpub,&cd)==37516&&
         !strcmp(cpub,pub)&&!strcmp(cd,dbuf);
    }
  }else ok=0;
  (void)author;
  event_free(&emb);
  return ok;
}
static int validate_geocache_log(const event *ev,
                                 const char **reason){
  if(ev->kind==7517){
    /* Standalone: checked from the parsed event fields. */
    const tagv *a=vh_first(ev,"a");
    char finder[65]="";
    int ok=vh_count(ev,"a")==1&&a&&strlen(a->value)>65&&
           a->value[64]==':';
    if(ok){
      memcpy(finder,a->value,64); finder[64]=0;
      ok=vh_hex64(finder);
    }
    static const char *prefix="Geocache verification for ";
    uint8_t raw[512];
    int n=-1;
    if(ok&&!strncmp(ev->content,prefix,strlen(prefix)))
      n=bech32_decode(ev->content+strlen(prefix),"npub",raw,32);
    if(ok){
      char npub_hex[65]="";
      if(n==32) hex_encode(raw,32,npub_hex);
      ok=n==32&&!strcmp(npub_hex,finder);
    }
    n=ok?bech32_decode(a->value+65,"naddr",raw,sizeof raw):-1;
    if(ok&&n>0){
      long long kind=-1; int pos=0,tlv_ok=1,has_pub=0,has_d=0;
      while(pos+2<=n){
        int type=raw[pos],len=raw[pos+1];
        if(pos+2+len>n){ tlv_ok=0; break; }
        if(type==0&&len>0) has_d=1;
        if(type==2&&len==32) has_pub=1;
        if(type==3&&len==4)
          kind=((long long)raw[pos+2]<<24)|
               ((long long)raw[pos+3]<<16)|
               ((long long)raw[pos+4]<<8)|raw[pos+5];
        pos+=2+len;
      }
      ok=tlv_ok&&pos==n&&kind==37516&&has_pub&&has_d;
    }else ok=0;
    if(!ok)
      FAIL("invalid: verification event shape is not "
           "finder plus treasure naddr (NIP-CC)");
    return 0;
  }
  if(ev->kind==7516){
    const tagv *a=vh_first(ev,"a");
    const tagv *ver=vh_first(ev,"verification");
    if(vh_count(ev,"a")!=1||
       vh_coord(a->value,NULL,NULL)!=37516)
      FAIL("invalid: found log needs one a tag naming the "
           "treasure (NIP-CC)");
    if(vh_count(ev,"verification")!=1)
      FAIL("invalid: found log needs the embedded "
           "verification event (NIP-CC)");
    yyjson_doc *doc=yyjson_read(ver->value,strlen(ver->value),0);
    char author[65]; vh_author(ev,author);
    int ok=doc&&verification_shape(yyjson_doc_get_root(doc),
                                   author,a->value);
    if(doc) yyjson_doc_free(doc);
    if(!ok)
      FAIL("invalid: embedded verification does not prove "
           "this finder found this treasure (NIP-CC)");
    return 0;
  }
  if(ev->kind==1111){
    /* Geocache logs ride on comments; only the treasure
     * owner may archive it. Other comments pass through
     * to the NIP-22 check (return 1). */
    const tagv *root=vh_first(ev,"A");
    const tagv *t=vh_first(ev,"t");
    char owner[65];
    if(root&&t&&!strcmp(t->value,"archived")&&
       vh_coord(root->value,owner,NULL)==37516){
      char author[65]; vh_author(ev,author);
      if(strcmp(author,owner))
        FAIL("invalid: only the treasure owner can archive "
             "it (NIP-CC)");
    }
    return 1;
  }
  return 1;
}
static int validate_collection(const event *ev,
                               const char **reason){
  if(ev->kind!=37517) return 1;
  const tagv *d=vh_first(ev,"d");
  const tagv *title=vh_first(ev,"title");
  if(vh_count(ev,"d")!=1||!d->value[0])
    FAIL("invalid: collection needs one d tag (NIP-CC)");
  if(vh_count(ev,"title")!=1||
     !vh_trimmed_nonempty(title->value))
    FAIL("invalid: collection needs one title tag (NIP-CC)");
  static const char *const themes[]=
    {"adventure","classic","family","history","mystery",
     "nature","sci-fi","urban",NULL};
  int treasures=0;
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"theme")||!strcmp(t->name,"map")){
      if(vh_count(ev,t->name)!=1||!one_of(t->value,themes))
        FAIL("invalid: collection theme is not a known "
             "theme (NIP-CC)");
    }else if(!strcmp(t->name,"a")){
      if(vh_coord(t->value,NULL,NULL)!=37516||dup_value(ev,i))
        FAIL("invalid: collection a tag is not a treasure "
             "coordinate (NIP-CC)");
      treasures++;
    }
  }
  if(vh_count(ev,"g")&&!geohash_chain(ev))
    FAIL("invalid: collection geohashes are not prefixes "
         "of one place (NIP-CC)");
  if(!treasures)
    FAIL("invalid: collection without a treasure (NIP-CC)");
  return 0;
}

/* ---- NIP-CD slash commands ---- */

static int scope_ok(const char *u){
  if(!strncmp(u,"kind:",5)){
    long long k;
    return vh_uint(u+5,65535,&k);
  }
  if(!strncmp(u,"tag:",4)){
    const char *colon=strchr(u+4,':');
    return colon&&colon>u+4&&colon[1]&&no_space(u);
  }
  if(!strncmp(u,"relay:",6)) return vh_ws_url(u+6);
  return 0;
}
static int validate_command(const event *ev,
                            const char **reason){
  if(ev->kind==10992){
    if(ev->content[0])
      FAIL("invalid: installed commands content must be "
           "empty (NIP-CD)");
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(strcmp(t->name,"a")) continue;
      if(vh_coord(t->value,NULL,NULL)!=31992||dup_value(ev,i))
        FAIL("invalid: installed command is not a command "
             "definition coordinate, repeated included "
             "(NIP-CD)");
      if(t->extra[0]&&!vh_ws_url(t->extra))
        FAIL("invalid: installed command relay hint is "
             "not ws/wss (NIP-CD)");
    }
    return 0;
  }
  if(ev->kind!=31992) return 1;
  if(ev->content[0])
    FAIL("invalid: command definition content must be "
         "empty (NIP-CD)");
  const tagv *d=vh_first(ev,"d");
  const tagv *command=vh_first(ev,"command");
  const tagv *desc=vh_first(ev,"description");
  if(vh_count(ev,"d")!=1||!d->value[0])
    FAIL("invalid: command definition needs one d tag "
         "(NIP-CD)");
  if(vh_count(ev,"command")!=1||!lower_token(command->value))
    FAIL("invalid: command name is not a bare lowercase "
         "word without the slash (NIP-CD)");
  if(vh_count(ev,"description")!=1||
     !vh_trimmed_nonempty(desc->value))
    FAIL("invalid: command definition needs one "
         "description (NIP-CD)");
  const tagv *title=vh_first(ev,"title");
  if(vh_count(ev,"title")>1||
     (title&&!vh_trimmed_nonempty(title->value)))
    FAIL("invalid: command title shape (NIP-CD)");
  static const char *const types[]=
    {"pubkey","text","word","enum","number","boolean",
     "event","relay","kind","date",NULL};
  int seen_optional=0;
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"arg")){
      /* ["arg", name, type, required|optional, help,
       * options...] */
      if(!t->elems||t->nelems<5||!lower_token(t->value)||
         !one_of(t->extra,types)||
         !vh_trimmed_nonempty(t->elems[4]))
        FAIL("invalid: command arg shape (NIP-CD)");
      int required;
      if(!strcmp(t->extra2,"required")) required=1;
      else if(!strcmp(t->extra2,"optional")) required=0;
      else FAIL("invalid: command arg is not required or "
                "optional (NIP-CD)");
      if(required&&seen_optional)
        FAIL("invalid: required command arg after an "
             "optional one (NIP-CD)");
      if(!required) seen_optional=1;
      if(!strcmp(t->extra,"enum")&&t->nelems<6)
        FAIL("invalid: enum command arg without options "
             "(NIP-CD)");
      if(dup_value(ev,i))
        FAIL("invalid: command arg name repeated (NIP-CD)");
    }else if(!strcmp(t->name,"s")){
      if(!scope_ok(t->value))
        FAIL("invalid: command scope is not kind:, tag: "
             "or relay: (NIP-CD)");
    }
  }
  return 0;
}

/* ---- NIP-F4 podcasts ---- */

static int validate_podcast(const event *ev,
                            const char **reason){
  if(ev->kind==10154){
    if(ev->content[0])
      FAIL("invalid: podcast metadata content must be "
           "empty (NIP-F4)");
    const tagv *title=vh_first(ev,"title");
    if(vh_count(ev,"title")!=1||
       !vh_trimmed_nonempty(title->value))
      FAIL("invalid: podcast metadata needs one title "
           "(NIP-F4)");
    static const char *const roles[]=
      {"host","cohost","editor",NULL};
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"p")){
        if(!vh_hex64(t->value)||dup_value(ev,i)||
           (t->extra[0]&&!one_of(t->extra,roles)))
          FAIL("invalid: podcast author p tag or role "
               "shape (NIP-F4)");
      }else if(!strcmp(t->name,"image")||
               !strcmp(t->name,"website")){
        if(vh_count(ev,t->name)!=1||
           !http_url_strict(t->value))
          FAIL("invalid: podcast image/website is not an "
               "http(s) URL (NIP-F4)");
      }else if(!strcmp(t->name,"description")){
        if(vh_count(ev,"description")!=1||
           !vh_trimmed_nonempty(t->value))
          FAIL("invalid: podcast description shape (NIP-F4)");
      }
    }
    return 0;
  }
  if(ev->kind==54){
    const tagv *title=vh_first(ev,"title");
    if(vh_count(ev,"title")!=1||
       !vh_trimmed_nonempty(title->value))
      FAIL("invalid: episode needs one title (NIP-F4)");
    if(!vh_count(ev,"audio"))
      FAIL("invalid: episode without an audio tag (NIP-F4)");
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"audio")){
        if(!http_url_strict(t->value)||dup_value(ev,i))
          FAIL("invalid: episode audio repeated or not an "
               "http(s) URL (NIP-F4)");
        if(t->extra[0]&&strncmp(t->extra,"audio/",6))
          FAIL("invalid: episode audio media type is not "
               "audio (NIP-F4)");
      }else if(!strcmp(t->name,"image")){
        if(vh_count(ev,"image")!=1||
           !http_url_strict(t->value))
          FAIL("invalid: episode image is not an http(s) "
               "URL (NIP-F4)");
      }else if(!strcmp(t->name,"description")){
        if(vh_count(ev,"description")!=1||
           !vh_trimmed_nonempty(t->value))
          FAIL("invalid: episode description shape (NIP-F4)");
      }
    }
    return 0;
  }
  if(ev->kind==10064||ev->kind==10054){
    if(ev->content[0])
      FAIL("invalid: podcast list content must be empty "
           "(NIP-F4)");
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"p")){
        if(!vh_hex64(t->value)||dup_value(ev,i))
          FAIL("invalid: podcast list p tag shape (NIP-F4)");
      }else if(!strcmp(t->name,"url")){
        if(ev->kind==10064)
          FAIL("invalid: authored podcasts list takes p "
               "tags only, no url (NIP-F4)");
        if(!http_url_strict(t->value)||dup_value(ev,i))
          FAIL("invalid: favorite podcast url is not an "
               "http(s) URL (NIP-F4)");
      }
    }
    return 0;
  }
  return 1;
}

int validate_kinds10(const event *ev,const char **reason){
  int r;
  if((r=validate_snippet(ev,reason))!=1) return r;
  if((r=validate_chat(ev,reason))!=1) return r;
  if((r=validate_treasure(ev,reason))!=1) return r;
  if((r=validate_geocache_log(ev,reason))!=1) return r;
  if((r=validate_collection(ev,reason))!=1) return r;
  if((r=validate_command(ev,reason))!=1) return r;
  return validate_podcast(ev,reason);
}
