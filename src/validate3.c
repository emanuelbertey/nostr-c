/* Per-kind shape validation, third group: NIP-54 wiki
 * (30818/30819/818), NIP-56 reporting (1984), NIP-64 chess
 * PGN (64), NIP-72 moderated communities (34550/4550).
 * Same contract as validate.c: 0 ok, -1 invalid with
 * *reason set, 1 = kind not handled here. */
#include "validate.h"
#include "vhelp.h"
#include <string.h>

#define FAIL(msg) do{ *reason=(msg); return -1; }while(0)

/* ---- NIP-54 wiki ---- */
/* Normalized d: lowercase, words joined by single hyphens,
 * no punctuation or spaces. Non-ASCII letters (UTF-8
 * bytes) are kept as they are. */
static int wiki_d_ok(const char *d){
  if(!*d) return 0;
  int prev_hyphen=1; /* also rejects a leading hyphen */
  for(const unsigned char *p=(const unsigned char *)d;*p;p++){
    if(*p=='-'){
      if(prev_hyphen) return 0;
      prev_hyphen=1;
    } else if((*p>='a'&&*p<='z')||(*p>='0'&&*p<='9')||*p>=0x80){
      prev_hyphen=0;
    } else return 0;
  }
  return !prev_hyphen; /* no trailing hyphen */
}
static int validate_wiki(const event *ev,const char **reason){
  char author[65]; vh_author(ev,author);
  if(ev->kind==818){ /* merge request */
    const tagv *a=vh_first(ev,"a");
    char pub[65];
    if(!a||vh_coord(a->value,pub,NULL)!=30818)
      FAIL("invalid: merge without a wiki a tag (NIP-54)");
    const tagv *p=vh_first(ev,"p");
    if(!p||strcmp(p->value,pub))
      FAIL("invalid: merge p tag is not the article "
           "author (NIP-54)");
    int base=0,source=0;
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(strcmp(t->name,"e")) continue;
      if(!vh_hex64(t->value))
        FAIL("invalid: merge e tag is not an event id (NIP-54)");
      if(!strcmp(t->extra2,"source")) source=1;
      else base=1;
    }
    if(!base||!source)
      FAIL("invalid: merge needs a base and a source "
           "e tag (NIP-54)");
    return 0;
  }
  if(!wiki_d_ok(ev->dtag))
    FAIL("invalid: wiki d tag is not normalized (NIP-54)");
  if(ev->kind==30819){ /* redirect */
    const tagv *a=vh_first(ev,"a");
    char pub[65]; const char *d=NULL;
    if(!a||vh_coord(a->value,pub,&d)!=30818)
      FAIL("invalid: redirect without a wiki a tag (NIP-54)");
    if(!strcmp(pub,author)&&!strcmp(d,ev->dtag))
      FAIL("invalid: redirect points to itself (NIP-54)");
    return 0;
  }
  /* kind 30818 article */
  if(!vh_trimmed_nonempty(ev->content))
    FAIL("invalid: wiki article content is empty (NIP-54)");
  /* fork/defer markers come in pairs: the a tag names the
   * article, the e tag the exact version, both marked. */
  int a_fork=0,a_defer=0,e_fork=0,e_defer=0;
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"a")){
      char pub[65]; const char *d=NULL;
      long long k=vh_coord(t->value,pub,&d);
      if(k==30818&&!strcmp(pub,author)&&!strcmp(d,ev->dtag))
        FAIL("invalid: wiki article references itself (NIP-54)");
      if(!strcmp(t->extra2,"fork")){
        if(k!=30818)
          FAIL("invalid: fork a tag is not a wiki "
               "article (NIP-54)");
        a_fork=1;
      } else if(!strcmp(t->extra2,"defer")){
        if(k!=30818)
          FAIL("invalid: defer a tag is not a wiki "
               "article (NIP-54)");
        a_defer=1;
      }
    } else if(!strcmp(t->name,"e")){
      if(!strcmp(t->extra2,"fork")) e_fork=1;
      else if(!strcmp(t->extra2,"defer")) e_defer=1;
    }
  }
  if(a_fork!=e_fork||a_defer!=e_defer)
    FAIL("invalid: fork/defer marker on only one of "
         "the a/e tags (NIP-54)");
  return 0;
}

/* ---- NIP-56 reporting (kind 1984) ---- */
static int report_type_ok(const char *v){
  static const char *types[]={"nudity","malware","profanity",
    "illegal","spam","impersonation","other",NULL};
  for(int i=0;types[i];i++)
    if(!strcmp(v,types[i])) return 1;
  return 0;
}
static int validate_report(const event *ev,const char **reason){
  int has_p=0,typed=0,has_x=0,has_e=0;
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"p")){
      has_p=1;
      if(!vh_hex64(t->value))
        FAIL("invalid: report p tag is not a pubkey (NIP-56)");
      if(t->extra[0]){
        if(!report_type_ok(t->extra))
          FAIL("invalid: unknown report type (NIP-56)");
        typed=1;
      }
    } else if(!strcmp(t->name,"e")){
      has_e=1;
      if(!vh_hex64(t->value))
        FAIL("invalid: report e tag is not an event id (NIP-56)");
      if(t->extra[0]){
        if(!report_type_ok(t->extra))
          FAIL("invalid: unknown report type (NIP-56)");
        typed=1;
      }
    } else if(!strcmp(t->name,"x")){
      has_x=1;
      if(!vh_hex64(t->value))
        FAIL("invalid: report x tag is not a blob hash (NIP-56)");
      if(t->extra[0]){
        if(!report_type_ok(t->extra))
          FAIL("invalid: unknown report type (NIP-56)");
        typed=1;
      }
    } else if(!strcmp(t->name,"a")){
      if(vh_coord(t->value,NULL,NULL)<0)
        FAIL("invalid: report a tag is not a "
             "coordinate (NIP-56)");
      if(t->extra[0]){
        if(!report_type_ok(t->extra))
          FAIL("invalid: unknown report type (NIP-56)");
        typed=1;
      }
    } else if(!strcmp(t->name,"server")){
      if(!vh_http_url(t->value))
        FAIL("invalid: report server is not an http(s) "
             "URL (NIP-56)");
    }
  }
  if(!has_p)
    FAIL("invalid: report without the reported user's "
         "p tag (NIP-56)");
  if(!typed)
    FAIL("invalid: report without a report type (NIP-56)");
  if(has_x&&!has_e)
    FAIL("invalid: blob report without the e tag of the "
         "event carrying it (NIP-56)");
  return 0;
}

/* ---- NIP-64 chess (kind 64, PGN in content) ---- */
/* SAN move: castling, or [piece][disambiguation][x]dest
 * [=promotion], with optional check/mate and glyph marks. */
static int san_ok(const char *s){
  size_t n=strlen(s);
  while(n&&(s[n-1]=='!'||s[n-1]=='?')) n--;
  if(n&&(s[n-1]=='+'||s[n-1]=='#')) n--;
  while(n&&(s[n-1]=='!'||s[n-1]=='?')) n--;
  char buf[16];
  if(n==0||n>=sizeof buf) return 0;
  memcpy(buf,s,n); buf[n]=0;
  if(!strcmp(buf,"O-O")||!strcmp(buf,"O-O-O")||
     !strcmp(buf,"0-0")||!strcmp(buf,"0-0-0")) return 1;
  const char *p=buf;
  if(strchr("KQRBN",*p)){
    p++;
    /* optional disambiguation file and/or rank */
    if(*p>='a'&&*p<='h'&&
       ((p[1]>='a'&&p[1]<='h')||p[1]=='x'||
        (p[1]>='1'&&p[1]<='8'&&(p[2]>='a'&&p[2]<='h')))) p++;
    if(*p>='1'&&*p<='8'&&p[1]>='a'&&p[1]<='h') p++;
  } else if(*p>='a'&&*p<='h'){
    /* Pawn: e4, exd5, e8=Q, exd8=Q. The first file is
     * the destination unless a capture follows. */
    p++;
    if(*p=='x'){
      p++;
      if(!(*p>='a'&&*p<='h')) return 0;
      p++;
    }
    if(!(*p>='1'&&*p<='8')) return 0;
    p++;
    goto promotion;
  } else return 0;
  if(*p=='x') p++;
  if(!(*p>='a'&&*p<='h')) return 0;
  p++;
  if(!(*p>='1'&&*p<='8')) return 0;
  p++;
promotion:
  if(*p=='='){
    p++;
    if(!strchr("QRBN",*p)) return 0;
    p++;
  }
  return *p==0;
}
static int is_result(const char *s){
  return !strcmp(s,"*")||!strcmp(s,"1-0")||
         !strcmp(s,"0-1")||!strcmp(s,"1/2-1/2");
}
/* One PGN game starting at *pp: optional [Name "Value"] tag
 * pairs, then movetext ending in a result token. Advances
 * *pp past the result. 0 ok, -1 invalid. */
static int pgn_game(const char **pp){
  const char *p=*pp;
  char result_tag[16]="",names[64][32];
  int nnames=0,moves=0;
  for(;;){ /* tag pairs */
    while(*p==' '||*p=='\t'||*p=='\r'||*p=='\n') p++;
    if(*p!='[') break;
    p++;
    char name[32]; size_t ni=0;
    while((*p>='A'&&*p<='Z')||(*p>='a'&&*p<='z')||
          (*p>='0'&&*p<='9')||*p=='_'){
      if(ni+1>=sizeof name) return -1;
      name[ni++]=*p++;
    }
    name[ni]=0;
    if(!ni||*p!=' ') return -1;
    while(*p==' ') p++;
    if(*p!='"') return -1;
    p++;
    char value[128]; size_t vi=0;
    while(*p&&*p!='"'){
      char c=*p++;
      if(c=='\\'&&*p) c=*p++;
      if(c=='\n') return -1;
      if(vi+1<sizeof value) value[vi++]=c;
    }
    if(*p!='"') return -1;
    p++; value[vi]=0;
    if(*p!=']') return -1;
    p++;
    for(int i=0;i<nnames;i++)
      if(!strcmp(names[i],name)) return -1; /* repeated tag */
    if(nnames<64) strcpy(names[nnames++],name);
    if(!strcmp(name,"Result")){
      if(strlen(value)>=sizeof result_tag) return -1;
      strcpy(result_tag,value);
    }
  }
  int depth=0;
  for(;;){ /* movetext */
    while(*p==' '||*p=='\t'||*p=='\r'||*p=='\n') p++;
    if(!*p) return -1; /* no result marker */
    if(*p==';'){ /* rest-of-line comment */
      while(*p&&*p!='\n') p++;
      continue;
    }
    if(*p=='{'){
      p++;
      while(*p&&*p!='}') p++;
      if(!*p) return -1; /* unclosed comment */
      p++;
      continue;
    }
    if(*p=='('){ depth++; p++; continue; }
    if(*p==')'){
      if(depth==0) return -1;
      depth--; p++; continue;
    }
    if(*p=='$'){ /* NAG */
      p++;
      if(!(*p>='0'&&*p<='9')) return -1;
      while(*p>='0'&&*p<='9') p++;
      continue;
    }
    if(*p=='[') return -1; /* tag pair inside movetext */
    char tok[32]; size_t ti=0;
    while(*p&&*p!=' '&&*p!='\t'&&*p!='\r'&&*p!='\n'&&
          *p!='('&&*p!=')'&&*p!='{'&&*p!='}'&&*p!=';'&&
          *p!='$'){
      if(ti+1>=sizeof tok) return -1;
      tok[ti++]=*p++;
    }
    tok[ti]=0;
    if(is_result(tok)){
      if(depth) return -1; /* result inside a variation */
      if(result_tag[0]&&strcmp(result_tag,tok)) return -1;
      (void)moves;
      *pp=p;
      return 0;
    }
    /* Optional move number glued to the move: 1.e4, 3... */
    const char *m=tok;
    if(*m>='0'&&*m<='9'){
      const char *q=m;
      while(*q>='0'&&*q<='9') q++;
      if(*q=='.'){
        while(*q=='.') q++;
        m=q;
      }
    }
    if(!*m) continue; /* bare move number */
    if(!san_ok(m)) return -1;
    moves++;
  }
}
static int validate_chess(const event *ev,const char **reason){
  const char *p=ev->content;
  int games=0;
  for(;;){
    while(*p==' '||*p=='\t'||*p=='\r'||*p=='\n') p++;
    if(!*p) break;
    if(pgn_game(&p))
      FAIL("invalid: content is not valid PGN (NIP-64)");
    games++;
  }
  if(!games)
    FAIL("invalid: chess content is empty (NIP-64)");
  return 0;
}

/* ---- NIP-72 moderated communities ---- */
static int validate_community(const event *ev,const char **reason){
  if(ev->kind==34550){ /* community definition */
    if(!ev->dtag[0])
      FAIL("invalid: community definition without "
           "d tag (NIP-72)");
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"p")){
        if(!vh_hex64(t->value))
          FAIL("invalid: moderator p tag is not a "
               "pubkey (NIP-72)");
        if(t->extra2[0]&&strcmp(t->extra2,"moderator"))
          FAIL("invalid: community p role is not "
               "moderator (NIP-72)");
      } else if(!strcmp(t->name,"relay")){
        if(!vh_ws_url(t->value))
          FAIL("invalid: community relay is not "
               "ws/wss (NIP-72)");
        if(t->extra[0]&&strcmp(t->extra,"requests")&&
           strcmp(t->extra,"approvals"))
          FAIL("invalid: community relay marker shape (NIP-72)");
      } else if(!strcmp(t->name,"image")){
        if(!vh_http_url(t->value))
          FAIL("invalid: community image is not an "
               "http(s) URL (NIP-72)");
      }
    }
    return 0;
  }
  /* kind 4550 post approval */
  int community=0,post_a=0;
  const tagv *e=NULL;
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"a")){
      long long k=vh_coord(t->value,NULL,NULL);
      if(k<0)
        FAIL("invalid: approval a tag is not a "
             "coordinate (NIP-72)");
      if(k==34550) community=1;
      else post_a=1;
    } else if(!strcmp(t->name,"e")){
      if(!vh_hex64(t->value))
        FAIL("invalid: approval e tag is not an "
             "event id (NIP-72)");
      e=t;
    } else if(!strcmp(t->name,"p")){
      if(!vh_hex64(t->value))
        FAIL("invalid: approval p tag is not a "
             "pubkey (NIP-72)");
    } else if(!strcmp(t->name,"k")){
      if(!vh_uint(t->value,65535,NULL))
        FAIL("invalid: approval k tag shape (NIP-72)");
    }
  }
  if(!community)
    FAIL("invalid: approval without a community "
         "a tag (NIP-72)");
  if(!e&&!post_a)
    FAIL("invalid: approval without the approved "
         "post (NIP-72)");
  if(e&&!ev->content[0])
    FAIL("invalid: approval of an event by e tag "
         "without the embedded post (NIP-72)");
  if(ev->content[0]){
    /* Embedded approved post: must be that event, and a
     * protected event must never be embedded (NIP-70). */
    yyjson_doc *doc=yyjson_read(ev->content,
                                 strlen(ev->content),0);
    if(!doc)
      FAIL("invalid: approval content is not the "
           "embedded post (NIP-72)");
    yyjson_val *root=yyjson_doc_get_root(doc);
    yyjson_val *id=yyjson_obj_get(root,"id");
    yyjson_val *kind=yyjson_obj_get(root,"kind");
    yyjson_val *tags=yyjson_obj_get(root,"tags");
    int prot=0;
    if(yyjson_is_arr(tags)){
      size_t i,max; yyjson_val *tag;
      yyjson_arr_foreach(tags,i,max,tag){
        yyjson_val *name=yyjson_is_arr(tag)?
          yyjson_arr_get(tag,0):NULL;
        if(yyjson_is_str(name)&&yyjson_get_len(name)==1&&
           yyjson_get_str(name)[0]=='-') prot=1;
      }
    }
    const tagv *k=vh_first(ev,"k");
    long long kv;
    int bad=!yyjson_is_obj(root)||!yyjson_is_str(id)||
            !yyjson_is_int(kind)||
            (e&&strcmp(yyjson_get_str(id),e->value))||
            (k&&vh_uint(k->value,65535,&kv)&&
             yyjson_get_sint(kind)!=kv);
    yyjson_doc_free(doc);
    if(prot)
      FAIL("invalid: approval embeds a protected "
           "event (NIP-72)");
    if(bad)
      FAIL("invalid: embedded post does not match the "
           "approval tags (NIP-72)");
  }
  return 0;
}

int validate_kinds3(const event *ev,const char **reason){
  switch(ev->kind){
  case 30818: case 30819: case 818:
    return validate_wiki(ev,reason);
  case 1984: return validate_report(ev,reason);
  case 64: return validate_chess(ev,reason);
  case 34550: case 4550:
    return validate_community(ev,reason);
  default:
    return 1;
  }
}
