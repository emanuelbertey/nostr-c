/* Shape validation, sixth group: NIP-84 highlights (9802),
 * NIP-85 trusted assertions (30382-30385/10040), NIP-89
 * application handlers (31989/31990), NIP-94 file metadata
 * (1063), plus generic tags: NIP-92 imeta attachments,
 * NIP-89 client tag, NIP-05 identifier in profile/app
 * metadata. See validate.h. */
#include "validate.h"
#include "vhelp.h"
#include <stdlib.h>

#define FAIL(msg) do{ *reason=(msg); return -1; }while(0)

static int one_of(const char *u,const char *const *set){
  for(int i=0;set[i];i++) if(!strcmp(u,set[i])) return 1;
  return 0;
}
static int is_decimal(const char *u){
  int digits=0,dot=0,after=0;
  for(;*u;u++){
    if(*u>='0'&&*u<='9'){ digits++; if(dot) after++; }
    else if(*u=='.'&&!dot&&digits) dot=1;
    else return 0;
  }
  return digits>0&&(!dot||after>0);
}
/* "1920x1080" with both sides positive. */
static int is_dim(const char *u){
  const char *x=strchr(u,'x');
  if(!x||x==u) return 0;
  char buf[32]; size_t n=(size_t)(x-u);
  if(n>=sizeof buf) return 0;
  memcpy(buf,u,n); buf[n]=0;
  long long w,h;
  return vh_uint(buf,999999LL,&w)&&w>0&&
         vh_uint(x+1,999999LL,&h)&&h>0;
}
/* MIME type "type/subtype" plus optional parameters.
 * Lowercase required when lower is set (NIP-94 file tags);
 * imeta values in the wild carry e.g. x-mpegURL. */
static int is_mime(const char *u,int lower){
  const char *slash=strchr(u,'/');
  if(!slash||slash==u||!slash[1]) return 0;
  for(const char *p=u;*p&&*p!=';';p++){
    char c=*p;
    if(c==' ') return 0;
    if(lower&&c>='A'&&c<='Z') return 0;
    if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||
         (c>='0'&&c<='9')||strchr("/.!#$&^_.+-",c)))
      return 0;
  }
  return 1;
}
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
/* Kind number as text: digits, no leading zero. */
static int is_kind_text(const char *u){
  long long v;
  if(!vh_uint(u,65535,&v)) return 0;
  if(u[0]=='0'&&u[1]) return 0;
  return 1;
}

/* ---- NIP-05 DNS identifier ---- */

/* local@domain: local is lowercase [a-z0-9._-] (or the root
 * "_"), no leading/trailing/double dot; domain is dotted
 * labels of letters, digits and hyphens (case-insensitive),
 * never an IP literal or carrying a port. */
static int is_nip05(const char *u){
  const char *at=strchr(u,'@');
  if(!at||at==u||strchr(at+1,'@')) return 0;
  if(!(at-u==1&&u[0]=='_')){
    if(u[0]=='.'||at[-1]=='.') return 0;
    for(const char *p=u;p<at;p++){
      char c=*p;
      if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||
           c=='.'||c=='_'||c=='-')) return 0;
      if(c=='.'&&p+1<at&&p[1]=='.') return 0;
    }
  }
  const char *dom=at+1;
  if(!strchr(dom,'.')||dom[0]=='.'||dom[0]=='-') return 0;
  size_t n=strlen(dom);
  if(dom[n-1]=='.'||dom[n-1]=='-') return 0;
  int labels=0,all_numeric=1,label_len=0;
  for(size_t i=0;i<=n;i++){
    char c=dom[i];
    if(c=='.'||c==0){
      if(!label_len||dom[i-1]=='-') return 0;
      labels++; label_len=0;
      continue;
    }
    if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||
         (c>='0'&&c<='9')||c=='-')) return 0;
    if(c=='-'&&label_len==0) return 0;
    if(c<'0'||c>'9') all_numeric=0;
    label_len++;
  }
  return labels>=2&&!all_numeric;
}

/* ---- NIP-92 imeta / NIP-94 file fields ---- */

/* One file-metadata field by key. url is the attachment's
 * own URL (for the fallback comparison); may be NULL.
 * Returns 0 ok, -1 invalid. Unknown keys pass: the field
 * set grows with other NIPs. */
static int check_file_field(const char *key,const char *v,
                            const char *url,int lower_mime,
                            const char **reason,const char *nip){
  char msg[96];
  int ok=1;
  if(!strcmp(key,"url")||!strcmp(key,"image"))
    ok=vh_http_url(v);
  else if(!strcmp(key,"m"))
    ok=is_mime(v,lower_mime);
  else if(!strcmp(key,"x")||!strcmp(key,"ox"))
    ok=vh_hex64(v);
  else if(!strcmp(key,"size"))
    ok=vh_uint(v,999999999999999LL,NULL);
  else if(!strcmp(key,"dim"))
    ok=is_dim(v);
  else if(!strcmp(key,"magnet"))
    ok=!strncmp(v,"magnet:?",8)&&!strchr(v,' ');
  else if(!strcmp(key,"i")||!strcmp(key,"blurhash")||
          !strcmp(key,"service")||!strcmp(key,"thumbhash"))
    ok=v[0]&&!strchr(v,' ');
  else if(!strcmp(key,"thumb")){
    /* URL, optionally followed by its hash. */
    const char *sp=strchr(v,' ');
    if(sp){
      char buf[1024]; size_t n=(size_t)(sp-v);
      ok=n<sizeof buf;
      if(ok){ memcpy(buf,v,n); buf[n]=0;
              ok=vh_http_url(buf)&&vh_hex64(sp+1); }
    }else ok=vh_http_url(v);
  }
  else if(!strcmp(key,"fallback"))
    ok=vh_http_url(v)&&(!url||strcmp(v,url));
  else if(!strcmp(key,"duration"))
    ok=is_decimal(v);
  else if(!strcmp(key,"bitrate"))
    ok=vh_uint(v,999999999999LL,NULL);
  else if(!strcmp(key,"waveform")){
    ok=v[0]!=0;
    for(const char *p=v;ok&&*p;p++)
      if(!((*p>='0'&&*p<='9')||*p==' ')) ok=0;
  }
  if(ok) return 0;
  snprintf(msg,sizeof msg,"invalid: file field %s shape (%s)",
           key,nip);
  /* Static storage: reasons outlive the call. */
  static char stored[96];
  memcpy(stored,msg,sizeof stored);
  *reason=stored;
  return -1;
}

static int check_imeta(const event *ev,const char **reason){
  /* Picture/video kinds police imeta themselves (NIP-68/71
   * reasons); voice messages may omit m. */
  if(ev->kind==20||ev->kind==21||ev->kind==22||
     ev->kind==34235||ev->kind==34236) return 0;
  int need_m=!(ev->kind==1222||ev->kind==1244);
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(strcmp(t->name,"imeta")) continue;
    if(!t->elems||t->nelems<2)
      FAIL("invalid: imeta without fields (NIP-92)");
    const char *url=NULL;
    int has_m=0;
    for(int j=1;j<t->nelems;j++){
      const char *f=t->elems[j];
      const char *sp=strchr(f,' ');
      if(!sp||sp==f||!sp[1])
        FAIL("invalid: imeta field is not key value "
             "(NIP-92)");
      char key[32]; size_t n=(size_t)(sp-f);
      if(n>=sizeof key)
        FAIL("invalid: imeta field key too long (NIP-92)");
      memcpy(key,f,n); key[n]=0;
      if(!strcmp(key,"url")){
        if(url)
          FAIL("invalid: imeta with two url fields "
               "(NIP-92)");
        url=sp+1;
      }
      if(!strcmp(key,"m")) has_m=1;
    }
    if(!url)
      FAIL("invalid: imeta without a url field (NIP-92)");
    if(need_m&&!has_m)
      FAIL("invalid: imeta without an m field (NIP-92)");
    for(int j=1;j<t->nelems;j++){
      const char *f=t->elems[j];
      const char *sp=strchr(f,' ');
      char key[32]; size_t n=(size_t)(sp-f);
      memcpy(key,f,n); key[n]=0;
      if(check_file_field(key,sp+1,url,0,reason,"NIP-92"))
        return -1;
    }
    for(int j=0;j<i;j++){
      const tagv *o=&ev->tags[j];
      if(strcmp(o->name,"imeta")||!o->elems) continue;
      for(int a=1;a<o->nelems;a++)
        if(!strncmp(o->elems[a],"url ",4)&&
           !strcmp(o->elems[a]+4,url))
          FAIL("invalid: two imeta tags for the same url "
               "(NIP-92)");
    }
  }
  return 0;
}

static int check_file_meta(const event *ev,
                           const char **reason){
  const tagv *url=vh_first(ev,"url");
  static const char *const required[]={"url","m","x","ox",
                                       NULL};
  for(int i=0;required[i];i++)
    if(vh_count(ev,required[i])!=1)
      FAIL("invalid: file metadata needs exactly one url, "
           "m, x and ox tag (NIP-94)");
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"thumb")){
      if(!vh_http_url(t->value)||
         (t->extra[0]&&!vh_hex64(t->extra)))
        FAIL("invalid: file thumb shape (NIP-94)");
      continue;
    }
    if(one_of(t->name,(const char *const[]){
         "url","m","x","ox","size","dim","magnet","i",
         "blurhash","image","fallback","service",NULL})){
      if(check_file_field(t->name,t->value,url->value,1,
                          reason,"NIP-94"))
        return -1;
    }
  }
  return 0;
}

/* ---- NIP-84 highlights ---- */

static int check_highlight(const event *ev,
                           const char **reason){
  int has_source=0,quote=0,n_source_r=0,has_mention=0,
      has_comment=0;
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"e")){
      if(!vh_hex64(t->value))
        FAIL("invalid: highlight e is not an event id "
             "(NIP-84)");
      if(t->extra[0]&&!vh_ws_url(t->extra))
        FAIL("invalid: highlight e hint is not ws/wss "
             "(NIP-84)");
      if(t->extra2[0]&&!vh_hex64(t->extra2))
        FAIL("invalid: highlight e author is not a pubkey "
             "(NIP-84)");
      has_source=1;
    }else if(!strcmp(t->name,"a")){
      if(vh_coord(t->value,NULL,NULL)<0)
        FAIL("invalid: highlight a is not a coordinate "
             "(NIP-84)");
      if(t->extra[0]&&!vh_ws_url(t->extra))
        FAIL("invalid: highlight a hint is not ws/wss "
             "(NIP-84)");
      has_source=1;
    }else if(!strcmp(t->name,"i")){
      const char *colon=strchr(t->value,':');
      if(!colon||colon==t->value||!colon[1]||
         strchr(t->value,' '))
        FAIL("invalid: highlight i is not a typed external "
             "id (NIP-84)");
      has_source=1;
    }else if(!strcmp(t->name,"r")){
      if(!t->value[0])
        FAIL("invalid: highlight r is empty (NIP-84)");
      if(t->extra[0]&&strcmp(t->extra,"source")&&
         strcmp(t->extra,"mention"))
        FAIL("invalid: highlight r marker is not source or "
             "mention (NIP-84)");
      if(!strcmp(t->extra,"source")){
        quote=1; n_source_r++; has_source=1;
      }
      if(!strcmp(t->extra,"mention")) has_mention=1;
    }else if(!strcmp(t->name,"p")){
      if(!vh_hex64(t->value))
        FAIL("invalid: highlight p is not a pubkey "
             "(NIP-84)");
      static const char *const roles[]=
        {"author","editor","mention",NULL};
      /* The role is the fourth element; the third is the
       * relay hint. A role in the hint slot is malformed. */
      if(one_of(t->extra,roles)&&!t->extra2[0])
        FAIL("invalid: highlight p role is in the relay "
             "hint slot (NIP-84)");
      if(t->extra[0]&&!vh_ws_url(t->extra))
        FAIL("invalid: highlight p hint is not ws/wss "
             "(NIP-84)");
      if(t->extra2[0]&&!one_of(t->extra2,roles))
        FAIL("invalid: highlight p role is unknown "
             "(NIP-84)");
      if(!strcmp(t->extra2,"mention")) has_mention=1;
    }else if(!strcmp(t->name,"context")){
      if(vh_count(ev,"context")>1)
        FAIL("invalid: highlight with two context tags "
             "(NIP-84)");
      if(!t->value[0])
        FAIL("invalid: highlight context is empty (NIP-84)");
    }else if(!strcmp(t->name,"comment")){
      if(vh_count(ev,"comment")>1)
        FAIL("invalid: highlight with two comment tags "
             "(NIP-84)");
      if(!vh_trimmed_nonempty(t->value))
        FAIL("invalid: highlight comment is empty (NIP-84)");
      has_comment=1;
    }
  }
  if(n_source_r>1)
    FAIL("invalid: highlight with two source r tags "
         "(NIP-84)");
  if(!ev->content[0]&&!has_source)
    FAIL("invalid: highlight without content or source "
         "(NIP-84)");
  if(has_comment&&!has_source)
    FAIL("invalid: highlight comment without a source "
         "(NIP-84)");
  if(has_mention&&!has_comment)
    FAIL("invalid: highlight mention without a comment "
         "(NIP-84)");
  if(quote){
    /* Quote highlight: every r is marked, every p carries
     * its role, so clients can tell source from mentions. */
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"r")&&!t->extra[0])
        FAIL("invalid: quote highlight r without a marker "
             "(NIP-84)");
      if(!strcmp(t->name,"p")&&!t->extra2[0])
        FAIL("invalid: quote highlight p without a role "
             "(NIP-84)");
    }
  }
  return 0;
}

/* ---- NIP-85 trusted assertions ---- */

static const char *const *assertion_results(int kind){
  static const char *const user[]={
    "rank","followers","follows","zap_amt_sent",
    "zap_amt_rcvd","first_created_at","post_cnt",
    "reply_cnt","reactions_cnt","zap_cnt_sent",
    "zap_cnt_rcvd","reports_cnt",NULL};
  static const char *const event_r[]={
    "rank","comment_cnt","quote_cnt","repost_cnt",
    "reaction_cnt","zap_cnt","zap_amount",NULL};
  return kind==30382?user:event_r;
}

static int check_assertion(const event *ev,
                           const char **reason){
  const char *const *results=assertion_results(ev->kind);
  if(!ev->dtag[0])
    FAIL("invalid: assertion without a d tag (NIP-85)");
  if(ev->kind==30382&&!vh_hex64(ev->dtag))
    FAIL("invalid: user assertion d is not a pubkey "
         "(NIP-85)");
  if(ev->kind==30383&&!vh_hex64(ev->dtag))
    FAIL("invalid: event assertion d is not an event id "
         "(NIP-85)");
  if(ev->kind==30384&&vh_coord(ev->dtag,NULL,NULL)<0)
    FAIL("invalid: addressable assertion d is not a "
         "coordinate (NIP-85)");
  if(ev->kind==30385){
    const char *colon=strchr(ev->dtag,':');
    const tagv *k=vh_first(ev,"k");
    if(!colon||colon==ev->dtag||!colon[1])
      FAIL("invalid: external assertion d is not a typed "
           "id (NIP-85)");
    if(!k||(size_t)(colon-ev->dtag)!=strlen(k->value)||
       strncmp(ev->dtag,k->value,strlen(k->value)))
      FAIL("invalid: external assertion without a matching "
           "k tag (NIP-85)");
  }
  int n_results=0;
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(one_of(t->name,results)){
      long long v;
      if(!vh_uint(t->value,999999999999999LL,&v))
        FAIL("invalid: assertion result is not an integer "
             "(NIP-85)");
      if(!strcmp(t->name,"rank")&&v>100)
        FAIL("invalid: assertion rank is above 100 "
             "(NIP-85)");
      n_results++;
    }else if(!strcmp(t->name,"d")||!strcmp(t->name,"alt")||
             !strcmp(t->name,"expiration")){
      continue;
    }else if(!strcmp(t->name,"p")&&ev->kind==30382){
      if(!vh_hex64(t->value))
        FAIL("invalid: assertion p is not a pubkey "
             "(NIP-85)");
      if(t->extra[0]&&!vh_ws_url(t->extra))
        FAIL("invalid: assertion p hint is not ws/wss "
             "(NIP-85)");
    }else if(!strcmp(t->name,"e")&&ev->kind==30383){
      if(!vh_hex64(t->value))
        FAIL("invalid: assertion e is not an event id "
             "(NIP-85)");
    }else if(!strcmp(t->name,"a")&&ev->kind==30384){
      if(vh_coord(t->value,NULL,NULL)<0)
        FAIL("invalid: assertion a is not a coordinate "
             "(NIP-85)");
      if(t->extra[0]&&!vh_ws_url(t->extra))
        FAIL("invalid: assertion a hint is not ws/wss "
             "(NIP-85)");
    }else if(!strcmp(t->name,"k")&&ev->kind==30385){
      continue;
    }else if(!strcmp(t->name,"t")&&ev->kind==30382){
      if(!vh_trimmed_nonempty(t->value))
        FAIL("invalid: assertion topic is empty (NIP-85)");
    }else
      FAIL("invalid: tag does not belong to this assertion "
           "kind (NIP-85)");
  }
  if(!n_results)
    FAIL("invalid: assertion without any result (NIP-85)");
  return 0;
}

static int check_providers(const event *ev,
                           const char **reason){
  if(content_is_plain_list(ev->content))
    FAIL("invalid: private provider list in plain text "
         "(NIP-85)");
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"alt")||!strcmp(t->name,"expiration"))
      continue;
    /* Tag name is "assertion-kind:result". */
    const char *colon=strchr(t->name,':');
    char kbuf[16];
    long long kind=-1;
    if(colon&&(size_t)(colon-t->name)<sizeof kbuf){
      size_t n=(size_t)(colon-t->name);
      memcpy(kbuf,t->name,n); kbuf[n]=0;
      if(vh_uint(kbuf,65535,&kind)&&
         (kind<30382||kind>30385)) kind=-1;
    }
    if(kind<0||!one_of(colon+1,assertion_results((int)kind)))
      FAIL("invalid: provider tag is not an assertion "
           "kind and result (NIP-85)");
    if(!vh_hex64(t->value))
      FAIL("invalid: provider is not a pubkey (NIP-85)");
    if(!vh_ws_url(t->extra))
      FAIL("invalid: provider relay is not ws/wss (NIP-85)");
  }
  return 0;
}

/* ---- NIP-89 application handlers ---- */

static int check_recommendation(const event *ev,
                                const char **reason){
  if(!is_kind_text(ev->dtag))
    FAIL("invalid: recommendation d is not a kind number "
         "(NIP-89)");
  static const char *const platforms[]=
    {"web","ios","android","macos","windows","linux",NULL};
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(strcmp(t->name,"a")) continue;
    if(vh_coord(t->value,NULL,NULL)!=31990)
      FAIL("invalid: recommendation a is not a handler "
           "listing (NIP-89)");
    /* [a, coord, relay-hint?, platform?]: the platform may
     * sit in the hint slot when no hint is given. */
    const char *platform="";
    if(t->extra2[0]){
      if(t->extra[0]&&!vh_ws_url(t->extra))
        FAIL("invalid: recommendation hint is not ws/wss "
             "(NIP-89)");
      platform=t->extra2;
    }else if(t->extra[0]){
      if(vh_ws_url(t->extra)) platform="";
      else platform=t->extra;
    }
    if(platform[0]&&!one_of(platform,platforms))
      FAIL("invalid: recommendation platform is unknown "
           "(NIP-89)");
    for(int j=0;j<i;j++){
      const tagv *o=&ev->tags[j];
      if(strcmp(o->name,"a")||strcmp(o->value,t->value))
        continue;
      const char *other=o->extra2[0]?o->extra2:
        (o->extra[0]&&!vh_ws_url(o->extra)?o->extra:"");
      if(!strcmp(other,platform))
        FAIL("invalid: recommendation repeats a handler "
             "for the same platform (NIP-89)");
    }
  }
  return 0;
}

static int check_handler(const event *ev,const char **reason){
  if(!ev->dtag[0])
    FAIL("invalid: handler listing without a d tag "
         "(NIP-89)");
  if(ev->content[0]){
    yyjson_doc *doc=yyjson_read(ev->content,
                                strlen(ev->content),0);
    int ok=doc&&yyjson_is_obj(yyjson_doc_get_root(doc));
    if(doc) yyjson_doc_free(doc);
    if(!ok)
      FAIL("invalid: handler metadata is not a JSON object "
           "(NIP-89)");
  }
  int nk=0;
  static const char *const entities[]=
    {"nevent","nprofile","naddr","note","npub",NULL};
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"k")){
      nk++;
      if(!is_kind_text(t->value))
        FAIL("invalid: handler k is not a kind number "
             "(NIP-89)");
      for(int j=0;j<i;j++)
        if(!strcmp(ev->tags[j].name,"k")&&
           !strcmp(ev->tags[j].value,t->value))
          FAIL("invalid: handler k repeated (NIP-89)");
    }else if(!strcmp(t->name,"web")){
      if(!vh_http_url(t->value))
        FAIL("invalid: handler web template is not http(s) "
             "(NIP-89)");
      if(t->extra[0]&&!one_of(t->extra,entities))
        FAIL("invalid: handler web entity is unknown "
             "(NIP-89)");
    }else if(!strcmp(t->name,"ios")||
             !strcmp(t->name,"android")){
      if(!t->value[0]||strchr(t->value,' ')||
         !strchr(t->value,':'))
        FAIL("invalid: handler platform template shape "
             "(NIP-89)");
    }else if(!strcmp(t->name,"latest")||
             !strcmp(t->name,"next")){
      if(vh_coord(t->value,NULL,NULL)!=35128)
        FAIL("invalid: handler latest/next is not a site "
             "manifest coordinate (NIP-89)");
      if(t->extra[0]&&!vh_ws_url(t->extra))
        FAIL("invalid: handler manifest hint is not ws/wss "
             "(NIP-89)");
    }
  }
  if(!nk)
    FAIL("invalid: handler listing without k tags (NIP-89)");
  return 0;
}

/* ---- generic tags ---- */

int validate_generic6(const event *ev,const char **reason){
  if(check_imeta(ev,reason)) return -1;
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(strcmp(t->name,"client")) continue;
    /* ["client", name, handler-coordinate?, relay-hint?] */
    if(!vh_trimmed_nonempty(t->value))
      FAIL("invalid: client tag without a name (NIP-89)");
    if(t->nelems>=3&&t->extra[0]&&
       vh_coord(t->extra,NULL,NULL)!=31990)
      FAIL("invalid: client tag address is not a handler "
           "listing (NIP-89)");
    if(t->nelems>=4&&t->extra2[0]&&!vh_ws_url(t->extra2))
      FAIL("invalid: client tag hint is not ws/wss "
           "(NIP-89)");
  }
  if(ev->kind==0||ev->kind==31990){
    /* NIP-05 identifier inside profile/app metadata; an
     * empty string withdraws it. */
    yyjson_doc *doc=ev->content[0]?
      yyjson_read(ev->content,strlen(ev->content),0):NULL;
    yyjson_val *root=doc?yyjson_doc_get_root(doc):NULL;
    if(root&&yyjson_is_obj(root)){
      yyjson_val *nip05=yyjson_obj_get(root,"nip05");
      int bad=nip05&&(!yyjson_is_str(nip05)||
        (yyjson_get_str(nip05)[0]&&
         !is_nip05(yyjson_get_str(nip05))));
      if(doc) yyjson_doc_free(doc);
      if(bad)
        FAIL("invalid: nip05 identifier shape (NIP-05)");
    }else if(doc) yyjson_doc_free(doc);
  }
  return 0;
}

/* ---- dispatch ---- */

int validate_kinds6(const event *ev,const char **reason){
  switch(ev->kind){
  case 9802: /* NIP-84 */
    return check_highlight(ev,reason);
  case 30382: case 30383: case 30384: case 30385: /* NIP-85 */
    return check_assertion(ev,reason);
  case 10040: /* NIP-85 provider list */
    return check_providers(ev,reason);
  case 31989: /* NIP-89 */
    return check_recommendation(ev,reason);
  case 31990: /* NIP-89 */
    return check_handler(ev,reason);
  case 1063: /* NIP-94 */
    return check_file_meta(ev,reason);
  default:
    return 1; /* not handled here */
  }
}
