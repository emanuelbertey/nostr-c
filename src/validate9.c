/* Shape validation, ninth group: NIP-48 proxy tags,
 * NIP-5A static sites (15128 root, 35128 named, 5128
 * snapshot), NIP-7D forum threads (11), NIP-A0 voice
 * messages (1222/1244), NIP-A3 payment targets (payto
 * tag, 10133 list), NIP-A4 public messages (24),
 * NIP-B0 web bookmarks (39701) and NIP-B7 Blossom
 * server lists (10063). See validate.h. */
#include "validate.h"
#include "vhelp.h"
#include "sha256.h"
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
/* http(s) URL with a real host and no credentials in the
 * authority: a bridged or listed URL must not leak a
 * password to every reader. */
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
static int one_line(const char *u){
  return vh_trimmed_nonempty(u)&&!strchr(u,'\n')&&
         !strchr(u,'\r');
}

/* ---- NIP-48 proxy tags (any kind) ---- */

static int atproto_uri(const char *u){
  if(strncmp(u,"at://",5)) return 0;
  const char *p=u+5;
  int parts=0;
  while(*p){
    const char *slash=strchr(p,'/');
    size_t n=slash?(size_t)(slash-p):strlen(p);
    if(!n) return 0;
    parts++;
    if(!slash) break;
    p=slash+1;
    if(!*p) return 0;
  }
  return parts==3;
}
static int validate_proxy(const event *ev,const char **reason){
  if(vh_count(ev,"proxy")>1)
    FAIL("invalid: more than one proxy tag (NIP-48)");
  const tagv *t=vh_first(ev,"proxy");
  if(!t) return 0;
  if(t->nelems!=3)
    FAIL("invalid: proxy tag is not id plus protocol (NIP-48)");
  const char *id=t->value,*proto=t->extra;
  if(!lower_token(proto))
    FAIL("invalid: proxy protocol is not a lowercase token "
         "(NIP-48)");
  if(!no_space(id))
    FAIL("invalid: proxy id is empty or has spaces (NIP-48)");
  if(!strcmp(proto,"activitypub")||!strcmp(proto,"web")){
    if(!http_url_strict(id))
      FAIL("invalid: proxy id is not an http(s) URL without "
           "credentials (NIP-48)");
  }else if(!strcmp(proto,"rss")){
    const char *frag=strchr(id,'#');
    if(!http_url_strict(id)||!frag||!frag[1])
      FAIL("invalid: rss proxy id needs a feed URL with a "
           "#guid fragment (NIP-48)");
  }else if(!strcmp(proto,"atproto")){
    if(!atproto_uri(id))
      FAIL("invalid: atproto proxy id is not an AT URI "
           "at://authority/collection/rkey (NIP-48)");
  }
  return 0;
}

/* ---- NIP-A3 payment targets (payto tag, any kind) ---- */

static int validate_payto(const event *ev,const char **reason){
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(strcmp(t->name,"payto")) continue;
    if(t->nelems!=3||!lower_token(t->value)||!no_space(t->extra))
      FAIL("invalid: payto tag is not a lowercase type plus "
           "an address without spaces (NIP-A3)");
    for(int j=0;j<i;j++)
      if(!strcmp(ev->tags[j].name,"payto")&&
         !strcmp(ev->tags[j].value,t->value)&&
         !strcmp(ev->tags[j].extra,t->extra))
        FAIL("invalid: payto type and address repeated (NIP-A3)");
  }
  if(ev->kind==10133&&ev->content[0])
    FAIL("invalid: payment target list content must be "
         "empty (NIP-A3)");
  return 0;
}

int validate_generic9(const event *ev,const char **reason){
  if(validate_proxy(ev,reason)) return -1;
  return validate_payto(ev,reason);
}

/* ---- NIP-5A static sites ---- */

static int cmp_str(const void *a,const void *b){
  return strcmp(*(char *const *)a,*(char *const *)b);
}
/* Aggregate hash: SHA-256 over the sorted lines
 * "<file hash> <path>\n", one per path tag. */
static int aggregate_matches(const event *ev,const char *want){
  int n=vh_count(ev,"path");
  char **lines=malloc(sizeof(char *)*(size_t)(n?n:1));
  if(!lines) return 0;
  int k=0;
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(strcmp(t->name,"path")) continue;
    size_t len=strlen(t->extra)+strlen(t->value)+3;
    lines[k]=malloc(len);
    if(!lines[k]){ n=k; goto done; }
    snprintf(lines[k],len,"%s %s\n",t->extra,t->value);
    k++;
  }
  qsort(lines,(size_t)k,sizeof(char *),cmp_str);
  {
    sha256_ctx c; sha256_init(&c);
    for(int i=0;i<k;i++)
      sha256_update(&c,lines[i],strlen(lines[i]));
    uint8_t digest[32]; sha256_final(&c,digest);
    char hex[65]; hex_encode(digest,32,hex);
    int ok=!strcmp(hex,want);
    for(int i=0;i<k;i++) free(lines[i]);
    free(lines);
    return ok;
  }
done:
  for(int i=0;i<k;i++) free(lines[i]);
  free(lines);
  return 0;
}
static int site_name(const char *u){
  if(!((*u>='a'&&*u<='z')||(*u>='0'&&*u<='9'))) return 0;
  for(const char *p=u;*p;p++)
    if(!((*p>='a'&&*p<='z')||(*p>='0'&&*p<='9')||*p=='-'))
      return 0;
  return 1;
}
static int validate_site(const event *ev,const char **reason){
  if(ev->kind!=15128&&ev->kind!=35128&&ev->kind!=5128)
    return 1;
  if(ev->content[0])
    FAIL("invalid: site manifest content must be empty "
         "(NIP-5A)");
  const tagv *d=vh_first(ev,"d");
  if(ev->kind==35128){
    if(vh_count(ev,"d")!=1||!site_name(d->value))
      FAIL("invalid: named site needs one lowercase d tag "
           "(NIP-5A)");
  }else if(d){
    FAIL("invalid: root site and snapshot have no d tag "
         "(NIP-5A)");
  }
  if(!vh_count(ev,"path"))
    FAIL("invalid: site manifest without a path tag (NIP-5A)");
  const tagv *a=vh_first(ev,"a");
  const tagv *big_a=vh_first(ev,"A");
  if(ev->kind==5128){
    long long k=a?vh_coord(a->value,NULL,NULL):-1;
    if(vh_count(ev,"a")!=1||(k!=15128&&k!=35128)||big_a)
      FAIL("invalid: snapshot needs one a tag naming the "
           "site it froze (NIP-5A)");
  }else if((a==NULL)!=(big_a==NULL)||
           (a&&strcmp(a->value,big_a->value))){
    /* A fork/copy names its source with a and A together;
     * one without the other is a broken claim. */
    FAIL("invalid: copied site needs a and A tags naming "
         "the same source (NIP-5A)");
  }
  if(a){
    long long k=vh_coord(a->value,NULL,NULL);
    if(k!=15128&&k!=35128)
      FAIL("invalid: site a tag is not a site coordinate "
           "(NIP-5A)");
    if(a->extra[0]&&!vh_ws_url(a->extra))
      FAIL("invalid: site relay hint is not ws/wss (NIP-5A)");
  }
  const tagv *x=vh_first(ev,"x");
  if(ev->kind==5128&&vh_count(ev,"x")!=1)
    FAIL("invalid: snapshot needs the aggregate x tag "
         "(NIP-5A)");
  if(vh_count(ev,"x")>1)
    FAIL("invalid: site manifest repeats the x tag (NIP-5A)");
  if(x&&(x->nelems!=3||strcmp(x->extra,"aggregate")||
         !vh_hex64(x->value)||!aggregate_matches(ev,x->value)))
    FAIL("invalid: aggregate x hash does not match the "
         "path tags (NIP-5A)");
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"path")){
      if(t->nelems!=3||t->value[0]!='/'||!no_space(t->value)||
         !vh_hex64(t->extra)||dup_value(ev,i))
        FAIL("invalid: path tag is not an absolute path plus "
             "a file hash, repeated paths included (NIP-5A)");
    }else if(!strcmp(t->name,"server")){
      if(!http_url_strict(t->value)||dup_value(ev,i))
        FAIL("invalid: site server is not an http(s) URL "
             "(NIP-5A)");
    }else if(!strcmp(t->name,"app")){
      if(t->nelems<3||vh_coord(t->value,NULL,NULL)!=31990||
         !vh_ws_url(t->extra))
        FAIL("invalid: app tag needs a handler coordinate "
             "and a relay hint (NIP-5A)");
    }else if(!strcmp(t->name,"source")){
      if(vh_count(ev,"source")!=1||!http_url_strict(t->value))
        FAIL("invalid: site source is not an http(s) URL "
             "(NIP-5A)");
    }else if(!strcmp(t->name,"title")||
             !strcmp(t->name,"description")){
      if(vh_count(ev,t->name)!=1||!one_line(t->value))
        FAIL("invalid: site title/description shape (NIP-5A)");
    }
  }
  return 0;
}

/* ---- NIP-7D forum threads ---- */

static int validate_thread(const event *ev,const char **reason){
  if(ev->kind!=11) return 1;
  if(!vh_trimmed_nonempty(ev->content))
    FAIL("invalid: forum thread content is empty (NIP-7D)");
  const tagv *title=vh_first(ev,"title");
  if(vh_count(ev,"title")>1||
     (title&&(title->nelems!=2||!one_line(title->value))))
    FAIL("invalid: forum thread title shape (NIP-7D)");
  return 0;
}

/* ---- NIP-A0 voice messages ---- */

static int validate_voice(const event *ev,const char **reason){
  if(ev->kind!=1222&&ev->kind!=1244) return 1;
  if(!http_url_strict(ev->content))
    FAIL("invalid: voice message content is not one audio "
         "URL (NIP-A0)");
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(strcmp(t->name,"imeta")||!t->elems) continue;
    for(int j=1;j<t->nelems;j++){
      const char *f=t->elems[j];
      if(!strncmp(f,"url ",4)&&strcmp(f+4,ev->content))
        FAIL("invalid: imeta url is not the voice message "
             "audio (NIP-A0)");
      if(!strncmp(f,"m ",2)&&strncmp(f+2,"audio/",6))
        FAIL("invalid: imeta media type is not audio (NIP-A0)");
    }
  }
  if(ev->kind==1222) return 0;
  const tagv *root=vh_first(ev,"E");
  const tagv *parent=vh_first(ev,"e");
  const tagv *big_k=vh_first(ev,"K");
  const tagv *k=vh_first(ev,"k");
  const tagv *big_p=vh_first(ev,"P");
  const tagv *p=vh_first(ev,"p");
  if(vh_count(ev,"E")!=1||!vh_hex64(root->value)||
     vh_count(ev,"K")!=1||strcmp(big_k->value,"1222")||
     vh_count(ev,"P")!=1||!vh_hex64(big_p->value))
    FAIL("invalid: voice reply needs root E, K=1222 and P "
         "tags (NIP-A0)");
  if(vh_count(ev,"e")!=1||!vh_hex64(parent->value)||
     vh_count(ev,"k")!=1||
     (strcmp(k->value,"1222")&&strcmp(k->value,"1244"))||
     vh_count(ev,"p")!=1||!vh_hex64(p->value))
    FAIL("invalid: voice reply parent must be a voice "
         "message or voice reply, with e, k and p tags "
         "(NIP-A0)");
  if(root->extra[0]&&!vh_ws_url(root->extra))
    FAIL("invalid: voice reply root relay hint is not "
         "ws/wss (NIP-A0)");
  if(parent->extra[0]&&!vh_ws_url(parent->extra))
    FAIL("invalid: voice reply parent relay hint is not "
         "ws/wss (NIP-A0)");
  if(root->extra2[0]&&strcmp(root->extra2,big_p->value))
    FAIL("invalid: voice reply root author differs from P "
         "(NIP-A0)");
  if(parent->extra2[0]&&strcmp(parent->extra2,p->value))
    FAIL("invalid: voice reply parent author differs from "
         "p (NIP-A0)");
  return 0;
}

/* ---- NIP-A4 public messages ---- */

static int validate_public_msg(const event *ev,
                               const char **reason){
  if(ev->kind!=24) return 1;
  if(!vh_trimmed_nonempty(ev->content))
    FAIL("invalid: public message content is empty (NIP-A4)");
  if(vh_count(ev,"e"))
    FAIL("invalid: public messages have no threads, e tag "
         "not allowed (NIP-A4)");
  if(!vh_count(ev,"p"))
    FAIL("invalid: public message without a recipient p "
         "tag (NIP-A4)");
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(strcmp(t->name,"p")) continue;
    if(!vh_hex64(t->value)||dup_value(ev,i))
      FAIL("invalid: public message recipient shape (NIP-A4)");
    if(t->extra[0]&&!vh_ws_url(t->extra))
      FAIL("invalid: public message relay hint is not "
           "ws/wss (NIP-A4)");
  }
  return 0;
}

/* ---- NIP-B0 web bookmarks ---- */

/* The d tag is the bookmarked URI without its https
 * scheme (http keeps the scheme), host lowercase, no
 * credentials. */
static int bookmark_uri(const char *u){
  const char *host=u;
  if(!strncmp(u,"http://",7)) host=u+7;
  else if(strstr(u,"://")) return 0;
  if(!no_space(u)||!*host) return 0;
  const char *end=host;
  while(*end&&*end!='/'&&*end!='?'&&*end!='#') end++;
  if(end==host) return 0;
  for(const char *p=host;p<end;p++){
    if(*p=='@') return 0;
    if(*p>='A'&&*p<='Z') return 0;
  }
  /* Optional port must be numeric. */
  const char *colon=NULL;
  for(const char *p=host;p<end;p++) if(*p==':') colon=p;
  if(colon){
    if(colon==host||colon+1==end) return 0;
    for(const char *p=colon+1;p<end;p++)
      if(*p<'0'||*p>'9') return 0;
  }
  return 1;
}
static int validate_bookmark(const event *ev,
                             const char **reason){
  if(ev->kind!=39701) return 1;
  const tagv *d=vh_first(ev,"d");
  if(vh_count(ev,"d")!=1||!bookmark_uri(d->value))
    FAIL("invalid: bookmark d tag is not a URI without "
         "https, lowercase host, no credentials (NIP-B0)");
  const tagv *title=vh_first(ev,"title");
  if(vh_count(ev,"title")>1||
     (title&&!one_line(title->value)))
    FAIL("invalid: bookmark title shape (NIP-B0)");
  const tagv *pub=vh_first(ev,"published_at");
  long long when;
  if(vh_count(ev,"published_at")>1||
     (pub&&(!vh_uint(pub->value,4102444800LL,&when)||
            when>ev->created)))
    FAIL("invalid: bookmark published_at is not a past "
         "timestamp (NIP-B0)");
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"t")&&(!t->value[0]||dup_value(ev,i)))
      FAIL("invalid: bookmark t tag repeated or empty "
           "(NIP-B0)");
  }
  return 0;
}

/* ---- NIP-B7 Blossom server lists ---- */

static int same_server(const char *a,const char *b){
  size_t na=strlen(a),nb=strlen(b);
  while(na>1&&a[na-1]=='/') na--;
  while(nb>1&&b[nb-1]=='/') nb--;
  return na==nb&&!strncasecmp(a,b,na);
}
static int validate_blossom(const event *ev,
                            const char **reason){
  if(ev->kind!=10063) return 1;
  if(ev->content[0])
    FAIL("invalid: Blossom server list content must be "
         "empty (NIP-B7)");
  if(!vh_count(ev,"server"))
    FAIL("invalid: Blossom server list without a server "
         "(NIP-B7)");
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(strcmp(t->name,"server")) continue;
    if(!http_url_strict(t->value)||strchr(t->value,'?')||
       strchr(t->value,'#'))
      FAIL("invalid: Blossom server is not an http(s) URL "
           "without credentials or query (NIP-B7)");
    for(int j=0;j<i;j++)
      if(!strcmp(ev->tags[j].name,"server")&&
         same_server(ev->tags[j].value,t->value))
        FAIL("invalid: Blossom server list repeats a "
             "server (NIP-B7)");
  }
  return 0;
}

int validate_kinds9(const event *ev,const char **reason){
  int r;
  if((r=validate_site(ev,reason))!=1) return r;
  if((r=validate_thread(ev,reason))!=1) return r;
  if((r=validate_voice(ev,reason))!=1) return r;
  if((r=validate_public_msg(ev,reason))!=1) return r;
  if((r=validate_bookmark(ev,reason))!=1) return r;
  return validate_blossom(ev,reason);
}
