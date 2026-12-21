#ifndef VHELP_H
#define VHELP_H
/* Small shape-check helpers shared by validate2.c and
 * validate3.c. Static inline: each translation unit gets
 * its own copy, no link surface. */
#include "event.h"
#include "hex.h"
#include <ctype.h>
#include <string.h>

static inline int vh_hexn(const char *u,size_t n){
  if(strlen(u)!=n) return 0;
  for(size_t i=0;i<n;i++){
    char c=u[i];
    if(!((c>='0'&&c<='9')||(c>='a'&&c<='f'))) return 0;
  }
  return 1;
}
static inline int vh_hex64(const char *u){ return vh_hexn(u,64); }
static inline int vh_uint(const char *u,long long max,long long *out){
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
static inline int vh_ws_url(const char *u){
  size_t n=strlen(u);
  if(!strncmp(u,"wss://",6)) return n>6&&!strchr(u,' ');
  if(!strncmp(u,"ws://",5)) return n>5&&!strchr(u,' ');
  return 0;
}
static inline int vh_http_url(const char *u){
  const char *host=NULL;
  if(!strncmp(u,"https://",8)) host=u+8;
  else if(!strncmp(u,"http://",7)) host=u+7;
  else return 0;
  return *host&&*host!='/'&&!strchr(u,' ');
}
/* Git clone URL: http(s)/git/ssh scheme URL, or the
 * scp-like form user@host:path. No spaces either way. */
static inline int vh_git_url(const char *u){
  if(!*u||strchr(u,' ')) return 0;
  static const char *schemes[]=
    {"https://","http://","git://","ssh://","git+ssh://",NULL};
  for(int i=0;schemes[i];i++){
    size_t n=strlen(schemes[i]);
    if(!strncmp(u,schemes[i],n)) return u[n]&&u[n]!='/';
  }
  const char *at=strchr(u,'@');
  const char *colon=at?strchr(at,':'):NULL;
  return at&&at!=u&&colon&&colon>at+1&&colon[1];
}
static inline int vh_trimmed_nonempty(const char *u){
  for(;*u;u++) if(!isspace((unsigned char)*u)) return 1;
  return 0;
}
static inline int vh_count(const event *ev,const char *name){
  int n=0;
  for(int i=0;i<ev->ntags;i++)
    if(!strcmp(ev->tags[i].name,name)) n++;
  return n;
}
static inline const tagv *vh_first(const event *ev,const char *name){
  for(int i=0;i<ev->ntags;i++)
    if(!strcmp(ev->tags[i].name,name)) return &ev->tags[i];
  return NULL;
}
/* Addressable coordinate "kind:pubkey:d". Returns the kind
 * or -1; pub_out (65 bytes) and d_out (pointer into v) are
 * filled when non-NULL. */
static inline long long vh_coord(const char *v,char *pub_out,
                                 const char **d_out){
  const char *c1=strchr(v,':');
  if(!c1||c1==v) return -1;
  char kbuf[16];
  size_t kl=(size_t)(c1-v);
  if(kl>=sizeof kbuf) return -1;
  memcpy(kbuf,v,kl); kbuf[kl]=0;
  long long kind;
  if(!vh_uint(kbuf,65535,&kind)) return -1;
  if(strlen(c1+1)<65||c1[65]!=':') return -1;
  char pub[65]; memcpy(pub,c1+1,64); pub[64]=0;
  if(!vh_hex64(pub)) return -1;
  if(pub_out) memcpy(pub_out,pub,65);
  if(d_out) *d_out=c1+66;
  return kind;
}
static inline void vh_author(const event *ev,char out[65]){
  hex_encode(ev->pub,32,out);
}
/* Strict base64 decoded length, or -1 when malformed. */
static inline long vh_b64_len(const char *s){
  size_t n=strlen(s);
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
/* NIP-44 v2 payload: version byte 2, 32-byte nonce, padded
 * ciphertext (>=32), 32-byte MAC. */
static inline int vh_nip44_payload(const char *content){
  if(vh_b64_len(content)<97) return 0;
  /* First base64 group decodes to version+nonce start. */
  int v[4];
  for(int j=0;j<4;j++){
    char c=content[j];
    if(c>='A'&&c<='Z') v[j]=c-'A';
    else if(c>='a'&&c<='z') v[j]=c-'a'+26;
    else if(c>='0'&&c<='9') v[j]=c-'0'+52;
    else if(c=='+') v[j]=62;
    else if(c=='/') v[j]=63;
    else return 0;
  }
  return (v[0]<<2|v[1]>>4)==2;
}
#endif
