/* NIP-98 HTTP authorization + management RPC endpoint.
 * See httpauth.h. */
#define _GNU_SOURCE
#include "httpauth.h"
#include "admin.h"
#include "buf.h"
#include "event.h"
#include "hex.h"
#include "options.h"
#include "sha256.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int b64_value(char c){
  if(c>='A'&&c<='Z') return c-'A';
  if(c>='a'&&c<='z') return c-'a'+26;
  if(c>='0'&&c<='9') return c-'0'+52;
  if(c=='+') return 62;
  if(c=='/') return 63;
  return -1;
}
/* Decode strict base64 into a fresh NUL-terminated buffer. */
static char *b64_decode(const char *s,size_t *outlen){
  size_t n=strlen(s);
  if(!n||n%4) return NULL;
  size_t pad=0;
  if(s[n-1]=='=') pad++;
  if(n>1&&s[n-2]=='=') pad++;
  char *out=malloc(n/4*3+1);
  if(!out) return NULL;
  size_t o=0;
  for(size_t i=0;i<n;i+=4){
    int v[4];
    for(int j=0;j<4;j++){
      if(s[i+j]=='=') v[j]=0;
      else if((v[j]=b64_value(s[i+j]))<0){ free(out); return NULL; }
    }
    out[o++]=(char)(v[0]<<2|v[1]>>4);
    if(i+4<n||pad<2) out[o++]=(char)(v[1]<<4|v[2]>>2);
    if(i+4<n||pad<1) out[o++]=(char)(v[2]<<6|v[3]);
  }
  out[o]=0;
  if(outlen) *outlen=o;
  return out;
}

static int is_admin(const uint8_t pub[32]){
  const char *list=options_admins_csv();
  if(!list) list=getenv("NOSTRC_ADMINS");
  if(!list) return 0;
  char hex[65];
  hex_encode(pub,32,hex);
  const char *p=list;
  while(*p){
    while(*p==' '||*p==','||*p==';'||*p=='\t') p++;
    const char *start=p;
    while(*p&&*p!=' '&&*p!=','&&*p!=';'&&*p!='\t') p++;
    if((size_t)(p-start)==64&&!strncasecmp(start,hex,64))
      return 1;
  }
  return 0;
}

/* The token u tag must name this exact request: scheme
 * ws/wss/http/https, the authority the client addressed
 * (Host header, or the configured public URL authority),
 * and the same path+query as the request target. A bare
 * authority means path "/". */
static int url_matches(const char *u,const char *target,
                       const char *host){
  const char *auth=NULL;
  if(!strncmp(u,"https://",8)) auth=u+8;
  else if(!strncmp(u,"http://",7)) auth=u+7;
  else if(!strncmp(u,"wss://",6)) auth=u+6;
  else if(!strncmp(u,"ws://",5)) auth=u+5;
  else return 0;
  const char *slash=strchr(auth,'/');
  const char *query=strchr(auth,'?');
  const char *auth_end=slash?slash:(query?query:auth+strlen(auth));
  size_t auth_len=(size_t)(auth_end-auth);
  int auth_ok=host&&strlen(host)==auth_len&&
              !strncasecmp(auth,host,auth_len);
  if(!auth_ok){
    const char *pub=options_public_url();
    if(!pub) pub=getenv("NOSTRC_URL");
    if(pub){
      const char *pa=strstr(pub,"://");
      pa=pa?pa+3:pub;
      const char *ps=strchr(pa,'/');
      size_t plen=ps?(size_t)(ps-pa):strlen(pa);
      auth_ok=plen==auth_len&&!strncasecmp(auth,pa,auth_len);
    }
  }
  if(!auth_ok) return 0;
  const char *path=slash?slash:"/";
  if(slash) return !strcmp(path,target);
  /* No path in u: only "/" plus the query, if any. */
  if(!query) return !strcmp(target,"/");
  return target[0]=='/'&&!strcmp(target+1,query);
}

static int reply_json(char *reply,size_t cap,const char *json){
  snprintf(reply,cap,"%s",json);
  return 0;
}

int httpauth_rpc(const char *method,const char *target,
                 const char *host,const char *auth_header,
                 const char *body,size_t bodylen,
                 char *reply,size_t cap){
  reply_json(reply,cap,
    "{\"result\":null,\"error\":\"unauthorized\"}");
  if(!auth_header||strncmp(auth_header,"Nostr ",6)) return 401;
  size_t rawlen=0;
  char *raw=b64_decode(auth_header+6,&rawlen);
  if(!raw) return 401;
  yyjson_doc *doc=yyjson_read(raw,rawlen,0);
  free(raw);
  if(!doc) return 401;
  event ev;
  memset(&ev,0,sizeof ev);
  int ok=0;
  if(!event_parse(yyjson_doc_get_root(doc),&ev)&&
     ev.kind==27235&&ev.content&&!ev.content[0]&&
     !event_verify(yyjson_doc_get_root(doc),&ev)){
    int64_t now=(int64_t)time(NULL);
    ok=ev.created>=now-60&&ev.created<=now+60&&is_admin(ev.pub);
    const char *u=NULL,*m=NULL,*payload=NULL;
    int nu=0,nm=0,np=0;
    for(int i=0;ok&&i<ev.ntags;i++){
      if(!strcmp(ev.tags[i].name,"u")){ u=ev.tags[i].value; nu++; }
      else if(!strcmp(ev.tags[i].name,"method")){
        m=ev.tags[i].value; nm++;
      }else if(!strcmp(ev.tags[i].name,"payload")){
        payload=ev.tags[i].value; np++;
      }
    }
    ok=ok&&nu==1&&nm==1&&np<=1&&
       url_matches(u,target,host)&&!strcmp(m,method);
    if(ok&&(bodylen||np)){
      uint8_t digest[32];
      char hex[65];
      sha256(body,bodylen,digest);
      hex_encode(digest,32,hex);
      ok=np==1&&!strcmp(payload,hex);
    }
  }
  event_free(&ev);
  yyjson_doc_free(doc);
  if(!ok) return 401;

  /* Authenticated: serve the RPC method. */
  yyjson_doc *req=yyjson_read(body,bodylen,0);
  yyjson_val *root=req?yyjson_doc_get_root(req):NULL;
  yyjson_val *meth=yyjson_is_obj(root)?
    yyjson_obj_get(root,"method"):NULL;
  if(!yyjson_is_str(meth)){
    if(req) yyjson_doc_free(req);
    reply_json(reply,cap,
      "{\"result\":null,\"error\":\"malformed request\"}");
    return 400;
  }
  yyjson_val *params=yyjson_obj_get(root,"params");
  buf out; buf_init(&out);
  int status=admin_rpc(yyjson_get_str(meth),params,&out);
  yyjson_doc_free(req);
  if(out.len>=cap){
    /* Reply does not fit the caller's buffer: say so
     * instead of truncating into invalid JSON. */
    buf_free(&out);
    reply_json(reply,cap,
      "{\"result\":null,\"error\":\"reply too large\"}");
    return 500;
  }
  memcpy(reply,out.p,out.len);
  reply[out.len]=0;
  buf_free(&out);
  return status;
}
