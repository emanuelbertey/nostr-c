/* NIP-42 authentication: per-connection challenge and
 * authenticated pubkeys. The relay issues a challenge when
 * a client asks for private kinds, publishes a protected
 * or owner-only event, or sends AUTH first; the client
 * answers with a signed kind 22242 event carrying that
 * challenge and a relay tag. */
#include "server.h"
#include "hex.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#else
#include <windows.h>
#include <bcrypt.h>
#endif

void auth_conn_init(conn *c){
  pthread_mutex_init(&c->auth_mu,NULL);
  c->challenge[0]=0;
  c->authed=NULL; c->nauthed=0; c->cap_authed=0;
}
void auth_conn_free(conn *c){
  free(c->authed); c->authed=NULL;
  pthread_mutex_destroy(&c->auth_mu);
}
static void random_bytes(uint8_t *out,size_t n){
#ifndef _WIN32
  int fd=open("/dev/urandom",O_RDONLY);
  if(fd>=0){
    size_t got=0;
    while(got<n){
      ssize_t r=read(fd,out+got,n-got);
      if(r<=0) break;
      got+=(size_t)r;
    }
    close(fd);
    if(got==n) return;
  }
#else
  if(BCryptGenRandom(NULL,out,(ULONG)n,
                     BCRYPT_USE_SYSTEM_PREFERRED_RNG)==0) return;
#endif
  /* Fallback: time + address mixing (challenge only). */
  uint64_t x=(uint64_t)time(NULL)*2654435761ULL^(uintptr_t)out;
  for(size_t i=0;i<n;i++){ x^=x<<13; x^=x>>7; x^=x<<17; out[i]=(uint8_t)x; }
}
/* Send ["AUTH", challenge], issuing one if needed. The
 * same challenge stays valid for the connection so a
 * client can authenticate more than one pubkey. */
void auth_issue_challenge(conn *c){
  char challenge[65];
  pthread_mutex_lock(&c->auth_mu);
  if(!c->challenge[0]){
    uint8_t raw[32];
    random_bytes(raw,sizeof raw);
    hex_encode(raw,32,c->challenge);
  }
  memcpy(challenge,c->challenge,sizeof challenge);
  pthread_mutex_unlock(&c->auth_mu);
  char msg[96];
  int n=snprintf(msg,sizeof msg,"[\"AUTH\",\"%s\"]",challenge);
  conn_send(c,msg,(size_t)n);
}
int auth_is_authed(conn *c,const uint8_t pub[32]){
  int found=0;
  pthread_mutex_lock(&c->auth_mu);
  for(int i=0;i<c->nauthed;i++)
    if(!memcmp(c->authed[i],pub,32)) found=1;
  pthread_mutex_unlock(&c->auth_mu);
  return found;
}
int auth_any(conn *c){
  pthread_mutex_lock(&c->auth_mu);
  int any=c->nauthed>0;
  pthread_mutex_unlock(&c->auth_mu);
  return any;
}
viewer auth_snapshot(conn *c){
  viewer v={NULL,0};
  pthread_mutex_lock(&c->auth_mu);
  if(c->nauthed){
    v.pubs=malloc((size_t)c->nauthed*sizeof(*v.pubs));
    memcpy(v.pubs,c->authed,(size_t)c->nauthed*sizeof(*v.pubs));
    v.n=c->nauthed;
  }
  pthread_mutex_unlock(&c->auth_mu);
  return v;
}
/* Record an authenticated pubkey (called by relay.c after
 * validating the AUTH event). */
void auth_record(conn *c,const uint8_t pub[32]);
void auth_record(conn *c,const uint8_t pub[32]){
  pthread_mutex_lock(&c->auth_mu);
  for(int i=0;i<c->nauthed;i++)
    if(!memcmp(c->authed[i],pub,32)){
      pthread_mutex_unlock(&c->auth_mu);
      return;
    }
  if(c->nauthed==c->cap_authed){
    c->cap_authed=c->cap_authed?c->cap_authed*2:4;
    c->authed=realloc(c->authed,(size_t)c->cap_authed*sizeof(*c->authed));
  }
  memcpy(c->authed[c->nauthed++],pub,32);
  pthread_mutex_unlock(&c->auth_mu);
}
const char *auth_challenge(conn *c,char out[65]);
const char *auth_challenge(conn *c,char out[65]){
  pthread_mutex_lock(&c->auth_mu);
  memcpy(out,c->challenge,65);
  pthread_mutex_unlock(&c->auth_mu);
  return out[0]?out:NULL;
}
