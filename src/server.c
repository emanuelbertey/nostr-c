#define _GNU_SOURCE
/* TCP server: platform net loops (epoll on Linux) accept
 * and read; pipeline pools verify, write and query.
 * Connections are data watched by net threads, never a
 * thread each. HTTP NIP-11 and WebSocket upgrade share
 * the port. */
#include "server.h"
#include "admin.h"
#include "groups.h"
#include "buf.h"
#include "identity.h"
#include "options.h"
#include "pow.h"
#include "httpauth.h"
#include "ws.h"
#include "../include/nostrc.h"
#include "compat.h"
#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#endif
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <sys/socket.h>
#include <unistd.h>
#endif
#include <time.h>

/* Built per request: name/description/icon can change
 * through the NIP-86 RPC, and limitation.min_pow_difficulty
 * reflects the configured NIP-13 minimum (0 when none).
 * Explicit options win over the RPC-set values.
 * Caller frees. */
static char *nip11_json(void){
  char *name=options_name()?strdup(options_name())
                           :admin_info("name");
  char *desc=options_description()?strdup(options_description())
                                 :admin_info("description");
  char *icon=options_icon_url()?strdup(options_icon_url())
                               :admin_info("icon");
  const char *contact=options_contact();
  char pubhex[65]="";
  if(identity_ready()) identity_pubkey_hex(pubhex);
  buf b; buf_init(&b);
  buf_adds(&b,"{\"name\":\"");
  buf_json_escape(&b,name?name:"nostr+c");
  buf_adds(&b,"\",\"description\":\"");
  buf_json_escape(&b,desc?desc:"minimal Nostr relay in C");
  buf_addc(&b,'"');
  /* contact/icon always present (empty / placeholder
   * URL when unset) so strict NIP-11 schema validators
   * that require every field pass. */
  buf_adds(&b,",\"icon\":\"");
  buf_json_escape(&b,icon?icon:"https://example.com/icon.png");
  buf_addc(&b,'"');
  buf_adds(&b,",\"contact\":\"");
  buf_json_escape(&b,contact?contact:"");
  buf_addc(&b,'"');
  if(pubhex[0]){
    buf_adds(&b,",\"pubkey\":\"");
    buf_adds(&b,pubhex);
    buf_adds(&b,"\",\"self\":\"");
    buf_adds(&b,pubhex);
    buf_addc(&b,'"');
  }
  char tail[1536];
  snprintf(tail,sizeof tail,
    ",\"software\":\"nostr+c\",\"version\":\"0.1.2\","
    "\"supported_nips\":[1,2,3,4,5,7,8,9,10,11,12,13,14,15,16,17,18,20,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,42,43,45,46,47,48,50,51,52,53,54,55,56,57,58,59,60,61,62,64,65,66,67,68,69,70,71,72,73,75,77,78,82,84,85,86,87,88,89,90,92,94,96,98,99],"
    "\"supported_nip_extensions\":[\"5A\",\"7D\",\"A0\",\"A3\",\"A4\",\"B0\",\"B7\",\"C0\",\"C7\",\"CC\",\"CD\",\"F4\"],"
    "\"retention\":[],\"relay_country\":[],"
    "\"language_tags\":[],\"tags\":[],"
    "\"posting_policy\":\"https://example.com/policy\","
    "\"payments_url\":\"https://example.com/payments\","
    "\"fees\":{},"
    "\"limitation\":{\"max_message_length\":262144,"
    "\"max_subscriptions\":200,\"max_filters\":50,"
    "\"max_limit\":5000,\"max_subid_length\":64,"
    "\"max_event_tags\":2000,\"max_content_length\":262144,"
    "\"min_pow_difficulty\":%d,"
    "\"auth_required\":false,\"payment_required\":false,"
    "\"restricted_writes\":false,"
    "\"created_at_lower_limit\":315360000,"
    "\"created_at_upper_limit\":900}}",
    pow_min_difficulty());
  buf_adds(&b,tail);
  buf_addc(&b,0);
  free(name); free(desc); free(icon);
  return b.p;
}

void conn_ref(conn *c){ __sync_fetch_and_add(&c->refs,1); }
static void conn_cleanup(conn *c);
void conn_unref(conn *c){
  if(__sync_fetch_and_sub(&c->refs,1)==1) conn_cleanup(c);
}
/* Queue this conn for output flushing by its net loop. */
void conn_mark_dirty(conn *c){
  nostrc_relay *r=c->relay;
  int added=0;
  pthread_mutex_lock(&r->dirty_mu);
  if(!c->in_dirty&&!c->read_closed&&r->dirty_heads){
    c->in_dirty=1;
    conn_ref(c);
    c->next_dirty=r->dirty_heads[c->net_idx];
    r->dirty_heads[c->net_idx]=c;
    added=1;
  }
  pthread_mutex_unlock(&r->dirty_mu);
  /* Wake only on the empty->nonempty transition: waking
   * per fanout delivery was an eventfd write per message. */
  if(added&&c->loop) net_wake(c->loop);
}
/* net_mod only on state change: flush_dirty used to pay
 * an epoll_ctl per connection per flush round (~21k/s in
 * fanout) even when nothing changed. Net thread only. */
static void conn_net_mod(conn *c,int want_read,int want_write){
  if(c->net_want_read==want_read&&c->net_want_write==want_write) return;
  c->net_want_read=want_read; c->net_want_write=want_write;
  net_mod(c->loop,c->fd,c,want_read,want_write);
}
/* Pending output is out[out_off..len). The offset avoids
 * memmoving the unsent tail on every partial send: with a
 * slow subscriber that tail is large, and fanout appends
 * paid a copy of it per delivery. Compaction happens once
 * when appending needs the room. write_mu held. */
static size_t out_pending_locked(conn *c){
  return c->out.len-c->out_off;
}
size_t conn_out_pending(conn *c){
  pthread_mutex_lock(&c->write_mu);
  size_t n=out_pending_locked(c);
  pthread_mutex_unlock(&c->write_mu);
  return n;
}
static void out_compact_locked(conn *c,size_t need){
  if(!c->out_off) return;
  if(c->out_off==c->out.len){ c->out.len=0; c->out_off=0; return; }
  if(c->out.len+need<=c->out.cap&&c->out_off<65536) return;
  memmove(c->out.p,c->out.p+c->out_off,out_pending_locked(c));
  c->out.len-=c->out_off;
  c->out_off=0;
}
static void out_add_locked(conn *c,const void *data,size_t len){
  out_compact_locked(c,len);
  buf_add(&c->out,data,len);
}
void conn_append_frame(conn *c,int opcode,const char *data,size_t len){
  unsigned char hdr[10];
  int hlen=2;
  hdr[0]=0x80|opcode;
  if(len<126) hdr[1]=len;
  else if(len<65536){ hdr[1]=126; hdr[2]=len>>8; hdr[3]=len; hlen=4; }
  else { hdr[1]=127; for(int i=0;i<8;i++) hdr[2+i]=(len>>(56-8*i))&0xff; hlen=10; }
  pthread_mutex_lock(&c->write_mu);
  out_compact_locked(c,hlen+len);
  buf_reserve(&c->out,hlen+len);
  buf_add(&c->out,hdr,hlen);
  buf_add(&c->out,data,len);
  pthread_mutex_unlock(&c->write_mu);
  conn_mark_dirty(c);
}

/* Flush pending output without holding write_mu across
 * send: swap the pending buffer out under write_mu, send
 * from the spare, and prepend any unsent remainder.
 * Holding write_mu across send made every fanout append
 * queue behind the net thread's send (and vice versa):
 * measured flush 42 us and append 18 us of wall time per
 * delivery in fanout, mostly lock wait. flush_mu keeps
 * one flusher per conn so frame order is preserved;
 * appends during a send land in the fresh out buffer and
 * go after the remainder. Returns bytes left pending. */
static size_t flush_out(conn *c){
  pthread_mutex_lock(&c->write_mu);
  if(out_pending_locked(c)==0){
    pthread_mutex_unlock(&c->write_mu);
    return 0;
  }
  /* Move pending bytes to spare (compacting the offset). */
  buf tmp=c->spare;
  c->spare=c->out;
  c->out=tmp;
  c->out.len=0;
  size_t off=c->out_off;
  c->out_off=0;
  pthread_mutex_unlock(&c->write_mu);
  size_t sent=off;
  while(sent<c->spare.len){
    ssize_t n=send(c->fd,c->spare.p+sent,
                   (int)(c->spare.len-sent),MSG_DONTWAIT);
    if(n<0){
      if(sock_would_block()) break;
      if(sock_interrupted()) continue;
      c->dead=1; break;
    }
    if(n==0) break;
    sent+=(size_t)n;
  }
  size_t left=c->spare.len-sent;
  if(left){
    pthread_mutex_lock(&c->write_mu);
    /* Prepend remainder before anything appended since. */
    out_compact_locked(c,left);
    buf_reserve(&c->out,left);
    memmove(c->out.p+left,c->out.p,c->out.len);
    memcpy(c->out.p,c->spare.p+sent,left);
    c->out.len+=left;
    pthread_mutex_unlock(&c->write_mu);
  }
  c->spare.len=0;
  return conn_out_pending(c);
}
void conn_flush(conn *c){
  pthread_mutex_lock(&c->flush_mu);
  flush_out(c);
  pthread_mutex_unlock(&c->flush_mu);
}
int conn_writev(conn *c,struct iovec *iov,int niov){
  pthread_mutex_lock(&c->flush_mu);
  if(c->dead){ pthread_mutex_unlock(&c->flush_mu); return -1; }
  if(flush_out(c)>0){
    /* Socket full: keep order by buffering this batch too
     * (the rare copy path). */
    size_t total=0;
    for(int i=0;i<niov;i++) total+=iov[i].iov_len;
    pthread_mutex_lock(&c->write_mu);
    out_compact_locked(c,total);
    buf_reserve(&c->out,total);
    for(int i=0;i<niov;i++)
      buf_add(&c->out,iov[i].iov_base,iov[i].iov_len);
    if(out_pending_locked(c)>8*1024*1024) c->dead=1;
    int dead=c->dead;
    pthread_mutex_unlock(&c->write_mu);
    pthread_mutex_unlock(&c->flush_mu);
    conn_mark_dirty(c);
    return dead?-1:0;
  }
  int idx=0;
  while(idx<niov){
    if(iov[idx].iov_len==0){ idx++; continue; }
    ssize_t n=sock_sendv(c->fd,iov+idx,niov-idx);
    if(n<0){
      if(sock_interrupted()) continue;
      if(sock_would_block()){
        size_t total=0;
        for(int i=idx;i<niov;i++) total+=iov[i].iov_len;
        pthread_mutex_lock(&c->write_mu);
        out_compact_locked(c,total);
        buf_reserve(&c->out,total);
        for(int i=idx;i<niov;i++)
          buf_add(&c->out,iov[i].iov_base,iov[i].iov_len);
        if(out_pending_locked(c)>8*1024*1024) c->dead=1;
        pthread_mutex_unlock(&c->write_mu);
        break;
      }
      c->dead=1; break;
    }
    if(n==0) break;
    size_t adv=(size_t)n;
    while(idx<niov&&adv){
      if(adv>=iov[idx].iov_len){ adv-=iov[idx].iov_len; idx++; }
      else {
        iov[idx].iov_base=(char*)iov[idx].iov_base+adv;
        iov[idx].iov_len-=adv; adv=0;
      }
    }
  }
  int dead=c->dead;
  int pending=conn_out_pending(c)>0;
  pthread_mutex_unlock(&c->flush_mu);
  if(pending) conn_mark_dirty(c);
  return dead?-1:0;
}
void conn_append_parts_ex(conn *c,struct iovec *parts,int nparts,
                          int flush_big){
  __sync_fetch_and_add(&c->relay->appends,1);
  size_t len=0;
  for(int i=0;i<nparts;i++) len+=parts[i].iov_len;
  unsigned char hdr[10];
  int hlen=ws_frame_header(hdr,len);
  pthread_mutex_lock(&c->write_mu);
  out_compact_locked(c,hlen+len);
  buf_reserve(&c->out,hlen+len);
  buf_add(&c->out,hdr,hlen);
  for(int i=0;i<nparts;i++)
    buf_add(&c->out,parts[i].iov_base,parts[i].iov_len);
  if(out_pending_locked(c)>8*1024*1024) c->dead=1; /* slow consumer */
  int big=out_pending_locked(c)>65536;
  pthread_mutex_unlock(&c->write_mu);
  /* Large REQ answers (time_window ~200 KB) start going
   * out while the query still builds the rest, instead
   * of buffering the whole answer then flushing. Fanout
   * must not flush here: the write thread would pay a
   * send (and, for a slow subscriber, a scan of its
   * whole backlog) per delivery, serializing every
   * other delivery behind it. The net loop flushes
   * dirty conns on wakeup. */
  if(flush_big==2||(flush_big&&big)) conn_flush(c);
  else conn_mark_dirty(c);
}
void conn_append_parts(conn *c,struct iovec *parts,int nparts){
  conn_append_parts_ex(c,parts,nparts,1);
}
/* Append only; the net loop flushes on wakeup, so pipelined
 * OKs appended by one write task go out together. */
int conn_send(conn *c,const char *data,size_t len){
  struct iovec part={(void*)data,len};
  conn_append_parts(c,&part,1);
  return c->dead?-1:0;
}

/* ---- net stage ---- */
typedef struct { nostrc_relay *r; int idx; } net_arg;

static const char *header_value(const char *headers,const char *name,
                                char *value,size_t vcap){
  size_t nlen=strlen(name);
  const char *p=headers;
  while((p=strcasestr(p,name))!=NULL){
    if((p==headers||p[-1]=='\n')&&p[nlen]==':'){
      p+=nlen+1;
      while(*p==' ') p++;
      size_t i=0;
      while(p[i]&&p[i]!='\r'&&p[i]!='\n'&&i<vcap-1){ value[i]=p[i]; i++; }
      value[i]=0;
      return value;
    }
    p+=nlen;
  }
  return NULL;
}
static void conn_read_close(conn *c){
  if(c->read_closed) return;
  c->read_closed=1;
  if(c->read_paused){
    c->read_paused=0;
    __sync_fetch_and_sub(&c->relay->paused_count,1);
  }
  c->dead=1;
  if(c->loop) net_del(c->loop,c->fd);
  shutdown(c->fd,SHUT_RDWR);
  conn_unref(c); /* net ref; jobs may still hold refs */
}
static void conn_cleanup(conn *c){
  nostrc_relay *r=c->relay;
  relay_conn_closed(c);
  pthread_mutex_lock(&r->conns_mu);
  conn **pp=&r->all_conns;
  while(*pp&&*pp!=c) pp=&(*pp)->next_all;
  if(*pp) *pp=c->next_all;
  pthread_mutex_unlock(&r->conns_mu);
  auth_conn_free(c);
  free(c->invite_event);
  buf_free(&c->out);
  buf_free(&c->spare);
  buf_free(&c->in);
  buf_free(&c->parser.frag);
  sock_close(c->fd);
  pthread_mutex_destroy(&c->write_mu);
  free(c);
}
/* Returns 0 ok, -1 close. Net thread only. */
static int conn_process_http(conn *c){
  char *end=strstr(c->in.p,"\r\n\r\n");
  if(!end){
    if(c->in.len>65536) return -1;
    return 0;
  }
  size_t hlen=(end+4)-c->in.p;
  char saved=c->in.p[hlen-2];
  c->in.p[hlen-2]=0;
  /* NIP-86 blockip: a blocked address gets in neither
   * over HTTP nor WebSocket. Behind a local reverse proxy
   * the peer is always loopback, so the real address is
   * taken from X-Forwarded-For only then. */
  {
    char xff[256]="";
    const char *ip=c->ip;
    if((!strcmp(ip,"127.0.0.1")||!strcmp(ip,"::1"))&&
       header_value(c->in.p,"X-Forwarded-For",xff,sizeof xff)){
      char *comma=strchr(xff,',');
      if(comma) *comma=0;
      ip=xff;
    }
    if(admin_ip_blocked(ip)){
      c->in.p[hlen-2]=saved;
      const char *reply=
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n"
        "Connection: close\r\n\r\n";
      pthread_mutex_lock(&c->write_mu);
      out_add_locked(c,reply,strlen(reply));
      pthread_mutex_unlock(&c->write_mu);
      c->state=2;
      c->close_after_flush=1;
      conn_mark_dirty(c);
      memmove(c->in.p,c->in.p+hlen,c->in.len-hlen);
      c->in.len-=hlen;
      return 0;
    }
  }
  char upgrade[128],key[256];
  const char *up=header_value(c->in.p,"Upgrade",upgrade,sizeof upgrade);
  int is_ws=up&&strcasestr(up,"websocket")&&
            header_value(c->in.p,"Sec-WebSocket-Key",key,sizeof key);
  /* Management RPC (NIP-98 auth): POST with the RPC
   * content type. Wait for the whole body before
   * answering; the payload hash covers it. */
  char method[16]="",target[2048]="";
  char ctype[128]="",host[512]="",auth[8192]="",clen[32]="";
  int is_rpc=0;
  size_t bodylen=0;
  if(!is_ws&&sscanf(c->in.p,"%15s %2047s",method,target)==2&&
     !strcmp(method,"POST")&&
     header_value(c->in.p,"Content-Type",ctype,sizeof ctype)&&
     strcasestr(ctype,"application/nostr+json+rpc")){
    is_rpc=1;
    header_value(c->in.p,"Host",host,sizeof host);
    header_value(c->in.p,"Authorization",auth,sizeof auth);
    if(header_value(c->in.p,"Content-Length",clen,sizeof clen))
      bodylen=(size_t)strtoull(clen,NULL,10);
    if(bodylen>1048576){ c->in.p[hlen-2]=saved; return -1; }
    if(c->in.len<hlen+bodylen){ c->in.p[hlen-2]=saved; return 0; }
  }
  c->in.p[hlen-2]=saved;
  if(is_ws){
    char accept[64];
    ws_accept_key(key,accept,sizeof accept);
    char reply[512];
    int n=snprintf(reply,sizeof reply,
      "HTTP/1.1 101 Switching Protocols\r\n"
      "Upgrade: websocket\r\nConnection: Upgrade\r\n"
      "Sec-WebSocket-Accept: %s\r\n\r\n",accept);
    pthread_mutex_lock(&c->write_mu);
    /* handshake reply goes before any framed output */
    out_add_locked(c,reply,n);
    pthread_mutex_unlock(&c->write_mu);
    conn_mark_dirty(c);
    c->state=1;
    /* NIP-42: challenge on connect, so clients that
     * authenticate up front (and auditors) can. Public
     * REQs are still served without AUTH. */
    auth_issue_challenge(c);
  } else if(is_rpc){
    /* List replies can be long: heap buffer, not stack. */
    size_t cap=262144;
    char *json=malloc(cap);
    int status=httpauth_rpc(method,target,host,auth,
                            c->in.p+hlen,bodylen,json,cap);
    const char *text=status==200?"OK":
                     status==401?"Unauthorized":
                     status==403?"Forbidden":
                     status==500?"Internal Server Error":
                     "Bad Request";
    char head[512];
    int n=snprintf(head,sizeof head,
      "HTTP/1.1 %d %s\r\n"
      "Content-Type: application/nostr+json+rpc\r\n"
      "Access-Control-Allow-Origin: *\r\n"
      "Content-Length: %zu\r\nConnection: close\r\n\r\n",
      status,text,strlen(json));
    pthread_mutex_lock(&c->write_mu);
    out_add_locked(c,head,n);
    out_add_locked(c,json,strlen(json));
    pthread_mutex_unlock(&c->write_mu);
    free(json);
    c->state=2;
    c->close_after_flush=1;
    conn_mark_dirty(c);
    memmove(c->in.p,c->in.p+hlen+bodylen,
            c->in.len-hlen-bodylen);
    c->in.len-=hlen+bodylen;
    return 0;
  } else {
    char *info=nip11_json();
    char head[512];
    int n=snprintf(head,sizeof head,
      "HTTP/1.1 200 OK\r\nContent-Type: application/nostr+json\r\n"
      "Access-Control-Allow-Origin: *\r\n"
      "Content-Length: %zu\r\nConnection: close\r\n\r\n",
      strlen(info));
    pthread_mutex_lock(&c->write_mu);
    out_add_locked(c,head,n);
    out_add_locked(c,info,strlen(info));
    pthread_mutex_unlock(&c->write_mu);
    free(info);
    c->state=2;
    c->close_after_flush=1;
    conn_mark_dirty(c);
  }
  memmove(c->in.p,c->in.p+hlen,c->in.len-hlen);
  c->in.len-=hlen;
  return 0;
}
static int conn_process_ws(conn *c){
  for(;;){
    char *msg=NULL; size_t len=0; int opcode=0;
    int rc=ws_parse_next(&c->parser,&c->in,&msg,&len,&opcode);
    if(rc==0) return 0;
    if(rc<0) return -1;
    if(rc==2){ /* ping -> pong */
      conn_append_frame(c,10,msg,len);
      free(msg);
      continue;
    }
    relay_submit(c,msg,len);
    /* Backpressure: stop reading a conn whose pipeline
     * queue grows past the cap; net loop resumes it. */
    if(c->queued>8192&&!c->read_paused){
      c->read_paused=1;
      __sync_fetch_and_add(&c->relay->paused_count,1);
      conn_net_mod(c,0,1);
      return 0;
    }
  }
}
static void conn_readable(conn *c){
  char chunk[65536];
  size_t budget=1<<20;
  while(budget){
    ssize_t n=recv(c->fd,chunk,(int)sizeof chunk,0);
    if(n<0){
      if(sock_interrupted()) continue;
      if(sock_would_block()) return;
      conn_read_close(c); return;
    }
    if(n==0){ conn_read_close(c); return; }
    budget-=(size_t)n>budget?budget:(size_t)n;
    buf_add(&c->in,chunk,n);
    buf_addc(&c->in,0); c->in.len--; /* keep NUL for strstr */
    int rc=c->state==0?conn_process_http(c):0;
    if(rc==0&&c->state==1) rc=conn_process_ws(c);
    if(rc<0){ conn_read_close(c); return; }
    if(c->read_paused) return;
    if((size_t)n<sizeof chunk) return;
  }
}
static void flush_dirty(nostrc_relay *r,net_loop *loop,int idx){
  for(;;){
    pthread_mutex_lock(&r->dirty_mu);
    conn *c=r->dirty_heads[idx];
    if(c){
      r->dirty_heads[idx]=c->next_dirty;
      c->in_dirty=0; c->next_dirty=NULL;
    }
    pthread_mutex_unlock(&r->dirty_mu);
    if(!c) return;
    if(!c->read_closed){
      conn_flush(c);
      if(conn_out_pending(c)>0){
        conn_net_mod(c,!c->read_paused,1);
        /* EPOLLOUT (level-triggered) retries the flush */
      } else {
        conn_net_mod(c,!c->read_paused,0);
        if(c->close_after_flush) conn_read_close(c);
      }
    }
    conn_unref(c);
  }
}
static void accept_all(nostrc_relay *r,net_loop *loop,int listen_fd,int idx){
  for(;;){
#ifdef _WIN32
    int fd=(int)(uintptr_t)accept((SOCKET)(uintptr_t)listen_fd,NULL,NULL);
#else
    int fd=accept4(listen_fd,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);
#endif
    if(fd<0) return;
    net_set_nonblocking(fd);
    int sndbuf=1<<20;
    setsockopt(fd,SOL_SOCKET,SO_SNDBUF,(const char*)&sndbuf,sizeof sndbuf);
    conn *c=calloc(1,sizeof(conn));
    c->fd=fd; c->relay=r; c->loop=loop; c->net_idx=idx; c->refs=1;
    {
      struct sockaddr_in peer;
      socklen_t plen=sizeof peer;
      if(!getpeername(fd,(struct sockaddr*)&peer,&plen))
        inet_ntop(AF_INET,&peer.sin_addr,c->ip,sizeof c->ip);
    }
    c->net_want_read=1; c->net_want_write=0;
    pthread_mutex_init(&c->write_mu,NULL);
    auth_conn_init(c);
    pthread_mutex_init(&c->flush_mu,NULL);
    buf_init(&c->out); buf_init(&c->spare); buf_init(&c->in); buf_init(&c->parser.frag);
    pthread_mutex_lock(&r->conns_mu);
    c->next_all=r->all_conns; r->all_conns=c;
    pthread_mutex_unlock(&r->conns_mu);
    if(net_add(loop,fd,c,0)) conn_read_close(c);
  }
}
static void *net_thread(void *arg){
  net_arg *a=arg;
  nostrc_relay *r=a->r;
  net_loop *loop=r->loops[a->idx];
  int listen_fd=r->listen_fds[a->idx];
  net_event events[256];
  while(r->running){
    int n=net_wait(loop,events,256,2);
    for(int i=0;i<n;i++){
      conn *c=events[i].udata;
      if(!c) continue;
      if(c==(conn*)r){ accept_all(r,loop,listen_fd,a->idx); continue; }
      if(c->read_closed) continue;
      if(events[i].flags&NET_READABLE&&!c->read_paused)
        conn_readable(c);
      if(!c->read_closed&&(events[i].flags&NET_WRITABLE))
        conn_mark_dirty(c);
      if(!c->read_closed&&(events[i].flags&NET_ERROR))
        conn_read_close(c);
    }
    flush_dirty(r,loop,a->idx);
    /* Resume backpressured conns whose queue drained.
     * Scan only when some conn is actually paused: the
     * unconditional scan walked every connection on every
     * epoll wakeup, O(conns) per wakeup, which taxed
     * connection setup (idle: thousands of conns, a wakeup
     * per handshake/EOSE). */
    if(r->paused_count>0){
      pthread_mutex_lock(&r->conns_mu);
      for(conn *c=r->all_conns;c;c=c->next_all){
        if(c->loop==loop&&c->read_paused&&!c->read_closed&&
           c->queued<1024){
          c->read_paused=0;
          __sync_fetch_and_sub(&r->paused_count,1);
          conn_net_mod(c,1,conn_out_pending(c)>0);
        }
      }
      pthread_mutex_unlock(&r->conns_mu);
    }
  }
  return NULL;
}

static int make_listen(int port){
  int fd=(int)(uintptr_t)socket(AF_INET,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
  if(fd<0) return -1;
  net_set_nonblocking(fd);
  int one=1;
  setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,(const char*)&one,sizeof one);
#if defined(SO_REUSEPORT) && !defined(_WIN32)
  setsockopt(fd,SOL_SOCKET,SO_REUSEPORT,(const char*)&one,sizeof one);
#endif
  struct sockaddr_in addr={0};
  addr.sin_family=AF_INET;
  addr.sin_addr.s_addr=htonl(INADDR_ANY);
  addr.sin_port=htons(port);
  if(bind(fd,(struct sockaddr*)&addr,sizeof addr)||listen(fd,1024)){
    perror("bind/listen");
    sock_close(fd);
    return -1;
  }
  return fd;
}

static nostrc_relay *open_relay(const char *data_dir,int port,
                                const nostrc_threads *threads,
                                const nostrc_options *options){
#ifndef _WIN32
  signal(SIGPIPE,SIG_IGN);
#endif
  /* Install options before the store and identity read
   * them. Invalid options fail the open. */
  if(options_apply(options)){
    fprintf(stderr,"nostrc: invalid options (identity_key_hex "
                   "or admins_csv)\n");
    return NULL;
  }
  nostrc_relay *r=calloc(1,sizeof(nostrc_relay));
  r->port=port;
  config_defaults(&r->threads);
  if(threads){
    if(threads->net_threads>0) r->threads.net_threads=threads->net_threads;
    if(threads->verify_threads>0) r->threads.verify_threads=threads->verify_threads;
    if(threads->write_threads>0) r->threads.write_threads=threads->write_threads;
    if(threads->query_threads>0) r->threads.query_threads=threads->query_threads;
    if(threads->fanout_threads>0) r->threads.fanout_threads=threads->fanout_threads;
  }
  config_clamp(&r->threads);
  r->fanout_n=r->threads.fanout_threads;
  r->fanout_cond=calloc(r->fanout_n,sizeof(pthread_cond_t));
  r->fanout_head=calloc(r->fanout_n,sizeof(fanout_task*));
  r->fanout_tail=calloc(r->fanout_n,sizeof(fanout_task*));
  for(int i=0;i<r->fanout_n;i++)
    pthread_cond_init(&r->fanout_cond[i],NULL);
  pthread_mutex_init(&r->subs_mu,NULL);
  pthread_mutex_init(&r->conns_mu,NULL);
  pthread_mutex_init(&r->dirty_mu,NULL);
  pthread_mutex_init(&r->pipe_mu,NULL);
  pthread_mutex_init(&r->fanout_mu,NULL);
  pthread_cond_init(&r->verify_cond,NULL);
  pthread_cond_init(&r->write_cond,NULL);
  pthread_cond_init(&r->query_cond,NULL);
  r->store=store_open(data_dir);
  if(!r->store){ free(r); return NULL; }
  admin_init(r,data_dir);
  if(options&&options->identity_key_hex&&!identity_ready()){
    fprintf(stderr,"nostrc: identity_key_hex rejected\n");
    store_close(r->store); free(r);
    return NULL;
  }
  groups_init(r,data_dir);
  int nn=r->threads.net_threads;
  r->dirty_heads=calloc(nn,sizeof(conn*));
  r->loops=calloc(nn,sizeof(net_loop*));
  r->listen_fds=calloc(nn,sizeof(int));
  for(int i=0;i<nn;i++){
    r->loops[i]=net_loop_new();
    r->listen_fds[i]=make_listen(port);
    if(!r->loops[i]||r->listen_fds[i]<0){
      store_close(r->store); free(r);
      return NULL;
    }
    /* relay pointer as udata marks the listen socket */
    net_add(r->loops[i],r->listen_fds[i],r,0);
  }
  r->running=1;
  return r;
}
nostrc_relay *nostrc_open(const char *data_dir,int port){
  return open_relay(data_dir,port,NULL,NULL);
}
nostrc_relay *nostrc_open_config(const char *data_dir,int port,
                                 const nostrc_threads *threads){
  return open_relay(data_dir,port,threads,NULL);
}
nostrc_relay *nostrc_open_options(const char *data_dir,int port,
                                  const nostrc_options *options){
  return open_relay(data_dir,port,
                    options?&options->threads:NULL,options);
}
void nostrc_threads_used(nostrc_relay *r,nostrc_threads *out){
  *out=r->threads;
}

int nostrc_serve(nostrc_relay *r){
  r->running=1;
  int nn=r->threads.net_threads;
  int nv=r->threads.verify_threads;
  int nw=r->threads.write_threads;
  int nq=r->threads.query_threads;
  r->net_tids=calloc(nn,sizeof(pthread_t));
  r->verify_tids=calloc(nv,sizeof(pthread_t));
  r->write_tids=calloc(nw,sizeof(pthread_t));
  r->query_tids=calloc(nq,sizeof(pthread_t));
  r->fanout_tids=calloc(r->fanout_n,sizeof(pthread_t));
  net_arg *args=calloc(nn,sizeof(net_arg));
  for(int i=0;i<nv;i++) pthread_create(&r->verify_tids[i],NULL,relay_verify_loop,r);
  for(int i=0;i<nw;i++) pthread_create(&r->write_tids[i],NULL,relay_write_loop,r);
  for(int i=0;i<nq;i++) pthread_create(&r->query_tids[i],NULL,relay_query_loop,r);
  fanout_arg *fargs=calloc(r->fanout_n,sizeof(fanout_arg));
  for(int i=0;i<r->fanout_n;i++){ fargs[i].r=r; fargs[i].idx=i; }
  for(int i=0;i<r->fanout_n;i++)
    pthread_create(&r->fanout_tids[i],NULL,relay_fanout_loop,&fargs[i]);
  for(int i=0;i<nn;i++){
    args[i].r=r; args[i].idx=i;
    pthread_create(&r->net_tids[i],NULL,net_thread,&args[i]);
  }
  for(int i=0;i<nn;i++) pthread_join(r->net_tids[i],NULL);
  relay_pipeline_wake(r);
  for(int i=0;i<nv;i++) pthread_join(r->verify_tids[i],NULL);
  for(int i=0;i<nw;i++) pthread_join(r->write_tids[i],NULL);
  for(int i=0;i<nq;i++) pthread_join(r->query_tids[i],NULL);
  relay_pipeline_wake(r);
  for(int i=0;i<r->fanout_n;i++) pthread_join(r->fanout_tids[i],NULL);
  free(fargs);
  free(args);
  return 0;
}

void nostrc_stop(nostrc_relay *r){
  r->running=0;
  for(int i=0;i<r->threads.net_threads;i++){
    if(r->loops[i]) net_wake(r->loops[i]);
    if(r->listen_fds[i]>=0) shutdown(r->listen_fds[i],SHUT_RDWR);
  }
}
void nostrc_close(nostrc_relay *r){
  if(!r) return;
  for(int i=0;i<r->threads.net_threads;i++){
    if(r->listen_fds[i]>=0) sock_close(r->listen_fds[i]);
    net_loop_free(r->loops[i]);
  }
  free(r->loops); free(r->listen_fds); free(r->dirty_heads);
  free(r->net_tids); free(r->verify_tids);
  free(r->write_tids); free(r->query_tids); free(r->fanout_tids);
  free(r->fanout_cond); free(r->fanout_head); free(r->fanout_tail);
  store_close(r->store);
  free(r);
  options_clear();
}
long nostrc_event_count(nostrc_relay *r){
  return store_count(r->store);
}
