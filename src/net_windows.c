/* Windows backend: WSAPoll readiness loops.
 * WSAPoll is level-triggered like epoll, so it matches the
 * net.h contract directly: partial reads/writes are
 * reported again on the next wait. Wakeup uses a loopback
 * UDP socket pair (one bound socket, sends to itself),
 * the standard Winsock substitute for eventfd.
 * IOCP would be the completion-based alternative; it does
 * not fit the readiness contract without per-connection
 * receive buffers in the backend, so WSAPoll is used and
 * measured as-is. */
#include "net.h"
#include "compat.h"
#include <stdlib.h>
#include <string.h>

typedef struct {
  int fd;
  void *udata;
  int want_read;
  int want_write;
} entry;

struct net_loop {
  entry *entries;
  int n, cap;
  SOCKET wake_rx;
  struct sockaddr_in wake_addr;
};

net_loop *net_loop_new(void){
  static volatile long wsa_once=0;
  if(InterlockedExchange(&wsa_once,1)==0){
    WSADATA wsa;
    if(WSAStartup(MAKEWORD(2,2),&wsa)) return NULL;
  }
  net_loop *l=calloc(1,sizeof(net_loop));
  if(!l) return NULL;
  l->wake_rx=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
  if(l->wake_rx==INVALID_SOCKET){ free(l); return NULL; }
  struct sockaddr_in addr={0};
  addr.sin_family=AF_INET;
  addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
  addr.sin_port=0;
  if(bind(l->wake_rx,(struct sockaddr*)&addr,sizeof addr)){
    closesocket(l->wake_rx); free(l); return NULL;
  }
  int alen=sizeof l->wake_addr;
  getsockname(l->wake_rx,(struct sockaddr*)&l->wake_addr,&alen);
  u_long nb=1;
  ioctlsocket(l->wake_rx,FIONBIO,&nb);
  return l;
}
void net_loop_free(net_loop *l){
  if(!l) return;
  if(l->wake_rx!=INVALID_SOCKET) closesocket(l->wake_rx);
  free(l->entries);
  free(l);
}
static entry *find_entry(net_loop *l,int fd){
  for(int i=0;i<l->n;i++)
    if(l->entries[i].fd==fd) return &l->entries[i];
  return NULL;
}
int net_add(net_loop *l,int fd,void *udata,int want_write){
  if(l->n==l->cap){
    int ncap=l->cap?l->cap*2:64;
    entry *ne=realloc(l->entries,ncap*sizeof(entry));
    if(!ne) return -1;
    l->entries=ne; l->cap=ncap;
  }
  entry *e=&l->entries[l->n++];
  e->fd=fd; e->udata=udata;
  e->want_read=1; e->want_write=want_write;
  return 0;
}
int net_mod(net_loop *l,int fd,void *udata,int want_read,int want_write){
  entry *e=find_entry(l,fd);
  if(!e) return net_add(l,fd,udata,want_write);
  e->udata=udata; e->want_read=want_read; e->want_write=want_write;
  return 0;
}
int net_del(net_loop *l,int fd){
  for(int i=0;i<l->n;i++){
    if(l->entries[i].fd==fd){
      l->entries[i]=l->entries[--l->n];
      return 0;
    }
  }
  return -1;
}
int net_wait(net_loop *l,net_event *events,int max,int timeout_ms){
  int total=l->n+1;
  WSAPOLLFD *pfds=malloc(total*sizeof(WSAPOLLFD));
  if(!pfds) return -1;
  pfds[0].fd=l->wake_rx;
  pfds[0].events=POLLRDNORM;
  pfds[0].revents=0;
  for(int i=0;i<l->n;i++){
    pfds[i+1].fd=(SOCKET)(uintptr_t)l->entries[i].fd;
    pfds[i+1].events=0;
    if(l->entries[i].want_read) pfds[i+1].events|=POLLRDNORM;
    if(l->entries[i].want_write) pfds[i+1].events|=POLLWRNORM;
    pfds[i+1].revents=0;
  }
  int r=WSAPoll(pfds,total,timeout_ms);
  if(r<=0){ free(pfds); return r; }
  if(pfds[0].revents&POLLRDNORM){
    char buf[256];
    while(recv(l->wake_rx,buf,sizeof buf,0)>0){}
  }
  int out=0;
  for(int i=0;i<l->n&&out<max;i++){
    short rev=pfds[i+1].revents;
    if(!rev) continue;
    net_event *e=&events[out++];
    e->udata=l->entries[i].udata;
    e->fd=l->entries[i].fd;
    e->flags=0;
    if(rev&(POLLRDNORM|POLLHUP)) e->flags|=NET_READABLE;
    if(rev&POLLWRNORM) e->flags|=NET_WRITABLE;
    if(rev&(POLLERR|POLLNVAL)) e->flags|=NET_ERROR|NET_READABLE;
  }
  free(pfds);
  return out;
}
void net_wake(net_loop *l){
  char b=1;
  sendto(l->wake_rx,&b,1,0,
         (struct sockaddr*)&l->wake_addr,sizeof l->wake_addr);
}
int net_set_nonblocking(int fd){
  u_long nb=1;
  if(ioctlsocket((SOCKET)(uintptr_t)fd,FIONBIO,&nb)) return -1;
  int one=1;
  setsockopt((SOCKET)(uintptr_t)fd,IPPROTO_TCP,TCP_NODELAY,
             (const char*)&one,sizeof one);
  return 0;
}
