/* Linux/Android backend: epoll + eventfd wakeup. */
#define _GNU_SOURCE
#include "net.h"
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

struct net_loop { int ep; int wake_fd; };

net_loop *net_loop_new(void){
  net_loop *l=calloc(1,sizeof(net_loop));
  l->ep=epoll_create1(EPOLL_CLOEXEC);
  l->wake_fd=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);
  if(l->ep<0||l->wake_fd<0){ net_loop_free(l); return NULL; }
  struct epoll_event ev={0};
  ev.events=EPOLLIN;
  ev.data.ptr=NULL; /* NULL udata marks the wake fd */
  epoll_ctl(l->ep,EPOLL_CTL_ADD,l->wake_fd,&ev);
  return l;
}
void net_loop_free(net_loop *l){
  if(!l) return;
  if(l->ep>=0) close(l->ep);
  if(l->wake_fd>=0) close(l->wake_fd);
  free(l);
}
static int ctl(net_loop *l,int op,int fd,void *udata,int want_read,int want_write){
  struct epoll_event ev={0};
  ev.events=(want_read?EPOLLIN|EPOLLRDHUP:0)|(want_write?EPOLLOUT:0);
  ev.data.ptr=udata;
  return epoll_ctl(l->ep,op,fd,&ev);
}
int net_add(net_loop *l,int fd,void *udata,int want_write){
  return ctl(l,EPOLL_CTL_ADD,fd,udata,1,want_write);
}
int net_mod(net_loop *l,int fd,void *udata,int want_read,int want_write){
  return ctl(l,EPOLL_CTL_MOD,fd,udata,want_read,want_write);
}
int net_del(net_loop *l,int fd){
  return epoll_ctl(l->ep,EPOLL_CTL_DEL,fd,NULL);
}
int net_wait(net_loop *l,net_event *events,int max,int timeout_ms){
  struct epoll_event raw[256];
  if(max>256) max=256;
  int n=epoll_wait(l->ep,raw,max,timeout_ms);
  if(n<=0) return n;
  int out=0;
  for(int i=0;i<n;i++){
    if(!raw[i].data.ptr){ /* wake fd: drain */
      uint64_t v; while(read(l->wake_fd,&v,8)>0){}
      continue;
    }
    net_event *e=&events[out++];
    e->udata=raw[i].data.ptr;
    e->fd=-1; /* caller keeps fd in its udata struct */
    e->flags=0;
    if(raw[i].events&(EPOLLIN|EPOLLRDHUP)) e->flags|=NET_READABLE;
    if(raw[i].events&EPOLLOUT) e->flags|=NET_WRITABLE;
    if(raw[i].events&(EPOLLERR|EPOLLHUP)) e->flags|=NET_ERROR|NET_READABLE;
  }
  return out;
}
void net_wake(net_loop *l){
  uint64_t v=1;
  ssize_t r=write(l->wake_fd,&v,8);
  (void)r;
}
int net_set_nonblocking(int fd){
  int fl=fcntl(fd,F_GETFL,0);
  if(fl<0||fcntl(fd,F_SETFL,fl|O_NONBLOCK)) return -1;
  int one=1;
  setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&one,sizeof one);
  return 0;
}
