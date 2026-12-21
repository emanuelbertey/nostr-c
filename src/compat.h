#ifndef COMPAT_H
#define COMPAT_H
/* Small portability layer: POSIX sockets on Linux/Android,
 * Winsock on Windows. Sockets are carried as int everywhere;
 * on Windows the SOCKET handle is cast through int (valid
 * for the handle values Winsock hands out in practice, and
 * the same approach other C relays use). */
#include <stddef.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <sys/types.h>

struct iovec { void *iov_base; size_t iov_len; };
#define MSG_DONTWAIT 0
#define MSG_NOSIGNAL 0
#ifndef SHUT_RDWR
#define SHUT_RDWR SD_BOTH
#endif
#define SOCK_NONBLOCK 0
#define SOCK_CLOEXEC 0

static inline int sock_close(int fd){
  return closesocket((SOCKET)(uintptr_t)fd);
}
static inline int sock_would_block(void){
  return WSAGetLastError()==WSAEWOULDBLOCK;
}
static inline int sock_interrupted(void){
  return WSAGetLastError()==WSAEINTR;
}
/* Gather-write: WSASend is the writev/sendmsg equivalent. */
static inline ssize_t sock_sendv(int fd,struct iovec *iov,int niov){
  WSABUF bufs[1024];
  if(niov>1024) niov=1024;
  for(int i=0;i<niov;i++){
    bufs[i].buf=(char*)iov[i].iov_base;
    bufs[i].len=(ULONG)iov[i].iov_len;
  }
  DWORD sent=0;
  if(WSASend((SOCKET)(uintptr_t)fd,bufs,(DWORD)niov,&sent,0,NULL,NULL))
    return -1;
  return (ssize_t)sent;
}
static inline char *compat_strcasestr(const char *hay,const char *needle){
  size_t nlen=strlen(needle);
  if(!nlen) return (char*)hay;
  for(const char *p=hay;*p;p++){
    size_t i=0;
    while(i<nlen&&p[i]&&
          (p[i]|32)==(needle[i]|32)) i++;
    if(i==nlen) return (char*)p;
  }
  return NULL;
}
#define strcasestr compat_strcasestr

#else /* POSIX */
#include <errno.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

static inline int sock_close(int fd){ return close(fd); }
static inline int sock_would_block(void){
  return errno==EAGAIN||errno==EWOULDBLOCK;
}
static inline int sock_interrupted(void){ return errno==EINTR; }
static inline ssize_t sock_sendv(int fd,struct iovec *iov,int niov){
  struct msghdr msg={0};
  msg.msg_iov=iov;
  msg.msg_iovlen=niov;
  return sendmsg(fd,&msg,MSG_DONTWAIT|MSG_NOSIGNAL);
}
#endif
#endif
