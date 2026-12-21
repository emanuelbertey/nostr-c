#ifndef NET_H
#define NET_H
/* Platform network layer: one interface, one file per OS.
 *   net_linux.c   epoll   (implemented, measured)
 *   net_windows.c IOCP    (specification only, see file)
 *   net_macos.c   kqueue  (specification only, see file)
 * No libuv: the contract below is all the relay needs.
 *
 * Contract:
 * - A net_loop watches many nonblocking sockets from ONE
 *   thread. Connections are data, never threads.
 * - net_wait blocks up to timeout_ms and fills events[]
 *   with readable/writable/error flags per registered fd.
 * - net_wake interrupts net_wait from any thread (used when
 *   a worker queued output for a connection).
 * - Sockets are level-triggered: a partial read/write is
 *   reported again next wait, so callers may do bounded
 *   work per event. Edge-triggered backends must emulate
 *   this by re-reporting until EAGAIN.
 * - net_add/net_mod/net_del are safe from the loop thread;
 *   net_wake is safe from any thread.
 */
#include <stdint.h>

typedef struct net_loop net_loop;
#define NET_READABLE 1
#define NET_WRITABLE 2
#define NET_ERROR    4
typedef struct {
  int fd;
  void *udata;
  int flags;
} net_event;

net_loop *net_loop_new(void);
void net_loop_free(net_loop *l);
int net_add(net_loop *l,int fd,void *udata,int want_write);
int net_mod(net_loop *l,int fd,void *udata,int want_read,int want_write);
int net_del(net_loop *l,int fd);
/* Returns event count, 0 on timeout, -1 on error. */
int net_wait(net_loop *l,net_event *events,int max,int timeout_ms);
void net_wake(net_loop *l);
/* Make fd nonblocking + TCP_NODELAY. 0 ok. */
int net_set_nonblocking(int fd);
#endif
