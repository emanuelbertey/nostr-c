#ifndef SERVER_H
#define SERVER_H
#include "buf.h"
#include "config.h"
#include "filter.h"
#include "neg.h"
#include "net.h"
#include "pipeline.h"
#include "privacy.h"
#include "ws.h"
#include <pthread.h>
#include "compat.h"

struct sub_node;
typedef struct sub {
  conn *owner;
  struct sub_node *index_nodes; /* fanout index nodes owned */
  char *id;
  filter *filters;
  int nfilters;
  struct sub *next;      /* global list */
  struct sub *next_conn; /* owner list */
  int removed;
  uint64_t stamp;
} sub;

typedef struct neg_entry {
  char *id;
  neg_session *session;
  struct neg_entry *next;
} neg_entry;

struct conn {
  int fd;
  char ip[48]; /* peer address text, for NIP-86 blockip */
  char *invite_event; /* live NIP-43 invite raw JSON */
  char invite_claim[64];
  pthread_mutex_t write_mu;
  pthread_mutex_t flush_mu; /* one flusher per conn */
  buf out;
  buf spare; /* swapped-out buffer being sent */ /* framed bytes pending flush */
  size_t out_off; /* bytes of out already sent */
  struct conn *next_all;
  struct conn *next_dirty;
  int in_dirty;
  struct nostrc_relay *relay;
  sub *subs;
  neg_entry *negs;
  volatile int dead;
  /* net-thread owned state */
  net_loop *loop;
  int net_idx;
  int state;          /* 0=http headers, 1=websocket, 2=closing */
  int read_closed;
  int close_after_flush;
  int read_paused;
  int net_want_read, net_want_write; /* last net_mod state */
  buf in;
  ws_parser parser;
  /* lifecycle: net ref + one ref per queued job/dirty mark */
  volatile int refs;
  /* NIP-42 auth state (auth_mu) */
  pthread_mutex_t auth_mu;
  char challenge[65]; /* "" until issued */
  uint8_t (*authed)[32];
  int nauthed, cap_authed;
  /* pipeline sequencer (pipe_mu) */
  uint64_t seq_next, seq_expect;
  job *pending_head, *pending_tail;
  int queued;
};

struct nostrc_relay {
  store *store;
  int port;
  volatile int running;
  nostrc_threads threads;
  /* net stage */
  net_loop **loops;
  int *listen_fds;
  pthread_t *net_tids;
  pthread_mutex_t dirty_mu;
  conn **dirty_heads; /* one list per net loop */
  /* pipeline pools + sequencer */
  pthread_t *verify_tids, *write_tids, *query_tids, *fanout_tids;
  pthread_mutex_t pipe_mu;
  pthread_cond_t verify_cond, write_cond, query_cond;
  job *verify_head, *verify_tail;
  write_task *write_head, *write_tail;
  job *query_head, *query_tail;
  long inflight;      /* jobs submitted, not yet done */
  int pipe_shutdown;
  /* fanout append/flush workers, partitioned by conn */
  pthread_mutex_t fanout_mu;
  pthread_cond_t *fanout_cond;
  fanout_task **fanout_head, **fanout_tail;
  int fanout_n;
  long fanout_queued;
  /* subscriptions / connections */
  pthread_mutex_t subs_mu;
  sub *all_subs;
  pthread_mutex_t conns_mu;
  conn *all_conns;
  volatile int paused_count; /* conns with read_paused set */
  volatile uint64_t appends;
};

/* auth.c (NIP-42) */
void auth_issue_challenge(conn *c);
int auth_is_authed(conn *c,const uint8_t pub[32]);
int auth_any(conn *c);
viewer auth_snapshot(conn *c);
void auth_conn_init(conn *c);
void auth_conn_free(conn *c);
void auth_record(conn *c,const uint8_t pub[32]);
const char *auth_challenge(conn *c,char out[65]);
/* relay.c */
void relay_fanout(struct nostrc_relay *r,const event *ev,
                  const char *raw,size_t rawlen);
void relay_conn_closed(conn *c);
int conn_send(conn *c,const char *data,size_t len);
void conn_append_parts(conn *c,struct iovec *parts,int nparts);
void conn_append_parts_ex(conn *c,struct iovec *parts,int nparts,int flush_big);
size_t conn_out_pending(conn *c);
void conn_append_frame(conn *c,int opcode,const char *data,size_t len);
void conn_flush(conn *c);
int conn_writev(conn *c,struct iovec *iov,int niov);
void conn_ref(conn *c);
void conn_unref(conn *c);
void conn_mark_dirty(conn *c);
#endif
