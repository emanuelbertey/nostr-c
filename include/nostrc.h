#ifndef NOSTRC_H
#define NOSTRC_H
/* nostrc: minimal Nostr relay library in C.
 * One shared library, libnostrc.so, with yyjson, libsecp256k1
 * and LevelDB linked in statically. */
#ifdef __cplusplus
extern "C" {
#endif
typedef struct nostrc_relay nostrc_relay;
/* Pipeline thread counts; 0 in a field = default from
 * cores. Also settable via NOSTRC_*_THREADS env vars or
 * relay.toml keys (net_threads, verify_threads,
 * write_threads, query_threads, fanout_threads). */
typedef struct {
  int net_threads;    /* epoll/WSAPoll/kqueue loops */
  int verify_threads; /* EVENT parse + signature verify */
  int write_threads;  /* group-commit store + fanout */
  int query_threads;  /* REQ/COUNT/NEG + JSON assembly */
  int fanout_threads; /* subscription delivery append */
} nostrc_threads;
/* Open a relay on data_dir (created if needed), listen on port.
 * Returns NULL on failure. */
nostrc_relay *nostrc_open(const char *data_dir, int port);
nostrc_relay *nostrc_open_config(const char *data_dir, int port,
                                 const nostrc_threads *threads);
void nostrc_threads_used(nostrc_relay *r, nostrc_threads *out);
/* Serve until nostrc_stop is called from another thread. */
int nostrc_serve(nostrc_relay *r);
void nostrc_stop(nostrc_relay *r);
void nostrc_close(nostrc_relay *r);
long nostrc_event_count(nostrc_relay *r);
#ifdef __cplusplus
}
#endif
#endif
