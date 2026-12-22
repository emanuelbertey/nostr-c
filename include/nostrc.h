#ifndef NOSTRC_H
#define NOSTRC_H
/* nostrc: minimal Nostr relay library in C.
 * One shared library, libnostrc.so, with yyjson, libsecp256k1
 * linked in statically. */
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
/* Relay options for nostrc_open_options(). Strings are
 * copied during the call; the caller keeps ownership.
 * A NULL string leaves that setting to its default (the
 * matching NOSTRC_* environment variable, the identity
 * key file, or the built-in NIP-11 text). One relay per
 * process is assumed. */
typedef struct {
  nostrc_threads threads;
  const char *identity_key_hex; /* 64 hex or NULL */
  const char *public_url;       /* or NULL */
  const char *admins_csv;       /* hex pubkeys comma-separated or NULL */
  int min_pow;                  /* 0 = none */
  const char *name;             /* NIP-11 or NULL */
  const char *description;
  const char *icon_url;
  const char *contact;
  int private_events;           /* 1 gate private kinds (default), 0 serve without AUTH */
  int dev_mode;                 /* 1: store gift wraps whose content is not a NIP-44 payload (benchmarks) */
} nostrc_options;
/* identity_key_hex: relay secret key, hex64; NULL uses
 * NOSTRC_RELAY_KEY, else <data_dir>/relay.key. It is
 * taken from the struct directly, never written to the
 * process environment. An invalid key fails the open.
 * public_url: this relay's own URL, for NIP-62 vanish
 * requests naming it and the NIP-98 token URL check;
 * NULL uses NOSTRC_URL.
 * admins_csv: pubkeys allowed to call the NIP-86
 * management RPC (NIP-98 authorized); NULL uses
 * NOSTRC_ADMINS. A malformed entry fails the open.
 * min_pow: NIP-13 minimum leading zero bits in event
 * ids, reported in NIP-11; 0 = no minimum. When options
 * are passed this value wins over NOSTRC_MIN_POW.
 * name/description/icon_url/contact: NIP-11 fields;
 * NULL keeps the value set through the management RPC
 * (name/description/icon) or the built-in default.
 * private_events: 1 (the default when options is NULL)
 * serves private kinds only to their authenticated
 * owner/recipient (NIP-42) and only accepts app-data
 * and draft kinds from their authenticated author.
 * 0 disables that gate: private kinds are served and
 * accepted without AUTH. Protected events (NIP-70) and
 * private groups (NIP-29) stay gated either way.
 * Note a zero-initialized struct has private_events=0;
 * set it to 1 explicitly for the default gate. */

/* Open a relay on data_dir (created if needed), listen on port.
 * Returns NULL on failure. */
nostrc_relay *nostrc_open(const char *data_dir, int port);
nostrc_relay *nostrc_open_config(const char *data_dir, int port,
                                 const nostrc_threads *threads);
/* Open with full options; options may be NULL for all
 * defaults. Thread fields of 0 mean the default counts,
 * as in nostrc_open_config. */
nostrc_relay *nostrc_open_options(const char *data_dir, int port,
                                  const nostrc_options *options);
void nostrc_threads_used(nostrc_relay *r, nostrc_threads *out);
/* Serve until nostrc_stop is called from another thread. */
int nostrc_serve(nostrc_relay *r);
void nostrc_stop(nostrc_relay *r);
void nostrc_close(nostrc_relay *r);
long nostrc_event_count(nostrc_relay *r);
/* Operator console: run one command line (help, clear,
 * ip_list, nip_list, stats [n], npub_stats [n], ban_list,
 * ban <id|npub|hex> [reason], unban <id|npub|hex>) against
 * the running relay and write the reply text (NUL-terminated,
 * truncated to out_cap) into out. Returns bytes written
 * excluding the NUL. Safe from another thread while serving. */
int nostrc_console_command(nostrc_relay *r, const char *line,
                           char *out, int out_cap);
#ifdef __cplusplus
}
#endif
#endif
