#ifndef STORE_H
#define STORE_H
#include "event.h"
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
  uint8_t id[32];
  uint8_t pub[32];
  int64_t created;
  int kind;
  tagv *tags;
  int ntags;
  int64_t expiration;
  int deleted;
  /* Bounded RAM raw cache (store.c): copy of the raw JSON
   * for hot events, NULL when not cached. A LevelDB get
   * per event cost ~1 us (memtable skiplist / SST search);
   * latest_100 paid 100 of them. */
  char *raw_cache;
  size_t raw_cache_len;
  int raw_refs; /* pins held by in-flight writev batches */
} meta;

typedef struct store store;

enum insert_result {
  INS_INSERTED=0,   /* stored (or ephemeral accepted) */
  INS_DUPLICATE,    /* already have it */
  INS_SUPERSEDED,   /* replaceable: a newer one is stored */
  INS_REJECTED      /* tombstone / vanish / invalid for kind */
};

store *store_open(const char *dir);
void store_close(store *s);
long store_count(store *s);
uint64_t store_version(store *s);

/* Insert a verified event. raw is the event object bytes.
 * Caller does not hold locks. */
enum insert_result store_insert(store *s,const event *ev,
                                const char *raw,size_t rawlen);
typedef struct {
  event *ev; const char *raw; size_t rawlen;
  enum insert_result res;
} insert_item;
void store_insert_batch(store *s,insert_item *items,int n);

/* Read side: hold the read lock while touching metas. */
void store_rdlock(store *s);
void store_rdunlock(store *s);
const meta *store_metas(store *s,size_t *count);
const meta *store_meta_by_id(store *s,const uint8_t id[32]);
int store_has_id(store *s,const uint8_t id[32]);
/* Raw JSON for id, malloc'd, NULL when absent. Thread-safe. */
char *store_get_raw(store *s,const uint8_t id[32],size_t *len);
/* Borrow raw JSON without copying: on a cache hit the
 * returned pointer is the cache entry itself, pinned until
 * store_raw_release; eviction and deletion skip pinned
 * entries. *pin is the meta index, or -1 when the pointer
 * is malloc'd (cache full / oversized) and release frees
 * it. Caller holds the read lock. NULL when absent. */
const char *store_get_raw_borrow(store *s,const uint8_t id[32],
                                 size_t *len,int32_t *pin);
void store_raw_release(store *s,const char *raw,int32_t pin);

/* Prebuilt counters (exact unless expired events exist). */
long store_counter_total(store *s);
long store_counter_kind(store *s,int kind);
long store_counter_author(store *s,const uint8_t pub[32]);
long store_counter_author_kind(store *s,const uint8_t pub[32],int kind);
long store_counter_tag(store *s,char name,const char *value);
long store_counter_kind_tag(store *s,int kind,char name,const char *value);
int store_has_expired(store *s,int64_t now);

/* RAM index vectors of meta indices (tag / kind / author),
 * maintained on insert and rebuilt at open. Caller holds the
 * read lock. Deleted metas stay in the vectors; check
 * meta.deleted. Returns NULL with *count=0 when absent.
 * Negentropy builds its set from these instead of a LevelDB
 * iterator: a cold iterator seek over many SST files (worse
 * while compaction runs) cost tens of ms for a tiny set. */
const int32_t *store_index_tag(store *s,char name,const char *value,
                               size_t *count);
const int32_t *store_index_kind(store *s,int kind,size_t *count);
const int32_t *store_index_author(store *s,const uint8_t pub[32],
                                  size_t *count);

/* Ordered index streams for query.c. A stream walks one
 * LevelDB index range newest-first. */
typedef struct stream stream;
/* until: seek straight to that timestamp (0 = newest);
 * without it a time_window query walks every newer entry
 * in the index just to skip it. */
stream *store_stream_created(store *s,int64_t until);
stream *store_stream_kind(store *s,int kind,int64_t until);
stream *store_stream_author(store *s,const uint8_t pub[32],int64_t until);
stream *store_stream_tag(store *s,char name,const char *value,int64_t until);
/* Advance; returns 1 and sets id/created, and raw when the
 * index is covering (created index), else raw=NULL. */
int stream_next(stream *st,uint8_t id[32],int64_t *created,
                const char **raw,size_t *rawlen);
void stream_close(stream *st);
#endif
