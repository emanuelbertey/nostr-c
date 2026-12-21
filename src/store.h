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
  /* Record offset+length in the append-only log: raw
   * JSON is map[log_off+8 .. +log_len], no lookup. */
  uint64_t log_off; /* offset of record header in the log */
  uint32_t log_len; /* raw JSON length at log_off + 8 */
} meta;

typedef struct store store;

enum insert_result {
  INS_INSERTED=0,   /* stored (or ephemeral accepted) */
  INS_DUPLICATE,    /* already have it */
  INS_SUPERSEDED,   /* replaceable: a newer one is stored */
  INS_REJECTED,     /* tombstone / vanish / invalid for kind */
  INS_REJECTED_DELETE /* NIP-09: deleting somebody else's event */
};

store *store_open(const char *dir);
void store_close(store *s);
long store_count(store *s);
/* Delete one stored event by id (NIP-86 banevent). */
void store_delete_id(store *s,const uint8_t id[32]);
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
/* Same borrow by meta index: REQ cursors already hold the
 * index, so no id hash lookup per result. */
const char *store_get_raw_borrow_idx(store *s,int32_t idx,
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

/* RAM index vectors of meta indices (all / tag / kind /
 * author / author+kind), maintained on insert and rebuilt
 * at open. Each vector is two newest-first runs (by
 * created_at desc, id asc):
 * a main run [0,sorted_n) and a small sorted tail
 * [sorted_n,n) merged into the main run when it grows.
 * REQ walks these directly and raw JSON is a pointer
 * into the log mapping. Caller holds the read lock. Deleted
 * metas stay in the vectors; check meta.deleted. */
typedef struct {
  const int32_t *v;
  size_t sorted_n; /* main run length */
  size_t n;        /* main + tail length */
} ramvec;
int store_ramvec_all(store *s,ramvec *out);
int store_ramvec_tag(store *s,char name,const char *value,ramvec *out);
int store_ramvec_kind(store *s,int kind,ramvec *out);
int store_ramvec_author(store *s,const uint8_t pub[32],ramvec *out);
int store_ramvec_author_kind(store *s,const uint8_t pub[32],int kind,
                             ramvec *out);
/* Flat view for negentropy set building (order irrelevant). */
const int32_t *store_index_tag(store *s,char name,const char *value,
                               size_t *count);
const int32_t *store_index_kind(store *s,int kind,size_t *count);
const int32_t *store_index_author(store *s,const uint8_t pub[32],
                                  size_t *count);
#endif
