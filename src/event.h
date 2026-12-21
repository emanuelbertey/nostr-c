#ifndef EVENT_H
#define EVENT_H
#include <stddef.h>
#include <stdint.h>
#include "yyjson.h"

typedef struct {
  char *name;   /* first element of the tag */
  char *value;  /* second element, or "" */
  char *extra;  /* third element, or "" (e.g. NIP-65
                 * read/write marker, NIP-66 timeout scope) */
  char *extra2; /* fourth element, or "" */
  int nelems;   /* elements in the tag array */
  char **elems; /* every element (owned copies), or NULL
                 * in store metadata copies, which only
                 * keep the first four fields above */
} tagv;

typedef struct {
  uint8_t id[32];
  uint8_t pub[32];
  uint8_t sig[64];
  int64_t created;
  int kind;
  tagv *tags;
  int ntags;
  int64_t expiration; /* -1 when no expiration tag (NIP-40) */
  int is_protected;   /* "-" tag (NIP-70) */
  const char *dtag;   /* borrowed from tags, "" when absent */
  char *content;      /* owned copy of the content string */
} event;

/* Parse and validate shape. raw/rawlen: the event object bytes
 * as received (stored verbatim). Returns 0 ok, -1 invalid. */
int event_parse(yyjson_val *obj, event *ev);
void event_free(event *ev);
/* Verify id hash and Schnorr signature. 0 ok, -1 invalid. */
int event_verify(yyjson_val *obj, const event *ev);
/* Split verify: id hash check (cheap) and Schnorr check
 * (the expensive stage). Duplicate events only need the
 * id check: the id commits to content, pubkey and tags,
 * so a matching id hash means this exact event is the
 * one already stored with a valid signature. */
int event_check_id(yyjson_val *obj, const event *ev);
int event_verify_sig(const event *ev);
/* Schnorr verify of a 64-byte signature over a 32-byte
 * message hash under an x-only pubkey (NIP-26 tokens).
 * 0 ok, -1 invalid. */
int schnorr_verify32(const uint8_t pub[32],
                     const uint8_t msg[32],
                     const uint8_t sig[64]);
const char *event_tag_value(const event *ev, const char *name);
/* Per-kind tag/content validation (NIP-02 kind 3,
 * NIP-24 kind 0, NIP-62 kind 62, NIP-65 kind 10002,
 * NIP-66 kinds 10166/30166, NIP-70 protected reposts,
 * NIP-78 kind 30078 d tag, expiration shape).
 * Other kinds pass. 0 ok, -1 invalid; *reason gets a
 * static message when invalid. */
int event_validate_relay_kinds(const event *ev,const char **reason);
int event_is_ephemeral(int kind);
int event_is_replaceable(int kind);
int event_is_addressable(int kind);
#endif
