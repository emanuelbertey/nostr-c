#ifndef EVENT_H
#define EVENT_H
#include <stddef.h>
#include <stdint.h>
#include "yyjson.h"

typedef struct {
  char *name;   /* first element of the tag */
  char *value;  /* second element, or "" */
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
} event;

/* Parse and validate shape. raw/rawlen: the event object bytes
 * as received (stored verbatim). Returns 0 ok, -1 invalid. */
int event_parse(yyjson_val *obj, event *ev);
void event_free(event *ev);
/* Verify id hash and Schnorr signature. 0 ok, -1 invalid. */
int event_verify(yyjson_val *obj, const event *ev);
const char *event_tag_value(const event *ev, const char *name);
int event_is_ephemeral(int kind);
int event_is_replaceable(int kind);
int event_is_addressable(int kind);
#endif
