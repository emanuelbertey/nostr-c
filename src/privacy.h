#ifndef PRIVACY_H
#define PRIVACY_H
#include "filter.h"
#include <stdint.h>

/* Authenticated identities on one connection (NIP-42).
 * Unless the private_events option is 0, private kinds
 * are only served to their owner/recipient:
 * kind 4 (author or p recipient), gift wraps 1059/21059
 * (p recipient), app data 78/30078 and drafts
 * 31234/1234/10013 (author), remote signing 24133 and
 * wallet 23194-23197 (p recipient). */
typedef struct {
  uint8_t (*pubs)[32];
  int n;
} viewer;

int privacy_is_private_kind(int kind);
/* Any filter explicitly asking for a private kind. */
int privacy_asks_private(filter *filters,int nfilters);
/* Any filter that could match public events (no kinds,
 * or a non-private kind): mixed REQ is served its public
 * part instead of an auth-required CLOSED. */
int privacy_asks_public(filter *filters,int nfilters);
/* Could this filter match a private event at all? */
int privacy_filter_may_match_private(const filter *f);
int privacy_visible(const viewer *v,const meta *m);
int privacy_event_visible(const viewer *v,int kind,
                          const uint8_t pub[32],
                          const tagv *tags,int ntags);
void viewer_free(viewer *v);
#endif
