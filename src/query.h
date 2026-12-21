#ifndef QUERY_H
#define QUERY_H
#include "filter.h"
#include "privacy.h"
/* pin >= 0: raw is borrowed from the store cache and the
 * sink must store_raw_release it after use; pin == -1:
 * raw is valid only during the call. */
typedef void (*event_sink)(void *ctx,const uint8_t id[32],
                           const char *raw,size_t rawlen,
                           int32_t pin);
/* Run filters (union, deduped, newest first, limit per filter)
 * and pass each event raw JSON to sink. */
/* *has_more (when non-NULL) is set when a filter limit
 * cut the result (NIP-67 "more" hint). */
void query_run(store *s,filter *filters,int nfilters,
               const viewer *viewer,event_sink sink,void *ctx,
               int *has_more);
#endif
