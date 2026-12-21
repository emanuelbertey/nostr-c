#ifndef FILTER_H
#define FILTER_H
#include "store.h"
#include "yyjson.h"

#define FILTER_MAX_TAGS 16
typedef struct {
  char name;
  char **vals;
  int nvals;
} filter_tag;

typedef struct {
  char **ids;     int nids;     /* exact hex64 */
  char **authors; int nauthors; /* exact hex64 */
  int *kinds;     int nkinds;
  /* Presence flags: an empty list matches nothing, which
   * is different from the field being absent. */
  int has_ids, has_authors, has_kinds;
  char *search; /* NIP-50, NULL when absent */
  filter_tag tags[FILTER_MAX_TAGS];
  int ntags;
  int64_t since, until; /* 0 = unset */
  int limit;            /* -1 = unset */
} filter;

/* Parse a filter object. Returns 0 ok, -1 invalid,
 * -2 unsupported (#<not one letter> tag filter). */
int filter_parse(yyjson_val *obj,filter *f);
void filter_free(filter *f);
/* Does meta match (ignoring limit)? Expired events never match. */
int filter_match(const filter *f,const meta *m,int64_t now);
/* skip bits: field already guaranteed by the driving index */
#define FILTER_SKIP_IDS 1
#define FILTER_SKIP_AUTHORS 2
#define FILTER_SKIP_KINDS 4
int filter_match_skip(const filter *f,const meta *m,int64_t now,int skip);
#endif
