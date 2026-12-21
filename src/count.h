#ifndef COUNT_H
#define COUNT_H
#include "filter.h"
#include "privacy.h"
/* NIP-45: exact count. Prebuilt counters when the filter
 * shape allows, metadata scan otherwise. */
long count_run(store *s,filter *filters,int nfilters,
               const viewer *viewer);
#endif
