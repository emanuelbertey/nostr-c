#ifndef SEARCH_H
#define SEARCH_H
#include <stddef.h>

/* NIP-50 search scoring. The query is whitespace-separated
 * terms; every term must appear in the content
 * (case-insensitive substring) and the score is the total
 * number of term occurrences, so more relevant events
 * rank first. Known extension tokens (include:, domain:,
 * language:, sentiment:, nsfw:) are accepted and ignored:
 * this relay keeps no spam/domain/language index, and
 * include:spam is a no-op because nothing is filtered as
 * spam. A query with no terms matches everything with
 * score 1 (plain newest-first). Returns the score, or 0
 * when a term is absent. */
int search_score(const char *query, const char *content);
/* Same, extracting the content field from raw event JSON.
 * 0 when absent/unparseable or a term is missing. */
int search_score_raw(const char *query, const char *raw,
                     size_t rawlen);
#endif
