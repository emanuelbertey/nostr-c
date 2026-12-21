/* NIP-50 search term matching and relevance score. */
#include "search.h"
#include "yyjson.h"
#include <stdlib.h>
#include <string.h>

static int lower(int c){
  return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}
static int is_space(int c){
  return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

/* Extension tokens this relay accepts and ignores. */
static int is_extension(const char *tok, size_t len){
  static const char *keys[] = {
    "include:", "domain:", "language:", "sentiment:", "nsfw:"
  };
  for(size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++){
    size_t klen = strlen(keys[i]);
    if(len > klen && !strncmp(tok, keys[i], klen)) return 1;
  }
  return 0;
}

/* Non-overlapping case-insensitive occurrences of term in
 * content. ASCII folding only; other bytes compare exact,
 * which keeps UTF-8 terms working byte for byte. */
static int count_term(const char *content, const char *term,
                      size_t tlen){
  int n = 0;
  size_t clen = strlen(content);
  if(!tlen || tlen > clen) return 0;
  for(size_t i = 0; i + tlen <= clen; ){
    size_t j = 0;
    while(j < tlen &&
          lower((unsigned char)content[i + j]) ==
          lower((unsigned char)term[j]))
      j++;
    if(j == tlen){ n++; i += tlen; }
    else i++;
  }
  return n;
}

int search_score(const char *query, const char *content){
  if(!query || !content) return 0;
  int score = 0, terms = 0;
  const char *p = query;
  while(*p){
    while(*p && is_space((unsigned char)*p)) p++;
    if(!*p) break;
    const char *start = p;
    while(*p && !is_space((unsigned char)*p)) p++;
    size_t len = (size_t)(p - start);
    if(is_extension(start, len)) continue;
    terms++;
    int n = count_term(content, start, len);
    if(!n) return 0;
    score += n;
  }
  return terms ? score : 1;
}

int search_score_raw(const char *query, const char *raw,
                     size_t rawlen){
  yyjson_doc *doc = yyjson_read(raw, rawlen, 0);
  if(!doc) return 0;
  yyjson_val *content =
    yyjson_obj_get(yyjson_doc_get_root(doc), "content");
  int score = 0;
  if(yyjson_is_str(content)){
    /* yyjson strings are NUL-terminated in the doc. */
    score = search_score(query, yyjson_get_str(content));
  }
  yyjson_doc_free(doc);
  return score;
}
