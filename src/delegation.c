/* NIP-26 delegation tag validation. */
#include "delegation.h"
#include "buf.h"
#include "hex.h"
#include "sha256.h"
#include <stdlib.h>
#include <string.h>

/* Unsigned decimal with no sign or spaces; whole string.
 * Returns 0 and sets *out, or -1. */
static int parse_uint(const char *s, size_t len, int64_t *out){
  if(!len || len > 18) return -1;
  int64_t v = 0;
  for(size_t i = 0; i < len; i++){
    if(s[i] < '0' || s[i] > '9') return -1;
    v = v * 10 + (s[i] - '0');
  }
  *out = v;
  return 0;
}

static int is_hex(const char *s, size_t len){
  if(strlen(s) != len) return 0;
  for(size_t i = 0; i < len; i++){
    char c = s[i];
    if(!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
      return 0;
  }
  return 1;
}

int delegation_validate(const event *ev, const char **reason){
  const tagv *tag = NULL;
  for(int i = 0; i < ev->ntags; i++){
    if(strcmp(ev->tags[i].name, "delegation")) continue;
    if(tag){
      *reason = "invalid: more than one delegation tag (NIP-26)";
      return -1;
    }
    tag = &ev->tags[i];
  }
  if(!tag) return 0;
  if(tag->nelems != 4){
    *reason = "invalid: delegation tag needs delegator, "
              "conditions and token (NIP-26)";
    return -1;
  }
  const char *delegator = tag->value;
  const char *conditions = tag->extra;
  const char *token = tag->extra2;
  if(!is_hex64(delegator, strlen(delegator))){
    *reason = "invalid: delegator is not a hex64 pubkey (NIP-26)";
    return -1;
  }
  if(!is_hex(token, 128)){
    *reason = "invalid: delegation token is not hex128 (NIP-26)";
    return -1;
  }
  if(!*conditions){
    *reason = "invalid: delegation without conditions (NIP-26)";
    return -1;
  }
  /* Conditions: kind=<n> (several = any of them),
   * created_at><ts> and created_at<<ts> (strict). */
  int kinds[64], nkinds = 0;
  int64_t after = -1, before = -1; /* -1 = unset */
  const char *p = conditions;
  for(;;){
    const char *amp = strchr(p, '&');
    size_t len = amp ? (size_t)(amp - p) : strlen(p);
    int64_t v;
    if(len > 5 && !strncmp(p, "kind=", 5) &&
       !parse_uint(p + 5, len - 5, &v) && v <= 65535){
      if(nkinds >= 64){
        *reason = "invalid: too many delegation kinds (NIP-26)";
        return -1;
      }
      kinds[nkinds++] = (int)v;
    } else if(len > 11 && !strncmp(p, "created_at>", 11) &&
              !parse_uint(p + 11, len - 11, &v)){
      if(after < 0 || v > after) after = v;
    } else if(len > 11 && !strncmp(p, "created_at<", 11) &&
              !parse_uint(p + 11, len - 11, &v)){
      if(before < 0 || v < before) before = v;
    } else {
      *reason = "invalid: unsupported delegation condition (NIP-26)";
      return -1;
    }
    if(!amp) break;
    p = amp + 1;
    if(!*p){
      *reason = "invalid: unsupported delegation condition (NIP-26)";
      return -1;
    }
  }
  if(nkinds){
    int ok = 0;
    for(int i = 0; i < nkinds; i++)
      if(kinds[i] == ev->kind) ok = 1;
    if(!ok){
      *reason = "invalid: kind outside delegation conditions (NIP-26)";
      return -1;
    }
  }
  if(after >= 0 && ev->created <= after){
    *reason = "invalid: created_at outside delegation "
              "conditions (NIP-26)";
    return -1;
  }
  if(before >= 0 && ev->created >= before){
    *reason = "invalid: created_at outside delegation "
              "conditions (NIP-26)";
    return -1;
  }
  /* Token: delegator Schnorr over the delegation string
   * naming this event's author as delegatee. */
  char delegatee[65];
  hex_encode(ev->pub, 32, delegatee);
  buf b; buf_init(&b);
  buf_adds(&b, "nostr:delegation:");
  buf_adds(&b, delegatee);
  buf_addc(&b, ':');
  buf_adds(&b, conditions);
  uint8_t hash[32];
  sha256(b.p, b.len, hash);
  buf_free(&b);
  uint8_t delegator_pub[32], sig[64];
  hex_decode(delegator, 64, delegator_pub, 32);
  hex_decode(token, 128, sig, 64);
  if(schnorr_verify32(delegator_pub, hash, sig)){
    *reason = "invalid: delegation token does not verify (NIP-26)";
    return -1;
  }
  return 0;
}
