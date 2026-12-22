/* NIP-13 proof of work gate. */
#include "pow.h"
#include "options.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

static int min_pow = 0;
static void read_min_pow(void){
  const char *v = getenv("NOSTRC_MIN_POW");
  if(!v || !*v) return;
  char *end = NULL;
  long n = strtol(v, &end, 10);
  if(end == v || *end) return; /* garbage: no minimum */
  if(n < 0) n = 0;
  if(n > 256) n = 256;
  min_pow = (int)n;
}
int pow_min_difficulty(void){
  /* Explicit options (min_pow, 0 = none) win over the
   * environment; without options the env value is read
   * once per process. */
  if(options_present()) return options_min_pow();
  static pthread_once_t once = PTHREAD_ONCE_INIT;
  pthread_once(&once, read_min_pow);
  return min_pow;
}

int pow_difficulty(const uint8_t id[32]){
  int bits = 0;
  for(int i = 0; i < 32; i++){
    if(id[i] == 0){ bits += 8; continue; }
    uint8_t b = id[i];
    while(!(b & 0x80)){ bits++; b <<= 1; }
    break;
  }
  return bits;
}

/* Decimal integer, digits only. -1 when malformed. */
static int parse_committed(const char *s){
  if(!*s) return -1;
  long v = 0;
  for(const char *p = s; *p; p++){
    if(*p < '0' || *p > '9') return -1;
    v = v * 10 + (*p - '0');
    if(v > 256) return -1;
  }
  return (int)v;
}

int pow_validate(const event *ev, const char **reason){
  int min = pow_min_difficulty();
  const tagv *nonce = NULL;
  for(int i = 0; i < ev->ntags; i++)
    if(!strcmp(ev->tags[i].name, "nonce")){ nonce = &ev->tags[i]; break; }
  if(!nonce || nonce->nelems < 3){
    if(min <= 0) return 0;
    *reason = "pow: missing nonce tag with committed "
              "difficulty (NIP-13)";
    return -1;
  }
  int committed = parse_committed(nonce->extra);
  if(committed < 0){
    *reason = "pow: committed difficulty is not a number (NIP-13)";
    return -1;
  }
  if(committed < min){
    *reason = "pow: committed difficulty below the relay "
              "minimum (NIP-13)";
    return -1;
  }
  if(pow_difficulty(ev->id) < committed){
    *reason = "pow: id difficulty below its committed "
              "difficulty (NIP-13)";
    return -1;
  }
  return 0;
}
