/* Relay identity keypair and signing. See identity.h. */
#define _GNU_SOURCE
#include "identity.h"
#include "hex.h"
#include "options.h"
#include "sha256.h"
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#else
#define WIN32_LEAN_AND_MEAN
#include <windows.h> /* bcrypt.h needs its types first */
#include <bcrypt.h>
#endif

static pthread_mutex_t id_mu = PTHREAD_MUTEX_INITIALIZER;
static secp256k1_context *ctx;
static secp256k1_keypair keypair;
static uint8_t pub[32];
static int ready;
/* Last created_at used per kind (few kinds: linear scan). */
static struct { int kind; int64_t created; } last_used[16];
static int n_last_used;

int identity_random(uint8_t *out, size_t len){
#ifdef _WIN32
  return BCryptGenRandom(NULL, out, (ULONG)len,
    BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : -1;
#elif defined(__APPLE__)
  arc4random_buf(out, len);
  return 0;
#else
  int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if(fd < 0) return -1;
  size_t got = 0;
  while(got < len){
    ssize_t n = read(fd, out + got, len - got);
    if(n <= 0){ close(fd); return -1; }
    got += (size_t)n;
  }
  close(fd);
  return 0;
#endif
}

static int set_secret(const uint8_t secret[32]){
  if(!ctx)
    ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN |
                                   SECP256K1_CONTEXT_VERIFY);
  if(!ctx) return -1;
  if(!secp256k1_keypair_create(ctx, &keypair, secret)) return -1;
  secp256k1_xonly_pubkey xonly;
  if(!secp256k1_keypair_xonly_pub(ctx, &xonly, NULL, &keypair))
    return -1;
  if(!secp256k1_xonly_pubkey_serialize(ctx, pub, &xonly)) return -1;
  ready = 1;
  return 0;
}

int identity_init(const char *data_dir){
  pthread_mutex_lock(&id_mu);
  uint8_t secret[32];
  /* An explicit option key wins over the environment
   * and the key file, and replaces an identity from an
   * earlier open in this process. It was validated by
   * options_apply(); a decode failure here is fatal. */
  const char *opt = options_identity_key_hex();
  if(opt){
    if(strlen(opt) != 64 || hex_decode(opt, 64, secret, 32)){
      pthread_mutex_unlock(&id_mu);
      return -1;
    }
    int rc = set_secret(secret);
    pthread_mutex_unlock(&id_mu);
    return rc;
  }
  if(ready){ pthread_mutex_unlock(&id_mu); return 0; }
  const char *env = getenv("NOSTRC_RELAY_KEY");
  if(env && strlen(env) == 64 &&
     !hex_decode(env, 64, secret, 32)){
    int rc = set_secret(secret);
    pthread_mutex_unlock(&id_mu);
    return rc;
  }
  char path[1024];
  snprintf(path, sizeof path, "%s/relay.key", data_dir);
  FILE *f = fopen(path, "r");
  if(f){
    char hex[128] = "";
    size_t n = fread(hex, 1, sizeof hex - 1, f);
    fclose(f);
    hex[n] = 0;
    while(n && (hex[n-1] == '\n' || hex[n-1] == '\r' ||
                hex[n-1] == ' ' || hex[n-1] == '\t'))
      hex[--n] = 0;
    if(n == 64 && !hex_decode(hex, 64, secret, 32)){
      int rc = set_secret(secret);
      pthread_mutex_unlock(&id_mu);
      return rc;
    }
    /* A malformed key file must not silently rotate the
     * relay identity: fail loudly instead. */
    fprintf(stderr, "nostrc: %s is not a hex64 secret key\n", path);
    pthread_mutex_unlock(&id_mu);
    return -1;
  }
  /* First open: generate and persist, owner-only. */
  for(int tries = 0; tries < 100; tries++){
    if(identity_random(secret, 32)){ pthread_mutex_unlock(&id_mu); return -1; }
    if(!set_secret(secret)) break;
    if(tries == 99){ pthread_mutex_unlock(&id_mu); return -1; }
  }
  char hex[65];
  hex_encode(secret, 32, hex);
#ifndef _WIN32
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if(fd >= 0){
    ssize_t w = write(fd, hex, 64);
    (void)w;
    w = write(fd, "\n", 1);
    (void)w;
    close(fd);
  }
#else
  f = fopen(path, "w");
  if(f){ fprintf(f, "%s\n", hex); fclose(f); }
#endif
  pthread_mutex_unlock(&id_mu);
  return 0;
}

int identity_ready(void){ return ready; }

void identity_pubkey_hex(char out[65]){ hex_encode(pub, 32, out); }

int identity_sign(int kind, const char *tags_json, buf *out){
  pthread_mutex_lock(&id_mu);
  if(!ready){ pthread_mutex_unlock(&id_mu); return -1; }
  int64_t now = (int64_t)time(NULL);
  int slot = -1;
  for(int i = 0; i < n_last_used; i++)
    if(last_used[i].kind == kind) slot = i;
  if(slot < 0 && n_last_used < 16){
    slot = n_last_used++;
    last_used[slot].kind = kind;
    last_used[slot].created = 0;
  }
  int64_t created = now;
  if(slot >= 0){
    if(created <= last_used[slot].created)
      created = last_used[slot].created + 1;
    last_used[slot].created = created;
  }
  char pubhex[65];
  hex_encode(pub, 32, pubhex);
  /* Canonical serialization the id commits to. */
  buf ser; buf_init(&ser);
  char head[160];
  snprintf(head, sizeof head, "[0,\"%s\",%lld,%d,",
           pubhex, (long long)created, kind);
  buf_adds(&ser, head);
  buf_adds(&ser, tags_json);
  buf_adds(&ser, ",\"\"]");
  uint8_t id[32], sig[64], aux[32];
  sha256(ser.p, ser.len, id);
  buf_free(&ser);
  if(identity_random(aux, 32)) memset(aux, 0, 32);
  if(!secp256k1_schnorrsig_sign32(ctx, sig, id, &keypair, aux)){
    pthread_mutex_unlock(&id_mu);
    return -1;
  }
  char idhex[65], sighex[129];
  hex_encode(id, 32, idhex);
  hex_encode(sig, 64, sighex);
  buf_adds(out, "{\"id\":\"");
  buf_adds(out, idhex);
  buf_adds(out, "\",\"pubkey\":\"");
  buf_adds(out, pubhex);
  char mid[96];
  snprintf(mid, sizeof mid, "\",\"created_at\":%lld,\"kind\":%d,\"tags\":",
           (long long)created, kind);
  buf_adds(out, mid);
  buf_adds(out, tags_json);
  buf_adds(out, ",\"content\":\"\",\"sig\":\"");
  buf_adds(out, sighex);
  buf_adds(out, "\"}");
  buf_addc(out, 0);
  out->len--;
  pthread_mutex_unlock(&id_mu);
  return 0;
}
