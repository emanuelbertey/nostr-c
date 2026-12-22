/* Operator console for the C engine: same commands as the
 * Dart console (help, clear, ip_list, nip_list, stats,
 * npub_stats, ban_list, ban, unban), answered from the
 * store metas, live connections and the NIP-86 ban list. */
#define _GNU_SOURCE
#include "admin.h"
#include "buf.h"
#include "hex.h"
#include "server.h"
#include "store.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *HELP =
"Console commands (nostr+c engine):\n"
"  help              show this help\n"
"  clear             clear the console screen\n"
"  ip_list           IPs connected now, with counts\n"
"  nip_list          event kinds stored, most first\n"
"  stats [n]         stored events and connections now\n"
"  npub_stats [n]    most active authors (default 20),\n"
"                    numbered from 1\n"
"  ban_list          banned pubkeys, numbered from 1\n"
"  ban <id|npub> [reason...]\n"
"                    ban by npub_stats id or by npub/hex\n"
"  unban <id|npub>   unban by ban_list id or by npub/hex\n"
"  list              same as ban_list\n";

/* ---- bech32 npub encode/decode (NIP-19, npub only) ---- */
static const char *B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
static uint32_t polymod(const uint8_t *v, size_t n){
  static const uint32_t gen[5] =
    {0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3};
  uint32_t chk = 1;
  for(size_t i = 0; i < n; i++){
    uint32_t top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v[i];
    for(int j = 0; j < 5; j++) if((top >> j) & 1) chk ^= gen[j];
  }
  return chk;
}
static void npub_encode(const uint8_t pub[32], char out[80]){
  uint8_t data[64]; int nd = 0, acc = 0, bits = 0;
  for(int i = 0; i < 32; i++){
    acc = (acc << 8) | pub[i]; bits += 8;
    while(bits >= 5){ bits -= 5; data[nd++] = (acc >> bits) & 31; }
  }
  if(bits) data[nd++] = (acc << (5 - bits)) & 31;
  uint8_t v[80]; int nv = 0;
  const char *hrp = "npub";
  for(int i = 0; hrp[i]; i++) v[nv++] = hrp[i] >> 5;
  v[nv++] = 0;
  for(int i = 0; hrp[i]; i++) v[nv++] = hrp[i] & 31;
  memcpy(v + nv, data, nd); nv += nd;
  memset(v + nv, 0, 6);
  uint32_t pm = polymod(v, nv + 6) ^ 1;
  memcpy(out, "npub1", 5);
  for(int i = 0; i < nd; i++) out[5 + i] = B32[data[i]];
  for(int i = 0; i < 6; i++)
    out[5 + nd + i] = B32[(pm >> (5 * (5 - i))) & 31];
  out[5 + nd + 6] = 0;
}
static int npub_decode(const char *s, uint8_t pub[32]){
  if(strncmp(s, "npub1", 5)) return -1;
  s += 5;
  size_t len = strlen(s);
  if(len != 58) return -1;
  uint8_t data[58];
  for(size_t i = 0; i < len; i++){
    const char *p = strchr(B32, s[i]);
    if(!p) return -1;
    data[i] = (uint8_t)(p - B32);
  }
  uint8_t v[80]; int nv = 0;
  const char *hrp = "npub";
  for(int i = 0; hrp[i]; i++) v[nv++] = hrp[i] >> 5;
  v[nv++] = 0;
  for(int i = 0; hrp[i]; i++) v[nv++] = hrp[i] & 31;
  memcpy(v + nv, data, len); nv += (int)len;
  if(polymod(v, nv) != 1) return -1;
  int acc = 0, bits = 0, np = 0;
  for(size_t i = 0; i + 6 < len; i++){
    acc = (acc << 5) | data[i]; bits += 5;
    if(bits >= 8){ bits -= 8; if(np < 32) pub[np++] = (acc >> bits) & 0xff; }
  }
  return np == 32 ? 0 : -1;
}

/* Last npub_stats / ban_list shown, for numeric ids. */
static char last_authors[200][65]; static int n_last_authors;
static char last_bans[1000][65]; static int n_last_bans;

typedef struct { uint8_t pub[32]; long count; } author_count;
static int cmp_author(const void *a, const void *b){
  long d = ((const author_count*)b)->count -
           ((const author_count*)a)->count;
  return d > 0 ? 1 : d < 0 ? -1 : 0;
}
typedef struct { int kind; long count; } kind_count;
static int cmp_kind(const void *a, const void *b){
  long d = ((const kind_count*)b)->count -
           ((const kind_count*)a)->count;
  return d > 0 ? 1 : d < 0 ? -1 : 0;
}

/* Resolve ban/unban target to hex pubkey. 0 ok. */
static int resolve_target(const char *target, char (*ids)[65],
                          int n_ids, const char *list_cmd,
                          buf *out, char hex[65]){
  char *end; long id = strtol(target, &end, 10);
  if(end != target && *end == 0){
    if(id < 1 || id > n_ids){
      char tmp[128];
      snprintf(tmp, sizeof tmp,
               "no id %ld: run %s first (%d entries)\n",
               id, list_cmd, n_ids);
      buf_adds(out, tmp);
      return -1;
    }
    memcpy(hex, ids[id - 1], 65);
    return 0;
  }
  uint8_t pub[32];
  if(strlen(target) == 64 &&
     !hex_decode(target, 64, pub, 32)){
    memcpy(hex, target, 65);
    return 0;
  }
  if(!npub_decode(target, pub)){ hex_encode(pub, 32, hex); return 0; }
  char tmp[256];
  snprintf(tmp, sizeof tmp,
           "invalid pubkey \"%s\": expected an id, an npub "
           "or 64-char hex\n", target);
  buf_adds(out, tmp);
  return -1;
}

int nostrc_console_command(nostrc_relay *r, const char *line,
                           char *out, int out_cap){
  buf b; buf_init(&b);
  char copy[1024];
  snprintf(copy, sizeof copy, "%s", line ? line : "");
  char *save = NULL;
  char *cmd = strtok_r(copy, " \t\r\n", &save);
  if(!cmd){ /* empty */ }
  else if(!strcmp(cmd, "help")) buf_adds(&b, HELP);
  else if(!strcmp(cmd, "clear")) buf_adds(&b, "\x1B[2J\x1B[H");
  else if(!strcmp(cmd, "ip_list")){
    pthread_mutex_lock(&r->conns_mu);
    int total = 0;
    for(conn *c = r->all_conns; c; c = c->next_all)
      if(!c->dead) total++;
    char tmp[128];
    snprintf(tmp, sizeof tmp, "IPs connected now (%d connections):\n",
             total);
    buf_adds(&b, tmp);
    for(conn *c = r->all_conns; c; c = c->next_all){
      if(c->dead) continue;
      int seen = 0;
      for(conn *d = r->all_conns; d != c; d = d->next_all)
        if(!d->dead && !strcmp(d->ip, c->ip)) seen = 1;
      if(seen) continue;
      int n = 0;
      for(conn *d = r->all_conns; d; d = d->next_all)
        if(!d->dead && !strcmp(d->ip, c->ip)) n++;
      snprintf(tmp, sizeof tmp, "  %s  now: %d\n", c->ip, n);
      buf_adds(&b, tmp);
    }
    pthread_mutex_unlock(&r->conns_mu);
  }
  else if(!strcmp(cmd, "nip_list") || !strcmp(cmd, "stats") ||
          !strcmp(cmd, "npub_stats")){
    char *arg = strtok_r(NULL, " \t\r\n", &save);
    long want = arg ? strtol(arg, NULL, 10) : 0;
    store_rdlock(r->store);
    size_t n; const meta *metas = store_metas(r->store, &n);
    long stored = 0;
    kind_count *kinds = NULL; size_t nk = 0, capk = 0;
    author_count *authors = NULL; size_t na = 0, capa = 0;
    for(size_t i = 0; i < n; i++){
      if(metas[i].deleted) continue;
      stored++;
      size_t j;
      for(j = 0; j < nk; j++) if(kinds[j].kind == metas[i].kind) break;
      if(j == nk){
        if(nk == capk){ capk = capk ? capk * 2 : 64;
          kinds = realloc(kinds, capk * sizeof *kinds); }
        kinds[nk].kind = metas[i].kind; kinds[nk].count = 0; nk++;
      }
      kinds[j].count++;
      for(j = 0; j < na; j++)
        if(!memcmp(authors[j].pub, metas[i].pub, 32)) break;
      if(j == na){
        if(na == capa){ capa = capa ? capa * 2 : 256;
          authors = realloc(authors, capa * sizeof *authors); }
        memcpy(authors[na].pub, metas[i].pub, 32);
        authors[na].count = 0; na++;
      }
      authors[j].count++;
    }
    store_rdunlock(r->store);
    char tmp[256];
    if(!strcmp(cmd, "nip_list")){
      qsort(kinds, nk, sizeof *kinds, cmp_kind);
      snprintf(tmp, sizeof tmp, "kinds stored (%ld events):\n", stored);
      buf_adds(&b, tmp);
      for(size_t i = 0; i < nk; i++){
        snprintf(tmp, sizeof tmp, "  kind %d  %ld\n",
                 kinds[i].kind, kinds[i].count);
        buf_adds(&b, tmp);
      }
    } else if(!strcmp(cmd, "stats")){
      pthread_mutex_lock(&r->conns_mu);
      int conns = 0;
      for(conn *c = r->all_conns; c; c = c->next_all)
        if(!c->dead) conns++;
      pthread_mutex_unlock(&r->conns_mu);
      snprintf(tmp, sizeof tmp,
               "%ld events stored, %zu authors, %zu kinds, "
               "%d connections now\n", stored, na, nk, conns);
      buf_adds(&b, tmp);
    } else {
      if(want < 1) want = 20;
      if(want > 200) want = 200;
      qsort(authors, na, sizeof *authors, cmp_author);
      buf_adds(&b, "most active authors (ban <id>):\n");
      n_last_authors = 0;
      for(long i = 0; i < want && i < (long)na; i++){
        char hex[65], npub[64];
        hex_encode(authors[i].pub, 32, hex);
        npub_encode(authors[i].pub, npub);
        memcpy(last_authors[n_last_authors++], hex, 65);
        snprintf(tmp, sizeof tmp, "  %ld  %s  %ld events%s\n",
                 i + 1, npub, authors[i].count,
                 admin_console_is_banned(hex) ? "  [banned]" : "");
        buf_adds(&b, tmp);
      }
    }
    free(kinds); free(authors);
  }
  else if(!strcmp(cmd, "ban_list") || !strcmp(cmd, "list")){
    char *list = admin_console_ban_list();
    n_last_bans = 0;
    buf lines; buf_init(&lines);
    char *p = list;
    while(p && *p){
      char *nl = strchr(p, '\n'); if(nl) *nl = 0;
      char *tab = strchr(p, '\t');
      const char *reason = "";
      if(tab){ *tab = 0; reason = tab + 1; }
      uint8_t pub[32]; char npub[80] = "";
      if(strlen(p) == 64 && !hex_decode(p, 64, pub, 32))
        npub_encode(pub, npub);
      if(n_last_bans < 1000)
        snprintf(last_bans[n_last_bans], 65, "%s", p);
      char tmp[320];
      snprintf(tmp, sizeof tmp, "  %d  %s  %s%s%s%s\n",
               n_last_bans + 1, npub, p,
               reason[0] ? "  (" : "", reason, reason[0] ? ")" : "");
      buf_adds(&lines, tmp);
      n_last_bans++;
      p = nl ? nl + 1 : NULL;
    }
    char tmp[128];
    snprintf(tmp, sizeof tmp, "banned pubkeys (%d, unban <id>):\n",
             n_last_bans);
    buf_adds(&b, tmp);
    if(lines.p) buf_add(&b, lines.p, lines.len);
    buf_free(&lines);
    free(list);
  }
  else if(!strcmp(cmd, "ban") || !strcmp(cmd, "unban")){
    int is_ban = cmd[0] == 'b';
    char *target = strtok_r(NULL, " \t\r\n", &save);
    if(!target){
      buf_adds(&b, is_ban ? "usage: ban <id|npub> [reason...]\n"
                          : "usage: unban <id|npub>\n");
    } else {
      char hex[65];
      int ok = is_ban
        ? resolve_target(target, last_authors, n_last_authors,
                         "npub_stats", &b, hex)
        : resolve_target(target, last_bans, n_last_bans,
                         "ban_list", &b, hex);
      if(!ok){
        uint8_t pub[32]; char npub[80];
        hex_decode(hex, 64, pub, 32);
        npub_encode(pub, npub);
        char tmp[256];
        if(is_ban){
          const char *reason = save && *save ? save : "console";
          admin_console_ban(hex, reason);
          snprintf(tmp, sizeof tmp, "banned %s (%s)\n", npub, hex);
        } else {
          int was = admin_console_unban(hex);
          snprintf(tmp, sizeof tmp, was ? "unbanned %s (%s)\n"
                                        : "not banned: %s (%s)\n",
                   npub, hex);
        }
        buf_adds(&b, tmp);
      }
    }
  }
  else {
    char tmp[256];
    snprintf(tmp, sizeof tmp, "unknown command: %s (type help)\n", cmd);
    buf_adds(&b, tmp);
  }
  int written = 0;
  if(out && out_cap > 0){
    size_t n = b.len < (size_t)(out_cap - 1) ? b.len
                                             : (size_t)(out_cap - 1);
    if(n) memcpy(out, b.p, n);
    out[n] = 0;
    written = (int)n;
  }
  buf_free(&b);
  return written;
}
