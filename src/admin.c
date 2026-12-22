/* NIP-86 relay management + NIP-43 members/roles/claims.
 * See admin.h. */
#define _GNU_SOURCE
#include "admin.h"
#include "event.h"
#include "hex.h"
#include "identity.h"
#include "server.h"
#include "store.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { char *type, *key, *reason; } entry;
typedef struct {
  char *id, *label, *desc;
  long color, order;
  int has_color, has_order;
} role;
typedef struct { char *pub, *role; } member;

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static nostrc_relay *relay;
static char *state_path;
static entry *entries; static size_t n_entries, cap_entries;
static char **claims; static size_t n_claims, cap_claims;
static role *roles; static size_t n_roles, cap_roles;
static member *members; static size_t n_members, cap_members;
static char *info_name, *info_desc, *info_icon;

static char *xstrdup(const char *s){ return strdup(s ? s : ""); }
static void *grow(void *p, size_t *cap, size_t elem){
  *cap = *cap ? *cap * 2 : 16;
  return realloc(p, *cap * elem);
}

/* ---- persistence: one TSV record per line ----
 * list \t type \t key \t reason
 * claim \t code
 * role \t id \t label \t desc \t color \t order
 * member \t pubkey \t role
 * info \t key \t value
 * Fields escape backslash, tab and newline. */
static void esc(FILE *f, const char *s){
  for(; s && *s; s++){
    if(*s == '\\') fputs("\\\\", f);
    else if(*s == '\t') fputs("\\t", f);
    else if(*s == '\n') fputs("\\n", f);
    else if(*s == '\r') fputs("\\r", f);
    else fputc(*s, f);
  }
}
/* mu held. Rewrite the whole state file (it stays small:
 * management lists, not events). */
static void save_locked(void){
  if(!state_path) return;
  char tmp[1100];
  snprintf(tmp, sizeof tmp, "%s.tmp", state_path);
  FILE *f = fopen(tmp, "w");
  if(!f) return;
  for(size_t i = 0; i < n_entries; i++){
    fputs("list\t", f); esc(f, entries[i].type); fputc('\t', f);
    esc(f, entries[i].key); fputc('\t', f);
    esc(f, entries[i].reason); fputc('\n', f);
  }
  for(size_t i = 0; i < n_claims; i++){
    fputs("claim\t", f); esc(f, claims[i]); fputc('\n', f);
  }
  for(size_t i = 0; i < n_roles; i++){
    fputs("role\t", f); esc(f, roles[i].id); fputc('\t', f);
    esc(f, roles[i].label); fputc('\t', f);
    esc(f, roles[i].desc); fputc('\t', f);
    if(roles[i].has_color) fprintf(f, "%ld", roles[i].color);
    fputc('\t', f);
    if(roles[i].has_order) fprintf(f, "%ld", roles[i].order);
    fputc('\n', f);
  }
  for(size_t i = 0; i < n_members; i++){
    fputs("member\t", f); esc(f, members[i].pub); fputc('\t', f);
    esc(f, members[i].role); fputc('\n', f);
  }
  const char *keys[3] = {"name", "description", "icon"};
  char *vals[3] = {info_name, info_desc, info_icon};
  for(int i = 0; i < 3; i++) if(vals[i]){
    fputs("info\t", f); fputs(keys[i], f); fputc('\t', f);
    esc(f, vals[i]); fputc('\n', f);
  }
  fclose(f);
  rename(tmp, state_path);
}
static char *unesc(char *s){
  char *r = s, *w = s;
  while(*r){
    if(*r == '\\' && r[1]){
      r++;
      *w++ = *r == 't' ? '\t' : *r == 'n' ? '\n' :
             *r == 'r' ? '\r' : *r;
      r++;
    } else *w++ = *r++;
  }
  *w = 0;
  return s;
}

/* ---- list helpers (mu held) ---- */
static entry *find_entry(const char *type, const char *key){
  for(size_t i = 0; i < n_entries; i++)
    if(!strcmp(entries[i].type, type) &&
       !strcmp(entries[i].key, key)) return &entries[i];
  return NULL;
}
static void add_entry(const char *type, const char *key,
                      const char *reason){
  entry *e = find_entry(type, key);
  if(e){ free(e->reason); e->reason = xstrdup(reason); return; }
  if(n_entries == cap_entries)
    entries = grow(entries, &cap_entries, sizeof(entry));
  entries[n_entries].type = xstrdup(type);
  entries[n_entries].key = xstrdup(key);
  entries[n_entries].reason = xstrdup(reason);
  n_entries++;
}
static void remove_entry(const char *type, const char *key){
  for(size_t i = 0; i < n_entries; i++)
    if(!strcmp(entries[i].type, type) &&
       !strcmp(entries[i].key, key)){
      free(entries[i].type); free(entries[i].key);
      free(entries[i].reason);
      entries[i] = entries[--n_entries];
      return;
    }
}
static int has_entry(const char *type, const char *key){
  return find_entry(type, key) != NULL;
}
static int has_any(const char *type){
  for(size_t i = 0; i < n_entries; i++)
    if(!strcmp(entries[i].type, type)) return 1;
  return 0;
}
static int claim_index(const char *code){
  for(size_t i = 0; i < n_claims; i++)
    if(!strcmp(claims[i], code)) return (int)i;
  return -1;
}
static member *find_member(const char *pub){
  for(size_t i = 0; i < n_members; i++)
    if(!strcmp(members[i].pub, pub)) return &members[i];
  return NULL;
}
static role *find_role(const char *id){
  for(size_t i = 0; i < n_roles; i++)
    if(!strcmp(roles[i].id, id)) return &roles[i];
  return NULL;
}

static void load_locked(void){
  FILE *f = state_path ? fopen(state_path, "r") : NULL;
  if(!f) return;
  char line[8192];
  while(fgets(line, sizeof line, f)){
    line[strcspn(line, "\r\n")] = 0;
    char *fields[8];
    int nf = 0;
    char *p = line;
    while(nf < 8){
      fields[nf++] = p;
      char *tab = strchr(p, '\t');
      if(!tab) break;
      *tab = 0;
      p = tab + 1;
    }
    for(int i = 0; i < nf; i++) unesc(fields[i]);
    if(!strcmp(fields[0], "list") && nf >= 3)
      add_entry(fields[1], fields[2], nf > 3 ? fields[3] : "");
    else if(!strcmp(fields[0], "claim") && nf >= 2 &&
            claim_index(fields[1]) < 0){
      if(n_claims == cap_claims)
        claims = grow(claims, &cap_claims, sizeof(char*));
      claims[n_claims++] = xstrdup(fields[1]);
    } else if(!strcmp(fields[0], "role") && nf >= 2){
      role *r = find_role(fields[1]);
      if(!r){
        if(n_roles == cap_roles)
          roles = grow(roles, &cap_roles, sizeof(role));
        r = &roles[n_roles++];
        memset(r, 0, sizeof *r);
        r->id = xstrdup(fields[1]);
      }
      free(r->label); free(r->desc);
      r->label = nf > 2 && fields[2][0] ? xstrdup(fields[2]) : NULL;
      r->desc = nf > 3 && fields[3][0] ? xstrdup(fields[3]) : NULL;
      r->has_color = nf > 4 && fields[4][0];
      r->color = r->has_color ? strtol(fields[4], NULL, 10) : 0;
      r->has_order = nf > 5 && fields[5][0];
      r->order = r->has_order ? strtol(fields[5], NULL, 10) : 0;
    } else if(!strcmp(fields[0], "member") && nf >= 2){
      member *m = find_member(fields[1]);
      if(!m){
        if(n_members == cap_members)
          members = grow(members, &cap_members, sizeof(member));
        m = &members[n_members++];
        m->pub = xstrdup(fields[1]);
        m->role = NULL;
      }
      free(m->role);
      m->role = nf > 2 && fields[2][0] ? xstrdup(fields[2]) : NULL;
    } else if(!strcmp(fields[0], "info") && nf >= 3){
      char **slot = !strcmp(fields[1], "name") ? &info_name :
                    !strcmp(fields[1], "description") ? &info_desc :
                    !strcmp(fields[1], "icon") ? &info_icon : NULL;
      if(slot){ free(*slot); *slot = xstrdup(fields[2]); }
    }
  }
  fclose(f);
}

void admin_init(nostrc_relay *r, const char *data_dir){
  pthread_mutex_lock(&mu);
  relay = r;
  if(!state_path){
    char path[1024];
    snprintf(path, sizeof path, "%s/management.tsv", data_dir);
    state_path = xstrdup(path);
    load_locked();
  }
  pthread_mutex_unlock(&mu);
  identity_init(data_dir);
}

int admin_event_blocked(const uint8_t pub[32], const uint8_t id[32],
                        int kind){
  char pubhex[65], idhex[65], kindstr[16];
  hex_encode(pub, 32, pubhex);
  hex_encode(id, 32, idhex);
  snprintf(kindstr, sizeof kindstr, "%d", kind);
  pthread_mutex_lock(&mu);
  /* allowkind is not exclusive: it only removes a kind
   * from disallowkind (handled in the RPC), otherwise
   * allowing one kind would close the relay to the rest. */
  int blocked = has_entry("banpubkey", pubhex) ||
                has_entry("banevent", idhex) ||
                has_entry("disallowkind", kindstr) ||
                (has_any("allowpubkey") &&
                 !has_entry("allowpubkey", pubhex));
  pthread_mutex_unlock(&mu);
  return blocked;
}
int admin_ip_blocked(const char *ip){
  if(!ip || !ip[0]) return 0;
  pthread_mutex_lock(&mu);
  int blocked = has_entry("blockip", ip);
  pthread_mutex_unlock(&mu);
  return blocked;
}
char *admin_info(const char *key){
  pthread_mutex_lock(&mu);
  char *v = !strcmp(key, "name") ? info_name :
            !strcmp(key, "description") ? info_desc :
            !strcmp(key, "icon") ? info_icon : NULL;
  char *out = v ? xstrdup(v) : NULL;
  pthread_mutex_unlock(&mu);
  return out;
}

/* ---- relay-signed access events (NIP-43) ---- */
static void publish_signed(int kind, const char *tags_json){
  if(!relay || !identity_ready()) return;
  buf raw; buf_init(&raw);
  if(identity_sign(kind, tags_json, &raw)){ buf_free(&raw); return; }
  yyjson_doc *doc = yyjson_read(raw.p, raw.len, 0);
  if(doc){
    event ev;
    memset(&ev, 0, sizeof ev);
    if(!event_parse(yyjson_doc_get_root(doc), &ev)){
      store_insert(relay->store, &ev, raw.p, raw.len);
      relay_fanout(relay, &ev, raw.p, raw.len);
      event_free(&ev);
    }
    yyjson_doc_free(doc);
  }
  buf_free(&raw);
}
/* Snapshot the member list tags under the lock, publish
 * outside it. */
static void publish_members(void){
  buf tags; buf_init(&tags);
  buf_adds(&tags, "[[\"-\"]");
  pthread_mutex_lock(&mu);
  /* Members ordered by pubkey, like a sorted list event. */
  for(size_t i = 0; i < n_members; i++)
    for(size_t j = i + 1; j < n_members; j++)
      if(strcmp(members[j].pub, members[i].pub) < 0){
        member t = members[i]; members[i] = members[j];
        members[j] = t;
      }
  for(size_t i = 0; i < n_members; i++){
    buf_adds(&tags, ",[\"member\",\"");
    buf_json_escape(&tags, members[i].pub);
    buf_addc(&tags, '"');
    if(members[i].role){
      buf_adds(&tags, ",\"");
      buf_json_escape(&tags, members[i].role);
      buf_addc(&tags, '"');
    }
    buf_addc(&tags, ']');
  }
  pthread_mutex_unlock(&mu);
  buf_addc(&tags, ']');
  buf_addc(&tags, 0);
  publish_signed(13534, tags.p);
  buf_free(&tags);
}
static void publish_notice(int kind, const char *pubhex){
  char tags[160];
  snprintf(tags, sizeof tags, "[[\"-\"],[\"p\",\"%s\"]]", pubhex);
  publish_signed(kind, tags);
}
static void publish_role(const role *r){
  buf tags; buf_init(&tags);
  buf_adds(&tags, "[[\"-\"],[\"d\",\"");
  buf_json_escape(&tags, r->id);
  buf_adds(&tags, "\"]");
  if(r->label){
    buf_adds(&tags, ",[\"label\",\"");
    buf_json_escape(&tags, r->label);
    buf_adds(&tags, "\"]");
  }
  if(r->desc){
    buf_adds(&tags, ",[\"description\",\"");
    buf_json_escape(&tags, r->desc);
    buf_adds(&tags, "\"]");
  }
  char num[64];
  if(r->has_color){
    snprintf(num, sizeof num, ",[\"color\",\"%ld\"]", r->color);
    buf_adds(&tags, num);
  }
  if(r->has_order){
    snprintf(num, sizeof num, ",[\"order\",\"%ld\"]", r->order);
    buf_adds(&tags, num);
  }
  buf_addc(&tags, ']');
  buf_addc(&tags, 0);
  publish_signed(33534, tags.p);
  buf_free(&tags);
}

int admin_join(const uint8_t pub[32], const char *claim){
  char pubhex[65];
  hex_encode(pub, 32, pubhex);
  pthread_mutex_lock(&mu);
  if(find_member(pubhex)){
    pthread_mutex_unlock(&mu);
    return 0; /* already a member: claim not consumed */
  }
  int ci = claim ? claim_index(claim) : -1;
  if(ci < 0){
    pthread_mutex_unlock(&mu);
    return -1;
  }
  free(claims[ci]);
  claims[ci] = claims[--n_claims];
  if(n_members == cap_members)
    members = grow(members, &cap_members, sizeof(member));
  members[n_members].pub = xstrdup(pubhex);
  members[n_members].role = NULL;
  n_members++;
  save_locked();
  pthread_mutex_unlock(&mu);
  publish_notice(8000, pubhex);
  publish_members();
  return 0;
}
void admin_leave(const uint8_t pub[32]){
  char pubhex[65];
  hex_encode(pub, 32, pubhex);
  pthread_mutex_lock(&mu);
  int was = 0;
  for(size_t i = 0; i < n_members; i++)
    if(!strcmp(members[i].pub, pubhex)){
      free(members[i].pub); free(members[i].role);
      members[i] = members[--n_members];
      was = 1;
      break;
    }
  if(was) save_locked();
  pthread_mutex_unlock(&mu);
  if(was){
    publish_notice(8001, pubhex);
    publish_members();
  }
}

int admin_claim_valid(const char *claim){
  if(!claim) return 0;
  pthread_mutex_lock(&mu);
  int ok = claim_index(claim) >= 0;
  pthread_mutex_unlock(&mu);
  return ok;
}
int admin_invite(buf *out, char claim_out[64]){
  if(!identity_ready()) return -1;
  uint8_t bytes[16];
  if(identity_random(bytes, 16)) return -1;
  char code[33];
  hex_encode(bytes, 16, code);
  pthread_mutex_lock(&mu);
  /* Ceiling on pending claims: asking for invites in a
   * loop must not grow the table without bound. */
  if(n_claims >= 10000){
    pthread_mutex_unlock(&mu);
    return -1;
  }
  if(claim_index(code) < 0){
    if(n_claims == cap_claims)
      claims = grow(claims, &cap_claims, sizeof(char*));
    claims[n_claims++] = xstrdup(code);
    save_locked();
  }
  pthread_mutex_unlock(&mu);
  char tags[128];
  snprintf(tags, sizeof tags, "[[\"-\"],[\"claim\",\"%s\"]]", code);
  if(identity_sign(28935, tags, out)) return -1;
  snprintf(claim_out, 64, "%s", code);
  return 0;
}

/* ---- RPC dispatch ---- */
static const char *const methods[] = {
  "supportedmethods", "banpubkey", "unbanpubkey",
  "listbannedpubkeys", "allowpubkey", "unallowpubkey",
  "listallowedpubkeys", "createrole", "editrole",
  "deleterole", "assignrole", "unassignrole", "listclaims",
  "createclaim", "deleteclaim", "listeventsneedingmoderation",
  "allowevent", "unallowevent", "banevent", "unbanevent",
  "listbannedevents", "listallowedevents", "changerelayname",
  "changerelaydescription", "changerelayicon", "allowkind",
  "disallowkind", "listallowedkinds", "listdisallowedkinds",
  "blockip", "unblockip", "listblockedips",
};
#define N_METHODS (sizeof methods / sizeof methods[0])

static const char *pstr(yyjson_val *params, size_t i){
  if(!yyjson_is_arr(params)) return NULL;
  yyjson_val *v = yyjson_arr_get(params, i);
  return yyjson_is_str(v) ? yyjson_get_str(v) : NULL;
}
static int pnum(yyjson_val *params, size_t i, long *out){
  if(!yyjson_is_arr(params)) return -1;
  yyjson_val *v = yyjson_arr_get(params, i);
  if(yyjson_is_int(v)){ *out = (long)yyjson_get_sint(v); return 0; }
  if(yyjson_is_real(v)){ *out = (long)yyjson_get_real(v); return 0; }
  return -1;
}
static int reply_ok(buf *reply, const char *result_json){
  buf_adds(reply, "{\"result\":");
  buf_adds(reply, result_json);
  buf_adds(reply, ",\"error\":null}");
  return 200;
}
static int reply_err(buf *reply, const char *error){
  buf_adds(reply, "{\"result\":null,\"error\":\"");
  buf_json_escape(reply, error);
  buf_adds(reply, "\"}");
  return 400;
}
/* [{"<keyname>":key,"reason":reason},...] for one list. */
static int reply_list(buf *reply, const char *type,
                      const char *keyname){
  buf out; buf_init(&out);
  buf_addc(&out, '[');
  int first = 1;
  pthread_mutex_lock(&mu);
  for(size_t i = 0; i < n_entries; i++){
    if(strcmp(entries[i].type, type)) continue;
    if(!first) buf_addc(&out, ',');
    first = 0;
    buf_adds(&out, "{\"");
    buf_adds(&out, keyname);
    buf_adds(&out, "\":\"");
    buf_json_escape(&out, entries[i].key);
    buf_adds(&out, "\",\"reason\":\"");
    buf_json_escape(&out, entries[i].reason);
    buf_adds(&out, "\"}");
  }
  pthread_mutex_unlock(&mu);
  buf_addc(&out, ']');
  buf_addc(&out, 0);
  int rc = reply_ok(reply, out.p);
  buf_free(&out);
  return rc;
}
static int reply_kinds(buf *reply, const char *type){
  buf out; buf_init(&out);
  buf_addc(&out, '[');
  int first = 1;
  pthread_mutex_lock(&mu);
  for(size_t i = 0; i < n_entries; i++){
    if(strcmp(entries[i].type, type)) continue;
    if(!first) buf_addc(&out, ',');
    first = 0;
    buf_adds(&out, entries[i].key); /* stored as decimal */
  }
  pthread_mutex_unlock(&mu);
  buf_addc(&out, ']');
  buf_addc(&out, 0);
  int rc = reply_ok(reply, out.p);
  buf_free(&out);
  return rc;
}
/* Add/remove one list entry, optionally clearing the
 * opposite list (ban vs allow). */
static int list_op(buf *reply, yyjson_val *params,
                   const char *type, const char *remove_from,
                   int add){
  const char *key = pstr(params, 0);
  if(add && (!key || !key[0])) return reply_err(reply, "missing key");
  if(!key) key = "";
  const char *reason = pstr(params, 1);
  pthread_mutex_lock(&mu);
  if(add){
    add_entry(type, key, reason ? reason : "");
    if(remove_from) remove_entry(remove_from, key);
  } else remove_entry(type, key);
  save_locked();
  pthread_mutex_unlock(&mu);
  return reply_ok(reply, "true");
}

int admin_rpc(const char *method, yyjson_val *params, buf *reply){
  if(!strcmp(method, "supportedmethods")){
    buf out; buf_init(&out);
    buf_addc(&out, '[');
    for(size_t i = 0; i < N_METHODS; i++){
      if(i) buf_addc(&out, ',');
      buf_addc(&out, '"');
      buf_adds(&out, methods[i]);
      buf_addc(&out, '"');
    }
    buf_addc(&out, ']');
    buf_addc(&out, 0);
    int rc = reply_ok(reply, out.p);
    buf_free(&out);
    return rc;
  }
  if(!strcmp(method, "banpubkey"))
    return list_op(reply, params, "banpubkey", "allowpubkey", 1);
  if(!strcmp(method, "unbanpubkey"))
    return list_op(reply, params, "banpubkey", NULL, 0);
  if(!strcmp(method, "listbannedpubkeys"))
    return reply_list(reply, "banpubkey", "pubkey");
  if(!strcmp(method, "allowpubkey"))
    return list_op(reply, params, "allowpubkey", "banpubkey", 1);
  if(!strcmp(method, "unallowpubkey"))
    return list_op(reply, params, "allowpubkey", NULL, 0);
  if(!strcmp(method, "listallowedpubkeys"))
    return reply_list(reply, "allowpubkey", "pubkey");
  if(!strcmp(method, "allowevent"))
    return list_op(reply, params, "allowevent", "banevent", 1);
  if(!strcmp(method, "unallowevent"))
    return list_op(reply, params, "allowevent", NULL, 0);
  if(!strcmp(method, "listallowedevents"))
    return reply_list(reply, "allowevent", "id");
  if(!strcmp(method, "listbannedevents"))
    return reply_list(reply, "banevent", "id");
  if(!strcmp(method, "blockip"))
    return list_op(reply, params, "blockip", NULL, 1);
  if(!strcmp(method, "unblockip"))
    return list_op(reply, params, "blockip", NULL, 0);
  if(!strcmp(method, "listblockedips"))
    return reply_list(reply, "blockip", "ip");
  if(!strcmp(method, "listeventsneedingmoderation"))
    return reply_ok(reply, "[]");
  if(!strcmp(method, "banevent")){
    const char *id = pstr(params, 0);
    if(!id || !id[0]) return reply_err(reply, "missing key");
    int rc = list_op(reply, params, "banevent", "allowevent", 1);
    /* Banning an event also deletes the stored copy; the
     * list entry keeps it from coming back. */
    uint8_t raw_id[32];
    if(relay && strlen(id) == 64 &&
       !hex_decode(id, 64, raw_id, 32))
      store_delete_id(relay->store, raw_id);
    return rc;
  }
  if(!strcmp(method, "unbanevent"))
    return list_op(reply, params, "banevent", NULL, 0);
  if(!strcmp(method, "allowkind") ||
     !strcmp(method, "disallowkind")){
    long kind;
    if(pnum(params, 0, &kind) || kind < 0 || kind > 65535)
      return reply_err(reply, "invalid kind");
    char key[16];
    snprintf(key, sizeof key, "%ld", kind);
    int allow = method[0] == 'a';
    pthread_mutex_lock(&mu);
    add_entry(allow ? "allowkind" : "disallowkind", key, "");
    remove_entry(allow ? "disallowkind" : "allowkind", key);
    save_locked();
    pthread_mutex_unlock(&mu);
    return reply_ok(reply, "true");
  }
  if(!strcmp(method, "listallowedkinds"))
    return reply_kinds(reply, "allowkind");
  if(!strcmp(method, "listdisallowedkinds"))
    return reply_kinds(reply, "disallowkind");
  if(!strcmp(method, "changerelayname") ||
     !strcmp(method, "changerelaydescription") ||
     !strcmp(method, "changerelayicon")){
    const char *value = pstr(params, 0);
    pthread_mutex_lock(&mu);
    char **slot = !strcmp(method, "changerelayname") ? &info_name :
                  !strcmp(method, "changerelayicon") ? &info_icon :
                  &info_desc;
    free(*slot);
    *slot = xstrdup(value ? value : "");
    save_locked();
    pthread_mutex_unlock(&mu);
    return reply_ok(reply, "true");
  }
  if(!strcmp(method, "listclaims")){
    buf out; buf_init(&out);
    buf_addc(&out, '[');
    pthread_mutex_lock(&mu);
    /* Sorted, like the claim list clients compare. */
    for(size_t i = 0; i < n_claims; i++)
      for(size_t j = i + 1; j < n_claims; j++)
        if(strcmp(claims[j], claims[i]) < 0){
          char *t = claims[i]; claims[i] = claims[j]; claims[j] = t;
        }
    for(size_t i = 0; i < n_claims; i++){
      if(i) buf_addc(&out, ',');
      buf_addc(&out, '"');
      buf_json_escape(&out, claims[i]);
      buf_addc(&out, '"');
    }
    pthread_mutex_unlock(&mu);
    buf_addc(&out, ']');
    buf_addc(&out, 0);
    int rc = reply_ok(reply, out.p);
    buf_free(&out);
    return rc;
  }
  if(!strcmp(method, "createclaim")){
    const char *code = pstr(params, 0);
    char generated[33] = "";
    if(!code || !code[0]){
      /* No code given: mint a random 16-byte hex claim. */
      uint8_t bytes[16] = {0};
      identity_random(bytes, 16);
      hex_encode(bytes, 16, generated);
      code = generated;
    }
    pthread_mutex_lock(&mu);
    if(claim_index(code) < 0){
      if(n_claims == cap_claims)
        claims = grow(claims, &cap_claims, sizeof(char*));
      claims[n_claims++] = xstrdup(code);
      save_locked();
    }
    pthread_mutex_unlock(&mu);
    return reply_ok(reply, "true");
  }
  if(!strcmp(method, "deleteclaim")){
    const char *code = pstr(params, 0);
    pthread_mutex_lock(&mu);
    int ci = code ? claim_index(code) : -1;
    if(ci >= 0){
      free(claims[ci]);
      claims[ci] = claims[--n_claims];
      save_locked();
    }
    pthread_mutex_unlock(&mu);
    return reply_ok(reply, "true");
  }
  if(!strcmp(method, "createrole") || !strcmp(method, "editrole")){
    const char *id = pstr(params, 0);
    if(!id || !id[0]) return reply_err(reply, "missing role id");
    const char *label = pstr(params, 1);
    const char *desc = pstr(params, 2);
    long color = 0, order = 0;
    int has_color = !pnum(params, 3, &color);
    int has_order = !pnum(params, 4, &order);
    role snapshot;
    pthread_mutex_lock(&mu);
    role *r = find_role(id);
    if(!r){
      if(n_roles == cap_roles)
        roles = grow(roles, &cap_roles, sizeof(role));
      r = &roles[n_roles++];
      memset(r, 0, sizeof *r);
      r->id = xstrdup(id);
    }
    free(r->label); free(r->desc);
    r->label = label ? xstrdup(label) : NULL;
    r->desc = desc ? xstrdup(desc) : NULL;
    r->has_color = has_color; r->color = color;
    r->has_order = has_order; r->order = order;
    snapshot = *r;
    snapshot.id = xstrdup(r->id);
    snapshot.label = r->label ? xstrdup(r->label) : NULL;
    snapshot.desc = r->desc ? xstrdup(r->desc) : NULL;
    save_locked();
    pthread_mutex_unlock(&mu);
    publish_role(&snapshot);
    free(snapshot.id); free(snapshot.label); free(snapshot.desc);
    return reply_ok(reply, "true");
  }
  if(!strcmp(method, "deleterole")){
    const char *id = pstr(params, 0);
    pthread_mutex_lock(&mu);
    for(size_t i = 0; i < n_roles; i++)
      if(id && !strcmp(roles[i].id, id)){
        free(roles[i].id); free(roles[i].label);
        free(roles[i].desc);
        roles[i] = roles[--n_roles];
        break;
      }
    /* Members keep membership, lose the deleted role. */
    for(size_t i = 0; i < n_members; i++)
      if(id && members[i].role && !strcmp(members[i].role, id)){
        free(members[i].role);
        members[i].role = NULL;
      }
    save_locked();
    pthread_mutex_unlock(&mu);
    publish_members();
    return reply_ok(reply, "true");
  }
  if(!strcmp(method, "assignrole") ||
     !strcmp(method, "unassignrole")){
    const char *pub = pstr(params, 0);
    const char *role_id =
      !strcmp(method, "assignrole") ? pstr(params, 1) : NULL;
    if(!pub || !pub[0]) return reply_err(reply, "missing pubkey");
    pthread_mutex_lock(&mu);
    if(role_id && !find_role(role_id)){
      pthread_mutex_unlock(&mu);
      return reply_err(reply, "role does not exist");
    }
    member *m = find_member(pub);
    if(!m){
      if(n_members == cap_members)
        members = grow(members, &cap_members, sizeof(member));
      m = &members[n_members++];
      m->pub = xstrdup(pub);
      m->role = NULL;
    }
    free(m->role);
    m->role = role_id ? xstrdup(role_id) : NULL;
    save_locked();
    pthread_mutex_unlock(&mu);
    publish_members();
    return reply_ok(reply, "true");
  }
  return reply_err(reply, "unsupported method");
}

void admin_console_ban(const char *pubhex, const char *reason){
  pthread_mutex_lock(&mu);
  add_entry("banpubkey", pubhex, reason ? reason : "console");
  remove_entry("allowpubkey", pubhex);
  save_locked();
  pthread_mutex_unlock(&mu);
}
int admin_console_unban(const char *pubhex){
  pthread_mutex_lock(&mu);
  int was = has_entry("banpubkey", pubhex);
  remove_entry("banpubkey", pubhex);
  save_locked();
  pthread_mutex_unlock(&mu);
  return was;
}
int admin_console_is_banned(const char *pubhex){
  pthread_mutex_lock(&mu);
  int b = has_entry("banpubkey", pubhex);
  pthread_mutex_unlock(&mu);
  return b;
}
char *admin_console_ban_list(void){
  buf out; buf_init(&out);
  pthread_mutex_lock(&mu);
  for(size_t i = 0; i < n_entries; i++)
    if(!strcmp(entries[i].type, "banpubkey")){
      buf_adds(&out, entries[i].key); buf_addc(&out, '\t');
      buf_adds(&out, entries[i].reason); buf_addc(&out, '\n');
    }
  pthread_mutex_unlock(&mu);
  buf_addc(&out, 0);
  return out.p;
}
