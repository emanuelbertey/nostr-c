/* NIP-29 relay-based groups. See groups.h. */
#define _GNU_SOURCE
#include "groups.h"
#include "buf.h"
#include "hex.h"
#include "identity.h"
#include "server.h"
#include "store.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { char *pub, *role; } gmember; /* role NULL = member */
typedef struct {
  char *id, *name, *about, *picture;
  int priv, restricted, closed;
  int *kinds, nkinds; /* supported_kinds, empty = any */
  gmember *members; size_t n_members, cap_members;
  char **invites; size_t n_invites, cap_invites;
} group;

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static nostrc_relay *relay;
static char *state_path;
static group *groups; static size_t n_groups, cap_groups;

static char *xstrdup(const char *s){ return strdup(s ? s : ""); }
static void *grow(void *p, size_t *cap, size_t elem){
  *cap = *cap ? *cap * 2 : 8;
  return realloc(p, *cap * elem);
}

/* ---- persistence: one TSV record per line ----
 * group \t id \t name \t about \t picture \t flags \t kinds(csv)
 * member \t group \t pubkey \t role
 * invite \t group \t code
 * Fields escape backslash, tab and newline (as admin.c). */
static void esc(FILE *f, const char *s){
  for(; s && *s; s++){
    if(*s == '\\') fputs("\\\\", f);
    else if(*s == '\t') fputs("\\t", f);
    else if(*s == '\n') fputs("\\n", f);
    else if(*s == '\r') fputs("\\r", f);
    else fputc(*s, f);
  }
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
/* mu held. */
static void save_locked(void){
  if(!state_path) return;
  char tmp[1100];
  snprintf(tmp, sizeof tmp, "%s.tmp", state_path);
  FILE *f = fopen(tmp, "w");
  if(!f) return;
  for(size_t i = 0; i < n_groups; i++){
    group *g = &groups[i];
    fputs("group\t", f); esc(f, g->id); fputc('\t', f);
    esc(f, g->name); fputc('\t', f);
    esc(f, g->about); fputc('\t', f);
    esc(f, g->picture); fputc('\t', f);
    fprintf(f, "%d%d%d\t", g->priv, g->restricted, g->closed);
    for(int k = 0; k < g->nkinds; k++)
      fprintf(f, "%s%d", k ? "," : "", g->kinds[k]);
    fputc('\n', f);
    for(size_t m = 0; m < g->n_members; m++){
      fputs("member\t", f); esc(f, g->id); fputc('\t', f);
      esc(f, g->members[m].pub); fputc('\t', f);
      esc(f, g->members[m].role); fputc('\n', f);
    }
    for(size_t v = 0; v < g->n_invites; v++){
      fputs("invite\t", f); esc(f, g->id); fputc('\t', f);
      esc(f, g->invites[v]); fputc('\n', f);
    }
  }
  fclose(f);
  rename(tmp, state_path);
}

/* mu held. */
static group *find_group(const char *id){
  if(!id) return NULL;
  for(size_t i = 0; i < n_groups; i++)
    if(!strcmp(groups[i].id, id)) return &groups[i];
  return NULL;
}
static gmember *find_member(group *g, const char *pub){
  for(size_t i = 0; i < g->n_members; i++)
    if(!strcmp(g->members[i].pub, pub)) return &g->members[i];
  return NULL;
}
static void set_member(group *g, const char *pub, const char *role){
  gmember *m = find_member(g, pub);
  if(!m){
    if(g->n_members == g->cap_members)
      g->members = grow(g->members, &g->cap_members, sizeof(gmember));
    m = &g->members[g->n_members++];
    m->pub = xstrdup(pub);
    m->role = NULL;
  }
  free(m->role);
  m->role = role && role[0] ? xstrdup(role) : NULL;
}
static int remove_member(group *g, const char *pub){
  for(size_t i = 0; i < g->n_members; i++)
    if(!strcmp(g->members[i].pub, pub)){
      free(g->members[i].pub); free(g->members[i].role);
      g->members[i] = g->members[--g->n_members];
      return 1;
    }
  return 0;
}
static void free_group(group *g){
  free(g->id); free(g->name); free(g->about); free(g->picture);
  free(g->kinds);
  for(size_t i = 0; i < g->n_members; i++){
    free(g->members[i].pub); free(g->members[i].role);
  }
  free(g->members);
  for(size_t i = 0; i < g->n_invites; i++) free(g->invites[i]);
  free(g->invites);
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
    if(!strcmp(fields[0], "group") && nf >= 2 && !find_group(fields[1])){
      if(n_groups == cap_groups)
        groups = grow(groups, &cap_groups, sizeof(group));
      group *g = &groups[n_groups++];
      memset(g, 0, sizeof *g);
      g->id = xstrdup(fields[1]);
      g->name = xstrdup(nf > 2 ? fields[2] : "");
      g->about = xstrdup(nf > 3 ? fields[3] : "");
      g->picture = xstrdup(nf > 4 ? fields[4] : "");
      if(nf > 5 && strlen(fields[5]) >= 3){
        g->priv = fields[5][0] == '1';
        g->restricted = fields[5][1] == '1';
        g->closed = fields[5][2] == '1';
      }
      if(nf > 6 && fields[6][0]){
        char *save = NULL;
        for(char *t = strtok_r(fields[6], ",", &save); t;
            t = strtok_r(NULL, ",", &save)){
          g->kinds = realloc(g->kinds, (g->nkinds + 1) * sizeof(int));
          g->kinds[g->nkinds++] = atoi(t);
        }
      }
    } else if(!strcmp(fields[0], "member") && nf >= 3){
      group *g = find_group(fields[1]);
      if(g) set_member(g, fields[2], nf > 3 ? fields[3] : NULL);
    } else if(!strcmp(fields[0], "invite") && nf >= 3){
      group *g = find_group(fields[1]);
      if(g){
        if(g->n_invites == g->cap_invites)
          g->invites = grow(g->invites, &g->cap_invites, sizeof(char*));
        g->invites[g->n_invites++] = xstrdup(fields[2]);
      }
    }
  }
  fclose(f);
}

void groups_init(nostrc_relay *r, const char *data_dir){
  pthread_mutex_lock(&mu);
  relay = r;
  if(!state_path){
    char path[1024];
    snprintf(path, sizeof path, "%s/groups.tsv", data_dir);
    state_path = xstrdup(path);
    load_locked();
  }
  pthread_mutex_unlock(&mu);
}

/* ---- relay-signed metadata (39000-39003) ---- */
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
static void tag_str(buf *b, const char *name, const char *value){
  buf_adds(b, ",[\"");
  buf_adds(b, name);
  buf_adds(b, "\",\"");
  buf_json_escape(b, value);
  buf_adds(b, "\"]");
}
/* Snapshot one group's metadata tags under the lock,
 * publish outside it. which: 39000..39003, or 0 for all. */
static void publish_metadata(const char *gid, int which){
  buf t[4];
  for(int i = 0; i < 4; i++) buf_init(&t[i]);
  pthread_mutex_lock(&mu);
  group *g = find_group(gid);
  if(g){
    /* 39000 group metadata */
    buf_adds(&t[0], "[[\"d\",\"");
    buf_json_escape(&t[0], g->id);
    buf_addc(&t[0], '"');
    buf_addc(&t[0], ']');
    if(g->name[0]) tag_str(&t[0], "name", g->name);
    if(g->about[0]) tag_str(&t[0], "about", g->about);
    if(g->picture[0]) tag_str(&t[0], "picture", g->picture);
    buf_adds(&t[0], g->priv ? ",[\"private\"]" : ",[\"public\"]");
    buf_adds(&t[0], g->restricted ? ",[\"restricted\"]"
                                  : ",[\"unrestricted\"]");
    buf_adds(&t[0], g->closed ? ",[\"closed\"]" : ",[\"open\"]");
    if(g->nkinds){
      buf_adds(&t[0], ",[\"supported_kinds\"");
      for(int k = 0; k < g->nkinds; k++){
        char num[24];
        snprintf(num, sizeof num, ",\"%d\"", g->kinds[k]);
        buf_adds(&t[0], num);
      }
      buf_addc(&t[0], ']');
    }
    buf_addc(&t[0], ']');
    /* 39001 admins (members carrying a role), 39002 members */
    for(int w = 1; w <= 2; w++){
      buf_adds(&t[w], "[[\"d\",\"");
      buf_json_escape(&t[w], g->id);
      buf_adds(&t[w], "\"]");
      for(size_t m = 0; m < g->n_members; m++){
        if(w == 1 && !g->members[m].role) continue;
        buf_adds(&t[w], ",[\"p\",\"");
        buf_adds(&t[w], g->members[m].pub);
        buf_addc(&t[w], '"');
        if(g->members[m].role){
          buf_adds(&t[w], ",\"");
          buf_json_escape(&t[w], g->members[m].role);
          buf_addc(&t[w], '"');
        }
        buf_addc(&t[w], ']');
      }
      buf_addc(&t[w], ']');
    }
    /* 39003 roles */
    buf_adds(&t[3], "[[\"d\",\"");
    buf_json_escape(&t[3], g->id);
    buf_adds(&t[3], "\"],[\"role\",\"admin\",\"full control\"],"
                    "[\"role\",\"moderator\",\"delete events\"]]");
  }
  pthread_mutex_unlock(&mu);
  for(int i = 0; i < 4; i++){
    if(t[i].len && (!which || which == 39000 + i)){
      buf_addc(&t[i], 0);
      publish_signed(39000 + i, t[i].p);
    }
    buf_free(&t[i]);
  }
}

/* Delete every stored event of the group: content and
 * moderation carrying its "h" tag, plus the relay-signed
 * metadata carrying it as "d". */
static void purge_group_events(const char *gid){
  if(!relay) return;
  uint8_t (*ids)[32] = NULL;
  size_t n = 0, cap = 0;
  store_rdlock(relay->store);
  size_t count;
  const meta *metas = store_metas(relay->store, &count);
  for(size_t i = 0; i < count; i++){
    const meta *m = &metas[i];
    if(m->deleted) continue;
    int mine = 0;
    for(int t = 0; t < m->ntags && !mine; t++){
      if(!strcmp(m->tags[t].name, "h") &&
         !strcmp(m->tags[t].value, gid)) mine = 1;
      if(m->kind >= 39000 && m->kind <= 39003 &&
         !strcmp(m->tags[t].name, "d") &&
         !strcmp(m->tags[t].value, gid)) mine = 1;
    }
    if(mine){
      if(n == cap) ids = grow(ids, &cap, sizeof *ids);
      memcpy(ids[n++], m->id, 32);
    }
  }
  store_rdunlock(relay->store);
  for(size_t i = 0; i < n; i++) store_delete_id(relay->store, ids[i]);
  free(ids);
}

int groups_filter_needs_auth(filter *filters, int nfilters,
                             const uint8_t (*pubs)[32], int npubs){
  int needs = 0;
  pthread_mutex_lock(&mu);
  for(int i = 0; i < nfilters && !needs; i++)
    for(int t = 0; t < filters[i].ntags && !needs; t++){
      if(filters[i].tags[t].name != 'h') continue;
      for(int v = 0; v < filters[i].tags[t].nvals && !needs; v++){
        group *g = find_group(filters[i].tags[t].vals[v]);
        if(!g || !g->priv) continue;
        needs = 1;
        for(int p = 0; p < npubs; p++){
          char pubhex[65];
          hex_encode(pubs[p], 32, pubhex);
          if(find_member(g, pubhex)) needs = 0;
        }
      }
    }
  pthread_mutex_unlock(&mu);
  return needs;
}

int groups_visible(const uint8_t (*pubs)[32], int npubs,
                   int kind, const tagv *tags, int ntags){
  if(kind >= 39000 && kind <= 39003) return 1;
  const char *gid = NULL;
  for(int i = 0; i < ntags; i++)
    if(!strcmp(tags[i].name, "h")){ gid = tags[i].value; break; }
  if(!gid) return 1;
  int visible = 1;
  pthread_mutex_lock(&mu);
  group *g = find_group(gid);
  if(g && g->priv){
    visible = 0;
    for(int i = 0; i < npubs && !visible; i++){
      char pubhex[65];
      hex_encode(pubs[i], 32, pubhex);
      if(find_member(g, pubhex)) visible = 1;
    }
  }
  pthread_mutex_unlock(&mu);
  return visible;
}

/* ---- EVENT gate ---- */
static int reject(char *reason, size_t len, const char *msg){
  snprintf(reason, len, "%s", msg);
  return -1;
}
/* Flag tags like ["private"] have no value element, so
 * scan names directly instead of event_tag_value. */
static int has_tag(const event *ev, const char *name){
  for(int i = 0; i < ev->ntags; i++)
    if(!strcmp(ev->tags[i].name, name)) return 1;
  return 0;
}
/* Apply name/about/picture and status flags from a
 * create/edit event. mu held. */
static void apply_metadata_tags(group *g, const event *ev){
  const char *v;
  if((v = event_tag_value(ev, "name")) && v[0]){
    free(g->name); g->name = xstrdup(v);
  }
  if((v = event_tag_value(ev, "about")) && v[0]){
    free(g->about); g->about = xstrdup(v);
  }
  if((v = event_tag_value(ev, "picture")) && v[0]){
    free(g->picture); g->picture = xstrdup(v);
  }
  if(has_tag(ev, "private")) g->priv = 1;
  if(has_tag(ev, "public")) g->priv = 0;
  if(has_tag(ev, "restricted")) g->restricted = 1;
  if(has_tag(ev, "unrestricted")) g->restricted = 0;
  if(has_tag(ev, "closed")) g->closed = 1;
  if(has_tag(ev, "open")) g->closed = 0;
}

int groups_handle(const event *ev, char *reason, size_t reason_len){
  int kind = ev->kind;
  if(kind >= 39000 && kind <= 39003)
    return reject(reason, reason_len,
      "restricted: group metadata is signed by the relay (NIP-29)");
  const char *gid = event_tag_value(ev, "h");
  int moderation = (kind >= 9000 && kind <= 9009) ||
                   kind == 9021 || kind == 9022;
  if(!moderation && !gid) return 0;
  char pubhex[65];
  hex_encode(ev->pub, 32, pubhex);

  if(!moderation){
    /* Plain content addressed to a known group. */
    int rc = 0;
    pthread_mutex_lock(&mu);
    group *g = find_group(gid);
    if(g){
      if(g->nkinds){
        int ok = 0;
        for(int k = 0; k < g->nkinds; k++)
          if(g->kinds[k] == kind) ok = 1;
        if(!ok) rc = reject(reason, reason_len,
          "invalid: kind not in the group's supported_kinds (NIP-29)");
      }
      if(!rc && g->restricted && !find_member(g, pubhex))
        rc = reject(reason, reason_len,
          "restricted: not a member of this group (NIP-29)");
    }
    pthread_mutex_unlock(&mu);
    return rc;
  }

  if(!gid || !gid[0])
    return reject(reason, reason_len,
      "invalid: group event without h tag (NIP-29)");
  char *gid_copy = xstrdup(gid);

  if(kind == 9007){ /* create-group */
    pthread_mutex_lock(&mu);
    if(find_group(gid_copy)){
      pthread_mutex_unlock(&mu);
      free(gid_copy);
      return reject(reason, reason_len,
        "duplicate: group already exists (NIP-29)");
    }
    if(n_groups == cap_groups)
      groups = grow(groups, &cap_groups, sizeof(group));
    group *g = &groups[n_groups++];
    memset(g, 0, sizeof *g);
    g->id = xstrdup(gid_copy);
    g->name = xstrdup(""); g->about = xstrdup("");
    g->picture = xstrdup("");
    apply_metadata_tags(g, ev);
    for(int i = 0; i < ev->ntags; i++){
      if(strcmp(ev->tags[i].name, "supported_kinds")) continue;
      for(int e = 1; e < ev->tags[i].nelems; e++){
        const char *s = ev->tags[i].elems[e];
        char *end;
        long k = strtol(s, &end, 10);
        if(*end || k < 0 || k > 65535) continue;
        g->kinds = realloc(g->kinds, (g->nkinds + 1) * sizeof(int));
        g->kinds[g->nkinds++] = (int)k;
      }
    }
    set_member(g, pubhex, "admin");
    save_locked();
    pthread_mutex_unlock(&mu);
    publish_metadata(gid_copy, 0);
    free(gid_copy);
    snprintf(reason, reason_len, "info: group created (NIP-29)");
    return 1;
  }

  /* Every other moderation kind needs an existing group. */
  int is_admin = 0, is_mod = 0, is_member = 0;
  pthread_mutex_lock(&mu);
  group *g = find_group(gid_copy);
  if(g){
    gmember *m = find_member(g, pubhex);
    is_member = m != NULL;
    is_admin = m && m->role && !strcmp(m->role, "admin");
    is_mod = m && m->role && !strcmp(m->role, "moderator");
  }
  pthread_mutex_unlock(&mu);
  if(!g){
    free(gid_copy);
    return reject(reason, reason_len,
      "invalid: unknown group (NIP-29)");
  }

  if(kind == 9021){ /* join-request */
    const char *code = event_tag_value(ev, "code");
    int joined = 0, closed_no_code = 0;
    pthread_mutex_lock(&mu);
    g = find_group(gid_copy);
    if(g && find_member(g, pubhex)) joined = 1;
    else if(g && !g->closed){
      set_member(g, pubhex, NULL);
      joined = 1;
    } else if(g && code){
      for(size_t i = 0; i < g->n_invites; i++)
        if(!strcmp(g->invites[i], code)){
          free(g->invites[i]);
          g->invites[i] = g->invites[--g->n_invites];
          set_member(g, pubhex, NULL);
          joined = 1;
          break;
        }
      if(!joined) closed_no_code = 1;
    } else closed_no_code = 1;
    if(joined) save_locked();
    pthread_mutex_unlock(&mu);
    if(!joined){
      free(gid_copy);
      return reject(reason, reason_len, closed_no_code
        ? "restricted: closed group, a valid invite code is "
          "required (NIP-29)"
        : "restricted: invalid invite code (NIP-29)");
    }
    publish_metadata(gid_copy, 39001);
    publish_metadata(gid_copy, 39002);
    free(gid_copy);
    snprintf(reason, reason_len, "info: welcome (NIP-29)");
    return 1;
  }
  if(kind == 9022){ /* leave-request */
    pthread_mutex_lock(&mu);
    g = find_group(gid_copy);
    int was = g && remove_member(g, pubhex);
    if(was) save_locked();
    pthread_mutex_unlock(&mu);
    if(was){
      publish_metadata(gid_copy, 39001);
      publish_metadata(gid_copy, 39002);
    }
    free(gid_copy);
    snprintf(reason, reason_len, "info: left group (NIP-29)");
    return 1;
  }

  /* Moderation 9000-9009: admin does everything, a
   * moderator may delete events and create invites. */
  int allowed = is_admin ||
                (is_mod && (kind == 9005 || kind == 9009));
  if(!allowed){
    free(gid_copy);
    return reject(reason, reason_len, is_member
      ? "restricted: only group admins may do that (NIP-29)"
      : "restricted: not a member of this group (NIP-29)");
  }

  if(kind == 9008){ /* delete-group: purge everything */
    pthread_mutex_lock(&mu);
    for(size_t i = 0; i < n_groups; i++)
      if(!strcmp(groups[i].id, gid_copy)){
        free_group(&groups[i]);
        groups[i] = groups[--n_groups];
        break;
      }
    save_locked();
    pthread_mutex_unlock(&mu);
    purge_group_events(gid_copy);
    free(gid_copy);
    snprintf(reason, reason_len, "info: group deleted (NIP-29)");
    return 1;
  }
  if(kind == 9009){ /* create-invite: code never stored */
    const char *code = event_tag_value(ev, "code");
    if(!code || !code[0]){
      free(gid_copy);
      return reject(reason, reason_len,
        "invalid: invite without code tag (NIP-29)");
    }
    pthread_mutex_lock(&mu);
    g = find_group(gid_copy);
    if(g){
      int exists = 0;
      for(size_t i = 0; i < g->n_invites; i++)
        if(!strcmp(g->invites[i], code)) exists = 1;
      if(!exists){
        if(g->n_invites == g->cap_invites)
          g->invites = grow(g->invites, &g->cap_invites, sizeof(char*));
        g->invites[g->n_invites++] = xstrdup(code);
        save_locked();
      }
    }
    pthread_mutex_unlock(&mu);
    free(gid_copy);
    snprintf(reason, reason_len, "info: invite created (NIP-29)");
    return 1;
  }
  if(kind == 9005){ /* delete-event */
    const char *target = event_tag_value(ev, "e");
    uint8_t id[32];
    if(!target || hex_decode(target, strlen(target), id, 32)){
      free(gid_copy);
      return reject(reason, reason_len,
        "invalid: delete-event without e tag (NIP-29)");
    }
    if(relay) store_delete_id(relay->store, id);
    free(gid_copy);
    return 0; /* the moderation event itself is stored */
  }
  if(kind == 9000 || kind == 9001){ /* put-user / remove-user */
    const char *target = NULL, *role = NULL;
    for(int i = 0; i < ev->ntags; i++)
      if(!strcmp(ev->tags[i].name, "p")){
        target = ev->tags[i].value;
        role = ev->tags[i].extra;
        break;
      }
    uint8_t p[32];
    if(!target || hex_decode(target, strlen(target), p, 32)){
      free(gid_copy);
      return reject(reason, reason_len,
        "invalid: user event without p pubkey (NIP-29)");
    }
    pthread_mutex_lock(&mu);
    g = find_group(gid_copy);
    if(g){
      if(kind == 9000) set_member(g, target, role);
      else remove_member(g, target);
      save_locked();
    }
    pthread_mutex_unlock(&mu);
    publish_metadata(gid_copy, 39001);
    publish_metadata(gid_copy, 39002);
    free(gid_copy);
    return 0;
  }
  if(kind == 9002 || kind == 9006){ /* edit metadata/status */
    pthread_mutex_lock(&mu);
    g = find_group(gid_copy);
    if(g){
      apply_metadata_tags(g, ev);
      save_locked();
    }
    pthread_mutex_unlock(&mu);
    publish_metadata(gid_copy, 39000);
    free(gid_copy);
    return 0;
  }
  /* 9003 add-permission / 9004 remove-permission: roles
   * are fixed (admin/moderator) here; the event is stored
   * as the moderation record. */
  free(gid_copy);
  return 0;
}
