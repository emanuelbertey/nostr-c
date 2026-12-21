/* Per-kind shape validation, second group: NIP-32 labels
 * (1985), NIP-34 git (30617/30618/1617/1618/1619/1621/
 * 1630-1633/10317), NIP-35 torrents (2003/2004), NIP-37
 * drafts (31234/1234/10013), NIP-51 lists and sets,
 * NIP-52 calendar (31922-31925). Same contract as
 * validate.c: 0 ok, -1 invalid with *reason set,
 * 1 = kind not handled here. */
#include "validate.h"
#include "vhelp.h"
#include <string.h>

#define FAIL(msg) do{ *reason=(msg); return -1; }while(0)

/* ---- NIP-32 labeling (kind 1985) ---- */
static int validate_label(const event *ev,const char **reason){
  /* Namespace consistency of L/l tags themselves is checked
   * for every kind in validate.c; a labeling event also
   * needs at least one label and one target. */
  int labels=0,targets=0;
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"l")){
      if(!t->value[0])
        FAIL("invalid: label value is empty (NIP-32)");
      labels++;
    } else if(!strcmp(t->name,"e")||!strcmp(t->name,"p")){
      if(!vh_hex64(t->value))
        FAIL("invalid: label target is not an id/pubkey (NIP-32)");
      targets++;
    } else if(!strcmp(t->name,"a")){
      if(vh_coord(t->value,NULL,NULL)<0)
        FAIL("invalid: label a target is not a coordinate (NIP-32)");
      targets++;
    } else if(!strcmp(t->name,"r")){
      if(!t->value[0]||strchr(t->value,' '))
        FAIL("invalid: label r target shape (NIP-32)");
      targets++;
    }
  }
  if(!labels)
    FAIL("invalid: labeling event without an l tag (NIP-32)");
  if(!targets)
    FAIL("invalid: labeling event without a target (NIP-32)");
  return 0;
}

/* ---- NIP-34 git ---- */
static int repo_coord_ok(const tagv *a){
  return a&&vh_coord(a->value,NULL,NULL)==30617;
}
static int validate_git(const event *ev,const char **reason){
  const tagv *a=vh_first(ev,"a");
  const tagv *p=vh_first(ev,"p");
  switch(ev->kind){
  case 30617: /* repository announcement */
    if(!ev->dtag[0])
      FAIL("invalid: repository announcement without d tag (NIP-34)");
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"clone")){
        const char *urls[3]={t->value,t->extra,t->extra2};
        for(int j=0;j<3;j++)
          if(urls[j][0]&&!vh_git_url(urls[j]))
            FAIL("invalid: clone entry is not a git URL (NIP-34)");
        if(!t->value[0])
          FAIL("invalid: clone tag without a URL (NIP-34)");
      } else if(!strcmp(t->name,"web")){
        const char *urls[3]={t->value,t->extra,t->extra2};
        for(int j=0;j<3;j++)
          if(urls[j][0]&&!vh_http_url(urls[j]))
            FAIL("invalid: web entry is not an http(s) URL (NIP-34)");
      } else if(!strcmp(t->name,"relays")){
        const char *urls[3]={t->value,t->extra,t->extra2};
        for(int j=0;j<3;j++)
          if(urls[j][0]&&!vh_ws_url(urls[j]))
            FAIL("invalid: relays entry is not ws/wss (NIP-34)");
      } else if(!strcmp(t->name,"r")){
        /* The r tag of an announcement is the earliest
         * unique commit, marked "euc". */
        if(!vh_hexn(t->value,40)||strcmp(t->extra,"euc"))
          FAIL("invalid: repository r tag is not the euc "
               "commit (NIP-34)");
      } else if(!strcmp(t->name,"maintainers")){
        const char *pubs[3]={t->value,t->extra,t->extra2};
        for(int j=0;j<3;j++)
          if(pubs[j][0]&&!vh_hex64(pubs[j]))
            FAIL("invalid: maintainer is not a pubkey (NIP-34)");
      }
    }
    return 0;
  case 30618: { /* repository state */
    if(!ev->dtag[0])
      FAIL("invalid: repository state without d tag (NIP-34)");
    const tagv *head=vh_first(ev,"HEAD");
    if(!head||strncmp(head->value,"ref: refs/",10))
      FAIL("invalid: repository state HEAD is not a ref (NIP-34)");
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strncmp(t->name,"refs/",5)&&!vh_hexn(t->value,40))
        FAIL("invalid: ref value is not a commit id (NIP-34)");
    }
    return 0;
  }
  case 1617: /* patch */
    if(!repo_coord_ok(a))
      FAIL("invalid: patch without a repository a tag (NIP-34)");
    if(!vh_trimmed_nonempty(ev->content))
      FAIL("invalid: patch content is empty (NIP-34)");
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if((!strcmp(t->name,"r")||!strcmp(t->name,"commit")||
          !strcmp(t->name,"parent-commit"))&&
         !vh_hexn(t->value,40))
        FAIL("invalid: patch commit reference shape (NIP-34)");
      if(!strcmp(t->name,"p")&&!vh_hex64(t->value))
        FAIL("invalid: patch p tag is not a pubkey (NIP-34)");
    }
    return 0;
  case 1618: case 1619: { /* pull request / PR update */
    if(!repo_coord_ok(a))
      FAIL("invalid: pull request without a repository "
           "a tag (NIP-34)");
    if(!p||!vh_hex64(p->value))
      FAIL("invalid: pull request without a maintainer "
           "p tag (NIP-34)");
    const tagv *c=vh_first(ev,"c");
    if(!c||!vh_hexn(c->value,40))
      FAIL("invalid: pull request without a tip commit "
           "c tag (NIP-34)");
    const tagv *clone=vh_first(ev,"clone");
    if(!clone||!vh_git_url(clone->value))
      FAIL("invalid: pull request without a clone URL (NIP-34)");
    const tagv *mb=vh_first(ev,"merge-base");
    if(mb&&!vh_hexn(mb->value,40))
      FAIL("invalid: merge-base is not a commit id (NIP-34)");
    if(ev->kind==1619){
      const tagv *e=vh_first(ev,"E");
      const tagv *pp=vh_first(ev,"P");
      if(!e||!vh_hex64(e->value))
        FAIL("invalid: PR update without the PR E tag (NIP-34)");
      if(!pp||!vh_hex64(pp->value))
        FAIL("invalid: PR update without the author P tag (NIP-34)");
    }
    return 0;
  }
  case 1621: /* issue */
    if(!repo_coord_ok(a))
      FAIL("invalid: issue without a repository a tag (NIP-34)");
    if(!p||!vh_hex64(p->value))
      FAIL("invalid: issue without a maintainer p tag (NIP-34)");
    return 0;
  case 1630: case 1631: case 1632: case 1633: { /* status */
    int root=0;
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"e")){
        if(!vh_hex64(t->value))
          FAIL("invalid: status e tag is not an event id (NIP-34)");
        if(!strcmp(t->extra2,"root")) root=1;
      } else if(!strcmp(t->name,"q")){
        /* Only an applied status (1631) quotes the patch. */
        if(ev->kind!=1631)
          FAIL("invalid: q tag on a non-applied status (NIP-34)");
        if(!vh_hex64(t->value))
          FAIL("invalid: status q tag is not an event id (NIP-34)");
      } else if(!strcmp(t->name,"merge-commit")||
                !strcmp(t->name,"applied-as-commits")){
        const char *ids[3]={t->value,t->extra,t->extra2};
        for(int j=0;j<3;j++)
          if(ids[j][0]&&!vh_hexn(ids[j],40))
            FAIL("invalid: applied commit id shape (NIP-34)");
      } else if(!strcmp(t->name,"p")&&!vh_hex64(t->value)){
        FAIL("invalid: status p tag is not a pubkey (NIP-34)");
      }
    }
    if(!root)
      FAIL("invalid: status without a root e tag (NIP-34)");
    if(!p)
      FAIL("invalid: status without a p tag (NIP-34)");
    if(a&&!repo_coord_ok(a))
      FAIL("invalid: status a tag is not a repository (NIP-34)");
    return 0;
  }
  case 10317: { /* grasp server list */
    int n=0;
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(strcmp(t->name,"g")) continue;
      n++;
      if(!vh_ws_url(t->value))
        FAIL("invalid: grasp server is not a ws/wss URL (NIP-34)");
    }
    if(!n)
      FAIL("invalid: grasp list without g tags (NIP-34)");
    return 0;
  }
  default:
    return 1;
  }
}

/* ---- NIP-35 torrents ---- */
static int catalog_ref_ok(const char *v){
  /* External catalog ids: known prefixes have a defined
   * shape; unknown prefixes just need prefix:id form. */
  static const struct { const char *base,*prefix; } known[]={
    {"tcat:","tcat:"},{"newznab:","newznab:"},
    {"imdb:","imdb:tt"},
    {"tmdb:","tmdb:movie:"},{"tmdb:","tmdb:tv:"},
    {"ttvdb:","ttvdb:movie:"},{"ttvdb:","ttvdb:tv:"},
    {"ttvdb:","ttvdb:series:"},
    {"mal:","mal:anime:"},{"mal:","mal:manga:"},
    {"anilist:","anilist:anime:"},
    {"anilist:","anilist:manga:"},{NULL,NULL}};
  int known_base=0;
  for(int i=0;known[i].base;i++){
    if(strncmp(v,known[i].base,strlen(known[i].base))) continue;
    known_base=1;
    size_t n=strlen(known[i].prefix);
    if(strncmp(v,known[i].prefix,n)) continue;
    if(!strcmp(known[i].base,"tcat:"))
      return v[n]&&!strchr(v,' ');
    return vh_uint(v+n,999999999999LL,NULL);
  }
  if(known_base) return 0; /* known catalog, wrong shape */
  const char *colon=strchr(v,':');
  return colon&&colon!=v&&colon[1]&&!strchr(v,' ');
}
static int validate_torrent(const event *ev,const char **reason){
  if(ev->kind==2004){ /* torrent comment */
    int root=0;
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"e")){
        if(!vh_hex64(t->value))
          FAIL("invalid: comment e tag is not an event id (NIP-35)");
        if(!strcmp(t->extra2,"root")) root=1;
      } else if(!strcmp(t->name,"p")&&!vh_hex64(t->value)){
        FAIL("invalid: comment p tag is not a pubkey (NIP-35)");
      }
    }
    if(!root)
      FAIL("invalid: torrent comment without a root e tag (NIP-35)");
    return 0;
  }
  /* kind 2003 torrent index */
  const tagv *title=vh_first(ev,"title");
  if(!title||!vh_trimmed_nonempty(title->value))
    FAIL("invalid: torrent without a title tag (NIP-35)");
  const tagv *x=vh_first(ev,"x");
  if(!x||!vh_hexn(x->value,40))
    FAIL("invalid: torrent x tag is not a SHA-1 info "
         "hash (NIP-35)");
  int files=0;
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"file")){
      files++;
      if(t->nelems<3||!t->value[0]||t->value[0]=='/'||
         !vh_uint(t->extra,9007199254740991LL,NULL))
        FAIL("invalid: torrent file tag shape (NIP-35)");
      /* No parent-directory components in file paths. */
      const char *path=t->value;
      for(const char *s=path;;s++){
        if((s==path||s[-1]=='/')&&s[0]=='.'&&s[1]=='.'&&
           (s[2]=='/'||!s[2]))
          FAIL("invalid: torrent file path escapes (NIP-35)");
        if(!*s) break;
      }
    } else if(!strcmp(t->name,"tracker")){
      const char *u=t->value;
      int ok=(!strncmp(u,"udp://",6)&&u[6])||
             (!strncmp(u,"http://",7)&&u[7])||
             (!strncmp(u,"https://",8)&&u[8]);
      if(!ok||strchr(u,' '))
        FAIL("invalid: tracker is not a udp/http(s) URL (NIP-35)");
    } else if(!strcmp(t->name,"t")){
      if(!t->value[0]||strchr(t->value,' '))
        FAIL("invalid: torrent category has spaces (NIP-35)");
    } else if(!strcmp(t->name,"i")){
      if(!catalog_ref_ok(t->value))
        FAIL("invalid: external catalog reference shape (NIP-35)");
    }
  }
  if(!files)
    FAIL("invalid: torrent without file tags (NIP-35)");
  return 0;
}

/* ---- NIP-37 drafts ---- */
static int validate_draft(const event *ev,const char **reason){
  char author[65]; vh_author(ev,author);
  if(ev->kind==31234){
    if(!ev->dtag[0])
      FAIL("invalid: draft without d tag (NIP-37)");
    const tagv *k=vh_first(ev,"k");
    long long kv;
    if(!k||!vh_uint(k->value,65535,&kv)||kv==31234)
      FAIL("invalid: draft k tag missing or is itself (NIP-37)");
    /* Empty content deletes the draft; anything else must
     * be the NIP-44 encrypted draft event. */
    if(ev->content[0]&&!vh_nip44_payload(ev->content))
      FAIL("invalid: draft content is not NIP-44 "
           "encrypted (NIP-37)");
    return 0;
  }
  if(ev->kind==1234){ /* draft checkpoint */
    const tagv *a=vh_first(ev,"a");
    char pub[65];
    if(!a||vh_coord(a->value,pub,NULL)!=31234||
       strcmp(pub,author))
      FAIL("invalid: checkpoint does not reference the "
           "author's own draft (NIP-37)");
    if(ev->content[0]&&!vh_nip44_payload(ev->content))
      FAIL("invalid: checkpoint content is not NIP-44 "
           "encrypted (NIP-37)");
    return 0;
  }
  /* kind 10013 private relay list: relays live only inside
   * the encrypted content, never in public tags. */
  if(vh_count(ev,"relay"))
    FAIL("invalid: private relay list exposes a relay "
         "tag (NIP-37)");
  if(!vh_nip44_payload(ev->content))
    FAIL("invalid: private relay list content is not "
         "NIP-44 encrypted (NIP-37)");
  return 0;
}

/* ---- NIP-51 lists and sets ---- */
/* Allowed item tags per list kind; metadata tags (d, title,
 * image, description) and unknown tags pass, a known item
 * tag in the wrong list does not. */
static const char *list_items(int kind,int *is_set){
  *is_set=0;
  switch(kind){
  case 10000: return " p t word e ";
  case 10001: return " e ";
  case 10003: return " e a ";
  case 10004: return " a ";
  case 10005: return " e ";
  case 10006: return " relay ";
  case 10007: return " relay ";
  case 10009: return " group relay ";
  case 10012: return " a ";
  case 10015: return " t a ";
  case 10020: return " p ";
  case 10030: return " emoji a ";
  case 10050: return " relay ";
  case 30000: *is_set=1; return " p ";
  case 30002: *is_set=1; return " relay ";
  case 30003: *is_set=1; return " e a ";
  case 30004: *is_set=1; return " e a ";
  case 30005: *is_set=1; return " e a ";
  case 30007: *is_set=1; return " p t word e ";
  case 30015: *is_set=1; return " t a ";
  case 39089: *is_set=1; return " p ";
  default: return NULL;
  }
}
static int validate_list(const event *ev,const char **reason){
  int is_set;
  const char *items=list_items(ev->kind,&is_set);
  if(!items) return 1;
  if(is_set&&!ev->dtag[0])
    FAIL("invalid: list set without d tag (NIP-51)");
  /* Private items are NIP-44 encrypted in content; a JSON
   * array/object in the clear is exactly what must not
   * be stored. Empty content = no private items. */
  if(ev->content[0]){
    yyjson_doc *doc=yyjson_read(ev->content,
                                 strlen(ev->content),0);
    int plain=doc&&(yyjson_is_arr(yyjson_doc_get_root(doc))||
                    yyjson_is_obj(yyjson_doc_get_root(doc)));
    if(doc) yyjson_doc_free(doc);
    if(plain)
      FAIL("invalid: private list items in plain text (NIP-51)");
  }
  static const char *item_names[]=
    {"p","e","a","t","word","relay","emoji","group",NULL};
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    int is_item=0;
    for(int j=0;item_names[j];j++)
      if(!strcmp(t->name,item_names[j])) is_item=1;
    if(!is_item) continue;
    char needle[16];
    size_t nl=strlen(t->name);
    if(nl+2>=sizeof needle)
      FAIL("invalid: list item tag (NIP-51)");
    needle[0]=' '; memcpy(needle+1,t->name,nl);
    needle[nl+1]=' '; needle[nl+2]=0;
    if(!strstr(items,needle))
      FAIL("invalid: item tag does not belong in this "
           "list (NIP-51)");
    if((!strcmp(t->name,"p")||!strcmp(t->name,"e"))&&
       !vh_hex64(t->value))
      FAIL("invalid: list item is not an id/pubkey (NIP-51)");
    if(!strcmp(t->name,"a")&&vh_coord(t->value,NULL,NULL)<0)
      FAIL("invalid: list item a tag is not a "
           "coordinate (NIP-51)");
    if(!strcmp(t->name,"relay")&&!vh_ws_url(t->value))
      FAIL("invalid: list relay is not ws/wss (NIP-51)");
    if((!strcmp(t->name,"t")||!strcmp(t->name,"word"))&&
       !t->value[0])
      FAIL("invalid: list item value is empty (NIP-51)");
  }
  return 0;
}

/* ---- NIP-52 calendar ---- */
static int parse_date(const char *v,long long *days){
  /* YYYY-MM-DD, a real calendar date. *days gets a
   * monotone day number for comparison. */
  if(strlen(v)!=10||v[4]!='-'||v[7]!='-') return 0;
  char buf[5];
  long long y,m,d;
  memcpy(buf,v,4); buf[4]=0;
  if(!vh_uint(buf,9999,&y)) return 0;
  memcpy(buf,v+5,2); buf[2]=0;
  if(!vh_uint(buf,99,&m)) return 0;
  memcpy(buf,v+8,2); buf[2]=0;
  if(!vh_uint(buf,99,&d)) return 0;
  static const int mdays[]={31,28,31,30,31,30,31,31,30,31,30,31};
  if(m<1||m>12||d<1) return 0;
  int maxd=mdays[m-1];
  if(m==2&&((y%4==0&&y%100!=0)||y%400==0)) maxd=29;
  if(d>maxd) return 0;
  if(days) *days=y*372+m*31+d;
  return 1;
}
static int validate_calendar(const event *ev,const char **reason){
  const tagv *title=vh_first(ev,"title");
  const tagv *start=vh_first(ev,"start");
  const tagv *end=vh_first(ev,"end");
  if(!ev->dtag[0])
    FAIL("invalid: calendar event without d tag (NIP-52)");
  if(ev->kind==31922){ /* date-based event */
    long long sd,ed;
    if(!title||!vh_trimmed_nonempty(title->value))
      FAIL("invalid: calendar event without title (NIP-52)");
    if(!start||!parse_date(start->value,&sd))
      FAIL("invalid: start is not a real date (NIP-52)");
    if(end&&(!parse_date(end->value,&ed)||ed<=sd))
      FAIL("invalid: end date is not after start (NIP-52)");
  } else if(ev->kind==31923){ /* time-based event */
    long long sv,evv;
    if(!title||!vh_trimmed_nonempty(title->value))
      FAIL("invalid: calendar event without title (NIP-52)");
    if(!start||!vh_uint(start->value,4102444800LL,&sv))
      FAIL("invalid: start is not a timestamp (NIP-52)");
    evv=sv;
    if(end&&(!vh_uint(end->value,4102444800LL,&evv)||evv<=sv))
      FAIL("invalid: end is not after start (NIP-52)");
    /* D tags: one per UTC day the event spans, the start
     * day always among them, none outside the span. */
    long long first_day=sv/86400,last_day=evv/86400;
    int nd=0,has_first=0;
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(strcmp(t->name,"D")) continue;
      long long dv;
      nd++;
      if(!vh_uint(t->value,4102444800LL/86400,&dv)||
         dv<first_day||dv>last_day)
        FAIL("invalid: D tag outside the event span (NIP-52)");
      if(dv==first_day) has_first=1;
    }
    if(!nd||!has_first)
      FAIL("invalid: time event without its start-day "
           "D tag (NIP-52)");
  } else if(ev->kind==31924){ /* calendar */
    if(!title||!vh_trimmed_nonempty(title->value))
      FAIL("invalid: calendar without title (NIP-52)");
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(strcmp(t->name,"a")) continue;
      long long k=vh_coord(t->value,NULL,NULL);
      if(k!=31922&&k!=31923)
        FAIL("invalid: calendar a tag is not a calendar "
             "event (NIP-52)");
    }
    return 0;
  } else { /* 31925 RSVP */
    const tagv *a=vh_first(ev,"a");
    char pub[65];
    long long k=a?vh_coord(a->value,pub,NULL):-1;
    if(k!=31922&&k!=31923)
      FAIL("invalid: RSVP a tag is not a calendar "
           "event (NIP-52)");
    const tagv *status=vh_first(ev,"status");
    if(!status||(strcmp(status->value,"accepted")&&
                 strcmp(status->value,"declined")&&
                 strcmp(status->value,"tentative")))
      FAIL("invalid: RSVP status shape (NIP-52)");
    const tagv *fb=vh_first(ev,"fb");
    if(fb&&strcmp(fb->value,"free")&&strcmp(fb->value,"busy"))
      FAIL("invalid: RSVP fb shape (NIP-52)");
    /* The optional p tag names the calendar event author. */
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"p")&&strcmp(t->value,pub))
        FAIL("invalid: RSVP p tag is not the event "
             "author (NIP-52)");
      if(!strcmp(t->name,"e")&&!vh_hex64(t->value))
        FAIL("invalid: RSVP e tag is not an event id (NIP-52)");
    }
    return 0;
  }
  /* 31922/31923: an a tag asks for inclusion in a
   * calendar (31924) and nothing else; participants are
   * pubkeys. */
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"a")&&
       vh_coord(t->value,NULL,NULL)!=31924)
      FAIL("invalid: event a tag is not a calendar (NIP-52)");
    if(!strcmp(t->name,"p")&&!vh_hex64(t->value))
      FAIL("invalid: participant p tag is not a "
           "pubkey (NIP-52)");
  }
  return 0;
}

int validate_kinds2(const event *ev,const char **reason){
  switch(ev->kind){
  case 1985: return validate_label(ev,reason);
  case 30617: case 30618: case 1617: case 1618: case 1619:
  case 1621: case 1630: case 1631: case 1632: case 1633:
  case 10317:
    return validate_git(ev,reason);
  case 2003: case 2004: return validate_torrent(ev,reason);
  case 31234: case 1234: case 10013:
    return validate_draft(ev,reason);
  case 31922: case 31923: case 31924: case 31925:
    return validate_calendar(ev,reason);
  default:
    return validate_list(ev,reason);
  }
}
