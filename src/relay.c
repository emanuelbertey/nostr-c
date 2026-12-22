/* Message dispatch: NIP-01 EVENT/REQ/CLOSE, NIP-42 AUTH,
 * NIP-45 COUNT, NIP-67 EOSE hints, NIP-77 NEG-OPEN/
 * NEG-MSG/NEG-CLOSE. Kind semantics live in store.c
 * (deletion, vanish, expiration, replaceable/addressable),
 * event.c (per-kind validation), privacy.c (private-kind
 * visibility) and the gates below. */
#include "server.h"
#include "admin.h"
#include "buf.h"
#include "count.h"
#include "delegation.h"
#include "groups.h"
#include "hex.h"
#include "options.h"
#include "pow.h"
#include "query.h"
#include "search.h"
#include "ws.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Subscription index: bucket by first tag value, author,
 * kind, or generic, so fanout only tests candidate subs.
 * Each node is one (filter, key) pair and carries the full
 * key hash plus the filter field the key already proves,
 * so bucket collisions are skipped by one integer compare
 * instead of a full filter_match. That mattered: a filter
 * with 200 authors made every collision candidate scan all
 * 200 hex strings, ~676 us of fanout per event at 1000
 * subscriptions, which backed the write queue up for
 * seconds. */
typedef struct sub_node {
  sub *s;
  int fidx;        /* filter that registered this key */
  int skip;        /* FILTER_SKIP_* the key guarantees */
  uint64_t keyhash;
  struct sub_node *next;     /* bucket chain */
  struct sub_node *prev;     /* bucket chain */
  struct sub_node *next_sub; /* nodes owned by one sub */
} sub_node;
#define SUB_BUCKETS 8192
static sub_node *sub_buckets[SUB_BUCKETS];
static uint64_t fanout_stamp=0;
static uint64_t key_hash(const char *key,size_t len){
  uint64_t h=1469598103934665603ULL;
  for(size_t i=0;i<len;i++){h^=(uint8_t)key[i];h*=1099511628211ULL;}
  return h;
}
static void sub_index_add(const char *key,size_t len,sub *s,
                          int fidx,int skip){
  uint64_t h=key_hash(key,len);
  sub_node *node=malloc(sizeof(sub_node));
  node->s=s; node->fidx=fidx; node->skip=skip; node->keyhash=h;
  node->prev=NULL;
  node->next=sub_buckets[h&(SUB_BUCKETS-1)];
  if(node->next) node->next->prev=node;
  sub_buckets[h&(SUB_BUCKETS-1)]=node;
  node->next_sub=s->index_nodes;
  s->index_nodes=node;
}
static void sub_index_register(sub *s){
  for(int i=0;i<s->nfilters;i++){
    filter *f=&s->filters[i];
    if(f->ntags>0){
      for(int v=0;v<f->tags[0].nvals;v++){
        buf key; buf_init(&key);
        buf_addc(&key,'t'); buf_addc(&key,f->tags[0].name);
        buf_adds(&key,f->tags[0].vals[v]);
        sub_index_add(key.p,key.len,s,i,0);
        buf_free(&key);
      }
    } else if(f->nauthors){
      for(int a=0;a<f->nauthors;a++){
        if(strlen(f->authors[a])!=64){
          /* author prefix: no exact key to index by */
          sub_index_add("g",1,s,i,0);
          continue;
        }
        buf key; buf_init(&key);
        buf_addc(&key,'a'); buf_adds(&key,f->authors[a]);
        sub_index_add(key.p,key.len,s,i,FILTER_SKIP_AUTHORS);
        buf_free(&key);
      }
    } else if(f->nkinds){
      for(int k=0;k<f->nkinds;k++){
        char key[16];
        int n=snprintf(key,sizeof key,"k%d",f->kinds[k]);
        sub_index_add(key,n,s,i,FILTER_SKIP_KINDS);
      }
    } else {
      sub_index_add("g",1,s,i,0);
    }
  }
}
static char *xstrndup(const char *s,size_t n){
  char *p=malloc(n+1); memcpy(p,s,n); p[n]=0; return p;
}
static void send_notice(conn *c,const char *msg){
  buf b; buf_init(&b);
  buf_adds(&b,"[\"NOTICE\",\"");
  buf_json_escape(&b,msg);
  buf_adds(&b,"\"]");
  conn_send(c,b.p,b.len);
  buf_free(&b);
}
static void send_ok(conn *c,const uint8_t id[32],int ok,const char *msg){
  char hex[65]; hex_encode(id,32,hex);
  buf b; buf_init(&b);
  buf_adds(&b,"[\"OK\",\""); buf_adds(&b,hex);
  buf_adds(&b,ok?"\",true,\"":"\",false,\"");
  buf_json_escape(&b,msg);
  buf_adds(&b,"\"]");
  conn_send(c,b.p,b.len);
  buf_free(&b);
}
static void send_closed(conn *c,const char *subid,const char *msg){
  buf b; buf_init(&b);
  buf_adds(&b,"[\"CLOSED\",\"");
  buf_json_escape(&b,subid);
  buf_adds(&b,"\",\"");
  buf_json_escape(&b,msg);
  buf_adds(&b,"\"]");
  conn_send(c,b.p,b.len);
  buf_free(&b);
}

/* ---- subscriptions ---- */
static void sub_unlink_global(nostrc_relay *r,sub *target){
  pthread_mutex_lock(&r->subs_mu);
  sub **pp=&r->all_subs;
  while(*pp&&*pp!=target) pp=&(*pp)->next;
  if(*pp) *pp=target->next;
  pthread_mutex_unlock(&r->subs_mu);
}
static void sub_free(sub *s){
  /* Unlink this sub's index nodes. They used to stay in
   * the buckets forever (removed flag only), so after a
   * query-heavy phase every fanout scanned chains of
   * dead nodes from thousands of finished REQs: fanout
   * in a full battery paid for every subscription that
   * had ever existed, isolated fanout did not. Fanout
   * scans under subs_mu, so unlinking under the same
   * lock makes the free safe. */
  pthread_mutex_lock(&s->owner->relay->subs_mu);
  s->removed=1;
  sub_node *node=s->index_nodes;
  while(node){
    sub_node *next=node->next_sub;
    if(node->prev) node->prev->next=node->next;
    else sub_buckets[node->keyhash&(SUB_BUCKETS-1)]=node->next;
    if(node->next) node->next->prev=node->prev;
    free(node);
    node=next;
  }
  s->index_nodes=NULL;
  pthread_mutex_unlock(&s->owner->relay->subs_mu);
  free(s->id);
  for(int i=0;i<s->nfilters;i++) filter_free(&s->filters[i]);
  free(s->filters);
  free(s);
}
static void conn_remove_sub(conn *c,const char *id){
  sub **pp=&c->subs;
  while(*pp){
    if(!strcmp((*pp)->id,id)){
      sub *dead=*pp;
      *pp=dead->next_conn;
      sub_unlink_global(c->relay,dead);
      sub_free(dead);
      return;
    }
    pp=&(*pp)->next_conn;
  }
}

void relay_conn_closed(conn *c){
  while(c->subs){
    sub *dead=c->subs;
    c->subs=dead->next_conn;
    sub_unlink_global(c->relay,dead);
    sub_free(dead);
  }
  while(c->negs){
    neg_entry *dead=c->negs;
    c->negs=dead->next;
    neg_close(dead->session);
    free(dead->id); free(dead);
  }
}

/* Fanout: match subscriptions (identical filters share the
 * match result), append frames to per-conn output buffers. */
void relay_fanout(nostrc_relay *r,const event *ev,
                  const char *raw,size_t rawlen){
  meta m;
  memset(&m,0,sizeof m);
  memcpy(m.id,ev->id,32); memcpy(m.pub,ev->pub,32);
  m.created=ev->created; m.kind=ev->kind;
  m.tags=ev->tags; m.ntags=ev->ntags;
  m.expiration=ev->expiration;
  int64_t now=(int64_t)time(NULL);
  pthread_mutex_lock(&r->subs_mu);
  uint64_t stamp=++fanout_stamp;
  /* Candidate buckets: generic, kind, author, each tag. */
  char kind_key[16];
  int kind_len=snprintf(kind_key,sizeof kind_key,"k%d",ev->kind);
  char pubhex[65]; hex_encode(ev->pub,32,pubhex);
  buf author_key; buf_init(&author_key);
  buf_addc(&author_key,'a'); buf_adds(&author_key,pubhex);
  const char *keys[40]; size_t klens[40]; int nkeys=0;
  char *owned[40]; int nowned=0;
  keys[nkeys]="g"; klens[nkeys++]=1;
  keys[nkeys]=kind_key; klens[nkeys++]=kind_len;
  keys[nkeys]=author_key.p; klens[nkeys++]=author_key.len;
  for(int i=0;i<ev->ntags&&nkeys<40;i++){
    if(strlen(ev->tags[i].name)!=1) continue;
    buf key; buf_init(&key);
    buf_addc(&key,'t'); buf_addc(&key,ev->tags[i].name[0]);
    if(ev->tags[i].name[0]=='t'){
      /* Hashtags index lowercase (NIP-24). */
      for(const char *u=ev->tags[i].value;*u;u++)
        buf_addc(&key,(*u>='A'&&*u<='Z')?*u+32:*u);
    } else buf_adds(&key,ev->tags[i].value);
    owned[nowned]=key.p;
    keys[nkeys]=key.p; klens[nkeys++]=key.len;
    nowned++;
  }
  /* Collect matches under subs_mu, append outside it:
   * holding the global lock across 1000 appends serialized
   * every writer thread behind one fanout. */
  typedef struct { conn *c; char *prefix; size_t plen;
                   char pbuf[96]; } hit;
  hit *hits=NULL; size_t nhits=0,caphits=0;
  for(int ki=0;ki<nkeys;ki++){
    uint64_t h=key_hash(keys[ki],klens[ki]);
    for(sub_node *node=sub_buckets[h&(SUB_BUCKETS-1)];node;node=node->next){
      if(node->keyhash!=h) continue; /* bucket collision */
      sub *s=node->s;
      if(s->removed||s->owner->dead||s->stamp==stamp) continue;
      if(privacy_is_private_kind(ev->kind)||
         event_tag_value(ev,"h")){
        viewer v=auth_snapshot(s->owner);
        int vis=privacy_event_visible(&v,ev->kind,ev->pub,
                                      ev->tags,ev->ntags);
        viewer_free(&v);
        if(!vis) continue;
      }
      if(!filter_match_skip(&s->filters[node->fidx],&m,now,node->skip))
        continue;
      /* NIP-50: metadata has no content, so the search
       * terms are checked against the event itself. */
      if(s->filters[node->fidx].search&&
         !search_score(s->filters[node->fidx].search,
                       ev->content?ev->content:""))
        continue;
      s->stamp=stamp; /* delivered: other filters need not run */
      if(nhits==caphits){
        caphits=caphits?caphits*2:64;
        hits=realloc(hits,caphits*sizeof(hit));
      }
      hit *hit=&hits[nhits];
      hit->c=s->owner;
      /* Prefix on the stack inside the hit: a malloc per
       * delivery (21k/s in fanout) bought nothing. Only
       * an overlong subscription id allocates. */
      size_t idlen=strlen(s->id);
      int id_plain=idlen+16<=sizeof hit->pbuf;
      for(size_t k=0;id_plain&&k<idlen;k++)
        if(s->id[k]=='"'||s->id[k]=='\\'||
           (unsigned char)s->id[k]<0x20) id_plain=0;
      if(id_plain){
        int n=snprintf(hit->pbuf,sizeof hit->pbuf,
                       "[\"EVENT\",\"%s\",",s->id);
        hit->prefix=NULL;
        hit->plen=(size_t)n;
      } else {
        buf prefix; buf_init(&prefix);
        buf_adds(&prefix,"[\"EVENT\",\"");
        buf_json_escape(&prefix,s->id);
        buf_adds(&prefix,"\",");
        hit->prefix=prefix.p;
        hit->plen=prefix.len;
      }
      conn_ref(s->owner);
      nhits++;
    }
  }
  for(int i=0;i<nowned;i++) free(owned[i]);
  buf_free(&author_key);
  pthread_mutex_unlock(&r->subs_mu);
  if(nhits){
    /* Dispatch append+flush to fanout workers partitioned
     * by conn. Doing it in the write thread serialized
     * insert+match+append+send behind one thread: at
     * 2,000 events/s with ~10.5 hits each that thread was
     * the queue, and delivery p50 went to seconds in a
     * full battery while isolated fanout looked fine.
     * One shared raw copy per event; per-conn order is
     * dispatch order because a conn always hashes to the
     * same worker. Backpressure: if the queues grow past
     * the cap, append inline instead of queueing more. */
    fanout_batch *batch=malloc(sizeof(fanout_batch));
    batch->raw=malloc(rawlen);
    memcpy(batch->raw,raw,rawlen);
    batch->rawlen=rawlen;
    batch->refs=0;
    int queued=0;
    pthread_mutex_lock(&r->fanout_mu);
    if(r->fanout_queued<200000){
      int wake[16]={0};
      for(size_t i=0;i<nhits;i++){
        fanout_task *task=malloc(sizeof(fanout_task)+hits[i].plen);
        task->c=hits[i].c;
        task->batch=batch;
        task->plen=hits[i].plen;
        memcpy(task->prefix,
               hits[i].prefix?hits[i].prefix:hits[i].pbuf,
               hits[i].plen);
        task->next=NULL;
        __sync_fetch_and_add(&batch->refs,1);
        int w=(int)(((uintptr_t)hits[i].c>>4)%(uintptr_t)r->fanout_n);
        if(r->fanout_tail[w]) r->fanout_tail[w]->next=task;
        else r->fanout_head[w]=task;
        r->fanout_tail[w]=task;
        wake[w]=1;
      }
      r->fanout_queued+=nhits;
      queued=1;
      for(int w=0;w<r->fanout_n;w++)
        if(wake[w]) pthread_cond_signal(&r->fanout_cond[w]);
    }
    pthread_mutex_unlock(&r->fanout_mu);
    if(!queued){
      for(size_t i=0;i<nhits;i++){
        struct iovec parts[3]={
          {hits[i].prefix?hits[i].prefix:hits[i].pbuf,hits[i].plen},
          {(void*)raw,rawlen},
          {"]",1}
        };
        conn_append_parts_ex(hits[i].c,parts,3,0);
        conn_unref(hits[i].c);
      }
      free(batch->raw);
      free(batch);
    }
  }
  for(size_t i=0;i<nhits;i++) free(hits[i].prefix);
  free(hits);
}

void *relay_fanout_loop(void *arg){
  fanout_arg *a=arg;
  nostrc_relay *r=a->r;
  int idx=a->idx;
  for(;;){
    /* Pop a batch: when lagging, many tasks for the same
     * conn are queued and their appends coalesce in the
     * conn buffer. Flushing from here (per delivery or
     * per distinct conn) measured far worse than the net
     * loop's dirty-list flushing, so workers only append
     * and the net loop sends. */
    fanout_task *batch[256];
    int n=0;
    pthread_mutex_lock(&r->fanout_mu);
    while(!r->fanout_head[idx]&&!r->pipe_shutdown)
      pthread_cond_wait(&r->fanout_cond[idx],&r->fanout_mu);
    while(r->fanout_head[idx]&&n<256){
      fanout_task *task=r->fanout_head[idx];
      r->fanout_head[idx]=task->next;
      if(!r->fanout_head[idx]) r->fanout_tail[idx]=NULL;
      r->fanout_queued--;
      batch[n++]=task;
    }
    pthread_mutex_unlock(&r->fanout_mu);
    if(!n) break; /* shutdown, queue drained */
    for(int i=0;i<n;i++){
      fanout_task *task=batch[i];
      struct iovec parts[3]={
        {task->prefix,task->plen},
        {task->batch->raw,task->batch->rawlen},
        {"]",1}
      };
      conn_append_parts_ex(task->c,parts,3,0);
    }
    for(int i=0;i<n;i++){
      fanout_task *task=batch[i];
      conn_unref(task->c);
      if(__sync_fetch_and_sub(&task->batch->refs,1)==1){
        free(task->batch->raw);
        free(task->batch);
      }
      free(task);
    }
  }
  return NULL;
}

/* ---- pipeline: verify -> sequencer -> write/query ---- */
/* Verify stage (verify_threads): parse + id hash + Schnorr.
 * This is the CPU-heavy stage (Schnorr ~68 us/event here);
 * it runs parallel across connections. */
static void prepare_event(job *j){
  if(j->len>262144){
    /* NIP-11 max_message_length: OK false with the id
     * when extractable, never a silent drop/close. */
    const char *p=strstr(j->msg,"\"id\"");
    if(p){
      p+=4;
      while(*p==' '||*p=='\t'||*p==':'||*p=='\n'||*p=='\r') p++;
      if(*p=='"'&&!hex_decode(p+1,64,j->ev.id,32)) j->ev_valid=1;
    }
    j->action=j->ev_valid?ACT_REJECT:ACT_NOTICE;
    snprintf(j->reason,sizeof j->reason,
             "invalid: message exceeds max_message_length "
             "262144 (NIP-11)");
    return;
  }
  yyjson_doc *doc=yyjson_read(j->msg,j->len,0);
  if(!doc){ j->action=ACT_NOTICE; snprintf(j->reason,sizeof j->reason,"invalid: bad JSON"); return; }
  yyjson_val *root=yyjson_doc_get_root(doc);
  yyjson_val *obj=yyjson_is_arr(root)?yyjson_arr_get(root,1):NULL;
  if(!obj){
    j->action=ACT_NOTICE;
    snprintf(j->reason,sizeof j->reason,"invalid: missing event");
    yyjson_doc_free(doc); return;
  }
  /* Duplicate fast path, light parse: claimed id in the
   * RAM index, then id-hash check over the yyjson tree
   * (no tag allocation, no Schnorr, no raw copy). The id
   * hash commits to content, pubkey and tags, so a stored
   * id with a matching hash is this exact event, already
   * stored with a valid signature; a forged signature on
   * a duplicate changes nothing stored. Anything that
   * does not line up falls through to the full path. */
  {
    yyjson_val *idv=yyjson_obj_get(obj,"id");
    yyjson_val *pubv=yyjson_obj_get(obj,"pubkey");
    yyjson_val *createdv=yyjson_obj_get(obj,"created_at");
    yyjson_val *kindv=yyjson_obj_get(obj,"kind");
    event light; memset(&light,0,sizeof light);
    light.expiration=-1; light.dtag="";
    if(yyjson_is_str(idv)&&yyjson_is_str(pubv)&&
       yyjson_is_int(createdv)&&yyjson_is_int(kindv)&&
       !hex_decode(yyjson_get_str(idv),yyjson_get_len(idv),light.id,32)&&
       store_has_id(j->c->relay->store,light.id)&&
       !hex_decode(yyjson_get_str(pubv),yyjson_get_len(pubv),light.pub,32)){
      light.created=yyjson_get_sint(createdv);
      light.kind=(int)yyjson_get_sint(kindv);
      /* An expired duplicate is rejected, not OK'd
       * (NIP-40): fall through to the full path. */
      int expired=0;
      yyjson_val *tagsv=yyjson_obj_get(obj,"tags");
      if(yyjson_is_arr(tagsv)){
        size_t ti,tmax; yyjson_val *tag;
        yyjson_arr_foreach(tagsv,ti,tmax,tag){
          yyjson_val *name=yyjson_is_arr(tag)?yyjson_arr_get(tag,0):NULL;
          yyjson_val *val=yyjson_is_arr(tag)?yyjson_arr_get(tag,1):NULL;
          if(yyjson_is_str(name)&&yyjson_is_str(val)&&
             yyjson_get_len(name)==10&&
             !memcmp(yyjson_get_str(name),"expiration",10)&&
             strtoll(yyjson_get_str(val),NULL,10)<=(int64_t)time(NULL))
            expired=1;
        }
      }
      if(!expired&&!admin_event_blocked(light.pub,light.id,
                                     light.kind)&&
       !event_check_id(obj,&light)){
        j->ev=light; j->ev_valid=1;
        j->action=ACT_DUPLICATE;
        yyjson_doc_free(doc); return;
      }
    }
  }
  if(event_parse(obj,&j->ev)){
    /* With a usable id the reply is OK false (NIP-01/20),
     * not a bare NOTICE. */
    yyjson_val *idv=yyjson_obj_get(obj,"id");
    if(yyjson_is_str(idv)&&
       !hex_decode(yyjson_get_str(idv),yyjson_get_len(idv),j->ev.id,32)){
      j->ev_valid=1;
      j->action=ACT_REJECT;
    } else j->action=ACT_NOTICE;
    snprintf(j->reason,sizeof j->reason,
             "invalid: malformed event (NIP-01)");
    yyjson_doc_free(doc); return;
  }
  j->ev_valid=1;
  if(event_check_id(obj,&j->ev)){
    j->action=ACT_REJECT;
    snprintf(j->reason,sizeof j->reason,"invalid: bad id or signature");
    yyjson_doc_free(doc); return;
  }
  const char *brace=strchr(j->msg,'{');
  if(brace){
    size_t rawlen=j->len-(brace-j->msg);
    while(rawlen&&brace[rawlen-1]!='}') rawlen--;
    j->raw=malloc(rawlen); memcpy(j->raw,brace,rawlen);
    j->rawlen=rawlen;
  }
  const char *kind_reason=NULL;
  if(event_validate_relay_kinds(&j->ev,&kind_reason)){
    j->action=ACT_REJECT;
    snprintf(j->reason,sizeof j->reason,"%s",kind_reason);
  } else if(delegation_validate(&j->ev,&kind_reason)){
    /* NIP-26: a delegation tag that does not verify or
     * whose conditions do not hold rejects the event. */
    j->action=ACT_REJECT;
    snprintf(j->reason,sizeof j->reason,"%s",kind_reason);
  } else if(j->ev.ntags>2000){
    /* Advertised in NIP-11 limitation max_event_tags. */
    j->action=ACT_REJECT;
    snprintf(j->reason,sizeof j->reason,
             "invalid: too many tags, max 2000 (NIP-11)");
  } else if(pow_validate(&j->ev,&kind_reason)){
    /* NIP-13: below the relay minimum (when one is set). */
    j->action=ACT_REJECT;
    snprintf(j->reason,sizeof j->reason,"%s",kind_reason);
  } else if(j->ev.created<(int64_t)time(NULL)-315360000||
            j->ev.created>(int64_t)time(NULL)+900){
    /* Advertised in NIP-11 limitation (offsets, seconds). */
    j->action=ACT_REJECT;
    snprintf(j->reason,sizeof j->reason,
             "invalid: created_at outside relay bounds "
             "(NIP-11)");
  } else if(event_verify_sig(&j->ev)){
    j->action=ACT_REJECT;
    snprintf(j->reason,sizeof j->reason,"invalid: bad id or signature");
  } else if(admin_event_blocked(j->ev.pub,j->ev.id,j->ev.kind)){
    /* NIP-86: banned pubkey/event, disallowed kind, or
     * an allowlist the author is not on. */
    j->action=ACT_REJECT;
    snprintf(j->reason,sizeof j->reason,
             "blocked: relay management (NIP-86)");
  } else if(j->ev.kind==27235){
    j->action=ACT_REJECT;
    snprintf(j->reason,sizeof j->reason,
             "invalid: kind 27235 is HTTP auth, not published "
             "over WebSocket (NIP-98)");
  } else if(j->ev.kind==22242){
    j->action=ACT_REJECT;
    snprintf(j->reason,sizeof j->reason,
             "invalid: kind 22242 goes in AUTH, not EVENT (NIP-42)");
  } else if(j->ev.expiration>0&&
            j->ev.expiration<=(int64_t)time(NULL)){
    j->action=ACT_REJECT;
    snprintf(j->reason,sizeof j->reason,
             "invalid: event expired (NIP-40)");
  } else if(j->ev.is_protected&&
            !auth_is_authed(j->c,j->ev.pub)){
    j->action=ACT_AUTH_REJECT;
    snprintf(j->reason,sizeof j->reason,
             "auth-required: protected event, only its "
             "authenticated author may publish it (NIP-70)");
  } else if(options_private_events()&&
            (j->ev.kind==78||j->ev.kind==30078||
             j->ev.kind==31234||j->ev.kind==1234||
             j->ev.kind==10013)&&
            !auth_is_authed(j->c,j->ev.pub)){
    j->action=ACT_AUTH_REJECT;
    snprintf(j->reason,sizeof j->reason,
             "auth-required: only its authenticated owner "
             "may publish it (NIP-%s)",
             (j->ev.kind==78||j->ev.kind==30078)?"78":"37");
  } else if(j->ev.kind==1059&&!event_tag_value(&j->ev,"p")){
    j->action=ACT_REJECT;
    snprintf(j->reason,sizeof j->reason,
             "invalid: gift wrap without p tag (NIP-59)");
  } else if(j->ev.kind==28934||j->ev.kind==28936){
    /* NIP-43 join/leave: consumed by the relay, never
     * stored or fanned out (the join carries the invite
     * claim). The "-" tag already required AUTH above. */
    int64_t now=(int64_t)time(NULL);
    if(j->ev.created<now-600||j->ev.created>now+600){
      j->action=ACT_REJECT;
      snprintf(j->reason,sizeof j->reason,
               "invalid: created_at outside window (NIP-43)");
    } else if(j->ev.kind==28936){
      admin_leave(j->ev.pub);
      j->action=ACT_CONSUMED;
      snprintf(j->reason,sizeof j->reason,
               "info: access revoked (NIP-43)");
    } else if(admin_join(j->ev.pub,
                         event_tag_value(&j->ev,"claim"))){
      j->action=ACT_REJECT;
      snprintf(j->reason,sizeof j->reason,
               "restricted: invalid invite code (NIP-43)");
    } else {
      j->action=ACT_CONSUMED;
      snprintf(j->reason,sizeof j->reason,
               "info: welcome (NIP-43)");
    }
  } else {
    /* NIP-29 groups: moderation/join/leave/invite are
     * consumed or applied here, content addressed to a
     * restricted group is gated, the rest stores. */
    int grc=groups_handle(&j->ev,j->reason,sizeof j->reason);
    if(grc<0) j->action=ACT_REJECT;
    else if(grc>0) j->action=ACT_CONSUMED;
    else if(event_is_ephemeral(j->ev.kind))
      j->action=ACT_EPHEMERAL;
    else j->action=ACT_STORE;
  }
  yyjson_doc_free(doc);
}

/* pipe_mu held. Release the head job(s) of this conn when
 * they are next in sequence: consecutive prepared EVENTs
 * become one write task (group commit), a non-EVENT goes
 * to the query pool. One task in flight per conn. */
static void try_release_locked(nostrc_relay *r,conn *c){
  job *head=c->pending_head;
  if(!head||head->dispatched||head->seq!=c->seq_expect) return;
  if(!head->is_event){
    head->dispatched=1;
    head->qnext=NULL;
    if(r->query_tail) r->query_tail->qnext=head; else r->query_head=head;
    r->query_tail=head;
    pthread_cond_signal(&r->query_cond);
    return;
  }
  if(!head->prepared) return;
  write_task *t=calloc(1,sizeof(write_task));
  job *last=NULL;
  for(job *j=head;j&&j->is_event&&j->prepared&&t->n<128;j=j->next){
    j->dispatched=1; last=j; t->n++;
  }
  t->head=head;
  /* detach batch from pending list */
  c->pending_head=last->next;
  if(!c->pending_head) c->pending_tail=NULL;
  last->next=NULL;
  if(r->write_tail) r->write_tail->next=t; else r->write_head=t;
  r->write_tail=t;
  pthread_cond_signal(&r->write_cond);
}
/* pipe_mu held by caller via relay_jobs_done. */
static void jobs_done_locked(nostrc_relay *r,conn *c,uint64_t last_seq){
  c->seq_expect=last_seq+1;
  try_release_locked(r,c);
}
static void job_free(job *j){
  if(j->ev_valid) event_free(&j->ev);
  free(j->raw); free(j->msg); free(j);
}

void relay_submit(conn *c,char *msg,size_t len){
  nostrc_relay *r=c->relay;
  job *j=calloc(1,sizeof(job));
  j->c=c; j->msg=msg; j->len=len;
  /* cheap classification: ["EVENT" prefix (spaces allowed) */
  const char *p=msg;
  while(*p==' '||*p=='\t') p++;
  j->is_event=!strncmp(p,"[\"EVENT\"",8);
  conn_ref(c);
  pthread_mutex_lock(&r->pipe_mu);
  j->seq=c->seq_next++;
  c->queued++;
  r->inflight++;
  if(c->pending_tail) c->pending_tail->next=j; else c->pending_head=j;
  c->pending_tail=j;
  if(j->is_event){
    if(r->verify_tail) r->verify_tail->vnext=j; else r->verify_head=j;
    r->verify_tail=j;
    pthread_cond_signal(&r->verify_cond);
  } else {
    try_release_locked(r,c);
  }
  pthread_mutex_unlock(&r->pipe_mu);
}

void *relay_verify_loop(void *arg){
  nostrc_relay *r=arg;
  for(;;){
    pthread_mutex_lock(&r->pipe_mu);
    while(!r->verify_head&&!(r->pipe_shutdown&&r->inflight==0))
      pthread_cond_wait(&r->verify_cond,&r->pipe_mu);
    if(!r->verify_head){ pthread_mutex_unlock(&r->pipe_mu); break; }
    job *j=r->verify_head;
    r->verify_head=j->vnext;
    if(!r->verify_head) r->verify_tail=NULL;
    j->vnext=NULL;
    pthread_mutex_unlock(&r->pipe_mu);
    prepare_event(j);
    pthread_mutex_lock(&r->pipe_mu);
    j->prepared=1;
    try_release_locked(r,j->c);
    pthread_mutex_unlock(&r->pipe_mu);
  }
  return NULL;
}

/* Write stage (write_threads): group commit + fanout + OK,
 * in per-connection sequence order. */
static void write_task_run(nostrc_relay *r,write_task *t){
  job *j=t->head;
  uint64_t last_seq=0;
  conn *c=j->c;
  while(j){
    if(j->action==ACT_STORE){
      /* collect the consecutive STORE segment */
      job *seg[128]; int n=0;
      while(j&&j->action==ACT_STORE&&n<128){ seg[n++]=j; j=j->next; }
      insert_item items[128];
      for(int i=0;i<n;i++){
        items[i].ev=&seg[i]->ev;
        items[i].raw=seg[i]->raw;
        items[i].rawlen=seg[i]->rawlen;
      }
      store_insert_batch(r->store,items,n);
      for(int i=0;i<n;i++){
        switch(items[i].res){
          case INS_INSERTED:
            /* OK before fanout: fanout appends run on
             * worker threads, so dispatching first let a
             * publisher's own subscription delivery race
             * ahead of its OK. The event is already
             * stored either way. */
            send_ok(c,seg[i]->ev.id,1,"");
            relay_fanout(r,&seg[i]->ev,seg[i]->raw,seg[i]->rawlen);
            break;
          case INS_DUPLICATE:
            send_ok(c,seg[i]->ev.id,1,"duplicate: already have this event");
            break;
          case INS_SUPERSEDED:
            send_ok(c,seg[i]->ev.id,1,"duplicate: have a newer event");
            break;
          case INS_REJECTED:
            send_ok(c,seg[i]->ev.id,0,"blocked: deleted (NIP-09), vanished (NIP-62) "
                    "or expired (NIP-40)");
            break;
          case INS_REJECTED_DELETE:
            send_ok(c,seg[i]->ev.id,0,"blocked: cannot delete another "
                    "author's event (NIP-09)");
            break;
        }
        last_seq=seg[i]->seq;
      }
    } else {
      if(j->action==ACT_DUPLICATE)
        send_ok(c,j->ev.id,1,"duplicate: already have this event");
      else if(j->action==ACT_AUTH_REJECT){
        auth_issue_challenge(c);
        send_ok(c,j->ev.id,0,j->reason);
      }
      else if(j->action==ACT_REJECT) send_ok(c,j->ev.id,0,j->reason);
      else if(j->action==ACT_CONSUMED)
        send_ok(c,j->ev.id,1,j->reason);
      else if(j->action==ACT_EPHEMERAL){
        send_ok(c,j->ev.id,1,"");
        relay_fanout(r,&j->ev,j->raw,j->rawlen);
      } else send_notice(c,j->reason);
      last_seq=j->seq;
      j=j->next;
    }
  }
  /* unlink done jobs from pending (batch already detached
   * for EVENTs; pending_head points past them) and release
   * the next task for this conn. */
  pthread_mutex_lock(&r->pipe_mu);
  c->queued-=t->n;
  r->inflight-=t->n;
  jobs_done_locked(r,c,last_seq);
  pthread_mutex_unlock(&r->pipe_mu);
  j=t->head;
  while(j){ job *next=j->next; conn_unref(c); job_free(j); j=next; }
  free(t);
}
void *relay_write_loop(void *arg){
  nostrc_relay *r=arg;
  for(;;){
    pthread_mutex_lock(&r->pipe_mu);
    while(!r->write_head&&!(r->pipe_shutdown&&r->inflight==0))
      pthread_cond_wait(&r->write_cond,&r->pipe_mu);
    if(!r->write_head){ pthread_mutex_unlock(&r->pipe_mu); break; }
    write_task *t=r->write_head;
    r->write_head=t->next;
    if(!r->write_head) r->write_tail=NULL;
    /* Coalesce ready all-store tasks from other conns into
     * one group commit: verify finishes out of order, so a
     * single conn often releases batches of 1-4 events and
     * the log would pay a syscall per handful. Per-conn order
     * is preserved; cross-conn order is not required. */
    write_task *extra[64]; int nextra=0,total=t->n;
    int all_store=1;
    for(job *j=t->head;j;j=j->next) if(j->action!=ACT_STORE) all_store=0;
    if(all_store){
      while(r->write_head&&total<128&&nextra<64){
        write_task *x=r->write_head;
        int xs=1;
        for(job *j=x->head;j;j=j->next) if(j->action!=ACT_STORE) xs=0;
        if(!xs) break;
        r->write_head=x->next;
        if(!r->write_head) r->write_tail=NULL;
        extra[nextra++]=x; total+=x->n;
      }
    }
    pthread_mutex_unlock(&r->pipe_mu);
    if(nextra){
      insert_item items[256]; int n=0;
      write_task *tasks[65]; tasks[0]=t;
      for(int i=0;i<nextra;i++) tasks[i+1]=extra[i];
      for(int i=0;i<=nextra;i++)
        for(job *j=tasks[i]->head;j;j=j->next){
          items[n].ev=&j->ev; items[n].raw=j->raw;
          items[n].rawlen=j->rawlen; n++;
        }
      store_insert_batch(r->store,items,n);
      int idx=0;
      for(int i=0;i<=nextra;i++){
        conn *c=tasks[i]->head->c;
        uint64_t last=0;
        for(job *j=tasks[i]->head;j;j=j->next,idx++){
          if(items[idx].res==INS_INSERTED){
            send_ok(c,j->ev.id,1,"");
            relay_fanout(r,&j->ev,j->raw,j->rawlen);
          } else if(items[idx].res==INS_DUPLICATE)
            send_ok(c,j->ev.id,1,"duplicate: already have this event");
          else if(items[idx].res==INS_SUPERSEDED)
            send_ok(c,j->ev.id,1,"duplicate: have a newer event");
          else if(items[idx].res==INS_REJECTED_DELETE)
            send_ok(c,j->ev.id,0,"blocked: cannot delete another "
                    "author's event (NIP-09)");
          else
            send_ok(c,j->ev.id,0,"blocked: deleted (NIP-09), vanished (NIP-62) "
                    "or expired (NIP-40)");
          last=j->seq;
        }
        pthread_mutex_lock(&r->pipe_mu);
        c->queued-=tasks[i]->n;
        r->inflight-=tasks[i]->n;
        jobs_done_locked(r,c,last);
        pthread_mutex_unlock(&r->pipe_mu);
        job *j=tasks[i]->head;
        while(j){ job *nx=j->next; conn_unref(c); job_free(j); j=nx; }
        free(tasks[i]);
      }
    } else {
      write_task_run(r,t);
    }
  }
  return NULL;
}

/* ---- REQ ---- */
/* Batched writev sink: frame header + shared EVENT prefix
 * + pinned raw + "]" as iovecs, flushed every 128 events.
 * Raw points into the store cache (pinned), so a warm
 * answer copies nothing in user space; the only copy is
 * the kernel's into the socket buffer. */
#define REQ_BATCH 128
typedef struct {
  conn *c; buf prefix;
  struct iovec iov[REQ_BATCH*4];
  unsigned char hdrs[REQ_BATCH][10];
  const char *raws[REQ_BATCH];
  int32_t pins[REQ_BATCH];
  int n; size_t bytes;
} req_ctx2;
static void req_flush(req_ctx2 *ctx){
  if(!ctx->n) return;
  conn_writev(ctx->c,ctx->iov,ctx->n*4);
  for(int i=0;i<ctx->n;i++)
    store_raw_release(ctx->c->relay->store,ctx->raws[i],ctx->pins[i]);
  ctx->n=0; ctx->bytes=0;
}
static void req_sink2(void *vctx,const uint8_t id[32],
                      const char *raw,size_t rawlen,int32_t pin){
  (void)id;
  req_ctx2 *ctx=vctx;
  if(pin<0){
    /* Unpinned raw dies after this call (multi-filter
     * results): flush the batch, then copy this one frame
     * through the output buffer. */
    req_flush(ctx);
    struct iovec parts[3]={{ctx->prefix.p,ctx->prefix.len},
                           {(void*)raw,rawlen},{"]",1}};
    conn_append_parts(ctx->c,parts,3);
    return;
  }
  int i=ctx->n;
  size_t framelen=ctx->prefix.len+rawlen+1;
  int hlen=ws_frame_header(ctx->hdrs[i],framelen);
  ctx->iov[i*4+0]=(struct iovec){ctx->hdrs[i],(size_t)hlen};
  ctx->iov[i*4+1]=(struct iovec){ctx->prefix.p,ctx->prefix.len};
  ctx->iov[i*4+2]=(struct iovec){(void*)raw,rawlen};
  ctx->iov[i*4+3]=(struct iovec){"]",1};
  ctx->raws[i]=raw; ctx->pins[i]=pin;
  ctx->n++; ctx->bytes+=framelen+(size_t)hlen;
  if(ctx->n>=REQ_BATCH||ctx->bytes>=256*1024) req_flush(ctx);
}

/* 0 ok, 1 invalid, 2 unsupported. */
static int parse_filters(yyjson_val *arr,size_t start,
                         filter **out,int *nout){
  size_t n=yyjson_arr_size(arr);
  if(n<=start) return 1;
  *nout=n-start;
  if(*nout>50) return 1;
  *out=calloc(*nout,sizeof(filter));
  for(int i=0;i<*nout;i++){
    int rc=filter_parse(yyjson_arr_get(arr,start+i),&(*out)[i]);
    if(rc){
      for(int j=0;j<i;j++) filter_free(&(*out)[j]);
      free(*out);
      return rc==-2?2:1;
    }
  }
  return 0;
}
static const char *filter_error_reason(int rc){
  /* NIP-20 machine-readable prefixes: a filter shape this
   * relay does not support is "unsupported:", a malformed
   * filter is "error:" (CLOSED has no "invalid:"). */
  return rc==2?"unsupported: tag filter is not #<one letter> (NIP-01)"
              :"error: bad filter (NIP-01)";
}
static const char *auth_required_reason=
  "auth-required: private kinds are only served to their "
  "authenticated owner/recipient (NIP-42)";

static void handle_req(conn *c,yyjson_val *arr){
  yyjson_val *idv=yyjson_arr_get(arr,1);
  if(!yyjson_is_str(idv)){ send_notice(c,"invalid: subscription id"); return; }
  char *subid=xstrndup(yyjson_get_str(idv),yyjson_get_len(idv));
  if(yyjson_get_len(idv)>64){
    /* Advertised in NIP-11 limitation max_subid_length. */
    send_closed(c,subid,"invalid: subscription id too long, "
                "max 64 (NIP-11)");
    free(subid);
    return;
  }
  filter *filters=NULL; int nfilters=0;
  int prc=parse_filters(arr,2,&filters,&nfilters);
  if(prc){
    conn_remove_sub(c,subid);
    send_closed(c,subid,filter_error_reason(prc));
    free(subid);
    return;
  }
  /* NIP-11 max_subscriptions: excess new sub gets
   * CLOSED, replacing an existing id still works. */
  {
    int nsubs=0,exists=0;
    for(sub *x=c->subs;x;x=x->next_conn){
      nsubs++; if(!strcmp(x->id,subid)) exists=1;
    }
    if(!exists&&nsubs>=200){
      send_closed(c,subid,"rate-limited: too many "
                  "subscriptions, max 200 (NIP-11)");
      for(int i=0;i<nfilters;i++) filter_free(&filters[i]);
      free(filters); free(subid);
      return;
    }
  }
  /* Private kinds only, unauthenticated: challenge +
   * CLOSED auth-required. Mixed public+private is
   * served its public part with an AUTH challenge and
   * the NIP-67 "auth" EOSE hint; a broad filter with no
   * kinds is served silently (no unsolicited AUTH). */
  int asks_private=privacy_asks_private(filters,nfilters);
  int asks_public=privacy_asks_public(filters,nfilters);
  int authed=auth_any(c);
  if(asks_private&&!asks_public&&!authed){
    conn_remove_sub(c,subid);
    auth_issue_challenge(c);
    send_closed(c,subid,auth_required_reason);
    for(int i=0;i<nfilters;i++) filter_free(&filters[i]);
    free(filters); free(subid);
    return;
  }
  viewer v=auth_snapshot(c);
  int auth_hint=(asks_private&&asks_public&&!authed)||
    groups_filter_needs_auth(filters,nfilters,v.pubs,v.n);
  if(auth_hint) auth_issue_challenge(c);
  conn_remove_sub(c,subid);
  sub *s=calloc(1,sizeof(sub));
  s->owner=c; s->id=subid; s->filters=filters; s->nfilters=nfilters;
  s->next_conn=c->subs; c->subs=s;
  pthread_mutex_lock(&c->relay->subs_mu);
  s->next=c->relay->all_subs;
  c->relay->all_subs=s;
  sub_index_register(s);
  pthread_mutex_unlock(&c->relay->subs_mu);
  req_ctx2 ctx={0}; ctx.c=c; buf_init(&ctx.prefix);
  buf_adds(&ctx.prefix,"[\"EVENT\",\"");
  buf_json_escape(&ctx.prefix,subid);
  buf_adds(&ctx.prefix,"\",");
  int has_more=0;
  query_run(c->relay->store,filters,nfilters,&v,req_sink2,&ctx,
            &has_more);
  viewer_free(&v);
  req_flush(&ctx);
  buf_free(&ctx.prefix);
  /* NIP-43: asking for kind 28935 mints an ephemeral
   * invite signed by the relay, delivered only to this
   * connection. One live invite per connection: repeating
   * the REQ reuses it while its claim is still pending. */
  for(int i=0;i<nfilters;i++){
    int asks_invite=0;
    if(filters[i].has_kinds)
      for(int k=0;k<filters[i].nkinds;k++)
        if(filters[i].kinds[k]==28935) asks_invite=1;
    if(!asks_invite) continue;
    if(!c->invite_event||!admin_claim_valid(c->invite_claim)){
      buf inv; buf_init(&inv);
      char claim[64]="";
      if(admin_invite(&inv,claim)){
        send_notice(c,"rate-limited: too many pending "
                      "invites (NIP-43)");
        buf_free(&inv);
        break;
      }
      free(c->invite_event);
      buf_addc(&inv,0);
      c->invite_event=inv.p;
      snprintf(c->invite_claim,sizeof c->invite_claim,"%s",claim);
    }
    buf b; buf_init(&b);
    buf_adds(&b,"[\"EVENT\",\"");
    buf_json_escape(&b,subid);
    buf_adds(&b,"\",");
    buf_adds(&b,c->invite_event);
    buf_addc(&b,']');
    conn_send(c,b.p,b.len);
    buf_free(&b);
    break;
  }
  buf b; buf_init(&b);
  buf_adds(&b,"[\"EOSE\",\"");
  buf_json_escape(&b,subid);
  if(has_more||auth_hint){
    /* NIP-67 hints as a third element. */
    buf_adds(&b,"\",[");
    if(has_more) buf_adds(&b,"\"more\"");
    if(has_more&&auth_hint) buf_addc(&b,',');
    if(auth_hint) buf_adds(&b,"\"auth\"");
    buf_adds(&b,"]]");
  } else buf_adds(&b,"\"]");
  conn_send(c,b.p,b.len);
  buf_free(&b);
}

/* ---- COUNT ---- */
static void handle_count(conn *c,yyjson_val *arr){
  yyjson_val *idv=yyjson_arr_get(arr,1);
  if(!yyjson_is_str(idv)){ send_notice(c,"invalid: count id"); return; }
  char *subid=xstrndup(yyjson_get_str(idv),yyjson_get_len(idv));
  filter *filters=NULL; int nfilters=0;
  int prc=parse_filters(arr,2,&filters,&nfilters);
  if(prc){
    send_closed(c,subid,filter_error_reason(prc));
    free(subid);
    return;
  }
  if(privacy_asks_private(filters,nfilters)&&!auth_any(c)){
    auth_issue_challenge(c);
    send_closed(c,subid,auth_required_reason);
    for(int i=0;i<nfilters;i++) filter_free(&filters[i]);
    free(filters); free(subid);
    return;
  }
  viewer v=auth_snapshot(c);
  long n=count_run(c->relay->store,filters,nfilters,&v);
  viewer_free(&v);
  buf b; buf_init(&b);
  buf_adds(&b,"[\"COUNT\",\"");
  buf_json_escape(&b,subid);
  char tmp[64];
  snprintf(tmp,sizeof tmp,"\",{\"count\":%ld,\"approximate\":false}]",n);
  buf_adds(&b,tmp);
  conn_send(c,b.p,b.len);
  buf_free(&b);
  for(int i=0;i<nfilters;i++) filter_free(&filters[i]);
  free(filters); free(subid);
}

/* ---- NEG ---- */
static void send_neg_err(conn *c,const char *subid,const char *msg){
  buf b; buf_init(&b);
  buf_adds(&b,"[\"NEG-ERR\",\"");
  buf_json_escape(&b,subid);
  buf_adds(&b,"\",\"");
  buf_json_escape(&b,msg);
  buf_adds(&b,"\"]");
  conn_send(c,b.p,b.len);
  buf_free(&b);
}
static void handle_neg_open(conn *c,yyjson_val *arr,const char *msg){
  yyjson_val *idv=yyjson_arr_get(arr,1);
  yyjson_val *filterv=yyjson_arr_get(arr,2);
  yyjson_val *msgv=yyjson_arr_get(arr,3);
  if(!yyjson_is_str(idv)||!filterv||!yyjson_is_str(msgv)){
    send_notice(c,"invalid: NEG-OPEN");
    return;
  }
  char *subid=xstrndup(yyjson_get_str(idv),yyjson_get_len(idv));
  filter f;
  int frc=filter_parse(filterv,&f);
  if(frc){
    send_neg_err(c,subid,filter_error_reason(frc==-2?2:1));
    free(subid);
    return;
  }
  if(privacy_asks_private(&f,1)&&!auth_any(c)){
    auth_issue_challenge(c);
    send_neg_err(c,subid,auth_required_reason);
    filter_free(&f);
    free(subid);
    return;
  }
  /* filter JSON text as cache key: slice of the message */
  const char *fstart=strchr(msg,'{');
  size_t flen=2;
  if(fstart){
    int depth=0,in_str=0,esc=0;
    for(const char *p=fstart;*p;p++){
      if(esc){ esc=0; continue; }
      if(*p=='\\'&&in_str){ esc=1; continue; }
      if(*p=='"') in_str=!in_str;
      else if(!in_str&&*p=='{') depth++;
      else if(!in_str&&*p=='}'&&--depth==0){ flen=p-fstart+1; break; }
    }
  }
  char *fkey=xstrndup(fstart?fstart:"{}",flen);
  viewer v=auth_snapshot(c);
  if(privacy_filter_may_match_private(&f)&&v.n){
    /* The reconciled set depends on who is asking. */
    buf kb; buf_init(&kb);
    buf_adds(&kb,fkey);
    for(int i=0;i<v.n;i++){
      char pubhex[65]; hex_encode(v.pubs[i],32,pubhex);
      buf_addc(&kb,'|'); buf_adds(&kb,pubhex);
    }
    free(fkey); fkey=kb.p;
  }
  neg_session *session=neg_open(c->relay->store,&f,fkey,&v);
  viewer_free(&v);
  free(fkey);
  filter_free(&f);
  /* replace previous session with same id */
  neg_entry **pp=&c->negs;
  while(*pp){
    if(!strcmp((*pp)->id,subid)){
      neg_entry *dead=*pp; *pp=dead->next;
      neg_close(dead->session); free(dead->id); free(dead);
      break;
    }
    pp=&(*pp)->next;
  }
  neg_entry *entry=calloc(1,sizeof(neg_entry));
  entry->id=subid; entry->session=session;
  entry->next=c->negs; c->negs=entry;
  char *initial=xstrndup(yyjson_get_str(msgv),yyjson_get_len(msgv));
  int err=0;
  char *reply=neg_reconcile(session,initial,&err);
  free(initial);
  if(err){
    send_neg_err(c,subid,"invalid: bad negentropy message (NIP-77)");
    return;
  }
  if(reply){
    buf b; buf_init(&b);
    buf_adds(&b,"[\"NEG-MSG\",\"");
    buf_json_escape(&b,subid);
    buf_adds(&b,"\",\"");
    buf_adds(&b,reply);
    buf_adds(&b,"\"]");
    conn_send(c,b.p,b.len);
    buf_free(&b);
    free(reply);
  }
}
static void handle_neg_msg(conn *c,yyjson_val *arr){
  yyjson_val *idv=yyjson_arr_get(arr,1);
  yyjson_val *msgv=yyjson_arr_get(arr,2);
  if(!yyjson_is_str(idv)||!yyjson_is_str(msgv)){
    send_notice(c,"invalid: NEG-MSG");
    return;
  }
  char *subid=xstrndup(yyjson_get_str(idv),yyjson_get_len(idv));
  neg_entry *entry=NULL;
  for(neg_entry *e=c->negs;e;e=e->next)
    if(!strcmp(e->id,subid)) entry=e;
  if(!entry){
    send_neg_err(c,subid,"closed: unknown negentropy session (NIP-77)");
    free(subid);
    return;
  }
  char *initial=xstrndup(yyjson_get_str(msgv),yyjson_get_len(msgv));
  int err=0;
  char *reply=neg_reconcile(entry->session,initial,&err);
  free(initial);
  if(err){
    send_neg_err(c,subid,"invalid: bad negentropy message (NIP-77)");
    free(subid);
    return;
  }
  if(reply){
    buf b; buf_init(&b);
    buf_adds(&b,"[\"NEG-MSG\",\"");
    buf_json_escape(&b,subid);
    buf_adds(&b,"\",\"");
    buf_adds(&b,reply);
    buf_adds(&b,"\"]");
    conn_send(c,b.p,b.len);
    buf_free(&b);
    free(reply);
  }
  free(subid);
}
static void handle_neg_close(conn *c,yyjson_val *arr){
  yyjson_val *idv=yyjson_arr_get(arr,1);
  if(!yyjson_is_str(idv)) return;
  char *subid=xstrndup(yyjson_get_str(idv),yyjson_get_len(idv));
  neg_entry **pp=&c->negs;
  while(*pp){
    if(!strcmp((*pp)->id,subid)){
      neg_entry *dead=*pp; *pp=dead->next;
      neg_close(dead->session); free(dead->id); free(dead);
      break;
    }
    pp=&(*pp)->next;
  }
  free(subid);
}

/* Host equality ignoring scheme and trailing slash/path.
 * Ports must agree when both sides state a non-default
 * one; a missing/default port matches any stated port,
 * because clients behind a non-standard public port
 * (wss://host:8443) often sign the relay tag without it
 * (wss://host) and the host is what identifies the relay.
 * A different host never matches. */
static int relay_url_matches(const char *a,const char *b){
  const char *ha=strstr(a,"://"),*hb=strstr(b,"://");
  if(!ha||!hb) return 0;
  ha+=3; hb+=3;
  size_t la=strcspn(ha,"/:"),lb=strcspn(hb,"/:");
  if(la!=lb) return 0;
  for(size_t i=0;i<la;i++){
    int ca=ha[i],cb=hb[i];
    if(ca>='A'&&ca<='Z') ca+=32;
    if(cb>='A'&&cb<='Z') cb+=32;
    if(ca!=cb) return 0;
  }
  long pa=-1,pb=-1;
  if(ha[la]==':') pa=strtol(ha+la+1,NULL,10);
  if(hb[lb]==':') pb=strtol(hb+lb+1,NULL,10);
  if(pa>0&&pb>0&&pa!=pb&&pa!=80&&pa!=443&&pb!=80&&pb!=443)
    return 0;
  return 1;
}

/* ---- AUTH (NIP-42) ---- */
static void handle_auth(conn *c,yyjson_val *arr){
  yyjson_val *obj=yyjson_arr_get(arr,1);
  event ev;
  if(!obj||event_parse(obj,&ev)){
    send_notice(c,"invalid: malformed AUTH event (NIP-42)");
    return;
  }
  const char *reason=NULL;
  char challenge[65];
  int64_t now=(int64_t)time(NULL);
  if(ev.kind!=22242)
    reason="invalid: AUTH must be kind 22242 (NIP-42)";
  else if(!auth_challenge(c,challenge))
    reason="auth-required: no AUTH challenge on this connection (NIP-42)";
  else if(!event_tag_value(&ev,"challenge")||
          strcmp(event_tag_value(&ev,"challenge"),challenge))
    reason="invalid: challenge does not match (NIP-42)";
  else if(!event_tag_value(&ev,"relay")||
          (strncmp(event_tag_value(&ev,"relay"),"ws://",5)&&
           strncmp(event_tag_value(&ev,"relay"),"wss://",6)))
    reason="invalid: AUTH needs a ws/wss relay tag (NIP-42)";
  else if((options_public_url()||getenv("NOSTRC_URL"))&&
          !relay_url_matches(event_tag_value(&ev,"relay"),
                             options_public_url()?
                               options_public_url():
                               getenv("NOSTRC_URL")))
    reason="invalid: AUTH relay tag is not this relay "
           "(NIP-42)";
  else if(now-ev.created>600||ev.created-now>600)
    reason="invalid: AUTH event is not recent (NIP-42)";
  else if(event_verify(obj,&ev))
    reason="invalid: bad id or signature (NIP-42)";
  if(reason){
    send_ok(c,ev.id,0,reason);
  } else {
    auth_record(c,ev.pub);
    send_ok(c,ev.id,1,"");
  }
  event_free(&ev);
}

/* Query stage (query_threads): REQ/COUNT/NEG/CLOSE and
 * JSON assembly of answers. Runs only when every earlier
 * message from this conn has completed (sequencer). */
static void execute_other(conn *c,char *msg,size_t len){
  yyjson_doc *doc=yyjson_read(msg,len,0);
  if(!doc){ send_notice(c,"invalid: bad JSON"); return; }
  yyjson_val *root=yyjson_doc_get_root(doc);
  if(!yyjson_is_arr(root)||yyjson_arr_size(root)==0){
    send_notice(c,"invalid: expected array");
    yyjson_doc_free(doc);
    return;
  }
  yyjson_val *typev=yyjson_arr_get(root,0);
  if(!yyjson_is_str(typev)){
    send_notice(c,"invalid: message type");
    yyjson_doc_free(doc);
    return;
  }
  const char *type=yyjson_get_str(typev);
  if(!strcmp(type,"REQ")) handle_req(c,root);
  else if(!strcmp(type,"AUTH")) handle_auth(c,root);
  else if(!strcmp(type,"COUNT")) handle_count(c,root);
  else if(!strcmp(type,"CLOSE")){
    yyjson_val *idv=yyjson_arr_get(root,1);
    if(yyjson_is_str(idv)){
      char *subid=xstrndup(yyjson_get_str(idv),yyjson_get_len(idv));
      conn_remove_sub(c,subid);
      free(subid);
    }
  }
  else if(!strcmp(type,"NEG-OPEN")) handle_neg_open(c,root,msg);
  else if(!strcmp(type,"NEG-MSG")) handle_neg_msg(c,root);
  else if(!strcmp(type,"NEG-CLOSE")) handle_neg_close(c,root);
  else send_notice(c,"invalid: unknown message type");
  yyjson_doc_free(doc);
}
void *relay_query_loop(void *arg){
  nostrc_relay *r=arg;
  for(;;){
    pthread_mutex_lock(&r->pipe_mu);
    while(!r->query_head&&!(r->pipe_shutdown&&r->inflight==0))
      pthread_cond_wait(&r->query_cond,&r->pipe_mu);
    if(!r->query_head){ pthread_mutex_unlock(&r->pipe_mu); break; }
    job *j=r->query_head;
    r->query_head=j->qnext;
    if(!r->query_head) r->query_tail=NULL;
    j->qnext=NULL;
    pthread_mutex_unlock(&r->pipe_mu);
    conn *c=j->c;
    execute_other(c,j->msg,j->len);
    conn_flush(c);
    pthread_mutex_lock(&r->pipe_mu);
    /* unlink from conn pending (it is the head) */
    if(c->pending_head==j){
      c->pending_head=j->next;
      if(!c->pending_head) c->pending_tail=NULL;
      j->next=NULL;
    }
    c->queued--;
    r->inflight--;
    jobs_done_locked(r,c,j->seq);
    pthread_mutex_unlock(&r->pipe_mu);
    conn_unref(c);
    job_free(j);
  }
  return NULL;
}
void relay_pipeline_wake(nostrc_relay *r){
  pthread_mutex_lock(&r->pipe_mu);
  r->pipe_shutdown=1;
  pthread_cond_broadcast(&r->verify_cond);
  pthread_cond_broadcast(&r->write_cond);
  pthread_cond_broadcast(&r->query_cond);
  pthread_mutex_unlock(&r->pipe_mu);
  pthread_mutex_lock(&r->fanout_mu);
  for(int w=0;w<r->fanout_n;w++)
    pthread_cond_broadcast(&r->fanout_cond[w]);
  pthread_mutex_unlock(&r->fanout_mu);
}
