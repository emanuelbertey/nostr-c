/* Shape validation, fourth group: NIP-22 comments (1111),
 * NIP-23 long-form (30023/30024), NIP-53 live activities
 * (30311/30312/30313/1311/10312), NIP-68 pictures (20),
 * NIP-71 video (21/22/34235/34236), NIP-73 external content
 * ids (i/k, I/K), NIP-88 polls (1068/1018), NIP-99
 * classifieds (30402/30403). See validate.h. */
#include "validate.h"
#include "vhelp.h"
#include <stdlib.h>

#define FAIL(msg) do{ *reason=(msg); return -1; }while(0)

static int is_geohash(const char *u){
  if(!*u) return 0;
  for(;*u;u++)
    if(!strchr("0123456789bcdefghjkmnpqrstuvwxyz",*u))
      return 0;
  return 1;
}
static int is_decimal(const char *u){
  int digits=0,dot=0;
  for(;*u;u++){
    if(*u>='0'&&*u<='9') digits++;
    else if(*u=='.'&&!dot&&digits) dot=1;
    else return 0;
  }
  return digits>0&&u[-1]!='.';
}

/* ---- NIP-73 external content ids ---- */

/* The k/K type an i/I value belongs to, or NULL when the
 * value is not a well-formed external id of a known type.
 * The type is derived from the value itself, so a k tag
 * naming anything else does not match. */
static const char *external_type(const char *v){
  if(!*v||strchr(v,' ')) return NULL;
  if(!strncmp(v,"https://",8)||!strncmp(v,"http://",7)){
    /* web: a URL without a fragment */
    return vh_http_url(v)&&!strchr(v,'#')?"web":NULL;
  }
  if(!strncmp(v,"isbn:",5)){
    const char *d=v+5;
    size_t n=strlen(d);
    if(n!=10&&n!=13) return NULL;
    for(size_t i=0;i<n;i++)
      if(d[i]<'0'||d[i]>'9') return NULL;
    return "isbn";
  }
  if(!strncmp(v,"geo:",4))
    return is_geohash(v+4)?"geo":NULL;
  if(!strncmp(v,"osm:",4)){
    const char *d=v+4;
    if(!strncmp(d,"node:",5)) d+=5;
    else if(!strncmp(d,"way:",4)) d+=4;
    else if(!strncmp(d,"relation:",9)) d+=9;
    else return NULL;
    return vh_uint(d,999999999999LL,NULL)?"osm":NULL;
  }
  if(!strncmp(v,"iso3166:",8)){
    const char *d=v+8;
    if(!(d[0]>='A'&&d[0]<='Z'&&d[1]>='A'&&d[1]<='Z'))
      return NULL;
    if(!d[2]) return "iso3166";
    if(d[2]!='-'||!d[3]) return NULL;
    for(const char *p=d+3;*p;p++)
      if(!((*p>='A'&&*p<='Z')||(*p>='0'&&*p<='9')))
        return NULL;
    return "iso3166";
  }
  if(!strncmp(v,"isan:",5)){
    const char *d=v+5; /* XXXX-XXXX-XXXX-XXXX-C, hex */
    if(strlen(d)!=21) return NULL;
    for(int i=0;i<21;i++){
      if(i==4||i==9||i==14||i==19){
        if(d[i]!='-') return NULL;
      }else if(!((d[i]>='0'&&d[i]<='9')||
                 (d[i]>='A'&&d[i]<='F'))) return NULL;
    }
    return "isan";
  }
  if(!strncmp(v,"doi:",4)){
    const char *d=v+4;
    if(strncmp(d,"10.",3)) return NULL;
    const char *slash=strchr(d,'/');
    if(!slash||slash==d+3||!slash[1]) return NULL;
    for(const char *p=d;p<slash;p++)
      if(!((*p>='0'&&*p<='9')||*p=='.')) return NULL;
    for(const char *p=slash+1;*p;p++)
      if(*p>='A'&&*p<='Z') return NULL; /* lowercase doi */
    return "doi";
  }
  if(v[0]=='#'){
    if(!v[1]) return NULL;
    for(const char *p=v+1;*p;p++)
      if(!((*p>='a'&&*p<='z')||(*p>='0'&&*p<='9')||*p=='_'))
        return NULL;
    return "#";
  }
  if(!strncmp(v,"podcast:item:guid:",18))
    return v[18]?"podcast:item:guid":NULL;
  if(!strncmp(v,"podcast:publisher:guid:",23))
    return v[23]?"podcast:publisher:guid":NULL;
  if(!strncmp(v,"podcast:guid:",13))
    return v[13]?"podcast:guid":NULL;
  if(!strncmp(v,"bitcoin:tx:",11))
    return vh_hex64(v+11)?"bitcoin:tx":NULL;
  if(!strncmp(v,"bitcoin:address:",16))
    return v[16]?"bitcoin:address":NULL;
  if(!strncmp(v,"ethereum:",9)){
    const char *d=v+9,*colon=strchr(d,':');
    if(!colon||colon==d) return NULL;
    char chain[16];
    size_t n=(size_t)(colon-d);
    if(n>=sizeof chain) return NULL;
    memcpy(chain,d,n); chain[n]=0;
    if(!vh_uint(chain,999999999LL,NULL)) return NULL;
    if(!strncmp(colon,":address:0x",11))
      return vh_hexn(colon+11,40)?"ethereum:address":NULL;
    if(!strncmp(colon,":tx:0x",6))
      return vh_hexn(colon+6,64)?"ethereum:tx":NULL;
    return NULL;
  }
  return NULL;
}
static int is_external_type_name(const char *u){
  static const char *names[]={
    "web","isbn","geo","osm","iso3166","isan","doi","#",
    "podcast:guid","podcast:item:guid",
    "podcast:publisher:guid","bitcoin:tx","bitcoin:address",
    "ethereum:address","ethereum:tx",NULL};
  for(int i=0;names[i];i++)
    if(!strcmp(u,names[i])) return 1;
  return 0;
}
/* i/k pairing on kinds that reference external content
 * (1, 17). Other kinds use i/k for their own purposes
 * (identity claims, torrent ids, DVM inputs) and are not
 * checked here. */
int validate_external(const event *ev,const char **reason){
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"i")){
      const char *type=external_type(t->value);
      if(!type)
        FAIL("invalid: i tag is not a known external id "
             "(NIP-73)");
      int matched=0;
      for(int j=0;j<ev->ntags;j++)
        if(!strcmp(ev->tags[j].name,"k")&&
           !strcmp(ev->tags[j].value,type)) matched=1;
      if(!matched)
        FAIL("invalid: i tag without its matching k tag "
             "(NIP-73)");
    }else if(!strcmp(t->name,"k")&&ev->kind!=17&&
             is_external_type_name(t->value)){
      /* Kind 17 without i is NIP-25's own rejection. */
      int matched=0;
      for(int j=0;j<ev->ntags;j++)
        if(!strcmp(ev->tags[j].name,"i")&&
           external_type(ev->tags[j].value)&&
           !strcmp(external_type(ev->tags[j].value),t->value))
          matched=1;
      if(!matched)
        FAIL("invalid: k tag without its i tag (NIP-73)");
    }
  }
  return 0;
}

/* ---- NIP-22 comments ---- */

static int check_comment(const event *ev,const char **reason){
  const tagv *root=NULL,*parent=NULL;
  const tagv *K=vh_first(ev,"K"),*k=vh_first(ev,"k");
  const tagv *P=vh_first(ev,"P"),*p=vh_first(ev,"p");
  int nroot=0,nparent=0;
  for(int i=0;i<ev->ntags;i++){
    const char *n=ev->tags[i].name;
    if(!strcmp(n,"E")||!strcmp(n,"A")||!strcmp(n,"I")){
      root=&ev->tags[i]; nroot++;
    }else if(!strcmp(n,"e")||!strcmp(n,"a")||!strcmp(n,"i")){
      parent=&ev->tags[i]; nparent++;
    }
  }
  if(nroot!=1||!K||!K->value[0])
    FAIL("invalid: comment needs one root E/A/I tag and a "
         "K tag (NIP-22)");
  if(!strcmp(K->value,"1"))
    FAIL("invalid: comments on kind 1 notes go through "
         "NIP-10 replies (NIP-22)");
  if(!strcmp(root->name,"E")){
    long long kind;
    if(!vh_hex64(root->value)||
       !vh_uint(K->value,65535,&kind))
      FAIL("invalid: comment root E/K shape (NIP-22)");
  }else if(!strcmp(root->name,"A")){
    long long kind=vh_coord(root->value,NULL,NULL),kk;
    if(kind<0||!vh_uint(K->value,65535,&kk)||kk!=kind)
      FAIL("invalid: comment K does not match the root "
           "coordinate kind (NIP-22)");
  }else{
    const char *type=external_type(root->value);
    if(!type||strcmp(type,K->value))
      FAIL("invalid: comment K does not match the external "
           "root id (NIP-22)");
  }
  if(P&&!vh_hex64(P->value))
    FAIL("invalid: comment P tag is not a pubkey (NIP-22)");
  if(nparent!=1||!k||!k->value[0])
    FAIL("invalid: comment needs one parent e/a/i tag and "
         "a k tag (NIP-22)");
  if(!strcmp(parent->name,"e")&&!vh_hex64(parent->value))
    FAIL("invalid: comment parent e is not an event id "
         "(NIP-22)");
  if(!strcmp(parent->name,"a")&&
     vh_coord(parent->value,NULL,NULL)<0)
    FAIL("invalid: comment parent a is not a coordinate "
         "(NIP-22)");
  if(!strcmp(parent->name,"i")){
    const char *type=external_type(parent->value);
    if(!type||strcmp(type,k->value))
      FAIL("invalid: comment k does not match the external "
           "parent id (NIP-22)");
  }
  if(p&&!vh_hex64(p->value))
    FAIL("invalid: comment p tag is not a pubkey (NIP-22)");
  /* Top-level: parent is the root, so k repeats K. A reply
   * to another comment has a different parent and k=1111. */
  if(!strcmp(parent->value,root->value)){
    if(strcmp(k->value,K->value))
      FAIL("invalid: top-level comment k must repeat K "
           "(NIP-22)");
  }else if(strcmp(k->value,"1111"))
    FAIL("invalid: reply parent is not a comment (NIP-22)");
  return 0;
}

/* ---- NIP-53 live activities ---- */

/* Participant p tags: pubkey, relay hint, role, and an
 * optional hex proof. No participant twice. */
static int check_participants(const event *ev,
                              const char **reason){
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(strcmp(t->name,"p")) continue;
    if(!vh_hex64(t->value))
      FAIL("invalid: participant p is not a pubkey (NIP-53)");
    if(t->extra[0]&&!vh_ws_url(t->extra))
      FAIL("invalid: participant relay hint is not ws/wss "
           "(NIP-53)");
    if(!vh_trimmed_nonempty(t->extra2))
      FAIL("invalid: participant without a role (NIP-53)");
    if(t->nelems>4&&t->elems&&!vh_hexn(t->elems[4],128))
      FAIL("invalid: participant proof is not hex (NIP-53)");
    for(int j=0;j<i;j++)
      if(!strcmp(ev->tags[j].name,"p")&&
         !strcmp(ev->tags[j].value,t->value))
        FAIL("invalid: participant repeated (NIP-53)");
  }
  return 0;
}
static int check_live(const event *ev,const char **reason){
  if(!ev->dtag[0])
    FAIL("invalid: live activity without a d tag (NIP-53)");
  const tagv *status=vh_first(ev,"status");
  if(status&&strcmp(status->value,"planned")&&
     strcmp(status->value,"live")&&
     strcmp(status->value,"ended"))
    FAIL("invalid: live status is not planned/live/ended "
         "(NIP-53)");
  long long starts=-1,ends=-1,current=-1,total=-1;
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"starts")){
      if(!vh_uint(t->value,99999999999LL,&starts))
        FAIL("invalid: starts is not a timestamp (NIP-53)");
    }else if(!strcmp(t->name,"ends")){
      if(!vh_uint(t->value,99999999999LL,&ends))
        FAIL("invalid: ends is not a timestamp (NIP-53)");
    }else if(!strcmp(t->name,"current_participants")){
      if(!vh_uint(t->value,999999999LL,&current))
        FAIL("invalid: current_participants count (NIP-53)");
    }else if(!strcmp(t->name,"total_participants")){
      if(!vh_uint(t->value,999999999LL,&total))
        FAIL("invalid: total_participants count (NIP-53)");
    }else if(!strcmp(t->name,"relays")){
      if(t->nelems<2||!t->elems)
        FAIL("invalid: relays tag without relays (NIP-53)");
      for(int j=1;j<t->nelems;j++)
        if(!vh_ws_url(t->elems[j]))
          FAIL("invalid: relays entry is not ws/wss "
               "(NIP-53)");
    }else if(!strcmp(t->name,"pinned")){
      if(!vh_hex64(t->value))
        FAIL("invalid: pinned is not an event id (NIP-53)");
    }else if(!strcmp(t->name,"image")||
             !strcmp(t->name,"streaming")||
             !strcmp(t->name,"recording")){
      if(!vh_http_url(t->value))
        FAIL("invalid: media tag is not an http(s) URL "
             "(NIP-53)");
    }
  }
  if(starts>=0&&ends>=0&&ends<starts)
    FAIL("invalid: ends before starts (NIP-53)");
  if(current>=0&&total>=0&&current>total)
    FAIL("invalid: current participants exceed total "
         "(NIP-53)");
  return check_participants(ev,reason);
}
static int check_space(const event *ev,const char **reason){
  /* 30312 meeting space, 30313 meeting room. */
  if(!ev->dtag[0])
    FAIL("invalid: meeting space/room without a d tag "
         "(NIP-53)");
  const tagv *status=vh_first(ev,"status");
  if(status&&strcmp(status->value,"open")&&
     strcmp(status->value,"closed"))
    FAIL("invalid: space status is not open/closed "
         "(NIP-53)");
  if(ev->kind==30313){
    const tagv *a=vh_first(ev,"a");
    if(!a||vh_coord(a->value,NULL,NULL)!=30312)
      FAIL("invalid: room a tag is not a 30312 space "
           "(NIP-53)");
  }
  return check_participants(ev,reason);
}

/* ---- NIP-68 pictures / NIP-71 video (imeta) ---- */

/* One "key value" field of an imeta tag; returns the value
 * part or NULL when the field is another key. */
static const char *imeta_field(const char *elem,
                               const char *key){
  size_t n=strlen(key);
  if(!strncmp(elem,key,n)&&elem[n]==' ') return elem+n+1;
  return NULL;
}
static int check_media(const event *ev,const char **reason,
                       int video){
  const tagv *title=vh_first(ev,"title");
  if(!title||!vh_trimmed_nonempty(title->value)){
    *reason=video?"invalid: video without a title (NIP-71)"
                 :"invalid: picture without a title (NIP-68)";
    return -1;
  }
  if(video&&(ev->kind==34235||ev->kind==34236)&&
     !ev->dtag[0])
    FAIL("invalid: addressable video without a d tag "
         "(NIP-71)");
  int nimeta=0,has_video=0;
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(strcmp(t->name,"imeta")) continue;
    nimeta++;
    const char *url=NULL,*mime=NULL;
    for(int j=1;t->elems&&j<t->nelems;j++){
      const char *f=t->elems[j],*v;
      if((v=imeta_field(f,"url"))) url=v;
      else if((v=imeta_field(f,"m"))) mime=v;
      else if((v=imeta_field(f,"x"))){
        if(!vh_hex64(v)){
          *reason=video?"invalid: imeta x is not a hash "
                        "(NIP-71)"
                       :"invalid: imeta x is not a hash "
                        "(NIP-68)";
          return -1;
        }
      }else if((v=imeta_field(f,"annotate-user"))){
        /* pubkey:x:y with x,y in [0,1] */
        char pub[65];
        const char *c1=strchr(v,':');
        double x=0,y=0;
        char *end=NULL;
        int ok=c1&&(size_t)(c1-v)==64;
        if(ok){
          memcpy(pub,v,64); pub[64]=0;
          ok=vh_hex64(pub);
          x=strtod(c1+1,&end);
          ok=ok&&end&&*end==':';
          if(ok){ y=strtod(end+1,&end); ok=end&&!*end; }
          ok=ok&&x>=0&&x<=1&&y>=0&&y<=1;
        }
        if(!ok)
          FAIL("invalid: annotate-user is not "
               "pubkey:x:y within the picture (NIP-68)");
      }
    }
    if(!url||!vh_http_url(url)||!mime){
      *reason=video?"invalid: imeta needs url and m "
                    "(NIP-71)"
                   :"invalid: imeta needs url and m "
                    "(NIP-68)";
      return -1;
    }
    if(video){
      if(!strncmp(mime,"video/",6)||
         !strcmp(mime,"application/x-mpegURL")||
         !strcmp(mime,"application/dash+xml"))
        has_video=1;
    }else if(strcmp(mime,"image/jpeg")&&
             strcmp(mime,"image/png")&&
             strcmp(mime,"image/gif")&&
             strcmp(mime,"image/webp"))
      FAIL("invalid: picture imeta m is not a supported "
           "image type (NIP-68)");
  }
  if(!nimeta){
    *reason=video?"invalid: video without imeta (NIP-71)"
                 :"invalid: picture without imeta (NIP-68)";
    return -1;
  }
  if(video&&!has_video)
    FAIL("invalid: video imeta has no video variant "
         "(NIP-71)");
  for(int i=0;i<ev->ntags;i++){
    const tagv *t=&ev->tags[i];
    if(!strcmp(t->name,"p")&&!vh_hex64(t->value)){
      *reason=video?"invalid: p tag is not a pubkey "
                    "(NIP-71)"
                   :"invalid: p tag is not a pubkey "
                    "(NIP-68)";
      return -1;
    }
    if(!video&&!strcmp(t->name,"g")&&!is_geohash(t->value))
      FAIL("invalid: g tag is not a geohash (NIP-68)");
    if(!video&&(!strcmp(t->name,"m")||
                !strcmp(t->name,"x"))){
      /* Loose m/x tags mirror the imeta fields so relays
       * can index them; a value no imeta carries is a lie. */
      int mirrored=0;
      for(int a=0;a<ev->ntags&&!mirrored;a++){
        const tagv *im=&ev->tags[a];
        if(strcmp(im->name,"imeta")||!im->elems) continue;
        for(int j=1;j<im->nelems;j++){
          const char *v=imeta_field(im->elems[j],t->name);
          if(v&&!strcmp(v,t->value)) mirrored=1;
        }
      }
      if(!mirrored)
        FAIL("invalid: loose m/x tag does not mirror any "
             "imeta field (NIP-68)");
    }
    if(video&&!strcmp(t->name,"segment")){
      /* ["segment", start, end, title, thumb?] HH:MM:SS.mmm */
      long long span[2];
      for(int s=0;s<2;s++){
        const char *u=s?t->extra:t->value;
        int hh,mm,ss,ms=0;
        char tail=0;
        int got=sscanf(u,"%2d:%2d:%2d.%3d%c",
                       &hh,&mm,&ss,&ms,&tail);
        if((got!=3&&got!=4)||hh<0||mm<0||mm>59||ss<0||
           ss>59||ms<0)
          FAIL("invalid: segment timestamp shape (NIP-71)");
        span[s]=((long long)hh*3600+mm*60+ss)*1000+ms;
      }
      if(span[1]<=span[0])
        FAIL("invalid: segment ends before it starts "
             "(NIP-71)");
    }
  }
  return 0;
}

/* ---- dispatch ---- */

int validate_kinds4(const event *ev,const char **reason){
  switch(ev->kind){
  case 1111: /* NIP-22 comment */
    return check_comment(ev,reason);
  case 30023: case 30024: { /* NIP-23 long-form / draft */
    if(!ev->dtag[0])
      FAIL("invalid: long-form content without a d tag "
           "(NIP-23)");
    const tagv *pub=vh_first(ev,"published_at");
    if(pub&&!vh_uint(pub->value,99999999999LL,NULL))
      FAIL("invalid: published_at is not a timestamp "
           "(NIP-23)");
    return 0;
  }
  case 30311: /* NIP-53 live event */
    return check_live(ev,reason);
  case 30312: case 30313: /* NIP-53 space / room */
    return check_space(ev,reason);
  case 1311: { /* NIP-53 live chat */
    const tagv *a=vh_first(ev,"a");
    if(!a||vh_coord(a->value,NULL,NULL)!=30311)
      FAIL("invalid: live chat a tag is not a 30311 "
           "activity (NIP-53)");
    if(!vh_trimmed_nonempty(ev->content))
      FAIL("invalid: live chat message is empty (NIP-53)");
    return 0;
  }
  case 10312: { /* NIP-53 presence */
    const tagv *a=vh_first(ev,"a");
    if(!a||vh_coord(a->value,NULL,NULL)!=30312)
      FAIL("invalid: presence a tag is not a 30312 space "
           "(NIP-53)");
    static const char *flags[]={"hand","muted","onstage",
                                NULL};
    for(int i=0;flags[i];i++){
      const tagv *f=vh_first(ev,flags[i]);
      if(f&&strcmp(f->value,"0")&&strcmp(f->value,"1"))
        FAIL("invalid: presence flag is not 0/1 (NIP-53)");
    }
    return 0;
  }
  case 20: /* NIP-68 picture */
    return check_media(ev,reason,0);
  case 21: case 22: case 34235: case 34236: /* NIP-71 */
    return check_media(ev,reason,1);
  case 1068: { /* NIP-88 poll */
    int noptions=0;
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"option")){
        noptions++;
        if(!t->value[0]||!vh_trimmed_nonempty(t->extra))
          FAIL("invalid: poll option without id or label "
               "(NIP-88)");
        for(int j=0;j<i;j++)
          if(!strcmp(ev->tags[j].name,"option")&&
             !strcmp(ev->tags[j].value,t->value))
            FAIL("invalid: poll option id repeated "
                 "(NIP-88)");
      }else if(!strcmp(t->name,"polltype")){
        if(strcmp(t->value,"singlechoice")&&
           strcmp(t->value,"multiplechoice"))
          FAIL("invalid: polltype is not singlechoice or "
               "multiplechoice (NIP-88)");
      }else if(!strcmp(t->name,"endsAt")){
        long long ends;
        if(!vh_uint(t->value,99999999999LL,&ends)||
           ends<=ev->created)
          FAIL("invalid: poll endsAt is not in the future "
               "(NIP-88)");
      }else if(!strcmp(t->name,"relay")){
        if(!vh_ws_url(t->value))
          FAIL("invalid: poll relay is not ws/wss (NIP-88)");
      }
    }
    if(noptions<2)
      FAIL("invalid: poll needs at least two options "
           "(NIP-88)");
    return 0;
  }
  case 1018: { /* NIP-88 poll response */
    const tagv *e=vh_first(ev,"e");
    if(!e||!vh_hex64(e->value))
      FAIL("invalid: poll response without an e tag "
           "(NIP-88)");
    int nresponses=0;
    for(int i=0;i<ev->ntags;i++)
      if(!strcmp(ev->tags[i].name,"response")){
        nresponses++;
        if(!ev->tags[i].value[0])
          FAIL("invalid: empty poll response (NIP-88)");
      }
    if(!nresponses)
      FAIL("invalid: poll response without a response tag "
           "(NIP-88)");
    return 0;
  }
  case 30402: case 30403: { /* NIP-99 classified / draft */
    if(!ev->dtag[0])
      FAIL("invalid: classified without a d tag (NIP-99)");
    if(ev->kind==30403) return 0; /* draft may be partial */
    const tagv *title=vh_first(ev,"title");
    if(!title||!vh_trimmed_nonempty(title->value))
      FAIL("invalid: classified without a title (NIP-99)");
    if(!vh_trimmed_nonempty(ev->content))
      FAIL("invalid: classified without a description "
           "(NIP-99)");
    for(int i=0;i<ev->ntags;i++){
      const tagv *t=&ev->tags[i];
      if(!strcmp(t->name,"published_at")){
        long long when;
        if(!vh_uint(t->value,99999999999LL,&when)||
           when>ev->created)
          FAIL("invalid: published_at is in the future "
               "(NIP-99)");
      }else if(!strcmp(t->name,"price")){
        if(!is_decimal(t->value)||
           strtod(t->value,NULL)<=0)
          FAIL("invalid: price amount is not a positive "
               "number (NIP-99)");
        const char *cur=t->extra;
        if(strlen(cur)!=3)
          FAIL("invalid: price currency is not a 3-letter "
               "code (NIP-99)");
        for(int j=0;j<3;j++)
          if(!((cur[j]>='A'&&cur[j]<='Z')||
               (cur[j]>='a'&&cur[j]<='z')))
            FAIL("invalid: price currency is not a "
                 "3-letter code (NIP-99)");
        if(t->nelems>3){
          if(!t->extra2[0]||strchr(t->extra2,' '))
            FAIL("invalid: price frequency is not one "
                 "word (NIP-99)");
        }
      }else if(!strcmp(t->name,"status")){
        if(strcmp(t->value,"active")&&
           strcmp(t->value,"sold"))
          FAIL("invalid: classified status is not active "
               "or sold (NIP-99)");
      }else if(!strcmp(t->name,"image")){
        if(!vh_http_url(t->value))
          FAIL("invalid: classified image is not an "
               "http(s) URL (NIP-99)");
        if(t->extra[0]){
          long long w,h;
          const char *x=strchr(t->extra,'x');
          char buf[32];
          size_t n=x?(size_t)(x-t->extra):0;
          if(!x||n==0||n>=sizeof buf)
            FAIL("invalid: image dimension shape (NIP-99)");
          memcpy(buf,t->extra,n); buf[n]=0;
          if(!vh_uint(buf,999999LL,&w)||
             !vh_uint(x+1,999999LL,&h)||!w||!h)
            FAIL("invalid: image dimension shape (NIP-99)");
        }
      }else if(!strcmp(t->name,"g")){
        if(!is_geohash(t->value))
          FAIL("invalid: g tag is not a geohash (NIP-99)");
      }else if(!strcmp(t->name,"a")){
        if(vh_coord(t->value,NULL,NULL)<0)
          FAIL("invalid: a tag is not a coordinate "
               "(NIP-99)");
      }else if(!strcmp(t->name,"e")){
        if(!vh_hex64(t->value))
          FAIL("invalid: e tag is not an event id (NIP-99)");
      }
    }
    return 0;
  }
  default:
    return 1; /* not handled here */
  }
}
