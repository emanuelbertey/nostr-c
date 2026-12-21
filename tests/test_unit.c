/* Unit tests: hashes, ws accept, event verify, store,
 * query, count, negentropy fingerprint round-trip. */
#include "../src/count.h"
#include "../src/event.h"
#include "../src/hex.h"
#include "../src/neg.h"
#include "../src/query.h"
#include "../src/sha1.h"
#include "../src/sha256.h"
#include "../src/ws.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int checks=0;
#define CHECK(cond) do{ checks++; if(!(cond)){ \
  fprintf(stderr,"FAIL %s:%d %s\n",__FILE__,__LINE__,#cond); \
  return 1; } }while(0)

static char *read_file(const char *path,size_t *len){
  FILE *f=fopen(path,"rb");
  if(!f) return NULL;
  fseek(f,0,SEEK_END); long n=ftell(f); fseek(f,0,SEEK_SET);
  char *buf=malloc(n+1);
  if(fread(buf,1,n,f)!=(size_t)n){ fclose(f); free(buf); return NULL; }
  fclose(f); buf[n]=0; *len=n;
  return buf;
}

static int sink_count=0;
static uint8_t sink_ids[16][32];
static void recording_sink(void *ctx,const uint8_t id[32],
                           const char *raw,size_t rawlen,int32_t pin){
  (void)ctx;(void)raw;(void)rawlen;(void)pin;
  if(sink_count<16) memcpy(sink_ids[sink_count],id,32);
  sink_count++;
}
static void counting_sink(void *ctx,const uint8_t id[32],
                          const char *raw,size_t rawlen,int32_t pin){
  (void)ctx;(void)id;(void)raw;(void)rawlen;(void)pin;
  sink_count++;
}

int main(void){
  /* SHA-256("abc") */
  uint8_t hash[32]; char hex[65];
  sha256("abc",3,hash); hex_encode(hash,32,hex);
  CHECK(!strcmp(hex,
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
  /* SHA-1("abc") */
  uint8_t h1[20]; char hex1[41];
  sha1("abc",3,h1); hex_encode(h1,20,hex1);
  CHECK(!strcmp(hex1,"a9993e364706816aba3e25717850c26c9cd0d89d"));
  /* RFC 6455 accept example */
  char accept[64];
  ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==",accept,sizeof accept);
  CHECK(!strcmp(accept,"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

  /* Fixture event from the benchmark dataset verifies. */
  size_t flen;
  char *fixture=read_file("tests/fixture_event.json",&flen);
  if(!fixture) fixture=read_file("../tests/fixture_event.json",&flen);
  CHECK(fixture!=NULL);
  yyjson_doc *doc=yyjson_read(fixture,flen,0);
  CHECK(doc!=NULL);
  event ev;
  CHECK(event_parse(yyjson_doc_get_root(doc),&ev)==0);
  CHECK(event_verify(yyjson_doc_get_root(doc),&ev)==0);
  /* Tampered signature fails. */
  event bad=ev; bad.sig[0]^=1;
  CHECK(event_verify(yyjson_doc_get_root(doc),&bad)!=0);

  /* Store round-trip in a temp dir. */
  char dir[]="nostrc-test-XXXXXX";
  CHECK(mkdtemp(dir)!=NULL);
  store *s=store_open(dir);
  CHECK(s!=NULL);
  CHECK(store_insert(s,&ev,fixture,flen)==INS_INSERTED);
  CHECK(store_insert(s,&ev,fixture,flen)==INS_DUPLICATE);
  CHECK(store_count(s)==1);
  size_t rawlen; char *raw=store_get_raw(s,ev.id,&rawlen);
  CHECK(raw&&rawlen==flen&&!memcmp(raw,fixture,flen));
  free(raw);

  /* Query by kind and by tag. The fixture is a gift wrap
   * (kind 1059): only its p recipient may see it. */
  viewer recipient={NULL,0};
  recipient.pubs=malloc(sizeof(*recipient.pubs));
  CHECK(hex_decode(event_tag_value(&ev,"p"),64,
                   recipient.pubs[0],32)==0);
  recipient.n=1;
  filter f;
  yyjson_doc *fdoc=yyjson_read("{\"kinds\":[1059],\"limit\":10}",27,0);
  CHECK(filter_parse(yyjson_doc_get_root(fdoc),&f)==0);
  sink_count=0;
  query_run(s,&f,1,&recipient,counting_sink,NULL,NULL);
  CHECK(sink_count==1);
  CHECK(count_run(s,&f,1,&recipient)==1);
  /* Anonymous viewer does not see the gift wrap. */
  sink_count=0;
  query_run(s,&f,1,NULL,counting_sink,NULL,NULL);
  CHECK(sink_count==0);
  CHECK(count_run(s,&f,1,NULL)==0);
  filter_free(&f); yyjson_doc_free(fdoc);

  fdoc=yyjson_read("{\"kinds\":[1]}",13,0);
  CHECK(filter_parse(yyjson_doc_get_root(fdoc),&f)==0);
  sink_count=0;
  query_run(s,&f,1,NULL,counting_sink,NULL,NULL);
  CHECK(sink_count==0);
  CHECK(count_run(s,&f,1,NULL)==0);
  filter_free(&f); yyjson_doc_free(fdoc);

  /* Negentropy: client with the same set gets Skip. */
  fdoc=yyjson_read("{}",2,0);
  CHECK(filter_parse(yyjson_doc_get_root(fdoc),&f)==0);
  neg_session *ns=neg_open(s,&f,"{}",&recipient);
  CHECK(ns!=NULL);
  /* Build the opening message for the same one-event set:
   * version, bound infinity (0), prefix len 0, mode 1,
   * fingerprint = sha256(sum_le32 || varint(count))[:16]. */
  uint8_t data[33];
  memcpy(data,ev.id,32); data[32]=1;
  uint8_t fp[32]; sha256(data,33,fp);
  uint8_t msg[1+1+1+1+16]={0x61,0,0,1};
  memcpy(msg+4,fp,16);
  char msg_hex[sizeof(msg)*2+1];
  hex_encode(msg,sizeof msg,msg_hex);
  int err=0;
  char *reply=neg_reconcile(ns,msg_hex,&err);
  CHECK(!err);
  CHECK(reply!=NULL);
  /* reply: 61 00 00 00 (one Skip range to infinity) */
  CHECK(!strcmp(reply,"61000000"));
  free(reply);
  /* Empty-set fingerprint must not match: expect IdList. */
  uint8_t empty_data[33]={0};
  sha256(empty_data,33,fp);
  memcpy(msg+4,fp,16);
  hex_encode(msg,sizeof msg,msg_hex);
  neg_session *ns2=neg_open(s,&f,"{}",&recipient);
  reply=neg_reconcile(ns2,msg_hex,&err);
  CHECK(!err&&reply!=NULL);
  CHECK(strstr(reply,"61000002")!=NULL);
  free(reply);
  neg_close(ns); neg_close(ns2);
  filter_free(&f); yyjson_doc_free(fdoc);

  /* RAM index order: 300 events inserted out of order
   * (created_at is a permutation), REQ by kind and by
   * author+kind must come back newest-first, before and
   * after reopening the store (open-time sort). The tail
   * merge path runs too: 300 > tail cap. */
  for(int i=0;i<300;i++){
    event e2=ev;
    memset(e2.id,0,32);
    e2.id[0]=(uint8_t)i; e2.id[1]=(uint8_t)(i>>8);
    e2.kind=1; e2.expiration=-1;
    e2.created=1000+(i*37)%300;
    char idhex[65],pubhex[65],rawbuf[512];
    hex_encode(e2.id,32,idhex); hex_encode(e2.pub,32,pubhex);
    int rl=snprintf(rawbuf,sizeof rawbuf,
      "{\"id\":\"%s\",\"pubkey\":\"%s\",\"created_at\":%lld,"
      "\"kind\":1,\"tags\":[],\"content\":\"x\",\"sig\":\"%0128d\"}",
      idhex,pubhex,(long long)e2.created,0);
    CHECK(store_insert(s,&e2,rawbuf,rl)==INS_INSERTED);
  }
  for(int round=0;round<2;round++){
    if(round==1){ store_close(s); s=store_open(dir); CHECK(s!=NULL); }
    const char *queries[2]={
      "{\"kinds\":[1],\"limit\":5}",
      "{\"kinds\":[1],\"until\":1100,\"limit\":3}"};
    const int want_n[2]={5,3};
    const int want_top[2]={299,100};
    for(int q=0;q<2;q++){
      fdoc=yyjson_read(queries[q],strlen(queries[q]),0);
      CHECK(filter_parse(yyjson_doc_get_root(fdoc),&f)==0);
      sink_count=0;
      query_run(s,&f,1,NULL,recording_sink,NULL,NULL);
      CHECK(sink_count==want_n[q]);
      for(int k=0;k<want_n[q];k++){
        int d=want_top[q]-k;          /* created offset */
        int i=(d*73)%300;             /* inverse of *37 mod 300 */
        CHECK(sink_ids[k][0]==(uint8_t)i&&sink_ids[k][1]==(uint8_t)(i>>8));
      }
      filter_free(&f); yyjson_doc_free(fdoc);
    }
  }

  /* NIP-65 / NIP-66 tag validation. */
  {
    const char *cases[][2]={
      /* kind, tags JSON; valid ones first */
      {"10002","[[\"r\",\"wss://relay.example.com\"],"
               "[\"r\",\"wss://read.example.com\",\"read\"],"
               "[\"r\",\"ws://write.example.com\",\"write\"]]"},
      {"10166","[[\"frequency\",\"3600\"],[\"timeout\",\"5000\",\"open\"],"
               "[\"c\",\"open\"],[\"c\",\"nip11\"],[\"g\",\"u4pruyd\"]]"},
      {"30166","[[\"d\",\"wss://relay.example.com\"],"
               "[\"rtt-open\",\"120\"],[\"rtt-read\",\"80\"],"
               "[\"n\",\"clearnet\"],[\"N\",\"65\"],[\"N\",\"66\"],"
               "[\"R\",\"!auth\"],[\"k\",\"1\"],[\"k\",\"!20001\"],"
               "[\"g\",\"u4pruyd\"],[\"T\",\"PublicInbox\"]]"},
      {"1","[]"},
    };
    const char *bad[][2]={
      {"10002","[]"},
      {"10002","[[\"r\",\"https://relay.example.com\"]]"},
      {"10002","[[\"r\",\"wss://relay.example.com\",\"both\"]]"},
      {"10166","[[\"frequency\",\"0\"]]"},
      {"10166","[[\"c\",\"Open\"]]"},
      {"10166","[]"},
      {"30166","[[\"n\",\"clearnet\"]]"},
      {"30166","[[\"d\",\"relay.example.com\"]]"},
      {"30166","[[\"d\",\"wss://relay.example.com\"],[\"n\",\"vpn\"]]"},
      {"30166","[[\"d\",\"wss://relay.example.com\"],[\"rtt-open\",\"-5\"]]"},
      {"30166","[[\"d\",\"wss://relay.example.com\"],[\"R\",\"!free\"]]"},
    };
    char json[1024];
    for(size_t i=0;i<sizeof cases/sizeof cases[0];i++){
      snprintf(json,sizeof json,
        "{\"id\":\"%064d\",\"pubkey\":\"%064d\",\"created_at\":1,"
        "\"kind\":%s,\"tags\":%s,\"content\":\"\",\"sig\":\"%0128d\"}",
        0,0,cases[i][0],cases[i][1],0);
      yyjson_doc *d=yyjson_read(json,strlen(json),0);
      event e; const char *reason=NULL;
      CHECK(d&&event_parse(yyjson_doc_get_root(d),&e)==0);
      CHECK(event_validate_relay_kinds(&e,&reason)==0);
      event_free(&e); yyjson_doc_free(d);
    }
    for(size_t i=0;i<sizeof bad/sizeof bad[0];i++){
      snprintf(json,sizeof json,
        "{\"id\":\"%064d\",\"pubkey\":\"%064d\",\"created_at\":1,"
        "\"kind\":%s,\"tags\":%s,\"content\":\"\",\"sig\":\"%0128d\"}",
        0,0,bad[i][0],bad[i][1],0);
      yyjson_doc *d=yyjson_read(json,strlen(json),0);
      event e; const char *reason=NULL;
      CHECK(d&&event_parse(yyjson_doc_get_root(d),&e)==0);
      CHECK(event_validate_relay_kinds(&e,&reason)!=0);
      event_free(&e); yyjson_doc_free(d);
    }
  }

  event_free(&ev);
  yyjson_doc_free(doc);
  free(fixture);
  store_close(s);
  printf("unit: %d checks passed\n",checks);
  return 0;
}
