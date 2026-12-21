/* WebSocket (RFC 6455) server side: handshake accept key,
 * frame read/write. Payloads are sent with writev so event
 * raw JSON is never copied into a frame buffer. */
#include "ws.h"
#include "buf.h"
#include "sha1.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "compat.h"
#ifndef _WIN32
#include <unistd.h>
#endif

static const char *b64chars=
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static void base64(const uint8_t *in,size_t len,char *out){
  size_t o=0;
  for(size_t i=0;i<len;i+=3){
    int rem=len-i;
    uint32_t v=in[i]<<16;
    if(rem>1) v|=in[i+1]<<8;
    if(rem>2) v|=in[i+2];
    out[o++]=b64chars[(v>>18)&63];
    out[o++]=b64chars[(v>>12)&63];
    out[o++]=rem>1?b64chars[(v>>6)&63]:'=';
    out[o++]=rem>2?b64chars[v&63]:'=';
  }
  out[o]=0;
}

void ws_accept_key(const char *key,char *out,size_t outlen){
  buf b; buf_init(&b);
  buf_adds(&b,key);
  buf_adds(&b,"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
  uint8_t digest[20];
  sha1(b.p,b.len,digest);
  buf_free(&b);
  char tmp[40];
  base64(digest,20,tmp);
  snprintf(out,outlen,"%s",tmp);
}


int ws_frame_header(unsigned char hdr[10],size_t len){
  int hlen=2;
  hdr[0]=0x81;
  if(len<126) hdr[1]=len;
  else if(len<65536){ hdr[1]=126; hdr[2]=len>>8; hdr[3]=len; hlen=4; }
  else {
    hdr[1]=127;
    for(int i=0;i<8;i++) hdr[2+i]=(len>>(56-8*i))&0xff;
    hlen=10;
  }
  return hlen;
}
static int send_frame(int fd,int opcode,const void *data,size_t len){
  uint8_t hdr[10];
  int hlen=2;
  hdr[0]=0x80|opcode;
  if(len<126) hdr[1]=len;
  else if(len<65536){
    hdr[1]=126; hdr[2]=len>>8; hdr[3]=len; hlen=4;
  } else {
    hdr[1]=127;
    for(int i=0;i<8;i++) hdr[2+i]=(len>>(56-8*i))&0xff;
    hlen=10;
  }
  struct iovec iov[2]={{hdr,hlen},{(void*)data,len}};
  size_t total=hlen+len, sent=0;
  while(sent<total){
    ssize_t n=sock_sendv(fd,iov,2);
    if(n<=0) return -1;
    sent+=n;
    /* advance iovecs */
    size_t adv=n;
    for(int i=0;i<2&&adv;i++){
      if(adv>=iov[i].iov_len){ adv-=iov[i].iov_len; iov[i].iov_len=0; }
      else {
        iov[i].iov_base=(char*)iov[i].iov_base+adv;
        iov[i].iov_len-=adv; adv=0;
      }
    }
  }
  return 0;
}

int ws_send_parts(int fd,struct iovec *parts,int nparts){
  size_t len=0;
  for(int i=0;i<nparts;i++) len+=parts[i].iov_len;
  uint8_t hdr[10];
  int hlen=2;
  hdr[0]=0x81;
  if(len<126) hdr[1]=len;
  else if(len<65536){
    hdr[1]=126; hdr[2]=len>>8; hdr[3]=len; hlen=4;
  } else {
    hdr[1]=127;
    for(int i=0;i<8;i++) hdr[2+i]=(len>>(56-8*i))&0xff;
    hlen=10;
  }
  struct iovec *iov=malloc((nparts+1)*sizeof(struct iovec));
  iov[0].iov_base=hdr; iov[0].iov_len=hlen;
  memcpy(iov+1,parts,nparts*sizeof(struct iovec));
  size_t total=hlen+len, sent=0;
  int rc=0;
  while(sent<total){
    ssize_t n=sock_sendv(fd,iov,nparts+1);
    if(n<=0){ rc=-1; break; }
    sent+=n;
    size_t adv=n;
    for(int i=0;i<nparts+1&&adv;i++){
      if(adv>=iov[i].iov_len){ adv-=iov[i].iov_len; iov[i].iov_len=0; }
      else {
        iov[i].iov_base=(char*)iov[i].iov_base+adv;
        iov[i].iov_len-=adv; adv=0;
      }
    }
  }
  free(iov);
  return rc;
}

int ws_send_text(int fd,const char *data,size_t len){
  struct iovec part={(void*)data,len};
  return ws_send_parts(fd,&part,1);
}

/* Buffered reader: one 64 KB read serves many frames (the
 * bench pipelines 64 messages per connection), instead of
 * 3-4 read syscalls per message. One buffer per connection
 * thread. */
static __thread char *rbuf=NULL;
static __thread size_t rlen=0, rpos=0, rcap=0;
static __thread int rfd=-1;
static int fill_more(int fd){
  if(rfd!=fd){ rfd=fd; rlen=rpos=0; }
  if(rpos>0){ memmove(rbuf,rbuf+rpos,rlen-rpos); rlen-=rpos; rpos=0; }
  if(rlen==rcap){
    rcap=rcap?rcap*2:65536;
    rbuf=realloc(rbuf,rcap);
  }
  ssize_t n=recv(fd,rbuf+rlen,(int)(rcap-rlen),0);
  if(n<=0) return -1;
  rlen+=n;
  return 0;
}
static int need(int fd,size_t n){
  while(rlen-rpos<n) if(fill_more(fd)) return -1;
  return 0;
}

char *ws_read_message(int fd,size_t *outlen){
  buf msg; buf_init(&msg);
  for(;;){
    if(need(fd,2)) goto fail;
    uint8_t *hdr=(uint8_t*)rbuf+rpos;
    int fin=hdr[0]&0x80;
    int opcode=hdr[0]&0x0f;
    int masked=hdr[1]&0x80;
    uint64_t len=hdr[1]&0x7f;
    size_t hlen=2;
    if(len==126) hlen=4;
    else if(len==127) hlen=10;
    if(masked) hlen+=4;
    if(need(fd,hlen)) goto fail;
    hdr=(uint8_t*)rbuf+rpos;
    if(len==126) len=(hdr[2]<<8)|hdr[3];
    else if(len==127){
      len=0;
      for(int i=0;i<8;i++) len=(len<<8)|hdr[2+i];
    }
    if(len>16*1024*1024) goto fail;
    uint8_t mask[4]={0};
    if(masked) memcpy(mask,hdr+hlen-4,4);
    if(need(fd,hlen+len)) goto fail;
    char *payload=rbuf+rpos+hlen;
    if(masked){
      uint32_t m; memcpy(&m,mask,4);
      uint64_t i=0;
      for(;i+8<=len;i+=8){
        uint64_t w; memcpy(&w,payload+i,8);
        w^=((uint64_t)m<<32)|m;
        memcpy(payload+i,&w,8);
      }
      for(;i<len;i++) payload[i]^=mask[i&3];
    }
    rpos+=hlen+len;
    if(opcode==8){ send_frame(fd,8,NULL,0); goto fail; }
    if(opcode==9){ send_frame(fd,10,payload,len); continue; }
    if(opcode==10) continue;
    buf_add(&msg,payload,len);
    if(fin){
      buf_addc(&msg,0);
      *outlen=msg.len-1;
      return msg.p;
    }
  }
fail:
  buf_free(&msg);
  return NULL;
}

int ws_buffered(void){ return rlen>rpos; }

int ws_parse_next(ws_parser *p,buf *in,char **msg,size_t *len,int *opcode){
  *msg=NULL; *len=0; *opcode=0;
  for(;;){
    if(in->len<2) return 0;
    uint8_t *hdr=(uint8_t*)in->p;
    int fin=hdr[0]&0x80;
    int op=hdr[0]&0x0f;
    int masked=hdr[1]&0x80;
    uint64_t plen=hdr[1]&0x7f;
    size_t hlen=2;
    if(plen==126) hlen=4;
    else if(plen==127) hlen=10;
    if(masked) hlen+=4;
    if(in->len<hlen) return 0;
    if(plen==126) plen=(hdr[2]<<8)|hdr[3];
    else if(plen==127){
      plen=0;
      for(int i=0;i<8;i++) plen=(plen<<8)|hdr[2+i];
    }
    if(plen>16*1024*1024) return -1;
    if(in->len<hlen+plen) return 0;
    uint8_t mask[4]={0};
    if(masked) memcpy(mask,hdr+hlen-4,4);
    char *payload=in->p+hlen;
    if(masked){
      uint32_t m; memcpy(&m,mask,4);
      uint64_t i=0;
      for(;i+8<=plen;i+=8){
        uint64_t w; memcpy(&w,payload+i,8);
        w^=((uint64_t)m<<32)|m;
        memcpy(payload+i,&w,8);
      }
      for(;i<plen;i++) payload[i]^=mask[i&3];
    }
    if(op==8) return -1;
    if(op==9||op==10){
      char *copy=malloc(plen+1);
      memcpy(copy,payload,plen); copy[plen]=0;
      memmove(in->p,in->p+hlen+plen,in->len-hlen-plen);
      in->len-=hlen+plen;
      if(op==10){ free(copy); continue; }
      *msg=copy; *len=plen; *opcode=9;
      return 2;
    }
    buf_add(&p->frag,payload,plen);
    memmove(in->p,in->p+hlen+plen,in->len-hlen-plen);
    in->len-=hlen+plen;
    if(fin){
      buf_addc(&p->frag,0);
      *msg=p->frag.p; *len=p->frag.len-1; *opcode=op?op:1;
      buf_init(&p->frag);
      return 1;
    }
  }
}
