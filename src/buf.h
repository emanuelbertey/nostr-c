#ifndef BUF_H
#define BUF_H
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
typedef struct { char *p; size_t len, cap; } buf;
static inline void buf_init(buf *b){b->p=NULL;b->len=b->cap=0;}
static inline void buf_free(buf *b){free(b->p);buf_init(b);}
static inline void buf_reserve(buf *b,size_t n){
  if(b->len+n>b->cap){ size_t c=b->cap?b->cap*2:256; while(c<b->len+n)c*=2;
    b->p=realloc(b->p,c); b->cap=c; }
}
static inline void buf_add(buf *b,const void *d,size_t n){
  buf_reserve(b,n); memcpy(b->p+b->len,d,n); b->len+=n;
}
static inline void buf_adds(buf *b,const char *s){buf_add(b,s,strlen(s));}
static inline void buf_addc(buf *b,char c){buf_reserve(b,1);b->p[b->len++]=c;}
/* Append s escaped for a JSON string body (no quotes).
 * Control characters become spaces: enough for relay
 * notices and management replies. */
static inline void buf_json_escape(buf *b,const char *s){
  for(;*s;s++){
    if(*s=='"'||*s=='\\') buf_addc(b,'\\');
    if((unsigned char)*s<0x20) buf_addc(b,' ');
    else buf_addc(b,*s);
  }
}
#endif
