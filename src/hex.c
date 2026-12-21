#include "hex.h"
static int nib(char c){
  if(c>='0'&&c<='9')return c-'0';
  if(c>='a'&&c<='f')return c-'a'+10;
  if(c>='A'&&c<='F')return c-'A'+10;
  return -1;
}
int hex_decode(const char *s,size_t hexlen,uint8_t *out,size_t outlen){
  if(hexlen!=outlen*2) return -1;
  for(size_t i=0;i<outlen;i++){
    int a=nib(s[i*2]),b=nib(s[i*2+1]);
    if(a<0||b<0) return -1;
    out[i]=(a<<4)|b;
  }
  return 0;
}
void hex_encode(const uint8_t *in,size_t len,char *out){
  static const char *d="0123456789abcdef";
  for(size_t i=0;i<len;i++){out[i*2]=d[in[i]>>4];out[i*2+1]=d[in[i]&15];}
  out[len*2]=0;
}
int is_hex64(const char *s,size_t len){
  /* Exact lowercase hex64 (NIP-01 ids/authors/#e/#p). */
  if(len!=64) return 0;
  for(int i=0;i<64;i++){
    char c=s[i];
    if(!((c>='0'&&c<='9')||(c>='a'&&c<='f'))) return 0;
  }
  return 1;
}
