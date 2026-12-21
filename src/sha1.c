/* SHA-1 (FIPS 180-4), only for the WebSocket handshake. */
#include "sha1.h"
#include <string.h>
#define R(x,n) (((x)<<(n))|((x)>>(32-(n))))
void sha1(const void *data,size_t len,uint8_t out[20]){
  uint32_t h[5]={0x67452301,0xEFCDAB89,0x98BADCFE,0x10325476,0xC3D2E1F0};
  const uint8_t *p=data;
  uint64_t bits=(uint64_t)len*8;
  size_t total=((len+9+63)/64)*64;
  uint8_t block[64];
  for(size_t off=0;off<total;off+=64){
    for(size_t i=0;i<64;i++){
      size_t pos=off+i;
      if(pos<len) block[i]=p[pos];
      else if(pos==len) block[i]=0x80;
      else if(pos>=total-8) block[i]=(bits>>(56-8*(pos-(total-8))))&0xff;
      else block[i]=0;
    }
    uint32_t w[80];
    for(int i=0;i<16;i++) w[i]=(block[i*4]<<24)|(block[i*4+1]<<16)|(block[i*4+2]<<8)|block[i*4+3];
    for(int i=16;i<80;i++) w[i]=R(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);
    uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4];
    for(int i=0;i<80;i++){
      uint32_t f,k;
      if(i<20){f=(b&c)|(~b&d);k=0x5A827999;}
      else if(i<40){f=b^c^d;k=0x6ED9EBA1;}
      else if(i<60){f=(b&c)|(b&d)|(c&d);k=0x8F1BBCDC;}
      else {f=b^c^d;k=0xCA62C1D6;}
      uint32_t t=R(a,5)+f+e+k+w[i];
      e=d;d=c;c=R(b,30);b=a;a=t;
    }
    h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;
  }
  for(int i=0;i<5;i++) for(int j=0;j<4;j++) out[i*4+j]=(h[i]>>(24-8*j))&0xff;
}
