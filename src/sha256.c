/* SHA-256 (FIPS 180-4), own implementation. */
#include "sha256.h"
#include <string.h>
static const uint32_t K[64]={
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define R(x,n) (((x)>>(n))|((x)<<(32-(n))))
static void compress(sha256_ctx *c,const uint8_t *p){
  uint32_t w[64];
  for(int i=0;i<16;i++) w[i]=(p[i*4]<<24)|(p[i*4+1]<<16)|(p[i*4+2]<<8)|p[i*4+3];
  for(int i=16;i<64;i++){
    uint32_t s0=R(w[i-15],7)^R(w[i-15],18)^(w[i-15]>>3);
    uint32_t s1=R(w[i-2],17)^R(w[i-2],19)^(w[i-2]>>10);
    w[i]=w[i-16]+s0+w[i-7]+s1;
  }
  uint32_t a=c->h[0],b=c->h[1],cc=c->h[2],d=c->h[3],e=c->h[4],f=c->h[5],g=c->h[6],h=c->h[7];
  for(int i=0;i<64;i++){
    uint32_t S1=R(e,6)^R(e,11)^R(e,25);
    uint32_t ch=(e&f)^(~e&g);
    uint32_t t1=h+S1+ch+K[i]+w[i];
    uint32_t S0=R(a,2)^R(a,13)^R(a,22);
    uint32_t mj=(a&b)^(a&cc)^(b&cc);
    uint32_t t2=S0+mj;
    h=g;g=f;f=e;e=d+t1;d=cc;cc=b;b=a;a=t1+t2;
  }
  c->h[0]+=a;c->h[1]+=b;c->h[2]+=cc;c->h[3]+=d;
  c->h[4]+=e;c->h[5]+=f;c->h[6]+=g;c->h[7]+=h;
}
#if defined(__x86_64__) && defined(__GNUC__)
static int sha_ni_supported(void);
static void compress_ni(sha256_ctx *c,const uint8_t *p);
#endif
static void compress_any(sha256_ctx *c,const uint8_t *p){
#if defined(__x86_64__) && defined(__GNUC__)
  if(sha_ni_supported()){ compress_ni(c,p); return; }
#endif
  compress(c,p);
}
void sha256_init(sha256_ctx *c){
  uint32_t h0[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
    0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
  memcpy(c->h,h0,32); c->len=0;c->blen=0;
}
void sha256_update(sha256_ctx *c,const void *data,size_t len){
  const uint8_t *p=data; c->len+=len;
  while(len){
    size_t take=64-c->blen; if(take>len)take=len;
    memcpy(c->block+c->blen,p,take); c->blen+=take; p+=take; len-=take;
    if(c->blen==64){compress_any(c,c->block);c->blen=0;}
  }
}
void sha256_final(sha256_ctx *c,uint8_t out[32]){
  uint64_t bits=c->len*8;
  uint8_t pad=0x80; sha256_update(c,&pad,1);
  uint8_t zero=0;
  while(c->blen!=56) sha256_update(c,&zero,1);
  for(int i=0;i<8;i++){
    c->block[c->blen++]=(bits>>(56-8*i))&0xff;
    if(c->blen==64){compress_any(c,c->block);c->blen=0;}
  }
  for(int i=0;i<8;i++) for(int j=0;j<4;j++)
    out[i*4+j]=(c->h[i]>>(24-8*j))&0xff;
}
void sha256(const void *data,size_t len,uint8_t out[32]){
  sha256_ctx c; sha256_init(&c); sha256_update(&c,data,len); sha256_final(&c,out);
}

/* SHA-NI fast path (x86 SHA extensions), runtime detected.
 * Same FIPS 180-4 compression; scalar above is the fallback. */
#if defined(__x86_64__) && defined(__GNUC__)
#include <cpuid.h>
#include <immintrin.h>
static int sha_ni_supported(void){
  static int cached=-1;
  if(cached<0){
    unsigned eax,ebx,ecx,edx;
    cached=0;
    if(__get_cpuid_count(7,0,&eax,&ebx,&ecx,&edx)&&(ebx&(1u<<29))){
      if(__get_cpuid(1,&eax,&ebx,&ecx,&edx)&&
         (ecx&(1u<<9))&&(ecx&(1u<<19))) cached=1; /* SSSE3+SSE4.1 */
    }
  }
  return cached;
}
__attribute__((target("sha,ssse3,sse4.1")))
static void compress_ni(sha256_ctx *c,const uint8_t *p){
  __m128i state0,state1,tmp,msg,mask;
  __m128i msg0,msg1,msg2,msg3;
  __m128i abcd_save,efgh_save;
  tmp=_mm_loadu_si128((const __m128i*)c->h);
  state1=_mm_loadu_si128((const __m128i*)(c->h+4));
  tmp=_mm_shuffle_epi32(tmp,0xB1);
  state1=_mm_shuffle_epi32(state1,0x1B);
  state0=_mm_alignr_epi8(tmp,state1,8);
  state1=_mm_blend_epi16(state1,tmp,0xF0);
  abcd_save=state0; efgh_save=state1;
  mask=_mm_set_epi64x(0x0c0d0e0f08090a0bLL,0x0405060700010203LL);
#define RNDS(msgv,k0,k1,k2,k3) do{ \
  msg=_mm_add_epi32(msgv,_mm_set_epi32(k3,k2,k1,k0)); \
  state1=_mm_sha256rnds2_epu32(state1,state0,msg); \
  msg=_mm_shuffle_epi32(msg,0x0E); \
  state0=_mm_sha256rnds2_epu32(state0,state1,msg); }while(0)
#define SCHED(m0,m1,m2,m3) do{ \
  m0=_mm_sha256msg1_epu32(m0,m1); \
  m0=_mm_add_epi32(m0,_mm_alignr_epi8(m3,m2,4)); \
  m0=_mm_sha256msg2_epu32(m0,m3); }while(0)
  msg0=_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(p+0)),mask);
  RNDS(msg0,0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5);
  msg1=_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(p+16)),mask);
  RNDS(msg1,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5);
  msg2=_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(p+32)),mask);
  RNDS(msg2,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3);
  msg3=_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(p+48)),mask);
  RNDS(msg3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174);
  SCHED(msg0,msg1,msg2,msg3);
  RNDS(msg0,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc);
  SCHED(msg1,msg2,msg3,msg0);
  RNDS(msg1,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da);
  SCHED(msg2,msg3,msg0,msg1);
  RNDS(msg2,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7);
  SCHED(msg3,msg0,msg1,msg2);
  RNDS(msg3,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967);
  SCHED(msg0,msg1,msg2,msg3);
  RNDS(msg0,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13);
  SCHED(msg1,msg2,msg3,msg0);
  RNDS(msg1,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85);
  SCHED(msg2,msg3,msg0,msg1);
  RNDS(msg2,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3);
  SCHED(msg3,msg0,msg1,msg2);
  RNDS(msg3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070);
  SCHED(msg0,msg1,msg2,msg3);
  RNDS(msg0,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5);
  SCHED(msg1,msg2,msg3,msg0);
  RNDS(msg1,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3);
  SCHED(msg2,msg3,msg0,msg1);
  RNDS(msg2,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208);
  SCHED(msg3,msg0,msg1,msg2);
  RNDS(msg3,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2);
#undef RNDS
#undef SCHED
  state0=_mm_add_epi32(state0,abcd_save);
  state1=_mm_add_epi32(state1,efgh_save);
  tmp=_mm_shuffle_epi32(state0,0x1B);
  state1=_mm_shuffle_epi32(state1,0xB1);
  state0=_mm_blend_epi16(tmp,state1,0xF0);
  state1=_mm_alignr_epi8(state1,tmp,8);
  _mm_storeu_si128((__m128i*)c->h,state0);
  _mm_storeu_si128((__m128i*)(c->h+4),state1);
}
#endif
