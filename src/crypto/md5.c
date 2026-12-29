/* md5.c -- MD5 (RFC 1321): the block function and the digest output, used by hash.c (HMAC-MD5 is the NTLMv2 response). */
#include "smbcore.h"
#define ROL(x,n) ((((x) << (n)) | ((x) >> (32-(n)))) & MASK32)

static u32 md5k[64] = {
 0xd76aa478UL,0xe8c7b756UL,0x242070dbUL,0xc1bdceeeUL,
 0xf57c0fafUL,0x4787c62aUL,0xa8304613UL,0xfd469501UL,
 0x698098d8UL,0x8b44f7afUL,0xffff5bb1UL,0x895cd7beUL,
 0x6b901122UL,0xfd987193UL,0xa679438eUL,0x49b40821UL,
 0xf61e2562UL,0xc040b340UL,0x265e5a51UL,0xe9b6c7aaUL,
 0xd62f105dUL,0x02441453UL,0xd8a1e681UL,0xe7d3fbc8UL,
 0x21e1cde6UL,0xc33707d6UL,0xf4d50d87UL,0x455a14edUL,
 0xa9e3e905UL,0xfcefa3f8UL,0x676f02d9UL,0x8d2a4c8aUL,
 0xfffa3942UL,0x8771f681UL,0x6d9d6122UL,0xfde5380cUL,
 0xa4beea44UL,0x4bdecfa9UL,0xf6bb4b60UL,0xbebfbc70UL,
 0x289b7ec6UL,0xeaa127faUL,0xd4ef3085UL,0x04881d05UL,
 0xd9d4d039UL,0xe6db99e5UL,0x1fa27cf8UL,0xc4ac5665UL,
 0xf4292244UL,0x432aff97UL,0xab9423a7UL,0xfc93a039UL,
 0x655b59c3UL,0x8f0ccc92UL,0xffeff47dUL,0x85845dd1UL,
 0x6fa87e4fUL,0xfe2ce6e0UL,0xa3014314UL,0x4e0811a1UL,
 0xf7537e82UL,0xbd3af235UL,0x2ad7d2bbUL,0xeb86d391UL
};
static u8 md5s[16] = {7,12,17,22,5,9,14,20,4,11,16,23,6,10,15,21};

void md5_init(c)
struct hashctx *c;
{
 c->h[0]=0x67452301UL; c->h[1]=0xefcdab89UL;
 c->h[2]=0x98badcfeUL; c->h[3]=0x10325476UL;
}
void md5_block(c)
struct hashctx *c;
{
 u32 x[16],a,b,d,e,f,t,k;
 unsigned i,g,s;
 a=c->h[0]; b=c->h[1]; d=c->h[2]; e=c->h[3];
 for(i=0;i<16;i++) x[i]=get32(c->block+4*i);
 for(i=0;i<64;i++) {
  if(i<16) { f=(b&d)|((~b)&e); g=i; }
  else if(i<32) { f=(e&b)|((~e)&d); g=(5*i+1)&15; }
  else if(i<48) { f=b^d^e; g=(3*i+5)&15; }
  else { f=d^(b|(~e)); g=(7*i)&15; }
  k=md5k[i]; s=md5s[(i/16)*4+(i&3)];
  t=(a+f+x[g]+k)&MASK32;
  t=ROL(t,s);
  t=(t+b)&MASK32;
  a=e; e=d; d=b; b=t;
 }
 c->h[0]=(c->h[0]+a)&MASK32; c->h[1]=(c->h[1]+b)&MASK32;
 c->h[2]=(c->h[2]+d)&MASK32; c->h[3]=(c->h[3]+e)&MASK32;
 memset(x,0,sizeof(x));
}
void md5_out(c,out)
const struct hashctx *c;
u8 *out;
{
 unsigned i;
 for(i=0;i<4;i++) put32(out+4*i,c->h[i]);
}
