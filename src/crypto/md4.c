/* md4.c -- MD4 (RFC 1320): the block function and the digest output, used by hash.c. NTLM's NT hash is MD4 of the UTF-16LE password. */
#include "smbcore.h"
#define ROL(x,n) ((((x) << (n)) | ((x) >> (32-(n)))) & MASK32)

static u8 md4s[12] = {3,7,11,19,3,5,9,13,3,9,11,15};
static u8 md4g[16] = {0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15};

void md4_init(c)
struct hashctx *c;
{
 c->h[0]=0x67452301UL; c->h[1]=0xefcdab89UL;
 c->h[2]=0x98badcfeUL; c->h[3]=0x10325476UL;
}
void md4_block(c)
struct hashctx *c;
{
 u32 x[16],a,b,d,e,f,t,k;
 unsigned i,g,s;
 a=c->h[0]; b=c->h[1]; d=c->h[2]; e=c->h[3];
 for(i=0;i<16;i++) x[i]=get32(c->block+4*i);
 for(i=0;i<48;i++) {
  if(i<16) { f=(b&d)|((~b)&e); g=i; k=0; }
  else if(i<32) { f=(b&d)|(b&e)|(d&e); g=((i&3)*4)+((i-16)/4); k=0x5a827999UL; }
  else { f=b^d^e; g=md4g[i-32]; k=0x6ed9eba1UL; }
  s=md4s[(i/16)*4+(i&3)];
  t=(a+f+x[g]+k)&MASK32;
  t=ROL(t,s);
  a=e; e=d; d=b; b=t;
 }
 c->h[0]=(c->h[0]+a)&MASK32; c->h[1]=(c->h[1]+b)&MASK32;
 c->h[2]=(c->h[2]+d)&MASK32; c->h[3]=(c->h[3]+e)&MASK32;
 memset(x,0,sizeof(x));
}
void md4_out(c,out)
const struct hashctx *c;
u8 *out;
{
 unsigned i;
 for(i=0;i<4;i++) put32(out+4*i,c->h[i]);
}
