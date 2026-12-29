/* sha256.c -- SHA-256 (FIPS 180-4): initial state, block function and big-endian digest output, used by hash.c (SMB 2 signing is HMAC-SHA256,
 * the SMB 3 signing key is derived with it). */
#include "smbcore.h"
#define ROR(x,n) ((((x) >> (n)) | ((x) << (32-(n)))) & MASK32)

static u32 sha_k[64] = {
 0x428a2f98UL,0x71374491UL,0xb5c0fbcfUL,0xe9b5dba5UL,
 0x3956c25bUL,0x59f111f1UL,0x923f82a4UL,0xab1c5ed5UL,
 0xd807aa98UL,0x12835b01UL,0x243185beUL,0x550c7dc3UL,
 0x72be5d74UL,0x80deb1feUL,0x9bdc06a7UL,0xc19bf174UL,
 0xe49b69c1UL,0xefbe4786UL,0x0fc19dc6UL,0x240ca1ccUL,
 0x2de92c6fUL,0x4a7484aaUL,0x5cb0a9dcUL,0x76f988daUL,
 0x983e5152UL,0xa831c66dUL,0xb00327c8UL,0xbf597fc7UL,
 0xc6e00bf3UL,0xd5a79147UL,0x06ca6351UL,0x14292967UL,
 0x27b70a85UL,0x2e1b2138UL,0x4d2c6dfcUL,0x53380d13UL,
 0x650a7354UL,0x766a0abbUL,0x81c2c92eUL,0x92722c85UL,
 0xa2bfe8a1UL,0xa81a664bUL,0xc24b8b70UL,0xc76c51a3UL,
 0xd192e819UL,0xd6990624UL,0xf40e3585UL,0x106aa070UL,
 0x19a4c116UL,0x1e376c08UL,0x2748774cUL,0x34b0bcb5UL,
 0x391c0cb3UL,0x4ed8aa4aUL,0x5b9cca4fUL,0x682e6ff3UL,
 0x748f82eeUL,0x78a5636fUL,0x84c87814UL,0x8cc70208UL,
 0x90befffaUL,0xa4506cebUL,0xbef9a3f7UL,0xc67178f2UL
};


static u32 be32(p)
const u8 *p;
{
 return ((u32)p[0]<<24)|((u32)p[1]<<16)|((u32)p[2]<<8)|p[3];
}
static void store_be(p,v)
u8 *p;
u32 v;
{
 p[0]=(u8)(v>>24); p[1]=(u8)(v>>16); p[2]=(u8)(v>>8); p[3]=(u8)v;
}

void sha256_init(c)
struct hashctx *c;
{
 c->h[0]=0x6a09e667UL; c->h[1]=0xbb67ae85UL;
 c->h[2]=0x3c6ef372UL; c->h[3]=0xa54ff53aUL;
 c->h[4]=0x510e527fUL; c->h[5]=0x9b05688cUL;
 c->h[6]=0x1f83d9abUL; c->h[7]=0x5be0cd19UL;
}
void sha256_block(c)
struct hashctx *c;
{
 u32 w[16],a,b,d,e,f,g,h,j,x,y,t1,t2;
 unsigned i;
 a=c->h[0]; b=c->h[1]; d=c->h[2]; e=c->h[3];
 f=c->h[4]; g=c->h[5]; h=c->h[6]; j=c->h[7];
 for(i=0;i<64;i++) {
  if(i<16) w[i]=be32(c->block+4*i);
  else {
   x=w[(i+1)&15]; y=w[(i+14)&15];
   x=ROR(x,7)^ROR(x,18)^(x>>3);
   y=ROR(y,17)^ROR(y,19)^(y>>10);
   w[i&15]=(w[i&15]+x+w[(i+9)&15]+y)&MASK32;
  }
  x=ROR(f,6)^ROR(f,11)^ROR(f,25);
  t1=(j+x+((f&g)^((~f)&h))+sha_k[i]+w[i&15])&MASK32;
  y=ROR(a,2)^ROR(a,13)^ROR(a,22);
  t2=(y+((a&b)^(a&d)^(b&d)))&MASK32;
  j=h; h=g; g=f; f=(e+t1)&MASK32;
  e=d; d=b; b=a; a=(t1+t2)&MASK32;
 }
 c->h[0]=(c->h[0]+a)&MASK32; c->h[1]=(c->h[1]+b)&MASK32;
 c->h[2]=(c->h[2]+d)&MASK32; c->h[3]=(c->h[3]+e)&MASK32;
 c->h[4]=(c->h[4]+f)&MASK32; c->h[5]=(c->h[5]+g)&MASK32;
 c->h[6]=(c->h[6]+h)&MASK32; c->h[7]=(c->h[7]+j)&MASK32;
 memset(w,0,sizeof(w));
}
void sha256_out(c,out)
const struct hashctx *c;
u8 *out;
{
 unsigned i;
 for(i=0;i<8;i++) store_be(out+4*i,c->h[i]);
}
