/* hash.c -- the streaming hash interface over MD4 (4), MD5 (5) and SHA-256 (256): buffering, padding and the 64-bit length, shared by the three
 * algorithms (md4.c, md5.c, sha256.c supply the block function, the initial state and the digest output). */
#include "smbcore.h"

void hash_init(c,algorithm)
struct hashctx *c;
int algorithm;
{
 memset(c,0,sizeof(*c));
 if(algorithm==256) sha256_init(c);
 else if(algorithm==5) md5_init(c);
 else md4_init(c);
}
void hash_update(c,algorithm,p,n)
struct hashctx *c;
int algorithm;
const u8 *p;
unsigned n;
{
 unsigned take;
 u32 prev;
 prev=c->lo; c->lo=(c->lo+(u32)n)&MASK32;
 if(c->lo<prev) c->hi=(c->hi+1)&MASK32;
 while(n) {
  take=64-c->used; if(take>n) take=n;
  memcpy(c->block+c->used,p,take); c->used+=take; p+=take; n-=take;
  if(c->used==64) {
   if(algorithm==256) sha256_block(c); else if(algorithm==5) md5_block(c); else md4_block(c);
   c->used=0;
  }
 }
}
void hash_final(c,algorithm,out)
struct hashctx *c;
int algorithm;
u8 *out;
{
 u8 tail[72];
 unsigned pad;
 u32 lo,hi;
 lo=(c->lo<<3)&MASK32; hi=((c->hi<<3)|(c->lo>>29))&MASK32;
 pad=c->used<56?56-c->used:120-c->used;
 memset(tail,0,sizeof(tail)); tail[0]=0x80;
 if(algorithm==256) {                                           /* SHA-256: the bit length is big endian, high word first */
  tail[pad]=(u8)(hi>>24); tail[pad+1]=(u8)(hi>>16); tail[pad+2]=(u8)(hi>>8); tail[pad+3]=(u8)hi;
  tail[pad+4]=(u8)(lo>>24); tail[pad+5]=(u8)(lo>>16); tail[pad+6]=(u8)(lo>>8); tail[pad+7]=(u8)lo;
 } else { put32(tail+pad,lo); put32(tail+pad+4,hi); }           /* MD4, MD5: little endian, low word first */
 hash_update(c,algorithm,tail,pad+8);
 if(algorithm==256) sha256_out(c,out);
 else if(algorithm==5) md5_out(c,out);
 else md4_out(c,out);
 memset(c,0,sizeof(*c)); memset(tail,0,sizeof(tail));
}
