/* cmac.c -- AES-128-CMAC (RFC 4493), streaming: init (key, subkeys), update, final. SMB 3.x signs every message with it. */
#include "smbcore.h"

static void cmac_dbl(in,out)
const u8 *in;
u8 *out;
{
 unsigned i,carry=(in[0]&0x80)?1:0;
 for(i=0;i<15;i++) out[i]=(u8)((in[i]<<1)|(in[i+1]>>7));
 out[15]=(u8)(in[15]<<1);
 if(carry) out[15]^=0x87;
}

void cmac_init(c,key)
struct cmacctx *c;
const u8 *key;
{
 u8 z[16],l[16];
 aes128_init(&c->k,key);
 memset(z,0,16); aes128_encrypt(&c->k,z,l);
 cmac_dbl(l,c->k1); cmac_dbl(c->k1,c->k2);
 memset(l,0,16);
 cmac_reset(c);
}

void cmac_reset(c)
struct cmacctx *c;
{
 memset(c->x,0,16); memset(c->buf,0,16); c->n=0;
}

void cmac_update(c,p,n)
struct cmacctx *c;
const u8 *p;
unsigned n;
{
 unsigned i,take;
 while(n) {
  if(c->n==16) {                                              /* a full block is held back until more data proves it is not the last */
   for(i=0;i<16;i++) c->x[i]^=c->buf[i];
   aes128_encrypt(&c->k,c->x,c->x); c->n=0;
  }
  take=16-c->n; if(take>n) take=n;
  memcpy(c->buf+c->n,p,take); c->n+=take; p+=take; n-=take;
 }
}

void cmac_final(c,out)
struct cmacctx *c;
u8 *out;
{
 unsigned i;
 const u8 *sub;
 if(c->n==16) sub=c->k1;
 else { c->buf[c->n]=0x80; for(i=c->n+1;i<16;i++) c->buf[i]=0; sub=c->k2; }
 for(i=0;i<16;i++) c->x[i]^=c->buf[i]^sub[i];
 aes128_encrypt(&c->k,c->x,out);
 memset(c,0,sizeof(*c));
}

