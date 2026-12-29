/* hmac.c -- HMAC (RFC 2104) over any hash.c algorithm: HMAC-MD5 (NTLMv2), HMAC-SHA256 (SMB 2 signing, the SMB 3 key derivation). */
#include "smbcore.h"

void hmac_init(c,algorithm,key,n)
struct hmacctx *c;
int algorithm;
const u8 *key;
unsigned n;
{
 u8 block[64],digest[32];
 unsigned i;
 memset(block,0,sizeof(block)); memset(digest,0,sizeof(digest));
 if(n>64) {
  hash_init(&c->inner,algorithm); hash_update(&c->inner,algorithm,key,n);
  hash_final(&c->inner,algorithm,digest); n=algorithm==256?32:16; key=digest;
 }
 memcpy(block,key,n); c->algorithm=algorithm;
 for(i=0;i<64;i++) { c->outer[i]=block[i]^0x5c; block[i]^=0x36; }
 hash_init(&c->inner,algorithm); hash_update(&c->inner,algorithm,block,64);
 memset(block,0,sizeof(block)); memset(digest,0,sizeof(digest));
}
void hmac_update(c,p,n)
struct hmacctx *c;
const u8 *p;
unsigned n;
{
 hash_update(&c->inner,c->algorithm,p,n);
}
void hmac_final(c,out)
struct hmacctx *c;
u8 *out;
{
 u8 digest[32];
 int algorithm;
 algorithm=c->algorithm;
 hash_final(&c->inner,algorithm,digest);
 hash_init(&c->inner,algorithm); hash_update(&c->inner,algorithm,c->outer,64);
 hash_update(&c->inner,algorithm,digest,algorithm==256?32:16);
 hash_final(&c->inner,algorithm,out);
 memset(digest,0,sizeof(digest)); memset(c,0,sizeof(*c));
}
