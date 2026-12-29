/* rc4.c -- RC4 for the NTLM key exchange (MS-NLMP 3.1.5.1.2 / 3.2.5.1.2: EncryptedRandomSessionKey = RC4K(KeyExchangeKey, ExportedSessionKey)): a 16-byte key
 * encrypts or decrypts (the same operation) exactly 16 bytes. Not a general stream cipher: nothing else in the project uses RC4. */
#include "smbcore.h"

void rc4_16(key, in, out)
const u8 *key, *in;
u8 *out;
{
 u8 s[256],t;
 unsigned i,j,k;
 for(i=0;i<256;i++) s[i]=(u8)i;
 j=0;
 for(i=0;i<256;i++) { j=(j+s[i]+key[i&15])&255; t=s[i]; s[i]=s[j]; s[j]=t; }
 i=j=0;
 for(k=0;k<16;k++) {
  i=(i+1)&255; j=(j+s[i])&255; t=s[i]; s[i]=s[j]; s[j]=t;
  out[k]=(u8)(in[k]^s[(s[i]+s[j])&255]);
 }
 { volatile u8 *v=s; for(i=0;i<256;i++) v[i]=0; }                    /* the cipher state is a secret */
}
