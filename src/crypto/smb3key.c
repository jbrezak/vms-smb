/* smb3key.c -- the SMB 3.0 and 3.0.2 signing key (MS-SMB2 3.1.4.2): NIST SP 800-108 counter mode over HMAC-SHA256. */
#include "smbcore.h"

/* SigningKey = KDF(SessionKey, "SMB2AESCMAC\0", "SmbSign\0") for SMB 3.0 and 3.0.2: NIST SP 800-108 counter mode with HMAC-SHA256,
 * one iteration, L = 128 bits: HMAC(SessionKey, 00000001 || Label || 00 || Context || 00000080), first 16 bytes. */
void smb3_signing_key(sessionkey,out)
const u8 *sessionkey;
u8 *out;
{
 static const u8 label[12]={'S','M','B','2','A','E','S','C','M','A','C',0};
 static const u8 context[8]={'S','m','b','S','i','g','n',0};
 static const u8 one[4]={0,0,0,1}, sep[1]={0}, len128[4]={0,0,0,128};
 struct hmacctx m;
 u8 full[32];
 hmac_init(&m,256,sessionkey,16);
 hmac_update(&m,one,4); hmac_update(&m,label,12); hmac_update(&m,sep,1); hmac_update(&m,context,8); hmac_update(&m,len128,4);
 hmac_final(&m,full);
 memcpy(out,full,16); memset(full,0,32);
}

