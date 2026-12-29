/* crypto.h -- the algorithm modules (one source file each):
 *   md4.c md5.c sha256.c   block function, initial state, digest output of each hash
 *   hash.c                 the streaming interface over them (buffering, padding, length): hash_init/update/final, algorithm 4, 5 or 256
 *   hmac.c                 HMAC (RFC 2104) over any of them
 *   aes128.c               AES-128 block encryption (FIPS 197)
 *   cmac.c                 AES-128-CMAC (RFC 4493), streaming
 *   smb3key.c              the SMB 3.0/3.0.2 signing key: SP 800-108 counter mode over HMAC-SHA256
 *   cteq.c                 constant-time comparison of secrets
 *   rc4.c                  RC4 over 16 bytes with a 16-byte key: the NTLM session key exchange
 * Included by smbcore.h (needs u8, u32 and MASK32 from it). */
#ifndef CRYPTO_H
#define CRYPTO_H

struct hashctx { u32 h[8]; u32 lo, hi; unsigned used; u8 block[64]; };
struct hmacctx { struct hashctx inner; u8 outer[64]; int algorithm; };
struct aes128 { u8 rk[176]; unsigned int w[44]; };           /* the round keys as bytes and as little-endian words */
struct cmacctx { struct aes128 k; u8 k1[16], k2[16], x[16], buf[16]; unsigned n; };

/* md4.c md5.c sha256.c: the pieces hash.c puts together */
void md4_init PROTO((struct hashctx *));
void md4_block PROTO((struct hashctx *));
void md4_out PROTO((const struct hashctx *, u8 *));
void md5_init PROTO((struct hashctx *));
void md5_block PROTO((struct hashctx *));
void md5_out PROTO((const struct hashctx *, u8 *));
void sha256_init PROTO((struct hashctx *));
void sha256_block PROTO((struct hashctx *));
void sha256_out PROTO((const struct hashctx *, u8 *));

/* hash.c: algorithms 4=MD4, 5=MD5, 256=SHA256 */
void hash_init PROTO((struct hashctx *, int));
void hash_update PROTO((struct hashctx *, int, const u8 *, unsigned));
void hash_final PROTO((struct hashctx *, int, u8 *));

/* hmac.c */
void hmac_init PROTO((struct hmacctx *, int, const u8 *, unsigned));
void hmac_update PROTO((struct hmacctx *, const u8 *, unsigned));
void hmac_final PROTO((struct hmacctx *, u8 *));

/* cteq.c */
int constant_equal PROTO((const u8 *, const u8 *, unsigned));

/* rc4.c: out = RC4(key, in), 16 bytes (encrypts and decrypts) */
void rc4_16 PROTO((const u8 *, const u8 *, u8 *));

/* aes128.c, cmac.c, smb3key.c */
void aes128_init PROTO((struct aes128 *, const u8 *));
void aes128_encrypt PROTO((const struct aes128 *, const u8 *, u8 *));
void cmac_init PROTO((struct cmacctx *, const u8 *));          /* key 16 bytes */
void cmac_reset PROTO((struct cmacctx *));
void cmac_update PROTO((struct cmacctx *, const u8 *, unsigned));
void cmac_final PROTO((struct cmacctx *, u8 *));               /* 16-byte tag; wipes the context */
void smb3_signing_key PROTO((const u8 *, u8 *));               /* session key (16) -> SigningKey (16) for SMB 3.0 / 3.0.2 */

#endif
