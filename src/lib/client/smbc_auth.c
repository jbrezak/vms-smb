/* Client side of NTLMv2 over SPNEGO (MS-NLMP 2.2.1, 3.1.5; RFC 4178) for the SMB client engine (smbc.c).
 * The mirror image of src/smbd/auth.c: it builds NEGOTIATE (type 1) and AUTHENTICATE (type 3) and reads CHALLENGE (type 2).
 * NTLMv2 only (no LM/NTLMv1). Signing, key exchange and the MIC as Windows asks for them since the November 2026 updates: NEGOTIATE offers SIGN,
 * KEY_EXCH, 128 and 56 bit, ALWAYS_SIGN and VERSION; AUTHENTICATE sends a random ExportedSessionKey encrypted with the NTLMv2 session base key (RC4), the
 * MsvAvFlags/channel-binding AV pairs and a MIC over the three messages when the server sent a timestamp, and the 24 zero bytes of the LM response. ASCII names
 * and passwords only. See docs/smb-acp.md section 7.4. */
#include "smbc.h"

#define N_UNICODE 0x00000001UL
#define N_TARGET 0x00000004UL
#define N_SIGN 0x00000010UL
#define N_NTLM 0x00000200UL
#define N_ALWAYS_SIGN 0x00008000UL
#define N_EXTENDED 0x00080000UL
#define N_TARGETINFO 0x00800000UL
#define N_VERSION 0x02000000UL
#define N_KEYEXCH 0x40000000UL
#define N_56 0x20000000UL
#define N_128 0x80000000UL

static u8 spnego_oid[8] = { 0x06,0x06,0x2b,0x06,0x01,0x05,0x05,0x02 };
static u8 ntlm_magic[8] = { 'N','T','L','M','S','S','P',0 };

static void
wipe(p, n)
void *p;
unsigned n;
{
    volatile u8 *q = (volatile u8 *)p;
    while (n--) *q++ = 0;
}

/* NTOWF = MD4(UTF-16LE(password)); 1 ok, 0 for an empty, long or non-ASCII password. */
int
smbc_ntowf(password, out)
const char *password;
u8 *out;
{
    struct hashctx h;
    u8 pair[2];
    unsigned i, n = (unsigned)strlen(password);
    if (n == 0 || n > 256) return 0;
    for (i = 0; i < n; i++) if ((u8)password[i] < 32 || (u8)password[i] > 126) return 0;
    hash_init(&h, 4);
    pair[1] = 0;
    for (i = 0; i < n; i++) { pair[0] = (u8)password[i]; hash_update(&h, 4, pair, 2); }
    hash_final(&h, 4, out);
    wipe(&h, sizeof(h));
    return 1;
}

/* ---- DER ------------------------------------------------------------------ */

static void
shift_right(p, n, count)
u8 *p;
unsigned n, count;
{
    while (n) { n--; p[n + count] = p[n]; }
}

/* Put a tag and length in front of the n bytes at p (which must have room); returns the new length. */
static unsigned
der_wrap(p, tag, n)
u8 *p;
unsigned tag, n;
{
    unsigned h = n < 128 ? 2 : (n < 256 ? 3 : 4);
    shift_right(p, n, h);
    p[0] = (u8)tag;
    if (h == 2) p[1] = (u8)n;
    else if (h == 3) { p[1] = 0x81; p[2] = (u8)n; }
    else { p[1] = 0x82; p[2] = (u8)(n >> 8); p[3] = (u8)n; }
    return n + h;
}

/* SPNEGO NegTokenInit offering NTLMSSP, carrying the NTLM token `tok` (n bytes) as mechToken. */
unsigned
smbc_spnego_init(out, tok, n)
u8 *out;
const u8 *tok;
unsigned n;
{
    static u8 mechtypes[16] = { 0xa0,0x0e,0x30,0x0c,0x06,0x0a,0x2b,0x06,0x01,0x04,0x01,0x82,0x37,0x02,0x02,0x0a };
    memcpy(out, tok, n);
    n = der_wrap(out, 0x04, n);                  /* OCTET STRING */
    n = der_wrap(out, 0xa2, n);                  /* [2] mechToken */
    shift_right(out, n, 16); memcpy(out, mechtypes, 16); n += 16;     /* [0] mechTypes { NTLMSSP } */
    n = der_wrap(out, 0x30, n);                  /* NegTokenInit SEQUENCE */
    n = der_wrap(out, 0xa0, n);                  /* [0] */
    shift_right(out, n, 8); memcpy(out, spnego_oid, 8); n += 8;       /* the SPNEGO OID */
    return der_wrap(out, 0x60, n);               /* APPLICATION 0 */
}

/* SPNEGO NegTokenResp carrying the NTLM token (the answer to the server's challenge). */
unsigned
smbc_spnego_resp(out, tok, n)
u8 *out;
const u8 *tok;
unsigned n;
{
    memcpy(out, tok, n);
    n = der_wrap(out, 0x04, n);
    n = der_wrap(out, 0xa2, n);                  /* [2] responseToken */
    n = der_wrap(out, 0x30, n);                  /* NegTokenResp SEQUENCE */
    return der_wrap(out, 0xa1, n);               /* [1] */
}

/* SPNEGO NegTokenResp carrying the NTLM token and the mechListMIC (a patched Windows server wants it: it answers accept-incomplete without it). */
unsigned
smbc_spnego_resp_mic(out, tok, n, mic)
u8 *out;
const u8 *tok;
unsigned n;
const u8 *mic;
{
    u8 m[24];
    unsigned mn;
    memcpy(out, tok, n);
    n = der_wrap(out, 0x04, n);
    n = der_wrap(out, 0xa2, n);                  /* [2] responseToken */
    memcpy(m, mic, 16);
    mn = der_wrap(m, 0x04, 16);
    mn = der_wrap(m, 0xa3, mn);                  /* [3] mechListMIC */
    memcpy(out + n, m, mn); n += mn;
    n = der_wrap(out, 0x30, n);
    return der_wrap(out, 0xa1, n);
}

/* The mechListMIC of an NTLM SPNEGO exchange (RFC 4178 5, MS-NLMP 3.4.4.2): the NTLM signature of the DER mechTypes list { NTLMSSP } as sent in the NegTokenInit,
 * message number 0, with the keys MD5(ExportedSessionKey | magic): version 1, checksum 8 bytes (RC4 under the sealing key when KEY_EXCH), sequence number 0.
 * server 0: the client's MIC, 1: the one the server must have sent. 16 bytes into out. */
void
smbc_mechlist_mic(key, server, kx, out)
const u8 *key;
int server, kx;
u8 *out;
{
    static const u8 mechtypes[14] = { 0x30,0x0c,0x06,0x0a,0x2b,0x06,0x01,0x04,0x01,0x82,0x37,0x02,0x02,0x0a };
    static const char *sign_magic[2] = { "session key to client-to-server signing key magic constant", "session key to server-to-client signing key magic constant" };
    static const char *seal_magic[2] = { "session key to client-to-server sealing key magic constant", "session key to server-to-client sealing key magic constant" };
    struct hashctx h;
    struct hmacctx hm;
    u8 sk[16], lk[16], ks[16], zero[16], seq[4], sum[16];
    int s = server ? 1 : 0;
    memset(zero, 0, 16); memset(seq, 0, 4);
    hash_init(&h, 5); hash_update(&h, 5, key, 16); hash_update(&h, 5, (const u8 *)sign_magic[s], (unsigned)strlen(sign_magic[s]) + 1); hash_final(&h, 5, sk);
    hmac_init(&hm, 5, sk, 16);
    hmac_update(&hm, seq, 4);
    hmac_update(&hm, mechtypes, 14);
    hmac_final(&hm, sum);
    if (kx) {
        hash_init(&h, 5); hash_update(&h, 5, key, 16); hash_update(&h, 5, (const u8 *)seal_magic[s], (unsigned)strlen(seal_magic[s]) + 1); hash_final(&h, 5, lk);
        rc4_16(lk, zero, ks);                    /* the first 8 bytes of the sealing key's stream encrypt the first checksum */
        for (s = 0; s < 8; s++) sum[s] ^= ks[s];
    }
    out[0] = 1; out[1] = out[2] = out[3] = 0;
    memcpy(out + 4, sum, 8);
    memset(out + 12, 0, 4);                      /* sequence number */
    wipe(sk, 16); wipe(lk, 16); wipe(ks, 16); wipe(sum, 16); wipe(&hm, sizeof(hm));
}

/* The server's mechListMIC of a NegTokenResp (the [3] OCTET STRING of 16 bytes); 1 found. */
int
smbc_spnego_server_mic(in, n, mic)
const u8 *in;
unsigned n;
u8 *mic;
{
    unsigned h, len, k, j;
    const u8 *p = in;
    if (n < 2 || p[0] != 0xa1) return 0;
    k = p[1];
    h = 2;
    if (k & 128) { k &= 127; if (k == 0 || k > 2 || n < 2 + k) return 0; len = 0; for (j = 0; j < k; j++) len = (len << 8) | p[h++]; } else len = k;
    if (h > n || len > n - h) return 0;
    p += h; n = len;                             /* inside [1]: the SEQUENCE */
    if (n < 2 || p[0] != 0x30) return 0;
    k = p[1]; h = 2;
    if (k & 128) { k &= 127; if (k == 0 || k > 2 || n < 2 + k) return 0; len = 0; for (j = 0; j < k; j++) len = (len << 8) | p[h++]; } else len = k;
    if (h > n || len > n - h) return 0;
    p += h; n = len;
    while (n >= 2) {                             /* its elements: [0] negState, [1] supportedMech, [2] responseToken, [3] mechListMIC */
        unsigned tag = p[0];
        k = p[1]; h = 2;
        if (k & 128) { k &= 127; if (k == 0 || k > 2 || n < 2 + k) return 0; len = 0; for (j = 0; j < k; j++) len = (len << 8) | p[h++]; } else len = k;
        if (h > n || len > n - h) return 0;
        if (tag == 0xa3) {
            if (len == 18 && p[h] == 0x04 && p[h + 1] == 16) { memcpy(mic, p + h + 2, 16); return 1; }
            return 0;
        }
        p += h + len; n -= h + len;
    }
    return 0;
}

static int
unwrap(p, n, depth, found, found_n)
const u8 *p;
unsigned n, depth;
const u8 **found;
unsigned *found_n;
{
    unsigned h, len, tag, k, j;
    if (depth > 8) return 0;
    while (n) {
        if (n < 2) return 0;
        tag = p[0]; len = p[1]; h = 2;
        if (len & 128) {
            k = len & 127;
            if (k == 0 || k > 2 || n < 2 + k) return 0;
            len = 0;
            for (j = 0; j < k; j++) len = (len << 8) | p[h++];
            if (len < 128) return 0;
        }
        if (h > n || len > n - h) return 0;
        if (tag == 4 && len >= 12 && memcmp(p + h, ntlm_magic, 8) == 0) {
            if (*found) return 0;
            *found = p + h; *found_n = len;
        } else if (tag & 32) {
            if (!unwrap(p + h, len, depth + 1, found, found_n)) return 0;
        }
        p += h + len; n -= h + len;
    }
    return 1;
}

/* Find the NTLMSSP token inside a SPNEGO blob (or accept a bare NTLMSSP token); 1 found. */
int
smbc_spnego_unwrap(in, n, tok, tok_n)
const u8 *in;
unsigned n;
const u8 **tok;
unsigned *tok_n;
{
    *tok = 0; *tok_n = 0;
    if (n >= 12 && memcmp(in, ntlm_magic, 8) == 0) { *tok = in; *tok_n = n; return 1; }
    return unwrap(in, n, 0, tok, tok_n) && *tok != 0;
}

/* ---- NTLM messages -------------------------------------------------------- */

/* NEGOTIATE (type 1): 40 bytes (the header and the VERSION structure), no domain or workstation. The flags are the ones a patched Windows client sends
 * (0xE2888215 with VERSION): SIGN and KEY_EXCH together are what Microsoft counts as a secure NTLM session. */
unsigned
smbc_ntlm_type1(out)
u8 *out;
{
    memset(out, 0, 40);
    memcpy(out, ntlm_magic, 8);
    put32(out + 8, 1UL);
    put32(out + 12, N_UNICODE | N_TARGET | N_SIGN | N_NTLM | N_ALWAYS_SIGN | N_EXTENDED | N_TARGETINFO | N_VERSION | N_KEYEXCH | N_56 | N_128);
    put16(out + 16, 0); put16(out + 18, 0); put32(out + 20, 40UL);        /* domain: empty at 40 */
    put16(out + 24, 0); put16(out + 26, 0); put32(out + 28, 40UL);        /* workstation: empty at 40 */
    out[32] = 6; out[33] = 1; put16(out + 34, 7601); out[39] = 15;       /* VERSION: 6.1 build 7601, NTLM revision 15 */
    return 40;
}

static u8
upper(c)
unsigned c;
{
    return (u8)((c >= 'a' && c <= 'z') ? c - 'a' + 'A' : c);
}

static void
secbuf(p, n, offset)
u8 *p;
unsigned n, offset;
{
    put16(p, n); put16(p + 2, n); put32(p + 4, (u32)offset);
}

/* AUTHENTICATE (type 3) from the server's CHALLENGE (type 2) `chal` (n bytes); t1 is the NEGOTIATE message that was sent (the MIC covers it).
 * out/cap: the message is built there (outn its length); key receives the 16-byte session key (the ExportedSessionKey: random and sent encrypted when
 * KEY_EXCH was negotiated, else the NTLMv2 SessionBaseKey). 0 ok, -1 bad challenge, -2 no room or no randomness, -3 a CHALLENGE that MS-NLMP 3.1.5.1.2
 * forbids a client to answer (SIGN negotiated and the TargetInfo lacks MsvAvNbComputerName or MsvAvNbDomainName: STATUS_LOGON_FAILURE). */
int
smbc_ntlm_type3(t1, t1n, chal, n, user, domain, ntowf, rnd, rctx, out, cap, outn, key)
const u8 *t1;
unsigned t1n;
const u8 *chal;
unsigned n;
const char *user, *domain;
const u8 *ntowf;
int (*rnd) PROTO((void *, u8 *, unsigned));
void *rctx;
u8 *out;
unsigned cap, *outn;
u8 *key;
{
    u32 flags, ti_off, avflags = 0;
    unsigned ti_len, i, off, id, len, ulen, dlen, blob_len, nt_len, total, at, av_n, ntat, lmat, kxat;
    int have_ts = 0, have_nbc = 0, have_nbd = 0, have_flags = 0, kx, mic;
    u8 responsekey[16], proof[16], base[16], cchal[8], pair[2], exported[16], av[1200];
    u8 *nt;
    struct hmacctx hm;
    if (n < 48 || memcmp(chal, ntlm_magic, 8) != 0 || get32(chal + 8) != 2UL) return -1;
    flags = get32(chal + 20);
    ti_len = get16(chal + 40); ti_off = get32(chal + 44);
    if (ti_off > (u32)n || (u32)ti_len > (u32)n - ti_off || ti_len > 1024) return -1;
    if (!(flags & N_NTLM) || !(flags & N_UNICODE)) return -1;
    off = 0;
    while (off + 4 <= ti_len) {                                  /* the server's AV pairs */
        id = get16(chal + ti_off + off); len = get16(chal + ti_off + off + 2); off += 4;
        if (len > ti_len - off) break;
        if (id == 7 && len == 8) have_ts = 1;
        if (id == 1 && len) have_nbc = 1;
        if (id == 2 && len) have_nbd = 1;
        if (id == 6 && len == 4) { avflags = get32(chal + ti_off + off); have_flags = 1; }
        if (id == 0) break;
        off += len;
    }
    if ((flags & N_SIGN) && (!have_nbc || !have_nbd)) return -3;          /* MS-NLMP 3.1.5.1.2: an NTLMv2 session with integrity needs both NetBIOS names */
    kx = (flags & N_KEYEXCH) && (flags & N_SIGN);
    mic = have_ts;                                               /* "if TargetInfo has MsvAvTimestamp the client SHOULD provide a MIC" */
    /* the AV pairs of the client's temp blob: the server's, and with a MIC MsvAvFlags (bit 2: the MIC is there) and MsvAvChannelBindings (zero: none) */
    av_n = 0;
    off = 0;
    while (off + 4 <= ti_len) {
        id = get16(chal + ti_off + off); len = get16(chal + ti_off + off + 2);
        if (len > ti_len - off - 4) break;
        if (id == 0) break;
        if (!(mic && (id == 6 || id == 10))) { memcpy(av + av_n, chal + ti_off + off, 4 + len); av_n += 4 + len; }
        off += 4 + len;
    }
    if (mic) {
        put16(av + av_n, 6); put16(av + av_n + 2, 4); put32(av + av_n + 4, avflags | 2UL); av_n += 8;
        put16(av + av_n, 10); put16(av + av_n + 2, 16); memset(av + av_n + 4, 0, 16); av_n += 20;
    }
    put16(av + av_n, 0); put16(av + av_n + 2, 0); av_n += 4;     /* MsvAvEOL */
    (void)have_flags;
    ulen = (unsigned)strlen(user) * 2;
    dlen = domain ? (unsigned)strlen(domain) * 2 : 0;
    blob_len = 28 + av_n + 4;
    nt_len = 16 + blob_len;
    at = 88;                                                     /* header 64, VERSION 8, MIC 16 */
    lmat = at + dlen + ulen;                                     /* then the workstation (empty), the LM response, the NT response, the encrypted key */
    ntat = lmat + 24;
    kxat = ntat + nt_len;
    total = kxat + (kx ? 16U : 0U);
    if (total > cap) return -2;
    if (!rnd || !rnd(rctx, cchal, 8)) return -2;
    if (kx && !rnd(rctx, exported, 16)) return -2;
    memset(out, 0, total);
    nt = out + ntat;
    /* the temp blob (MS-NLMP 2.2.2.7): version 1.1, timestamp (the server's, else now), client challenge, the AV pairs */
    nt[16] = 1; nt[17] = 1;
    off = 0;
    while (off + 4 <= ti_len) {
        id = get16(chal + ti_off + off); len = get16(chal + ti_off + off + 2); off += 4;
        if (len > ti_len - off) break;
        if (id == 7 && len == 8) memcpy(nt + 24, chal + ti_off + off, 8);
        if (id == 0) break;
        off += len;
    }
    if (!have_ts) filetime(nt + 24, (long)time((time_t *)0));
    memcpy(nt + 32, cchal, 8);
    memcpy(nt + 44, av, av_n);                                   /* AV pairs, ending in MsvAvEOL, then 4 zero bytes */
    /* ResponseKeyNT = HMAC_MD5(NTOWF, UPPER(user) | domain), NTProofStr, SessionBaseKey */
    hmac_init(&hm, 5, ntowf, 16);
    pair[1] = 0;
    for (i = 0; user[i]; i++) { pair[0] = upper((u8)user[i]); hmac_update(&hm, pair, 2); }
    for (i = 0; domain && domain[i]; i++) { pair[0] = (u8)domain[i]; hmac_update(&hm, pair, 2); }
    hmac_final(&hm, responsekey);
    hmac_init(&hm, 5, responsekey, 16);
    hmac_update(&hm, chal + 24, 8);
    hmac_update(&hm, nt + 16, blob_len);
    hmac_final(&hm, proof);
    memcpy(nt, proof, 16);
    hmac_init(&hm, 5, responsekey, 16);
    hmac_update(&hm, proof, 16);
    hmac_final(&hm, base);                                       /* SessionBaseKey = KeyExchangeKey for NTLMv2 */
    /* the message */
    memcpy(out, ntlm_magic, 8);
    put32(out + 8, 3UL);
    secbuf(out + 12, 24, lmat);                                  /* LM response: 24 zero bytes (a timestamp in the TargetInfo: MS-NLMP 3.1.5.1.2) */
    secbuf(out + 20, nt_len, ntat);                              /* NT response */
    {   unsigned p = at;
        if (dlen) utf16_encode(out + p, domain, dlen);
        secbuf(out + 28, dlen, p); p += dlen;
        utf16_encode(out + p, user, ulen);
        secbuf(out + 36, ulen, p);
    }
    secbuf(out + 44, 0, lmat);                                   /* workstation: empty */
    if (kx) { rc4_16(base, exported, out + kxat); secbuf(out + 52, 16, kxat); memcpy(key, exported, 16); }       /* a random session key, sent encrypted under the base key */
    else { secbuf(out + 52, 0, ntat + nt_len); memcpy(key, base, 16); }
    put32(out + 60, (flags & ~(N_KEYEXCH)) | (kx ? N_KEYEXCH : 0UL) | N_VERSION);
    out[64] = 6; out[65] = 1; put16(out + 66, 7601); out[71] = 15;                                          /* VERSION */
    if (mic) {                                                   /* MIC = HMAC_MD5(ExportedSessionKey, NEGOTIATE | CHALLENGE | AUTHENTICATE with a zero MIC) */
        hmac_init(&hm, 5, key, 16);
        hmac_update(&hm, t1, t1n);
        hmac_update(&hm, chal, n);
        hmac_update(&hm, out, total);
        hmac_final(&hm, out + 72);
    }
    *outn = total;
    wipe(responsekey, 16); wipe(proof, 16); wipe(base, 16); wipe(exported, 16); wipe(&hm, sizeof(hm));
    return 0;
}
