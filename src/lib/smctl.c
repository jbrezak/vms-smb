/* smctl.c -- pack and parse the SMBCTL <-> ACP control blocks (smctl.h). Portable. */
#include "smbcore.h"
#include "smctl.h"
#include <ctype.h>

static void
put16le(p, v)
unsigned char *p;
unsigned long v;
{
    p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8);
}

static void
put32le(p, v)
unsigned char *p;
unsigned long v;
{
    put16le(p, v & 0xffffUL); put16le(p + 2, (v >> 16) & 0xffffUL);
}

static unsigned long
get16le(p)
const unsigned char *p;
{
    return (unsigned long)p[0] | ((unsigned long)p[1] << 8);
}

static unsigned long
get32le(p)
const unsigned char *p;
{
    return get16le(p) | (get16le(p + 2) << 16);
}

int
smctl_split_unc(unc, server, share)
const char *unc;
char *server, *share;
{
    const char *p = unc, *s;
    unsigned n;
    if ((p[0] == '/' && p[1] == '/') || (p[0] == '\\' && p[1] == '\\')) p += 2; else return 0;
    for (s = p; *s && *s != '/' && *s != '\\'; s++) ;
    n = (unsigned)(s - p);
    if (!n || n > SM_SMX || !*s) return 0;
    memcpy(server, p, n); server[n] = 0;
    p = s + 1;
    for (s = p; *s && *s != '/' && *s != '\\'; s++) ;
    n = (unsigned)(s - p);
    if (!n || n > SM_HMX || *s) return 0;              /* a path below the share is for later */
    memcpy(share, p, n); share[n] = 0;
    return 1;
}

unsigned
smctl_pack_mount(out, unit, server, share, user, owf, owner, uuid, flags)
unsigned char *out;
unsigned unit;
const char *server, *share, *user;
const unsigned char *owf;
unsigned long owner;
const unsigned char *uuid;
unsigned flags;
{
    unsigned sl = (unsigned)strlen(server), hl = (unsigned)strlen(share), ul = (unsigned)strlen(user), kl = owf ? SM_KMX : 0, at = 0;
    if (!sl || sl > SM_SMX || !hl || hl > SM_HMX || ul > SM_UMX || sl + hl + ul + kl > SM_DMX) return 0;
    memset(out, 0, SM_Q_SIZE);
    put16le(out + SM_Q_VER, SM_CVR); put16le(out + SM_Q_LEN, SM_Q_SIZE);
    put16le(out + SM_Q_UNIT, unit); put16le(out + SM_Q_OPR, SM_OP_MOUNT); put16le(out + SM_Q_FLAGS, flags);
    put16le(out + SM_Q_SVL, sl); put16le(out + SM_Q_SHL, hl); put16le(out + SM_Q_USL, ul);
    put16le(out + SM_Q_KYL, kl); put16le(out + SM_Q_KTY, SM_KT_OWF);
    memcpy(out + SM_Q_DAT + at, server, sl); at += sl;
    memcpy(out + SM_Q_DAT + at, share, hl); at += hl;
    memcpy(out + SM_Q_DAT + at, user, ul); at += ul;
    if (owf) memcpy(out + SM_Q_DAT + at, owf, kl);
    put32le(out + SM_Q_OWN, owner);
    if (uuid) memcpy(out + SM_Q_UID, uuid, 16);
    return SM_Q_SIZE;
}

int
smctl_parse_record(rec, len, r)
const unsigned char *rec;
unsigned len;
struct sm_rec *r;
{
    unsigned sl, hl, ul;
    if (len < SM_R_SIZE || get16le(rec + SM_R_VER) != SM_CVR || get16le(rec + SM_R_LEN) != SM_R_SIZE) return 0;
    sl = (unsigned)get16le(rec + SM_R_SVL); hl = (unsigned)get16le(rec + SM_R_SHL); ul = (unsigned)get16le(rec + SM_R_USL);
    if (sl > SM_SMX || hl > SM_HMX || ul > SM_UMX || sl + hl + ul > SM_DMX) return 0;
    r->unit = (unsigned)get16le(rec + SM_R_UNIT); r->count = (unsigned)get16le(rec + SM_R_CNT);
    r->flags = (unsigned)get16le(rec + SM_R_FLG); r->dialect = (unsigned)get16le(rec + SM_R_DIAL);
    r->stage = (unsigned)get16le(rec + SM_R_STAGE); r->ntstatus = get32le(rec + SM_R_NTST);
    r->reqs = get32le(rec + SM_R_REQS); r->pid = get32le(rec + SM_R_PID);
    r->echos_sent = get32le(rec + SM_R_ECS); r->echos_ok = get32le(rec + SM_R_ECO); r->idle = get32le(rec + SM_R_IDL);
    r->echo_iv = (unsigned)get16le(rec + SM_R_EIV); r->kaf = (unsigned)get16le(rec + SM_R_KAF);
    r->caps = get32le(rec + SM_R_CAP);
    memcpy(r->server, rec + SM_R_DAT, sl); r->server[sl] = 0;
    memcpy(r->share, rec + SM_R_DAT + sl, hl); r->share[hl] = 0;
    memcpy(r->user, rec + SM_R_DAT + sl + hl, ul); r->user[ul] = 0;
    memcpy(r->uuid, rec + SM_R_UID, 16);
    return 1;
}

/* A UUID for naming this client: unique enough (time, clock, a counter, an address), mixed by a 32-bit hash; it is an identifier, not a secret. */
static unsigned long
mix32(x)
unsigned long x;
{
    x &= 0xffffffffUL;
    x ^= x >> 16; x = (x * 0x7feb352dUL) & 0xffffffffUL;
    x ^= x >> 15; x = (x * 0x846ca68bUL) & 0xffffffffUL;
    x ^= x >> 16;
    return x & 0xffffffffUL;
}

void
smctl_make_uuid(out)
unsigned char *out;
{
    static unsigned long n;
    unsigned long w[4], seed = (unsigned long)time((time_t *)0), i, v;
    w[0] = mix32(seed); w[1] = mix32(w[0] ^ (unsigned long)clock() ^ 0x9e3779b9UL);
    w[2] = mix32(w[1] + ++n + (unsigned long)(size_t)out); w[3] = mix32(w[2] ^ (unsigned long)(size_t)&n ^ 0x85ebca6bUL);
    for (i = 0; i < 16; i++) { v = w[i / 4]; out[i] = (unsigned char)(v >> (8 * (i % 4))); }
    out[6] = (unsigned char)((out[6] & 0x0f) | 0x40);  /* version 4 */
    out[8] = (unsigned char)((out[8] & 0x3f) | 0x80);  /* variant 10 */
}

int
smctl_uuid_text(u, out)
const unsigned char *u;
char *out;
{
    static const char hex[] = "0123456789abcdef";
    int i, k = 0;
    for (i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) out[k++] = '-';
        out[k++] = hex[u[i] >> 4]; out[k++] = hex[u[i] & 15];
    }
    out[k] = 0;
    return k;
}

int
smctl_uuid_parse(s, out)
const char *s;
unsigned char *out;
{
    int i, k = 0, hi = -1;
    for (i = 0; s[i] && k < 16; i++) {
        int d;
        char ch = s[i];
        if (ch == '-') continue;
        if (ch >= '0' && ch <= '9') d = ch - '0';
        else if (ch >= 'a' && ch <= 'f') d = ch - 'a' + 10;
        else if (ch >= 'A' && ch <= 'F') d = ch - 'A' + 10;
        else return 0;
        if (hi < 0) hi = d; else { out[k++] = (unsigned char)(hi * 16 + d); hi = -1; }
    }
    return k == 16 && hi < 0;
}

/* The VMS volume label is 12 characters (VCB$T_VOLNAME): the first 12 characters of the share name, upper case, blank padded. */
void
smctl_volume_label(server, share, out)
const char *server, *share;
char *out;
{
    size_t n = strlen(share);
    int i;
    (void)server;
    for (i = 0; i < 12; i++) out[i] = (size_t)i < n ? (char)((share[i] >= 'a' && share[i] <= 'z') ? share[i] - 32 : share[i]) : ' ';
    out[12] = 0;
}

static char
smctl_lnm_char(c)
char c;
{
    if (c >= 'a' && c <= 'z') return (char)(c - 32);
    if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '$' || c == '_') return c;     /* '-' is the separator: a hyphen of a name becomes _ */
    return '_';
}

/* The name of the system logical the ACP defines for a mounted share: SMB$<short host name>-<share name>, upper case. The short host name is the first
 * label of a DNS name (vax.example -> VAX), the whole address of an IPv4 literal with its dots made underscores (the first label of 192.0.2.99
 * would mean nothing); a :port is dropped. Anything outside letters, digits, $ and _ becomes _ (a blank, a dot, a hyphen or a quote in a name): the one hyphen is the separator. */
int
smctl_logical_name(server, share, out)
const char *server, *share;
char *out;
{
    char host[SM_SMX + 1];
    size_t n = 0, i, k = 0;
    int digits = 1;
    if (!server || !share || !*server || !*share) return 0;
    while (server[n] && server[n] != ':' && n < SM_SMX) n++;
    if (!n) return 0;
    memcpy(host, server, n); host[n] = 0;
    for (i = 0; i < n; i++) if (!((host[i] >= '0' && host[i] <= '9') || host[i] == '.')) digits = 0;
    if (!strchr(host, '.')) digits = 0;
    if (!digits) { char *dot = strchr(host, '.'); if (dot) *dot = 0; }                 /* the first label of a name */
    memcpy(out, "SMB$", 4); k = 4;
    for (i = 0; host[i]; i++) out[k++] = smctl_lnm_char(host[i]);
    out[k++] = SM_LNM_SEP;
    for (i = 0; share[i] && i < SM_HMX; i++) out[k++] = smctl_lnm_char(share[i]);
    out[k] = 0;
    return k > 5 && out[4] != SM_LNM_SEP;
}
