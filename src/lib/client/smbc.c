/* smbc.c -- asynchronous SMB 2.0.2 client engine (see smbc.h and docs/smb-acp.md section 7).
 *
 * A request is built into the output buffer and recorded in the table under its MessageId before the caller can send a byte.
 * smbc_input() finds the request by MessageId, frees its slot and runs its completion function (tail dispatch). Nothing here
 * blocks, allocates or touches an operating-system object. */
#include "smbc.h"

#define FL_RESPONSE 0x01UL
#define FL_ASYNC 0x02UL
#define FL_RELATED 0x04UL
#define FL_SIGNED 0x08UL
#define ST_PENDING 0x00000103UL

#define HDR 64
#define NBHDR 4

/* ---- signing (MS-SMB2 3.1.4.1: HMAC-SHA256 of the message with the signature field zero, first 16 bytes) ---------------- */

static void
sign(dialect, msg, len, key, out16)
unsigned dialect;
const u8 *msg;
unsigned len;
const u8 *key;
u8 *out16;
{
    u8 zeros[16];
    memset(zeros, 0, 16);
    if (dialect >= 0x0300) {                                         /* 3.x: AES-128-CMAC, the first 16 bytes are the whole tag */
        struct cmacctx m;
        cmac_init(&m, key);
        cmac_update(&m, msg, 48);
        cmac_update(&m, zeros, 16);
        cmac_update(&m, msg + 64, len - 64);
        cmac_final(&m, out16);
    } else {
        struct hmacctx m;
        u8 full[32];
        hmac_init(&m, 256, key, 16);
        hmac_update(&m, msg, 48);
        hmac_update(&m, zeros, 16);
        hmac_update(&m, msg + 64, len - 64);
        hmac_final(&m, full);
        memcpy(out16, full, 16);
    }
}

/* ---- setup ---------------------------------------------------------------------------------------------------------- */

void
smbc_init(c, in, in_cap, out, out_cap)
struct smbc *c;
u8 *in;
unsigned in_cap;
u8 *out;
unsigned out_cap;
{
    memset((char *)c, 0, sizeof(*c));
    c->in = in; c->in_cap = in_cap;
    c->out = out; c->out_cap = out_cap;
    c->timeout_ms = 30000UL;
    c->want_credits = 8;
    c->dialect_max = 0x0302;
    c->credits = 1;                       /* one message may be sent before the server has granted anything */
}

/* The UUID is in canonical RFC 4122 order (the form SMBCTL stores and shows, 00112233-4455-6677-8899-aabbccddeeff); the wire GUID is Microsoft's
 * mixed-endian layout: Data1 (4 bytes), Data2, Data3 little-endian, Data4 as is. The same swap is made. */
void
smbc_set_guid(c, uuid)
struct smbc *c;
const u8 *uuid;
{
    c->guid[0] = uuid[3]; c->guid[1] = uuid[2]; c->guid[2] = uuid[1]; c->guid[3] = uuid[0];
    c->guid[4] = uuid[5]; c->guid[5] = uuid[4];
    c->guid[6] = uuid[7]; c->guid[7] = uuid[6];
    memcpy(c->guid + 8, uuid + 8, 8);
    c->have_guid = 1;
}

void
smbc_set_random(c, fn, ctx)
struct smbc *c;
int (*fn) PROTO((void *, u8 *, unsigned));
void *ctx;
{
    c->random = fn; c->random_ctx = ctx;
}

unsigned
smbc_inflight(c)
const struct smbc *c;
{
    unsigned i, n = 0;
    for (i = 0; i < SMBC_MAXREQ; i++) if (c->req[i].used) n++;
    return n;
}

/* ---- the output side -------------------------------------------------------------------------------------------------- */

unsigned
smbc_out_pending(c, p)
struct smbc *c;
const u8 **p;
{
    *p = c->out + c->out_off;
    return c->out_len - c->out_off;
}

void
smbc_out_consumed(c, n)
struct smbc *c;
unsigned n;
{
    c->out_off += n;
    if (c->out_off >= c->out_len) c->out_off = c->out_len = 0;
}

/* Room for `need` more bytes at the end of the output buffer (compacting what has been written); NULL if none. */
static u8 *
out_reserve(c, need)
struct smbc *c;
unsigned need;
{
    if (c->out_len + need > c->out_cap && c->out_off > 0) {
        memmove(c->out, c->out + c->out_off, c->out_len - c->out_off);
        c->out_len -= c->out_off; c->out_off = 0;
    }
    if (c->out_len + need > c->out_cap) return (u8 *)0;
    return c->out + c->out_len;
}

const u8 smbc_related_fid[16] = { 255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255 };

/* ---- starting a request ----------------------------------------------------------------------------------------------- */

static unsigned
credit_request(c)
struct smbc *c;
{
    unsigned want = (unsigned)c->want_credits, have = (unsigned)c->credits, cr;
    cr = want > have ? want - have : 1;
    if (cr > 16) cr = 16;
    return cr;
}

/* Reserve a request slot, credit and output space; fill the header. *p is the frame start (4-byte direct-TCP header first),
 * the body goes at *p + 68. On any failure nothing is changed. */
static int
start(c, cmd, bodymax, tid, cb, user, h, rp, p)
struct smbc *c;
unsigned cmd, bodymax;
u32 tid;
smbc_cb cb;
void *user;
void (*h) PROTO((struct smbc *, struct smbc_req *));
struct smbc_req **rp;
u8 **p;
{
    unsigned i, coff = 0;
    int member = c->cmp && c->cmp_n > 0;
    u8 *f;
    struct smbc_req *r;
    u32 flags;
    if (c->closed) return SMBC_BADSTATE;
    if (cmd != SMBC_NEGOTIATE && !c->negotiated) return SMBC_BADSTATE;
    if (cmd != SMBC_NEGOTIATE && cmd != SMBC_SESSION_SETUP && !c->authenticated) return SMBC_BADSTATE;
    for (i = 0; i < SMBC_MAXREQ && c->req[i].used; i++) ;
    if (i == SMBC_MAXREQ) return SMBC_NOSLOT;
    if (c->credits < 1) return SMBC_NOCREDIT;
    if (c->cmp && c->cmp_n >= 4) return SMBC_NOSLOT;
    if (member) {                                                    /* the next member of the compound: after the padding of the one before */
        coff = (c->cmp_len + 7) & ~7U;
        if (c->out_len + NBHDR + coff + HDR + bodymax > c->out_cap) return SMBC_NOSPACE;
        f = c->cmp_frame + coff;                                     /* f + NBHDR is the message: the 4 bytes at f belong to the one before */
    } else {
        f = out_reserve(c, NBHDR + HDR + bodymax);
        if (!f) return SMBC_NOSPACE;
    }
    r = &c->req[i];
    memset((char *)r, 0, sizeof(*r));
    r->used = 1; r->cmd = cmd; r->cb = cb; r->user = user; r->h = h;
    r->mid_lo = c->next_mid++; r->mid_hi = 0;
    r->deadline = c->now + c->timeout_ms;
    c->credits--;
    c->last_mid = r->mid_lo;
    if (member) memset(c->cmp_frame + NBHDR + c->cmp_len, 0, coff - c->cmp_len);        /* the padding bytes */
    memset(member ? f + NBHDR : f, 0, member ? HDR : NBHDR + HDR);
    memcpy(f + NBHDR, "\376SMB", 4);
    put16(f + NBHDR + 4, HDR);
    if (c->dialect >= 0x0210 && cmd != SMBC_NEGOTIATE) put16(f + NBHDR + 6, 1);      /* CreditCharge: 2.1 and later servers want it, one credit per request of up to 64 KB */
    put16(f + NBHDR + 12, cmd);
    put16(f + NBHDR + 14, credit_request(c));
    put32(f + NBHDR + 24, r->mid_lo);
    put32(f + NBHDR + 36, tid);
    put32(f + NBHDR + 40, c->sess_lo); put32(f + NBHDR + 44, c->sess_hi);
    flags = (c->signing && cmd != SMBC_NEGOTIATE && cmd != SMBC_SESSION_SETUP) ? FL_SIGNED : 0;
    if (member) flags |= FL_RELATED;
    put32(f + NBHDR + 16, flags);
    if (c->cmp) { if (!member) c->cmp_frame = f; c->cmp_off[c->cmp_n] = coff; c->cmp_slot[c->cmp_n] = i; }
    *rp = r; *p = f;
    return SMBC_OK;
}

/* The body is in place: set the length, sign, commit the bytes to the output queue. */
static void
finish(c, f, bodylen)
struct smbc *c;
u8 *f;
unsigned bodylen;
{
    unsigned n = HDR + bodylen;
    if (c->cmp) {                                                    /* a compound member: signed and sent by smbc_compound_end */
        c->cmp_mlen[c->cmp_n] = n; c->cmp_len = c->cmp_off[c->cmp_n] + n; c->cmp_n++;
        return;
    }
    f[0] = 0; f[1] = (u8)(n >> 16); f[2] = (u8)(n >> 8); f[3] = (u8)n;
    if (get32(f + NBHDR + 16) & FL_SIGNED) sign(c->dialect, f + NBHDR, n, c->sign_key, f + NBHDR + 48);
    c->out_len += NBHDR + n;
    c->sent++;
    { unsigned k = smbc_inflight(c); if (k > c->inflight_peak) c->inflight_peak = k; }
}

/* ---- compound requests -----------------------------------------------------------------------------------------------------
 * MS-SMB2 3.2.4.1.4: the messages of a compound are in one transport frame, each starting on an 8-byte boundary, NextCommand of each (but the
 * last) is the distance to the next; the second and later carry SMB2_FLAGS_RELATED_OPERATIONS. Each is signed over its own span (header, body and
 * its padding; the last one has none). */

int
smbc_compound_begin(c)
struct smbc *c;
{
    if (c->cmp) return SMBC_BADSTATE;
    c->cmp = 1; c->cmp_n = 0; c->cmp_len = 0; c->cmp_frame = 0;
    return SMBC_OK;
}

void
smbc_compound_abort(c)
struct smbc *c;
{
    unsigned i;
    if (!c->cmp) return;
    for (i = 0; i < c->cmp_n; i++) c->req[c->cmp_slot[i]].used = 0;      /* nothing was sent: the slots, MessageIds and credits come back */
    c->next_mid -= c->cmp_n; c->credits += c->cmp_n;
    c->cmp = 0; c->cmp_n = 0; c->cmp_len = 0;
}

int
smbc_compound_end(c)
struct smbc *c;
{
    unsigned i, n = c->cmp_n, span;
    u8 *f = c->cmp_frame, *m;
    if (!c->cmp) return SMBC_BADSTATE;
    c->cmp = 0;
    if (!n) return SMBC_OK;
    for (i = 0; i < n; i++) {
        m = f + NBHDR + c->cmp_off[i];
        span = (i + 1 < n) ? c->cmp_off[i + 1] - c->cmp_off[i] : c->cmp_mlen[i];
        put32(m + 20, i + 1 < n ? (u32)span : 0UL);                  /* NextCommand */
        if (get32(m + 16) & FL_SIGNED) sign(c->dialect, m, span, c->sign_key, m + 48);
    }
    f[0] = 0; f[1] = (u8)(c->cmp_len >> 16); f[2] = (u8)(c->cmp_len >> 8); f[3] = (u8)c->cmp_len;
    c->out_len += NBHDR + c->cmp_len;
    c->sent += n;
    { unsigned k = smbc_inflight(c); if (k > c->inflight_peak) c->inflight_peak = k; }
    c->cmp_n = 0; c->cmp_len = 0;
    return SMBC_OK;
}

/* ---- completion ------------------------------------------------------------------------------------------------------- */

static void
complete(c, done)
struct smbc *c;
struct smbc_req *done;          /* a private copy */
{
    if (done->h) done->h(c, done);
    else if (done->cb) done->cb(c, done);
}

/* Parse the body of an answer into done->res; sets done->status to SMBC_ST_BADREPLY if it does not fit. */
static void
parse_body(done, msg, mlen)
struct smbc_req *done;
const u8 *msg;
unsigned mlen;
{
    const u8 *b = msg + HDR;
    unsigned blen = mlen - HDR, off, len;
    struct smbc_res *res = &done->res;
    if (done->status != ST_OK && !(done->cmd == SMBC_IOCTL && done->status == ST_OVERFLOW)) return;
    switch (done->cmd) {
    case SMBC_TREE_CONNECT:
        res->tid = get32(msg + 36);
        if (blen >= 16) res->share_flags = get32(b + 4);
        break;
    case SMBC_IOCTL:
        if (blen < 48 || get16(b) != 49) goto bad;
        off = (unsigned)get32(b + 32); len = (unsigned)get32(b + 36);                 /* OutputOffset (from the header), OutputCount */
        if (len && (off < HDR + 48 || off > mlen || len > mlen - off)) goto bad;
        res->data = msg + off; res->datalen = len;
        break;
    case SMBC_SET_INFO:
        if (blen < 2 || get16(b) != 2) goto bad;
        break;
    case SMBC_QUERY_INFO:
        if (blen < 8 || get16(b) != 9) goto bad;
        off = get16(b + 2); len = (unsigned)get32(b + 4);
        if (off < HDR + 8 || off > mlen || len > mlen - off) goto bad;
        res->data = msg + off; res->datalen = len;
        break;
    case SMBC_CREATE:
        if (blen < 80 || get16(b) != 89) goto bad;
        res->action = get32(b + 4);
        res->size_lo = get32(b + 48); res->size_hi = get32(b + 52);
        res->ctime_lo = get32(b + 8); res->ctime_hi = get32(b + 12); res->wtime_lo = get32(b + 24); res->wtime_hi = get32(b + 28);
        res->attrs = get32(b + 56);
        memcpy(res->fid, b + 64, 16);
        break;
    case SMBC_READ:
        if (blen < 16 || get16(b) != 17) goto bad;
        off = b[2]; len = (unsigned)get32(b + 4);
        if (off < HDR + 16 || off > mlen || len > mlen - off) goto bad;
        res->data = msg + off; res->datalen = len; res->count = (u32)len;
        break;
    case SMBC_WRITE:
        if (blen < 16 || get16(b) != 17) goto bad;
        res->count = get32(b + 4);
        break;
    case SMBC_QUERY_DIRECTORY:
        if (blen < 8 || get16(b) != 9) goto bad;
        off = get16(b + 2); len = (unsigned)get32(b + 4);
        if (off < HDR + 8 || off > mlen || len > mlen - off) goto bad;
        res->data = msg + off; res->datalen = len;
        break;
    default:
        break;
    }
    return;
bad:
    done->status = SMBC_ST_BADREPLY;
}

/* One message of a frame. */
static void
dispatch(c, msg, mlen)
struct smbc *c;
const u8 *msg;
unsigned mlen;
{
    u32 flags = get32(msg + 16), status = get32(msg + 8), mid = get32(msg + 24);
    unsigned i;
    struct smbc_req *r = 0, done;
    if (!(flags & FL_RESPONSE)) return;
    c->received++;
    c->credits += get16(msg + 14);                                   /* CreditResponse */
    if (get32(msg + 28) != 0) return;                                /* a MessageId above 32 bits is not one of ours */
    for (i = 0; i < SMBC_MAXREQ; i++) if (c->req[i].used && c->req[i].mid_lo == mid) { r = &c->req[i]; break; }
    if (!r) return;                                                  /* late answer to a request that timed out, or a notification */
    if ((flags & FL_ASYNC) && status == ST_PENDING) {                /* interim answer: the real one follows */
        r->deadline = c->now + c->timeout_ms;
        return;
    }
    done = *r;
    r->used = 0;                                                     /* the slot is free before the function runs */
    done.status = status;
    done.frame = msg; done.frame_len = mlen;
    /* signatures: a session that signs accepts only signed answers; the answers of NEGOTIATE and the first SESSION_SETUP are never signed */
    if (c->authenticated && c->signing && done.cmd != SMBC_NEGOTIATE && done.cmd != SMBC_SESSION_SETUP) {
        u8 sig[16];
        if (!(flags & FL_SIGNED)) { done.status = SMBC_ST_SIGNATURE; complete(c, &done); return; }
        sign(c->dialect, msg, mlen, c->sign_key, sig);
        if (!constant_equal(sig, msg + 48, 16)) { done.status = SMBC_ST_SIGNATURE; complete(c, &done); return; }
    }
    if (done.cmd != SMBC_NEGOTIATE && done.cmd != SMBC_SESSION_SETUP) parse_body(&done, msg, mlen);
    if (done.cmd == SMBC_TREE_CONNECT && done.status == ST_OK && c->dialect >= 0x0300 && (done.res.share_flags & 0x8000UL)) done.status = SMBC_ST_ENCRYPT;     /* SMB2_SHAREFLAG_ENCRYPT_DATA */
    complete(c, &done);
}

/* A frame is a chain of messages (compounds): each starts at NextCommand of the one before. */
static int
frame(c, f, len)
struct smbc *c;
const u8 *f;
unsigned len;
{
    unsigned off = 0, next, mlen;
    do {
        if (len - off < HDR || memcmp(f + off, "\376SMB", 4) != 0) return SMBC_PROTOCOL;
        next = (unsigned)get32(f + off + 20);
        mlen = next ? next : len - off;
        if (next && ((next & 7) || next < HDR || next > len - off)) return SMBC_PROTOCOL;
        dispatch(c, f + off, mlen);
        off += next;
    } while (next);
    return 0;
}

int
smbc_input(c, data, n)
struct smbc *c;
const u8 *data;
unsigned n;
{
    unsigned take, len;
    int rc;
    if (c->closed) return 0;
    while (n) {
        take = c->in_cap - c->in_len;
        if (take == 0) return SMBC_PROTOCOL;                         /* a frame larger than the buffer */
        if (take > n) take = n;
        memcpy(c->in + c->in_len, data, take);
        c->in_len += take; data += take; n -= take;
        for (;;) {
            if (c->in_len < NBHDR) break;
            if (c->in[0] != 0) return SMBC_PROTOCOL;                 /* only the direct-TCP framing (type 0) */
            len = ((unsigned)c->in[1] << 16) | ((unsigned)c->in[2] << 8) | c->in[3];
            if (len < HDR || NBHDR + len > c->in_cap) return SMBC_PROTOCOL;
            if (c->in_len < NBHDR + len) break;
            rc = frame(c, c->in + NBHDR, len);
            if (rc < 0) return rc;
            c->in_len -= NBHDR + len;
            if (c->in_len) memmove(c->in, c->in + NBHDR + len, c->in_len);
        }
    }
    return 0;
}

/* ---- the clock and the end of the stream ---------------------------------------------------------------------------- */

void
smbc_tick(c, now)
struct smbc *c;
unsigned long now;
{
    unsigned i;
    struct smbc_req done;
    c->now = now;
    for (i = 0; i < SMBC_MAXREQ; i++) {
        if (!c->req[i].used || now < c->req[i].deadline) continue;
        done = c->req[i];
        c->req[i].used = 0;
        done.status = SMBC_ST_TIMEOUT; done.frame = 0; done.frame_len = 0;
        complete(c, &done);
    }
}

void
smbc_closed(c)
struct smbc *c;
{
    unsigned i;
    struct smbc_req done;
    c->closed = 1;
    for (i = 0; i < SMBC_MAXREQ; i++) {
        if (!c->req[i].used) continue;
        done = c->req[i];
        c->req[i].used = 0;
        done.status = SMBC_ST_CLOSED; done.frame = 0; done.frame_len = 0;
        complete(c, &done);
    }
}

/* ---- NEGOTIATE -------------------------------------------------------------------------------------------------------- */

static void
negotiate_h(c, r)
struct smbc *c;
struct smbc_req *r;
{
    const u8 *b;
    if (r->status == ST_OK) {
        if (r->frame_len < HDR + 64 || get16(r->frame + HDR) != 65) r->status = SMBC_ST_BADREPLY;
        else {
            b = r->frame + HDR;
            c->dialect = get16(b + 4);
            c->server_secmode = get16(b + 2);
            c->server_caps = get32(b + 24); memcpy(c->server_guid, b + 8, 16);
            c->max_trans = get32(b + 28); c->max_read = get32(b + 32); c->max_write = get32(b + 36);
            if ((c->dialect != 0x0202 && c->dialect != 0x0210 && c->dialect != 0x0300 && c->dialect != 0x0302) || c->dialect > c->dialect_max) r->status = ST_NOT_SUPPORTED;     /* only a dialect we offered */
            else c->negotiated = 1;
        }
    }
    if (r->cb) r->cb(c, r);
}

int
smbc_negotiate(c, cb, user)
struct smbc *c;
smbc_cb cb;
void *user;
{
    struct smbc_req *r;
    u8 *f, *b, guid[16];
    static const unsigned list[4] = { 0x0202, 0x0210, 0x0300, 0x0302 };
    unsigned i, n = 0;
    int rc;
    if (c->negotiated) return SMBC_BADSTATE;
    if (c->have_guid) memcpy(guid, c->guid, 16);
    else if (!c->random || !c->random(c->random_ctx, guid, 16)) return SMBC_BADARG;
    for (i = 0; i < 4; i++) if (list[i] <= c->dialect_max) n++;
    if (!n) return SMBC_BADARG;
    rc = start(c, SMBC_NEGOTIATE, 36 + 2 * n, 0, cb, user, negotiate_h, &r, &f);
    if (rc) return rc;
    b = f + NBHDR + HDR;
    memset(b, 0, 36 + 2 * n);
    put16(b, 36); put16(b + 2, n);                       /* StructureSize, the number of dialects */
    put16(b + 4, c->want_sign ? 3 : 1);                  /* SecurityMode: signing enabled (and required if asked) */
    memcpy(b + 12, guid, 16);                            /* ClientGuid; Capabilities (offset 8) stay 0: no DFS, leasing, multichannel, encryption */
    for (i = 0, n = 0; i < 4; i++) if (list[i] <= c->dialect_max) { put16(b + 36 + 2 * n, list[i]); n++; }
    finish(c, f, 36 + 2 * n);
    return SMBC_OK;
}

/* ---- SESSION_SETUP: the NTLM chain --------------------------------------------------------------------------------------- */

static void
logon_fail(c, r, status)
struct smbc *c;
struct smbc_req *r;
u32 status;
{
    smbc_cb cb = c->logon.cb;
    void *ua = c->logon.user_arg;
    memset((char *)c->logon.ntowf, 0, 16);
    memset((char *)c->logon.key, 0, 16);
    c->logon.key_ready = 0; c->logon.cb = 0;
    r->status = status; r->cb = cb; r->user = ua; r->h = 0;
    if (cb) cb(c, r);
}

/* Send a SESSION_SETUP carrying one SPNEGO token. */
static int
session_send(c, tok, n, cb, user, h)
struct smbc *c;
const u8 *tok;
unsigned n;
smbc_cb cb;
void *user;
void (*h) PROTO((struct smbc *, struct smbc_req *));
{
    struct smbc_req *r;
    u8 *f, *b;
    int rc;
    rc = start(c, SMBC_SESSION_SETUP, 24 + n, 0, cb, user, h, &r, &f);
    if (rc) return rc;
    b = f + NBHDR + HDR;
    memset(b, 0, 24);
    put16(b, 25);
    b[3] = (u8)(c->want_sign ? 2 : 1);                   /* SecurityMode */
    put16(b + 12, HDR + 24); put16(b + 14, n);           /* SecurityBufferOffset / Length */
    memcpy(b + 24, tok, n);
    finish(c, f, 24 + n);
    return SMBC_OK;
}

static void logon_h2 PROTO((struct smbc *, struct smbc_req *));

static void
logon_h1(c, r)
struct smbc *c;
struct smbc_req *r;
{
    const u8 *tok;
    unsigned off, len, tok_n, n3, n;
    u8 chal_copy[1200], t3[1500], blob[1700];
    u8 key[16];
    int rc;
    if (r->status != ST_MORE_AUTH) { logon_fail(c, r, r->status == ST_OK ? SMBC_ST_BADREPLY : r->status); return; }
    if (r->frame_len < HDR + 8 || get16(r->frame + HDR) != 9) { logon_fail(c, r, SMBC_ST_BADREPLY); return; }
    c->sess_lo = get32(r->frame + 40); c->sess_hi = get32(r->frame + 44);
    off = get16(r->frame + HDR + 4); len = get16(r->frame + HDR + 6);
    if (off < HDR + 8 || off > r->frame_len || len > r->frame_len - off || len > sizeof(chal_copy)) { logon_fail(c, r, SMBC_ST_BADREPLY); return; }
    if (!smbc_spnego_unwrap(r->frame + off, len, &tok, &tok_n) || tok_n > sizeof(chal_copy)) { logon_fail(c, r, SMBC_ST_BADREPLY); return; }
    memcpy(chal_copy, tok, tok_n);
    rc = smbc_ntlm_type3(c->logon.t1, c->logon.t1n, chal_copy, tok_n, c->logon.user, c->logon.domain, c->logon.ntowf, c->random, c->random_ctx, t3, sizeof(t3), &n3, key);
    if (rc) { logon_fail(c, r, rc == -1 ? SMBC_ST_BADREPLY : (rc == -3 ? ST_LOGON_FAILURE : ST_NO_MEMORY)); return; }
    memcpy(c->logon.key, key, 16); c->logon.key_ready = 1;
    c->logon.mic_kx = (get32(t3 + 60) & 0x40000000UL) != 0;
    {   u8 mic[16];
        smbc_mechlist_mic(key, 0, c->logon.mic_kx, mic);
        n = smbc_spnego_resp_mic(blob, t3, n3, mic);
    }
    rc = session_send(c, blob, n, c->logon.cb, c->logon.user_arg, logon_h2);
    if (rc) logon_fail(c, r, rc == SMBC_NOSPACE ? ST_NO_MEMORY : ST_INSUFFICIENT);
}

static void
logon_h2(c, r)
struct smbc *c;
struct smbc_req *r;
{
    smbc_cb cb = c->logon.cb;
    void *ua = c->logon.user_arg;
    u32 flags;
    u8 skey[16];
    if (r->status != ST_OK) { logon_fail(c, r, r->status); return; }
    {   /* a mechListMIC from the server must be right: it covers the mechanism list we offered (a server without one is accepted) */
        unsigned o = r->frame_len >= HDR + 8 ? get16(r->frame + HDR + 4) : 0, l = r->frame_len >= HDR + 8 ? get16(r->frame + HDR + 6) : 0;
        u8 smic[16], want[16];
        if (o >= HDR + 8 && o <= r->frame_len && l <= r->frame_len - o && smbc_spnego_server_mic(r->frame + o, l, smic)) {
            smbc_mechlist_mic(c->logon.key, 1, c->logon.mic_kx, want);
            if (!constant_equal(smic, want, 16)) { logon_fail(c, r, ST_LOGON_FAILURE); return; }
        }
    }
    flags = r->frame_len >= HDR ? get32(r->frame + 16) : 0;
    if (c->dialect >= 0x0300 && r->frame_len >= HDR + 4 && (get16(r->frame + HDR + 2) & 0x0004)) {     /* SMB2_SESSION_FLAG_ENCRYPT_DATA */
        logon_fail(c, r, SMBC_ST_ENCRYPT); return;
    }
    if (c->dialect >= 0x0300) smb3_signing_key(c->logon.key, skey);  /* 3.x: the signing key is derived from the session key */
    else memcpy(skey, c->logon.key, 16);
    if (flags & FL_SIGNED) {                                         /* the server signs: check it with the key we derived */
        u8 sig[16];
        sign(c->dialect, r->frame, r->frame_len, skey, sig);
        if (!constant_equal(sig, r->frame + 48, 16)) { memset(skey, 0, 16); logon_fail(c, r, SMBC_ST_SIGNATURE); return; }
    }
    memcpy(c->sess_key, c->logon.key, 16);
    memcpy(c->sign_key, skey, 16); memset(skey, 0, 16);
    c->signing = (flags & FL_SIGNED) || c->want_sign || (c->server_secmode & 2);
    c->authenticated = 1;
    memset((char *)c->logon.ntowf, 0, 16);
    memset((char *)c->logon.key, 0, 16);
    c->logon.key_ready = 0; c->logon.cb = 0;
    r->cb = cb; r->user = ua; r->h = 0;
    if (cb) cb(c, r);
}

/* The logon with the NTLMv2 OWF (the NT hash of the password) instead of the password: the SMBCTL mount block carries only the hash. */
int
smbc_logon_owf(c, user, domain, owf, cb, ua)
struct smbc *c;
const char *user, *domain;
const u8 *owf;
smbc_cb cb;
void *ua;
{
    u8 t1[40], blob[100];
    unsigned n;
    int rc;
    if (!cb) return SMBC_BADARG;
    if (!c->negotiated || c->authenticated || c->logon.cb) return SMBC_BADSTATE;
    if (strlen(user) >= sizeof(c->logon.user) || (domain && strlen(domain) >= sizeof(c->logon.domain))) return SMBC_BADARG;
    if (!c->random) return SMBC_BADARG;
    memset((char *)&c->logon, 0, sizeof(c->logon));
    memcpy(c->logon.ntowf, owf, 16);
    strcpy(c->logon.user, user);
    strcpy(c->logon.domain, domain ? domain : "");
    c->logon.cb = cb; c->logon.user_arg = ua;
    n = smbc_ntlm_type1(t1);
    memcpy(c->logon.t1, t1, n); c->logon.t1n = n;
    n = smbc_spnego_init(blob, t1, n);
    rc = session_send(c, blob, n, cb, ua, logon_h1);
    if (rc) { c->logon.cb = 0; memset((char *)c->logon.ntowf, 0, 16); }
    return rc;
}

int
smbc_logon(c, user, domain, password, cb, ua)
struct smbc *c;
const char *user, *domain, *password;
smbc_cb cb;
void *ua;
{
    u8 owf[16];
    int rc;
    if (!smbc_ntowf(password, owf)) return SMBC_BADARG;
    rc = smbc_logon_owf(c, user, domain, owf, cb, ua);
    memset((char *)owf, 0, 16);
    return rc;
}

/* ---- the plain operations --------------------------------------------------------------------------------------------- */

int
smbc_logoff(c, cb, user)
struct smbc *c;
smbc_cb cb;
void *user;
{
    struct smbc_req *r;
    u8 *f;
    int rc = start(c, SMBC_LOGOFF, 4, 0, cb, user, (void (*) PROTO((struct smbc *, struct smbc_req *)))0, &r, &f);
    if (rc) return rc;
    put16(f + NBHDR + HDR, 4); put16(f + NBHDR + HDR + 2, 0);
    finish(c, f, 4);
    return SMBC_OK;
}

int
smbc_tree_connect(c, unc, cb, user)
struct smbc *c;
const char *unc;
smbc_cb cb;
void *user;
{
    struct smbc_req *r;
    u8 *f, *b;
    unsigned n = (unsigned)strlen(unc) * 2;
    int rc;
    if (n == 0 || n > 512) return SMBC_BADARG;
    rc = start(c, SMBC_TREE_CONNECT, 8 + n, 0, cb, user, (void (*) PROTO((struct smbc *, struct smbc_req *)))0, &r, &f);
    if (rc) return rc;
    b = f + NBHDR + HDR;
    memset(b, 0, 8);
    put16(b, 9); put16(b + 4, HDR + 8); put16(b + 6, n);
    utf16_encode(b + 8, unc, n);
    finish(c, f, 8 + n);
    return SMBC_OK;
}

int
smbc_tree_disconnect(c, tid, cb, user)
struct smbc *c;
u32 tid;
smbc_cb cb;
void *user;
{
    struct smbc_req *r;
    u8 *f;
    int rc = start(c, SMBC_TREE_DISCONNECT, 4, tid, cb, user, (void (*) PROTO((struct smbc *, struct smbc_req *)))0, &r, &f);
    if (rc) return rc;
    put16(f + NBHDR + HDR, 4); put16(f + NBHDR + HDR + 2, 0);
    finish(c, f, 4);
    return SMBC_OK;
}

static int
create_x(c, tid, path, access, disp, options, share, ea, ealen, cb, user)
struct smbc *c;
u32 tid;
const char *path;
u32 access, disp, options, share;
const u8 *ea;
unsigned ealen;
smbc_cb cb;
void *user;
{
    struct smbc_req *r;
    u8 *f, *b;
    unsigned n = (unsigned)strlen(path) * 2, pn = ea ? (n + 7U) & ~7U : n, ctxn = ea ? 24U + ealen : 0U;     /* with a context the name is padded to 8 */
    int rc;
    if (n > 512 || ealen > 4000U) return SMBC_BADARG;
    rc = start(c, SMBC_CREATE, 57 + pn + ctxn, tid, cb, user, (void (*) PROTO((struct smbc *, struct smbc_req *)))0, &r, &f);
    if (rc) return rc;
    b = f + NBHDR + HDR;
    memset(b, 0, 57 + pn + ctxn);
    put16(b, 57);
    put32(b + 4, 2UL);                                    /* ImpersonationLevel: Impersonation */
    put32(b + 24, access);
    put32(b + 28, (options & SMBC_OPT_DIRECTORY) ? 0x10UL : 0x80UL);          /* FileAttributes */
    put32(b + 32, share);                                 /* ShareAccess */
    put32(b + 36, disp);
    put32(b + 40, options);
    put16(b + 44, HDR + 56); put16(b + 46, n);
    utf16_encode(b + 56, path, n);
    if (ea) {                                             /* SMB2_CREATE_EA_BUFFER ("ExtA"): the context starts 8-aligned after the name */
        u8 *x = b + 56 + pn;
        put32(b + 48, (u32)(HDR + 56 + pn)); put32(b + 52, ctxn);
        put16(x + 4, 16); put16(x + 6, 4); put16(x + 10, 24); put32(x + 12, ealen);
        memcpy(x + 16, "ExtA", 4);
        if (ealen) memcpy(x + 24, ea, ealen);
    }
    finish(c, f, 56 + (pn + ctxn ? pn + ctxn : 1));       /* the buffer is at least one byte */
    return SMBC_OK;
}

int
smbc_create(c, tid, path, access, disp, options, cb, user)
struct smbc *c;
u32 tid;
const char *path;
u32 access, disp, options;
smbc_cb cb;
void *user;
{
    return create_x(c, tid, path, access, disp, options, SMBC_SHARE_ALL, (const u8 *)0, 0U, cb, user);
}

int
smbc_create_share(c, tid, path, access, disp, options, share, cb, user)
struct smbc *c;
u32 tid;
const char *path;
u32 access, disp, options, share;
smbc_cb cb;
void *user;
{
    return create_x(c, tid, path, access, disp, options, share, (const u8 *)0, 0U, cb, user);
}

int
smbc_create_ea(c, tid, path, access, disp, options, ea, ealen, cb, user)
struct smbc *c;
u32 tid;
const char *path;
u32 access, disp, options;
const u8 *ea;
unsigned ealen;
smbc_cb cb;
void *user;
{
    return create_x(c, tid, path, access, disp, options, SMBC_SHARE_ALL, ea, ealen, cb, user);
}

int
smbc_close(c, tid, fid, cb, user)
struct smbc *c;
u32 tid;
const u8 *fid;
smbc_cb cb;
void *user;
{
    struct smbc_req *r;
    u8 *f, *b;
    int rc = start(c, SMBC_CLOSE, 24, tid, cb, user, (void (*) PROTO((struct smbc *, struct smbc_req *)))0, &r, &f);
    if (rc) return rc;
    b = f + NBHDR + HDR;
    memset(b, 0, 24);
    put16(b, 24);
    memcpy(b + 8, fid, 16);
    finish(c, f, 24);
    return SMBC_OK;
}

int
smbc_flush(c, tid, fid, cb, user)
struct smbc *c;
u32 tid;
const u8 *fid;
smbc_cb cb;
void *user;
{
    struct smbc_req *r;
    u8 *f, *b;
    int rc = start(c, SMBC_FLUSH, 24, tid, cb, user, (void (*) PROTO((struct smbc *, struct smbc_req *)))0, &r, &f);
    if (rc) return rc;
    b = f + NBHDR + HDR;
    memset(b, 0, 24);
    put16(b, 24);
    memcpy(b + 8, fid, 16);
    finish(c, f, 24);
    return SMBC_OK;
}

int
smbc_read(c, tid, fid, off_lo, off_hi, length, cb, user)
struct smbc *c;
u32 tid;
const u8 *fid;
u32 off_lo, off_hi, length;
smbc_cb cb;
void *user;
{
    struct smbc_req *r;
    u8 *f, *b;
    int rc = start(c, SMBC_READ, 49, tid, cb, user, (void (*) PROTO((struct smbc *, struct smbc_req *)))0, &r, &f);
    if (rc) return rc;
    b = f + NBHDR + HDR;
    memset(b, 0, 49);
    put16(b, 49);
    b[2] = HDR + 16;                                      /* Padding: where the server may put the data */
    put32(b + 4, length);
    put64(b + 8, off_lo, off_hi);
    memcpy(b + 16, fid, 16);
    finish(c, f, 49);
    return SMBC_OK;
}

int
smbc_write(c, tid, fid, off_lo, off_hi, data, length, cb, user)
struct smbc *c;
u32 tid;
const u8 *fid;
u32 off_lo, off_hi;
const u8 *data;
u32 length;
smbc_cb cb;
void *user;
{
    struct smbc_req *r;
    u8 *f, *b;
    int rc;
    if (length == 0 || length > 0x100000UL) return SMBC_BADARG;
    rc = start(c, SMBC_WRITE, 48 + (unsigned)length, tid, cb, user, (void (*) PROTO((struct smbc *, struct smbc_req *)))0, &r, &f);
    if (rc) return rc;
    b = f + NBHDR + HDR;
    memset(b, 0, 48);
    put16(b, 49);
    put16(b + 2, HDR + 48);                               /* DataOffset */
    put32(b + 4, length);
    put64(b + 8, off_lo, off_hi);
    memcpy(b + 16, fid, 16);
    memcpy(b + 48, data, (unsigned)length);
    finish(c, f, 48 + (unsigned)length);
    return SMBC_OK;
}

int
smbc_querydir(c, tid, fid, pattern, flags, cb, user)
struct smbc *c;
u32 tid;
const u8 *fid;
const char *pattern;
int flags;
smbc_cb cb;
void *user;
{
    struct smbc_req *r;
    u8 *f, *b;
    unsigned n = (unsigned)strlen(pattern) * 2;
    int rc;
    if (n == 0 || n > 512) return SMBC_BADARG;
    rc = start(c, SMBC_QUERY_DIRECTORY, 32 + n, tid, cb, user, (void (*) PROTO((struct smbc *, struct smbc_req *)))0, &r, &f);
    if (rc) return rc;
    b = f + NBHDR + HDR;
    memset(b, 0, 32);
    put16(b, 33);
    b[2] = 3;                                             /* FileBothDirectoryInformation */
    b[3] = (u8)flags;
    memcpy(b + 8, fid, 16);
    put16(b + 24, HDR + 32); put16(b + 26, n);
    put32(b + 28, 8192UL);                                /* OutputBufferLength */
    utf16_encode(b + 32, pattern, n);
    finish(c, f, 32 + n);
    return SMBC_OK;
}

int
smbc_echo(c, cb, user)
struct smbc *c;
smbc_cb cb;
void *user;
{
    struct smbc_req *r;
    u8 *f;
    int rc = start(c, SMBC_ECHO, 4, 0, cb, user, (void (*) PROTO((struct smbc *, struct smbc_req *)))0, &r, &f);
    if (rc) return rc;
    put16(f + NBHDR + HDR, 4); put16(f + NBHDR + HDR + 2, 0);
    finish(c, f, 4);
    return SMBC_OK;
}

int
smbc_ioctl(c, tid, fid, code, in, inlen, maxout, cb, user)
struct smbc *c;
u32 tid, code, maxout;
const u8 *fid, *in;
unsigned inlen;
smbc_cb cb;
void *user;
{
    struct smbc_req *r;
    u8 *f, *b;
    int rc;
    if (inlen > 60000U) return SMBC_BADARG;
    rc = start(c, SMBC_IOCTL, 57 + inlen, tid, cb, user, (void (*) PROTO((struct smbc *, struct smbc_req *)))0, &r, &f);
    if (rc) return rc;
    b = f + NBHDR + HDR;
    memset(b, 0, 57);
    put16(b, 57);
    put32(b + 4, code);
    memcpy(b + 8, fid, 16);
    put32(b + 24, inlen ? (u32)(HDR + 56) : 0UL); put32(b + 28, (u32)inlen);       /* InputOffset, InputCount */
    put32(b + 32, 0UL);                                                           /* MaxInputResponse */
    put32(b + 36, (u32)(HDR + 56 + inlen)); put32(b + 40, 0UL);                    /* OutputOffset, OutputCount */
    put32(b + 44, maxout);                                                        /* MaxOutputResponse */
    put32(b + 48, 1UL);                                                           /* Flags: SMB2_0_IOCTL_IS_FSCTL */
    if (inlen) memcpy(b + 56, in, inlen);
    finish(c, f, 56 + (inlen ? inlen : 1));
    return SMBC_OK;
}

int
smbc_set_info(c, tid, fid, infotype, cls, data, length, cb, user)
struct smbc *c;
u32 tid, length;
const u8 *fid;
unsigned infotype, cls;
const u8 *data;
smbc_cb cb;
void *user;
{
    struct smbc_req *r;
    u8 *f, *b;
    int rc;
    if (length == 0 || length > 0x10000UL) return SMBC_BADARG;
    rc = start(c, SMBC_SET_INFO, 32 + (unsigned)length, tid, cb, user, (void (*) PROTO((struct smbc *, struct smbc_req *)))0, &r, &f);
    if (rc) return rc;
    b = f + NBHDR + HDR;
    memset(b, 0, 32);
    put16(b, 33); b[2] = (u8)infotype; b[3] = (u8)cls;
    put32(b + 4, length);                                 /* BufferLength */
    put16(b + 8, HDR + 32);                               /* BufferOffset (from the header) */
    memcpy(b + 16, fid, 16);
    memcpy(b + 32, data, (unsigned)length);
    finish(c, f, 32 + (unsigned)length);
    return SMBC_OK;
}

int
smbc_query_info(c, tid, fid, infotype, cls, outlen, cb, user)
struct smbc *c;
u32 tid, outlen;
const u8 *fid;
unsigned infotype, cls;
smbc_cb cb;
void *user;
{
    struct smbc_req *r;
    u8 *f, *b;
    int rc = start(c, SMBC_QUERY_INFO, 41, tid, cb, user, (void (*) PROTO((struct smbc *, struct smbc_req *)))0, &r, &f);
    if (rc) return rc;
    b = f + NBHDR + HDR;
    memset(b, 0, 41);
    put16(b, 41); b[2] = (u8)infotype; b[3] = (u8)cls;
    put32(b + 4, outlen);                                 /* OutputBufferLength */
    memcpy(b + 24, fid, 16);
    finish(c, f, 41);
    return SMBC_OK;
}

/* FileFsSizeInformation (24 bytes: total, available, sectors per unit, bytes per sector) or FileFsFullSizeInformation (32: total, caller available,
 * actual available, sectors per unit, bytes per sector). */
int
smbc_fssize_parse(d, n, cls, o)
const u8 *d;
unsigned n;
int cls;
struct smbc_fssize *o;
{
    if (cls == SMBC_FS_SIZE) {
        if (n < 24) return -1;
        o->total_lo = get32(d); o->total_hi = get32(d + 4); o->avail_lo = get32(d + 8); o->avail_hi = get32(d + 12);
        o->spau = get32(d + 16); o->bps = get32(d + 20);
    } else if (cls == SMBC_FS_FULLSIZE) {
        if (n < 32) return -1;
        o->total_lo = get32(d); o->total_hi = get32(d + 4); o->avail_lo = get32(d + 8); o->avail_hi = get32(d + 12);
        o->spau = get32(d + 24); o->bps = get32(d + 28);
    } else return -1;
    return 0;
}

/* CANCEL carries the MessageId of the request it cancels, takes no credit and has no answer of its own. */
int
smbc_cancel(c, mid)
struct smbc *c;
u32 mid;
{
    u8 *f;
    unsigned i;
    int found = 0;
    for (i = 0; i < SMBC_MAXREQ; i++) if (c->req[i].used && c->req[i].mid_lo == mid) found = 1;
    if (!found) return SMBC_BADARG;
    if (c->closed) return SMBC_BADSTATE;
    f = out_reserve(c, NBHDR + HDR + 4);
    if (!f) return SMBC_NOSPACE;
    memset(f, 0, NBHDR + HDR + 4);
    memcpy(f + NBHDR, "\376SMB", 4);
    put16(f + NBHDR + 4, HDR);
    put16(f + NBHDR + 12, SMBC_CANCEL);
    put16(f + NBHDR + 14, 1);
    put32(f + NBHDR + 24, mid);
    put32(f + NBHDR + 40, c->sess_lo); put32(f + NBHDR + 44, c->sess_hi);
    if (c->signing) put32(f + NBHDR + 16, FL_SIGNED);
    put16(f + NBHDR + HDR, 4);
    finish(c, f, 4);
    return SMBC_OK;
}

/* ---- directory entries (FileBothDirectoryInformation) ----------------------------------------------------------------------- */

int
smbc_dir_next(pp, left, e)
const u8 **pp;
unsigned *left;
struct smbc_dirent *e;
{
    const u8 *p = *pp;
    unsigned next, nl, i;
    if (*left == 0) return 0;
    if (*left < 94) return -1;
    next = (unsigned)get32(p);
    nl = (unsigned)get32(p + 60);
    if (94 + nl > *left || (nl & 1) || nl / 2 >= sizeof(e->name)) return -1;
    for (i = 0; i < nl / 2; i++) { unsigned ch = get16(p + 94 + i * 2); e->name[i] = (char)(ch > 126 ? '?' : ch); }
    e->name[nl / 2] = 0;
    e->size_lo = get32(p + 40); e->size_hi = get32(p + 44);
    e->ctime_lo = get32(p + 8); e->ctime_hi = get32(p + 12); e->wtime_lo = get32(p + 24); e->wtime_hi = get32(p + 28);
    e->attrs = get32(p + 56);
    if (next == 0) { *pp = p + *left; *left = 0; }
    else if (next > *left || (next & 7)) return -1;
    else { *pp = p + next; *left -= next; }
    return 1;
}
