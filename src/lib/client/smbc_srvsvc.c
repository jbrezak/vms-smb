/* smbc_srvsvc.c -- SMB client side of the srvsvc named pipe: share enumeration (NetrShareEnum, MS-SRVS 3.1.4.8, opnum 15, level 1) for SMBCTL SHOW SHARES.
 *
 * The chain, all from completion functions (no waiting), on the IPC$ tree:
 *   CREATE "srvsvc"  ->  IOCTL FSCTL_PIPE_TRANSCEIVE(DCE/RPC BIND)  ->  IOCTL FSCTL_PIPE_TRANSCEIVE(REQUEST NetrShareEnum)  ->  CLOSE  ->  done()
 * This is connection-oriented DCE/RPC 5.0 over the pipe, NDR
 * 32-bit transfer syntax. The server side of the same bytes is src/smbd/rpc.c. One fragment each way (our receive fragment size is 16 KB; a server that
 * fragments a smaller answer than that is refused with SRV_ST_FRAGMENT).
 * Plain K&R C, no malloc. */
#include "smbcore.h"
#include "smbc.h"

static const u8 srv_if[20] = { 0xc8,0x4f,0x32,0x4b, 0x70,0x16, 0xd3,0x01, 0x12,0x78, 0x5a,0x47,0xbf,0x6e,0xe1,0x88, 3,0, 0,0 };      /* 4b324fc8-1670-01d3-1278-5a47bf6ee188 v3.0 */
static const u8 ndr_if[20] = { 0x04,0x5d,0x88,0x8a, 0xeb,0x1c, 0xc9,0x11, 0x9f,0xe8, 0x08,0x00,0x2b,0x10,0x48,0x60, 2,0, 0,0 };       /* NDR32 8a885d04-1ceb-11c9-9fe8-08002b104860 v2 */

#define RPC_FRAG 16384U

/* the state of one enumeration: the result and what the chain needs between its steps */
static void rpc_bound PROTO((struct smbc *, struct smbc_req *));
static void rpc_enumerated PROTO((struct smbc *, struct smbc_req *));
static void rpc_closed PROTO((struct smbc *, struct smbc_req *));

static void
finish_with(c, e, status)
struct smbc *c;
struct srv_enum *e;
u32 status;
{
    if (e->status == 0) e->status = status;
    if (e->opened) {                                                  /* close the pipe, then report */
        e->opened = 0;
        if (smbc_close(c, e->tid, e->fid, rpc_closed, e) == 0) return;
    }
    if (e->done) e->done(c, e);
}

static void
rpc_closed(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct srv_enum *e = (struct srv_enum *)r->user;
    if (e->done) e->done(c, e);
}

/* the RPC header: version 5.0, packet type, first+last fragment, little-endian NDR, length, no authentication, call id */
static void
rpc_head(p, type, len, call)
u8 *p;
unsigned type, len;
u32 call;
{
    p[0] = 5; p[1] = 0; p[2] = (u8)type; p[3] = 0x03;
    p[4] = 0x10; p[5] = 0; p[6] = 0; p[7] = 0;
    put16(p + 8, len); put16(p + 10, 0); put32(p + 12, call);
}

static void
ndr_string(p, pos, text)                                              /* a conformant varying string at *pos: max, offset, actual, UTF-16 with NUL, padded to 4 */
u8 *p;
unsigned *pos;
const char *text;
{
    unsigned n = (unsigned)strlen(text) + 1, k = *pos;
    put32(p + k, n); put32(p + k + 4, 0UL); put32(p + k + 8, n); k += 12;
    k += utf16_encode(p + k, text, (n - 1) * 2);                         /* the text ... */
    put16(p + k, 0); k += 2;                                             /* ... and its NUL: n characters in all (utf16_encode does not write it) */
    while (k & 3) p[k++] = 0;
    *pos = k;
}

static unsigned
build_enum_request(p, server, call)
u8 *p;
const char *server;
u32 call;
{
    unsigned k = 24;                                                    /* the REQUEST header is 24 bytes: 16 + alloc hint, context id, opnum */
    char unc[100];
    memset(p, 0, 400);
    sprintf(unc, "\\\\%.90s", server);
    put32(p + k, 0x00020000UL); k += 4;                                  /* ServerName: unique pointer */
    ndr_string(p, &k, unc);
    put32(p + k, 1UL); put32(p + k + 4, 1UL); put32(p + k + 8, 0x00020004UL); k += 12;      /* InfoStruct: level 1, union tag 1, container pointer */
    put32(p + k, 0UL); put32(p + k + 4, 0UL); k += 8;                    /* container: EntriesRead 0, Buffer NULL */
    put32(p + k, 0xffffffffUL); k += 4;                                  /* PreferredMaximumLength: all */
    put32(p + k, 0x00020008UL); put32(p + k + 4, 0UL); k += 8;           /* ResumeHandle: pointer to 0 */
    rpc_head(p, 0, k, call);                                             /* REQUEST */
    put32(p + 16, (u32)(k - 24)); put16(p + 20, 0); put16(p + 22, 15);   /* alloc hint, context id 0, opnum 15 */
    return k;
}

/* decode a conformant varying string at *pos (bounded by n); 0 on a malformed one */
static int
ndr_get_string(p, n, pos, out, cap)
const u8 *p;
unsigned n, *pos, cap;
char *out;
{
    unsigned k = *pos, actual, off;
    if (k + 12 > n) return 0;
    off = (unsigned)get32(p + k + 4); actual = (unsigned)get32(p + k + 8);
    if (off != 0 || actual > 4096U || k + 12 + actual * 2 > n) return 0;
    utf16_decode(out, cap, p + k + 12, actual * 2);
    k += 12 + actual * 2;
    while (k & 3) k++;
    *pos = k;
    return 1;
}

static void
rpc_enumerated(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct srv_enum *e = (struct srv_enum *)r->user;
    const u8 *p = r->res.data;
    unsigned n = r->res.datalen, k, count, i;
    u32 total, retval;
    u32 refs[SRV_MAX][2];
    if (r->status != ST_OK) { finish_with(c, e, r->status); return; }
    if (p && n >= 28 && p[0] == 5 && p[2] == 3) { e->werror = get32(p + 24); finish_with(c, e, SRV_ST_FAULT); return; }          /* a FAULT PDU: its status is the DCE/RPC fault code */
    if (!p || n < 28 || p[0] != 5 || p[2] != 2) { finish_with(c, e, SRV_ST_BADREPLY); return; }          /* RESPONSE */
    if ((p[3] & 0x03) != 0x03 || get16(p + 8) != n) { finish_with(c, e, SRV_ST_FRAGMENT); return; }
    k = 24;                                                             /* the stub follows the 24-byte RESPONSE header */
    if (k + 20 > n) { finish_with(c, e, SRV_ST_BADREPLY); return; }
    k += 8;                                                             /* level, union tag */
    if (get32(p + k) == 0) { k += 4; goto tail; }                         /* no container: an error answer */
    k += 4;
    count = (unsigned)get32(p + k); k += 4;                              /* EntriesRead */
    if (get32(p + k) == 0) { k += 4; if (count) { finish_with(c, e, SRV_ST_BADREPLY); return; } goto tail; }
    k += 4;                                                             /* Buffer pointer */
    if (k + 4 > n) { finish_with(c, e, SRV_ST_BADREPLY); return; }
    if ((unsigned)get32(p + k) != count) { finish_with(c, e, SRV_ST_BADREPLY); return; }          /* MaxCount of the array */
    k += 4;
    if (count > SRV_MAX) count = SRV_MAX;
    if (k + 12 * count > n) { finish_with(c, e, SRV_ST_BADREPLY); return; }
    for (i = 0; i < count; i++) {
        refs[i][0] = get32(p + k); e->share[i].type = get32(p + k + 4); refs[i][1] = get32(p + k + 8); k += 12;
    }
    for (i = 0; i < count; i++) {
        e->share[i].name[0] = 0; e->share[i].comment[0] = 0;
        if (refs[i][0] && !ndr_get_string(p, n, &k, e->share[i].name, sizeof(e->share[i].name))) { finish_with(c, e, SRV_ST_BADREPLY); return; }
        if (refs[i][1] && !ndr_get_string(p, n, &k, e->share[i].comment, sizeof(e->share[i].comment))) { finish_with(c, e, SRV_ST_BADREPLY); return; }
    }
    e->n = count;
tail:
    if (k + 4 > n) { finish_with(c, e, SRV_ST_BADREPLY); return; }
    total = get32(p + k); k += 4;
    if (k + 4 <= n && get32(p + k)) k += 8; else k += 4;                 /* ResumeHandle: pointer, value */
    if (k + 4 > n) { finish_with(c, e, SRV_ST_BADREPLY); return; }
    retval = get32(p + k);
    e->total = total; e->werror = retval;
    finish_with(c, e, (retval == 0UL || retval == 234UL) ? ST_OK : SRV_ST_WERROR);          /* 234: more data than one call returned */
}

static void
rpc_bound(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct srv_enum *e = (struct srv_enum *)r->user;
    const u8 *p = r->res.data;
    unsigned n = r->res.datalen, k;
    u8 req[420];
    if (r->status != ST_OK) { finish_with(c, e, r->status); return; }
    if (!p || n < 28 || p[0] != 5 || p[2] != 12) { finish_with(c, e, SRV_ST_BADREPLY); return; }          /* BIND_ACK */
    k = 24 + get16(p + 24 + 0) + 2;                                      /* the secondary address string follows max_xmit, max_recv, assoc group */
    k = (k + 3) & ~3U;
    if (k + 8 > n || p[k] < 1 || get16(p + k + 4) != 0) { finish_with(c, e, SRV_ST_REFUSED); return; }   /* result 0 = acceptance */
    k = build_enum_request(req, e->server, 2UL);
    if (smbc_ioctl(c, e->tid, e->fid, SMBC_FSCTL_PIPE_TRANSCEIVE, req, k, 16384UL, rpc_enumerated, e)) finish_with(c, e, SRV_ST_BADREPLY);
}

static void
rpc_opened(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct srv_enum *e = (struct srv_enum *)r->user;
    u8 bind[80];
    unsigned k = 16;
    if (r->status != ST_OK) { finish_with(c, e, r->status); return; }
    memcpy(e->fid, r->res.fid, 16); e->opened = 1;
    memset(bind, 0, sizeof(bind));
    put16(bind + k, RPC_FRAG); put16(bind + k + 2, RPC_FRAG); put32(bind + k + 4, 0UL); k += 8;       /* max xmit, max recv fragment; assoc group */
    bind[k] = 1; k += 4;                                                 /* one context item */
    put16(bind + k, 0); bind[k + 2] = 1; k += 4;                         /* context id 0, one transfer syntax */
    memcpy(bind + k, srv_if, 20); k += 20;
    memcpy(bind + k, ndr_if, 20); k += 20;
    rpc_head(bind, 11, k, 1UL);                                          /* BIND */
    if (smbc_ioctl(c, e->tid, e->fid, SMBC_FSCTL_PIPE_TRANSCEIVE, bind, k, 16384UL, rpc_bound, e)) finish_with(c, e, SRV_ST_BADREPLY);
}

int
srvsvc_enum_shares(c, tid, server, e, done, user)
struct smbc *c;
u32 tid;
const char *server;
struct srv_enum *e;
srv_cb done;
void *user;
{
    memset((char *)e, 0, sizeof(*e));
    e->tid = tid; e->done = done; e->user = user;
    strncpy(e->server, server, sizeof(e->server) - 1);
    return smbc_create(c, tid, "srvsvc", 0x0012019fUL, SMBC_FILE_OPEN, 0, rpc_opened, e);          /* the access a pipe client asks for: read/write data, attributes, synchronize */
}
