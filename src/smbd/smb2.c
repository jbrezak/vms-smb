/* SMB 2.0.2 protocol engine: one connection, one session, read-only share.
 *
 * Structure and wire details follow MS-SMB2 and the reference server
 * (davepl-smbd/smbd.c); client-compatibility rules come from captures of real clients
 * (docs/smbd.md section 12). All file access goes through fsb.h; this module has no
 * knowledge of files, sockets or the operating system.
 *
 * Offsets in comments are from the start of the SMB2 header (the spec's own
 * numbering), and every handler gets the header-relative request.
 */
#include "smbcore.h"
#include "fsb.h"
#include "tsize.h"
#include "odsea.h"
#include "lockset.h"
#include <ctype.h>

#define XFER 65536UL
#define MAXPATH 512
/* Per connection. Samba allows 65534 sessions, 65534 tree connects per session and up to max open files (16384) opens, and
 * answers STATUS_INSUFFICIENT_RESOURCES when a table is full; these are sized for a VAX process (~1 KB per open file). */
#define MAXTREES 128
#define MAXOPENS 128
#define MAXCREDITS 16                   /* davepl found 8 stalls macOS and 32 queues too much on a slow CPU */
#define OUTMAX (XFER + 4096UL)          /* largest single response */

#define CMD_NEGOTIATE 0
#define CMD_SESSION_SETUP 1
#define CMD_LOGOFF 2
#define CMD_TREE_CONNECT 3
#define CMD_TREE_DISCONNECT 4
#define CMD_CREATE 5
#define CMD_CLOSE 6
#define CMD_FLUSH 7
#define CMD_READ 8
#define CMD_WRITE 9
#define CMD_LOCK 10
#define CMD_IOCTL 11
#define CMD_CANCEL 12
#define CMD_ECHO 13
#define CMD_QUERY_DIRECTORY 14
#define CMD_CHANGE_NOTIFY 15
#define CMD_QUERY_INFO 16
#define CMD_SET_INFO 17

#define FL_RESPONSE 0x01UL
#define FL_ASYNC 0x02UL
#define FL_RELATED 0x04UL
#define FL_SIGNED 0x08UL

#define ATTR_READONLY 0x01UL
#define ATTR_DIRECTORY 0x10UL
#define ATTR_ARCHIVE 0x20UL
#define ATTR_NORMAL 0x80UL

#define READ_ACCESS 0x001200a9UL        /* read data/EA/attrs, read control, sync, execute */
#define FULL_ACCESS 0x001f01ffUL
#define WRITE_BITS 0x50000006UL         /* write data, append, generic write, generic all */
#define OPT_DELETE_ON_CLOSE 0x1000UL

#define MAXSESS 32                      /* sessions on one connection (Windows opens another for each net use with credentials) */
struct sess {
    int state;                          /* 0 free, 1 authentication in progress, 2 authenticated */
    u32 lo, hi;                         /* SessionId */
    int signing;                        /* its messages are signed (the client asked, or the server requires it) */
    u8 key[16];                         /* the session key signing uses */
    long login;                         /* the VMS identity (fsb_login handle; 0: none) */
    const struct acct *acct;            /* who authenticated (PreviousSessionId only replaces a session of the same user) */
    unsigned long last;                 /* when it was last used (c.tick): the least recently used one is ended when a table is full */
};
struct tree { int used; u32 id; int pipe; struct share *share; int sess; };
#define MAXPEND 8
struct pending {                        /* a LOCK that conflicted and may wait: answered STATUS_PENDING, retried until granted, cancelled or its open ends */
    int used, slot, excl, cancel, signed_req;
    u32 gen, mid_lo, mid_hi, aid, sid_lo, sid_hi;
    struct u64x off, len;
};
struct openfile {
    int used; u32 gen; int tree;
    struct share *share;
    int is_dir;
    char path[MAXPATH];
    struct fsb_info info;               /* size = what a client reads (canonical text size for VAR+CR) */
    void *h;                            /* directory handle */
    struct view *v;                     /* file view */
    struct wview *wv;                   /* write view: a staged new file, or an existing raw file edited in place */
    int ea_seen;                        /* the DEC-ODS-1 EA of a new file was taken (SET_INFO class 15): the format was stated */
    struct fsb_fattr pa; unsigned pmask;   /* an EA for a file that is being written: its attributes go to the header at the close, after the data handle is closed */
    int staged, can_write, delete_pending, text;   /* text: an existing VAR+CR file (replace it, no partial writes) */
    int sink;                           /* an attribute stream a Mac created ("file:com.apple.x"): no file behind it, what is written is dropped */
    u32 acc;                            /* the access mask of the open */
    struct fsb_sh *shlk;                /* the share-mode locks of this open (docs/smbd.md 6b); 0 for one that only touches attributes */
    int sh_acc, sh_deny;                /* what they say: taken again under the new name by a rename */
    long tc, tw; unsigned tmask;        /* times a client set (UTC unix seconds; mask 1 creation, 2 write): applied to the file after the close, which stamps the revision date (docs/smbd.md section 9.5) */
    int tfrz, tauto;                    /* the write time is frozen (-1 was set); tw was taken at that moment (tauto), not given by the client */
    int alias, ali_slot; u32 ali_gen;   /* an open for attributes only of a name that another open of this connection is writing: SET_INFO times go to that open */
    struct lockset *ls;                 /* byte-range locks: allocated at the first LOCK of this open (docs/smbd.md 6a); 0 for an open that never locks */
    struct fsb_lk *guard;               /* the record stream that checks writes against the record locks of programs (docs/smbd.md 6a.8) */
    int scan_started, scan_any, dots, pend_valid;
    int literal, lit_done;              /* a pattern without wildcards: look the one name up, do not scan */
    char pattern[128];
    struct fsb_info pend;
    u32 dir_err;                        /* the listing failed: every further answer of this scan says so */
};

static struct {
    int negotiated;
    unsigned dialect;
    u32 client_caps; unsigned client_secmode;
    u8 client_guid[16];
    unsigned ndialects; unsigned dialects[16];
    struct sess sess[MAXSESS];
    int chain_sess;                     /* the session of the messages of the chain being handled */
    unsigned long tick;                 /* counts the requests of authenticated sessions */
    int logoff_pending;                 /* a session whose LOGOFF is answered in this frame (-1: none) */
    struct tree trees[MAXTREES];
    struct openfile opens[MAXOPENS];
    u32 next_gen;
    u8 chain_fid[16]; int chain_fid_ok;
    unsigned long chain_err;                           /* status of a CREATE that failed in this chain */
    u32 chain_tree;
    int apple;                          /* an AAPL query was answered on this connection */
    u32 apple_caps;                     /* the client capabilities we accepted (1 | 4 | 16) */
    int single;                         /* the frame being handled holds one command (only then may a LOCK wait) */
    u32 async_next;
    struct pending pend[MAXPEND];       /* waiting LOCK requests (docs/smbd.md 6a.4: the process never blocks on them) */
} c;

static u8 server_guid[16] = { 'V','M','S','V','A','X','S','M','B',7,3,0,0,0,0,1 };

void
smb2_init()
{
    memset((char *)&c, 0, sizeof(c));
    c.next_gen = 1;
    rpc_init();
}

static void pend_open_closed();
static u32 lockchk();

static void
close_open(o)
struct openfile *o;
{
    if (!o->used) return;
    pend_open_closed(o);
    if (o->ls) { ls_free(o->ls); o->ls = 0; }
    if (o->guard) { fsb_lock_detach(o->guard); o->guard = 0; }
    if (o->shlk) { fsb_share_close(o->shlk); o->shlk = 0; }
    if (o->is_dir) { if (o->h) fsb_closedir(o->h); }
    else {
        if (o->v) view_close(o->v);
        if (o->wv) wview_close(o->wv, 0);          /* a connection dropped mid-write: discard the stage */
    }
    memset((char *)o, 0, sizeof(*o));
}

/* One session is over (LOGOFF): its trees, its files (closed as that user), its login. */
static void
close_session(si)
int si;
{
    int i, k;
    struct sess *x = &c.sess[si];
    if (x->state == 0) return;
    fsb_enter(x->login);
    for (i = 0; i < MAXTREES; i++) {
        if (!c.trees[i].used || c.trees[i].sess != si) continue;
        for (k = 0; k < MAXOPENS; k++) if (c.opens[k].used && c.opens[k].tree == i) close_open(&c.opens[k]);
        rpc_close_tree(c.trees[i].id);
        memset((char *)&c.trees[i], 0, sizeof(c.trees[i]));
    }
    fsb_release(x->login);
    memset((char *)x, 0, sizeof(*x));
}

static void
close_all()
{
    int i;
    for (i = 0; i < MAXSESS; i++) close_session(i);
    for (i = 0; i < MAXOPENS; i++) close_open(&c.opens[i]);
    rpc_close_all();
    memset((char *)c.trees, 0, sizeof(c.trees));
    fsb_logout();
}

/* A table is full: end the least recently used other session (its trees, files and login), as a server does with an idle
 * one. Windows keeps sessions, trees and the root handle of a share on its cached connection after `net use /delete`,
 * so a long-lived connection piles them up; a client whose session was ended gets STATUS_USER_SESSION_DELETED and logs
 * on again by itself. `keep` is the session being served (-1: none). Returns 1 if a session was ended. */
static int
reclaim(keep)
int keep;
{
    int i, best = -1;
    for (i = 0; i < MAXSESS; i++) {
        if (i == keep || c.sess[i].state != 2) continue;
        if (best < 0 || c.sess[i].last < c.sess[best].last) best = i;
    }
    if (best < 0) return 0;
    if (cfg.verbose) { printf("smbd: table full: ended the least recently used session %d\n", best); log_flush(stdout); }
    close_session(best);
    fsb_enter(keep >= 0 ? c.sess[keep].login : 0L);       /* back to the identity of the session being served */
    return 1;
}

static struct sess *
find_sess(lo, hi)
u32 lo, hi;
{
    int i;
    for (i = 0; i < MAXSESS; i++) if (c.sess[i].state != 0 && c.sess[i].lo == lo && c.sess[i].hi == hi) return &c.sess[i];
    return (struct sess *)0;
}

/* The connection is over (logoff or not): release every handle; a stage never published is discarded. */
void
smb2_end()
{
    close_all();
}

/* FILETIME for a unix time; never 0 (Windows `dir` mishandles it): the fallback
 * is 1-Jan-1980 (docs/smbd.md section 9.5). */
static void
ft(p, t)
u8 *p;
long t;
{
    if (t <= 0) { put64(p, 0xe1d58000UL, 0x01a8e79fUL); return; }
    filetime(p, t);
}

static unsigned long
attrs(i)
struct fsb_info *i;
{
    return i->is_dir ? ATTR_DIRECTORY : ATTR_ARCHIVE;
}

static void
put_times(p, i)
u8 *p;
struct fsb_info *i;
{
    ft(p, i->ctime);                     /* creation */
    ft(p + 8, i->mtime);                 /* last access */
    ft(p + 16, i->mtime);                /* last write */
    ft(p + 24, i->mtime);                /* change */
}

/* ---- signing --------------------------------------------------------- */

static void
sign(msg, len, key, out16)
const u8 *msg;
unsigned long len;
const u8 *key;
u8 *out16;
{
    struct hmacctx m;
    u8 zeros[16], full[32];
    memset(zeros, 0, 16);
    hmac_init(&m, 256, key, 16);
    hmac_update(&m, msg, 48);
    hmac_update(&m, zeros, 16);
    hmac_update(&m, msg + 64, (unsigned)(len - 64));
    hmac_final(&m, full);
    memcpy(out16, full, 16);
}

#ifdef SMB_FUZZ
/* Test hook (test builds only): pretend authentication succeeded so the
 * post-logon parsers can be exercised without a valid NTLM exchange. */
void
smb2_fuzz_login()
{
    c.negotiated = 1; c.dialect = 0x0202;
    c.ndialects = 1; c.dialects[0] = 0x0202;
    c.sess[0].state = 2; c.sess[0].lo = 1; c.sess[0].hi = 2; c.sess[0].signing = 0;
}
#endif

/* ---- header ---------------------------------------------------------- */

static void
header(out, req, cmd, status)
u8 *out;
const u8 *req;
unsigned cmd;
u32 status;
{
    unsigned credits;
    memset(out, 0, 64);
    memcpy(out, "\376SMB", 4);
    put16(out + 4, 64);
    put32(out + 8, status);
    put16(out + 12, cmd);
    credits = req ? get16(req + 14) : 1;
    if (credits < 1) credits = 1;
    if (credits > MAXCREDITS) credits = MAXCREDITS;
    put16(out + 14, credits);
    put32(out + 16, FL_RESPONSE | (req ? (get32(req + 16) & FL_RELATED) : 0));
    if (req) {
        memcpy(out + 24, req + 24, 8);           /* MessageId */
        memcpy(out + 32, req + 32, 4);           /* ProcessId */
        memcpy(out + 36, req + 36, 4);           /* TreeId */
        memcpy(out + 40, req + 40, 8);           /* SessionId */
    }
}

/* ---- handle ids ------------------------------------------------------ */

static void
make_fid(o, slot, fid)
struct openfile *o;
int slot;
u8 *fid;
{
    put32(fid, (u32)(slot + 1)); put32(fid + 4, o->gen);
    put32(fid + 8, (u32)(slot + 1)); put32(fid + 12, o->gen);
}

static struct openfile *
find_open(fid)
const u8 *fid;
{
    u32 slot = get32(fid);
    struct openfile *o;
    if (slot == 0 || slot > MAXOPENS) return (struct openfile *)0;
    o = &c.opens[slot - 1];
    if (!o->used || get32(fid + 4) != o->gen || get32(fid + 8) != slot || get32(fid + 12) != o->gen)
        return (struct openfile *)0;
    return o;
}

static int
all_ff(p, n)
const u8 *p;
unsigned n;
{
    while (n--) if (*p++ != 0xff) return 0;
    return 1;
}

/* ---- NEGOTIATE ------------------------------------------------------- */

static unsigned
negotiate_body(out, req, dialect)
u8 *out;
const u8 *req;
unsigned dialect;
{
    header(out, req, CMD_NEGOTIATE, ST_OK);
    memset(out + 64, 0, 64);
    put16(out + 64, 65);
    put16(out + 66, cfg.signing_required ? 3 : 1);   /* signing enabled / required (the client decides when not required) */
    put16(out + 68, dialect);
    memcpy(out + 72, server_guid, 16);
    put32(out + 92, XFER); put32(out + 96, XFER); put32(out + 100, XFER);
    filetime(out + 104, fsb_now());
    put16(out + 120, 128);
    put16(out + 122, 30);
    auth_negotiate(out + 128);
    return 128 + 30;
}

static u32
cmd_negotiate(req, len, out, outlen)
const u8 *req;
unsigned long len;
u8 *out;
unsigned *outlen;
{
    unsigned n, i, found = 0;
    if (c.negotiated || len < 100 || get16(req + 64) != 36) return ST_INVALID;
    n = get16(req + 66);
    if (n == 0 || n > (len - 100) / 2) return ST_INVALID;
    c.ndialects = n > 16 ? 16 : n;
    for (i = 0; i < n; i++) {
        unsigned d = get16(req + 100 + i * 2);
        if (i < 16) c.dialects[i] = d;
        if (d == 0x0202) found = 1;
    }
    if (!found) return ST_NOT_SUPPORTED;
    c.client_secmode = get16(req + 68);
    c.client_caps = get32(req + 72);
    memcpy(c.client_guid, req + 76, 16);
    *outlen = negotiate_body(out, req, 0x0202) - 64;
    c.negotiated = 1; c.dialect = 0x0202;
    return ST_OK;
}

/* ---- SESSION_SETUP / LOGOFF ------------------------------------------ */

static u32
cmd_session_setup(req, len, out, outlen)
const u8 *req;
unsigned long len;
u8 *out;
unsigned *outlen;
{
    unsigned off, n, sl, si;
    u32 status, slo = get32(req + 40), shi = get32(req + 44);
    u8 id[8];
    struct sess *x = 0;
    if (!c.negotiated || len < 88 || get16(req + 64) != 25) return ST_INVALID;
    off = get16(req + 76); n = get16(req + 78);
    if (off < 88 || n > 4096 || !bounds(off, n, (unsigned)len)) return ST_INVALID;
    fsb_enter(0L);                                       /* authentication and the user lookup run as the service account */
    if (!slo && !shi) {                                  /* a new session; an exchange left unfinished is abandoned */
        for (si = 0; si < MAXSESS; si++) if (c.sess[si].state == 1) { memset((char *)&c.sess[si], 0, sizeof(c.sess[si])); auth_reset(); }
        for (si = 0; si < MAXSESS && c.sess[si].state != 0; si++) ;
        if (si == MAXSESS && reclaim(-1)) for (si = 0; si < MAXSESS && c.sess[si].state != 0; si++) ;
        if (si == MAXSESS) return ST_INSUFFICIENT;
        x = &c.sess[si];
        memset((char *)x, 0, sizeof(*x));
        do {
            if (!smb_random(id, 8)) return ST_NO_MEMORY;
            x->lo = get32(id); x->hi = get32(id + 4);
        } while ((!x->lo && !x->hi) || (x->lo == MASK32 && x->hi == MASK32) || find_sess(x->lo, x->hi));
        x->state = 1;
        auth_reset();
    } else {
        x = find_sess(slo, shi);
        if (!x) return ST_USER_SESSION_DELETED;
        if (x->state != 1) return ST_INVALID;            /* (re-authentication of a live session is not supported) */
    }
    if ((req[67] & 2) || (c.client_secmode & 2)) x->signing = 1;
    if (cfg.signing_required) x->signing = 1;
    status = auth_session(req + off, n, out + 72, &sl);
    if (status != ST_OK && status != ST_MORE_AUTH) { memset((char *)x, 0, sizeof(*x)); return status; }
    if (status == ST_OK) {                               /* authenticated: now act as the mapped VMS user, or refuse */
        u32 ls = fsb_login(auth.acct->vmsuser, &x->login);
        printf("smbd: account %s -> VMS user %s: %s\n", auth.acct->name, auth.acct->vmsuser, ls == ST_OK ? "ok" : "refused");
        log_flush(stdout);
        if (ls != ST_OK) { memset((char *)x, 0, sizeof(*x)); auth_reset(); return ST_LOGON_FAILURE; }
        memcpy(x->key, auth.key, 16);
        x->acct = auth.acct;
        auth_reset();
        x->state = 2;
        if (len >= 88) {                                 /* PreviousSessionId: the same user's old session is replaced (MS-SMB2 3.3.5.5.3) */
            u32 plo = get32(req + 80), phi = get32(req + 84);
            struct sess *old = (plo || phi) ? find_sess(plo, phi) : (struct sess *)0;
            if (old && old != x && old->state == 2 && old->acct == x->acct) close_session((int)(old - c.sess));
        }
    }
    put64(out + 40, x->lo, x->hi);
    put16(out + 64, 9); put16(out + 66, 0);
    put16(out + 68, 72); put16(out + 70, sl);
    *outlen = 8 + sl;
    return status;
}

static u32
cmd_logoff(req, len, out, outlen, x)
const u8 *req;
unsigned long len;
u8 *out;
unsigned *outlen;
struct sess *x;
{
    if (len < 68 || get16(req + 64) != 4) return ST_INVALID;
    c.logoff_pending = (int)(x - c.sess);                /* removed after its response has been signed with its key */
    put16(out + 64, 4); put16(out + 66, 0);
    *outlen = 4;
    return ST_OK;
}

/* ---- TREE_CONNECT / DISCONNECT --------------------------------------- */

static struct tree *
find_tree(id)
u32 id;
{
    int i;
    for (i = 0; i < MAXTREES; i++) if (c.trees[i].used && c.trees[i].id == id) return &c.trees[i];
    return (struct tree *)0;
}

static u32
cmd_tree_connect(req, len, out, outlen, si)
const u8 *req;
unsigned long len;
u8 *out;
unsigned *outlen;
int si;
{
    unsigned off, n, i;
    char path[MAXPATH], *share;
    struct tree *t = 0;
    struct share *sh = 0;
    int pipe;
    if (len < 72 || get16(req + 64) != 9) return ST_INVALID;
    off = get16(req + 68); n = get16(req + 70);
    if (off < 72 || !bounds(off, n, (unsigned)len)) return ST_INVALID;
    if (smb_path(req + off, n, path, sizeof(path))) return ST_BAD_NETWORK_NAME;
    share = strrchr(path, '\\');
    if (!share || !share[1]) return ST_BAD_NETWORK_NAME;
    share++;
    if (name_equal(share, "IPC$")) pipe = 1;
    else {
        pipe = 0;
        sh = share_find(share);
        if (!sh) return ST_BAD_NETWORK_NAME;
    }
    for (i = 0; i < MAXTREES; i++) if (!c.trees[i].used) { t = &c.trees[i]; break; }
    if (!t && reclaim(si)) for (i = 0; i < MAXTREES; i++) if (!c.trees[i].used) { t = &c.trees[i]; break; }
    if (!t) return ST_INSUFFICIENT;
    t->used = 1; t->pipe = pipe; t->share = sh; t->sess = si; t->id = 0x100UL + (u32)i;
    put32(out + 36, t->id);
    put16(out + 64, 16);
    out[66] = pipe ? 2 : 1;               /* share type: pipe / disk */
    out[67] = 0;
    put32(out + 68, 0);                   /* share flags */
    put32(out + 72, 0);                   /* capabilities */
    /* the maximal access of the tree: a Mac decides read-only from this (Windows ignores it), so it must follow the share's mode */
    put32(out + 76, (pipe || (sh && sh->writable)) ? FULL_ACCESS : READ_ACCESS);
    *outlen = 16;
    return ST_OK;
}

static u32
cmd_tree_disconnect(req, len, out, outlen, tree)
const u8 *req;
unsigned long len;
u8 *out;
unsigned *outlen;
struct tree *tree;
{
    int i;
    if (len < 68 || get16(req + 64) != 4) return ST_INVALID;
    for (i = 0; i < MAXOPENS; i++) if (c.opens[i].used && c.opens[i].tree == (int)(tree - c.trees)) close_open(&c.opens[i]);
    rpc_close_tree(tree->id);
    tree->used = 0;
    put16(out + 64, 4); put16(out + 66, 0);
    *outlen = 4;
    return ST_OK;
}

/* ---- CREATE / CLOSE -------------------------------------------------- */

static void
put_attrs_block(p, i)
u8 *p;
struct fsb_info *i;
{
    put_times(p, i);
    put64(p + 32, i->alloc, 0);
    put64(p + 40, i->size, 0);
    put32(p + 48, attrs(i));
    put32(p + 52, 0);
}

/* ---- create contexts: AAPL (macOS), MxAc, QFid ------------------------ */

struct ctxreq { int mxac, qfid, aapl; u32 bitmap, caps; const u8 *ea; unsigned ealen; int hasea; };

/* The EAs a client sends (docs/smb-acp.md): the server takes the DEC-ODS-1 EA and no other. */
#define ST_EAS_NOT_SUPPORTED 0xc000004fUL
#define ST_EA_TOO_LARGE 0xc0000050UL
#define ST_INVALID_EA_NAME 0x80000013UL
#define ST_EA_LIST_INCONSISTENT 0x80000014UL
#define ST_NO_EAS 0xc0000052UL
static u32 ea_policy PROTO((const struct share *, const u8 *, unsigned, struct ods_ea *, int *));
static u32 ea_new_file PROTO((struct openfile *, const struct ods_ea *));
static struct openfile *find_writer PROTO((int, const char *));

static u32
parse_contexts(req, len, cr)
const u8 *req;
unsigned long len;
struct ctxreq *cr;
{
    u32 co = get32(req + 112), cl = get32(req + 116), next, dl;
    unsigned pos, end, i, nameoff, namelen, dataoff, avail;
    const u8 *x;
    memset((char *)cr, 0, sizeof(*cr));
    if (!cl) return ST_OK;
    if (co < 120 || co > len || cl > len - co || (co & 7UL)) return ST_INVALID;
    pos = (unsigned)co; end = (unsigned)(co + cl);
    for (i = 0; ; i++) {
        if (i >= 16 || !bounds(pos, 16, end)) return ST_INVALID;
        x = req + pos; next = get32(x); avail = end - pos;
        if (next) {
            if (next < 16 || next > avail || (next & 7UL)) return ST_INVALID;
            avail = (unsigned)next;
        }
        nameoff = get16(x + 4); namelen = get16(x + 6); dataoff = get16(x + 10); dl = get32(x + 12);
        if (nameoff < 16 || !bounds(nameoff, namelen, avail) || dl > avail ||
            (dl && (dataoff < 16 || !bounds(dataoff, (unsigned)dl, avail)))) return ST_INVALID;
        if (namelen == 4) {
            if (!memcmp(x + nameoff, "AAPL", 4)) {
                if (dl == 24 && get32(x + dataoff) == 1UL) {      /* server query; other commands are ignored */
                    cr->aapl = 1;
                    cr->bitmap = get32(x + dataoff + 8) & 7UL;
                    cr->caps = get32(x + dataoff + 16) & 21UL;   /* read-dir-attr (1), unix (4), v2 (16) */
                }
            } else if (!memcmp(x + nameoff, "MxAc", 4)) cr->mxac = 1;
            else if (!memcmp(x + nameoff, "QFid", 4)) cr->qfid = 1;
            else if (!memcmp(x + nameoff, "ExtA", 4)) { cr->hasea = 1; cr->ea = dl ? x + dataoff : (const u8 *)""; cr->ealen = (unsigned)dl; }
        }
        if (!next) break;
        pos += (unsigned)next;
    }
    return ST_OK;
}

/* Header and name of a context at p; its data (dlen bytes) starts at p + 24.
 * Returns the context's size, a multiple of 8. */
static unsigned
add_ctx(p, name, dlen)
u8 *p;
const char *name;
unsigned dlen;
{
    unsigned size = (24 + dlen + 7) & ~7U;
    memset(p, 0, size);
    put16(p + 4, 16); put16(p + 6, 4); put16(p + 10, 24);
    put32(p + 12, dlen);
    memcpy(p + 16, name, 4);
    return size;
}

/* The response contexts, chained MxAc, QFid, AAPL. */
static unsigned
build_contexts(p, cr, tree, info)
u8 *p;
struct ctxreq *cr;
struct tree *tree;
struct fsb_info *info;
{
    unsigned pos = 0, prev = 0, sz, n, mlen;
    int have = 0;
    const char *model;
    u32 access = (tree->share && tree->share->writable) ? FULL_ACCESS : READ_ACCESS;
    if (cr->mxac) {
        sz = add_ctx(p + pos, "MxAc", 8);
        put32(p + pos + 24, 0UL); put32(p + pos + 28, access);          /* QueryStatus, MaximalAccess */
        if (have) put32(p + prev, (u32)(pos - prev));
        prev = pos; pos += sz; have = 1;
    }
    if (cr->qfid) {
        sz = add_ctx(p + pos, "QFid", 32);
        put64(p + pos + 24, info->id_lo, info->id_hi);                   /* DiskFileId */
        put64(p + pos + 32, tree->id, 0UL);                              /* VolumeId */
        if (have) put32(p + prev, (u32)(pos - prev));
        prev = pos; pos += sz; have = 1;
    }
    if (cr->aapl) {
        model = cfg.model ? cfg.model : "VMS";
        mlen = (unsigned)strlen(model);
        if (mlen > 31) mlen = 31;
        mlen *= 2;
        n = 16 + ((cr->bitmap & 1UL) ? 8 : 0) + ((cr->bitmap & 2UL) ? 8 : 0) + ((cr->bitmap & 4UL) ? 8 + ((mlen + 7) & ~7U) : 0);
        sz = add_ctx(p + pos, "AAPL", n);
        put32(p + pos + 24, 1UL);                                         /* server query reply */
        put32(p + pos + 32, cr->bitmap);                                  /* reply bitmap = what was asked */
        n = 40;
        if (cr->bitmap & 1UL) { put32(p + pos + n, cr->caps); n += 8; }  /* server capabilities */
        if (cr->bitmap & 2UL) n += 8;                                     /* volume capabilities: none claimed */
        if (cr->bitmap & 4UL) {                                           /* model string (the Mac's icon) */
            put32(p + pos + n + 4, (u32)mlen);
            utf16_encode(p + pos + n + 8, model, mlen + 2);
            n += 8 + ((mlen + 7) & ~7U);
        }
        if (have) put32(p + prev, (u32)(pos - prev));
        prev = pos; pos += sz; have = 1;
        c.apple = 1; c.apple_caps = cr->caps;
    }
    return pos;
}

/* The parent of a path to create must be an existing directory. */
static u32
parent_ok(path)
const char *path;
{
    char parent[MAXPATH];
    struct fsb_info pi;
    const char *slash = strrchr(path, '\\');
    u32 s;
    if (!slash) return ST_OK;                            /* the share root */
    memcpy(parent, path, (unsigned)(slash - path)); parent[slash - path] = 0;
    s = fsb_stat(parent, &pi);
    if (s == ST_NOT_FOUND) return ST_PATH_NOT_FOUND;
    if (s == ST_OK && !pi.is_dir) return ST_NOT_A_DIRECTORY;
    return s;
}

/* What a client sees of a file that is staged and not yet published. */
static u32
new_info(path, info)
const char *path;
struct fsb_info *info;
{
    const char *leaf = strrchr(path, '\\');
    static u32 serial;
    memset((char *)info, 0, sizeof(*info));
    strncpy(info->name, leaf ? leaf + 1 : path, sizeof(info->name) - 1);
    info->ctime = info->mtime = fsb_now();
    info->id_lo = 0x7f000000UL + ++serial; info->id_hi = 1;
    return ST_OK;
}

/* ---- file times (docs/smbd.md section 9.5) -------------------------------------------------------------------------------------------------------------------- */

/* FILETIME (100 ns since 1601 UTC) as UTC unix seconds; 0 if it is before 1970 or beyond 2038 (what our long holds): such a time is not stored. Long division by 10^7 byte
 * by byte (there is no 64-bit integer in VAX C): r stays below 10^7 * 256. */
static long
ft_unix(lo, hi)
u32 lo, hi;
{
    u32 r = 0, q = 0, b;
    u8 by[8];
    unsigned i;
    if (hi < 0x019DB1DEUL || (hi == 0x019DB1DEUL && lo < 0xD53E8000UL)) return 0L;      /* 1970-01-01 = 0x019DB1DED53E8000 */
    {   u32 l2 = lo - 0xD53E8000UL, h2 = hi - 0x019DB1DEUL - (lo < 0xD53E8000UL ? 1UL : 0UL);
        by[0] = (u8)(h2 >> 24); by[1] = (u8)(h2 >> 16); by[2] = (u8)(h2 >> 8); by[3] = (u8)h2;
        by[4] = (u8)(l2 >> 24); by[5] = (u8)(l2 >> 16); by[6] = (u8)(l2 >> 8); by[7] = (u8)l2;
    }
    for (i = 0; i < 8; i++) {
        r = (r << 8) | by[i];
        b = r / 10000000UL; r %= 10000000UL;
        if (i < 4) { if (b) return 0L; }
        else q = (q << 8) | b;
    }
    return q > 0x7fffffffUL ? 0L : (long)q;
}

/* a signed 64-bit value below -2 (MS-FSA 2.1.5.15.2: STATUS_INVALID_PARAMETER) */
static int
ft_below(lo, hi)
u32 lo, hi;
{
    return hi >= 0x80000000UL && !(hi == 0xffffffffUL && lo >= 0xfffffffeUL);
}

static int
times_valid(b)
const u8 *b;
{
    return !(ft_below(get32(b), get32(b + 4)) || ft_below(get32(b + 8), get32(b + 12)) || ft_below(get32(b + 16), get32(b + 20)) || ft_below(get32(b + 24), get32(b + 28)));
}

/* FileBasicInformation on an open (b: 36 bytes, valid): the creation and write times a client sets are kept for the close. 0 leaves a time; the write time -1
 * freezes (the later writes on the handle do not move it: the value to apply is the one the file has when -1 arrives) and -2 resumes (MS-FSCC 2.4.7); for the
 * creation time -1 and -2 mean nothing (it is never changed by I/O). The access and change times are not stored: Files-11 has no such fields (they read back
 * as the revision date), and the attributes are accepted and ignored. */
static void
note_times(o, b)
struct openfile *o;
const u8 *b;
{
    u32 cl = get32(b), ch = get32(b + 4), wl = get32(b + 16), wh = get32(b + 20);
    long t;
    if (ch < 0x80000000UL && (cl | ch)) {
        t = ft_unix(cl, ch);
        if (t > 0) { o->tc = t; o->tmask |= 1U; o->info.ctime = t; }
    }
    if (wh == 0xffffffffUL && wl == 0xffffffffUL) {
        if (!(o->tmask & 2U)) { o->tw = o->info.mtime > 0 ? o->info.mtime : fsb_now(); o->tmask |= 2U; o->tauto = 1; }
        o->tfrz = 1;
    } else if (wh == 0xffffffffUL && wl == 0xfffffffeUL) {
        if (o->tfrz && o->tauto) o->tmask &= ~2U;
        o->tfrz = 0; o->tauto = 0;
    } else if (wh < 0x80000000UL && (wl | wh)) {
        t = ft_unix(wl, wh);
        if (t > 0) { o->tw = t; o->tmask |= 2U; o->tauto = 0; o->info.mtime = t; }
    }
}

/* The open of this connection that writes the file of a path (a staged new file or replacement, or an edit in place): the times a client sets by the name of a file
 * it is still writing belong to that open, whose close would stamp the revision date after them. */
static struct openfile *
find_writer(tree_idx, path)
int tree_idx;
const char *path;
{
    int i;
    for (i = 0; i < MAXOPENS; i++) {
        struct openfile *m = &c.opens[i];
        if (m->used && m->can_write && !m->alias && !m->sink && !m->is_dir && m->tree == tree_idx && name_equal(m->path, path)) return m;
    }
    return (struct openfile *)0;
}

static struct openfile *
alias_master(o)
struct openfile *o;
{
    struct openfile *m = &c.opens[o->ali_slot];
    return (m->used && m->gen == o->ali_gen) ? m : (struct openfile *)0;
}

static u32
create_alias(tree, m, path, out, outlen)
struct tree *tree;
struct openfile *m;
const char *path;
u8 *out;
unsigned *outlen;
{
    struct openfile *o;
    unsigned i;
    int slot = -1;
    for (i = 0; i < MAXOPENS; i++) if (!c.opens[i].used) { slot = (int)i; break; }
    if (slot < 0 && reclaim(tree->sess)) for (i = 0; i < MAXOPENS; i++) if (!c.opens[i].used) { slot = (int)i; break; }
    if (slot < 0) return ST_INSUFFICIENT;
    o = &c.opens[slot];
    memset((char *)o, 0, sizeof(*o));
    o->used = 1; o->gen = c.next_gen++; o->tree = (int)(tree - c.trees); o->share = tree->share;
    o->alias = 1; o->ali_slot = (int)(m - c.opens); o->ali_gen = m->gen;
    strcpy(o->path, path);
    o->info = m->info;
    memset(out + 64, 0, 88);
    put16(out + 64, 89);
    put32(out + 68, 1UL);                                /* FILE_OPENED */
    put_attrs_block(out + 72, &o->info);
    make_fid(o, slot, out + 128);
    memcpy(c.chain_fid, out + 128, 16); c.chain_fid_ok = 1;
    *outlen = 89; out[152] = 0;
    return ST_OK;
}

/* An attribute stream created by a Mac ("file:com.apple.provenance"): an open with no file behind it, which the base file does not
 * need (macOS writes its extended attributes while the new file is still staged, not yet there).  WRITE is accepted and dropped,
 * READ is empty, SET_INFO is accepted and ignored (so a delete-on-close or an end of file set on the stream never reaches the file),
 * CLOSE needs nothing.  Attributes of the stream are not stored: a copy loses them, it does not fail. */
static u32
create_sink(tree, path, out, outlen)
struct tree *tree;
const char *path;
u8 *out;
unsigned *outlen;
{
    struct openfile *o;
    struct fsb_info info;
    unsigned i;
    int slot = -1;
    for (i = 0; i < MAXOPENS; i++) if (!c.opens[i].used) { slot = (int)i; break; }
    if (slot < 0 && reclaim(tree->sess)) for (i = 0; i < MAXOPENS; i++) if (!c.opens[i].used) { slot = (int)i; break; }
    if (slot < 0) return ST_INSUFFICIENT;
    o = &c.opens[slot];
    memset((char *)o, 0, sizeof(*o));
    o->used = 1; o->gen = c.next_gen++; o->tree = (int)(tree - c.trees); o->share = tree->share;
    o->sink = 1; o->can_write = 1;
    strcpy(o->path, path);
    memset((char *)&info, 0, sizeof(info));
    info.mtime = info.ctime = fsb_now();
    o->info = info;
    memset(out + 64, 0, 88);
    put16(out + 64, 89);
    put32(out + 68, 2UL);                                /* FILE_CREATED */
    put_attrs_block(out + 72, &info);
    make_fid(o, slot, out + 128);
    memcpy(c.chain_fid, out + 128, 16); c.chain_fid_ok = 1;
    *outlen = 89; out[152] = 0;
    return ST_OK;
}

/* ---- share modes (docs/smbd.md 6b) ------------------------------------ */

/* What an open does and what it denies, from its access mask and ShareAccess (MS-FSA 2.1.5.1.2, 2.1.5.1.2.2). Overwriting an existing file counts as writing it,
 * superseding as deleting it. A client of a read-only share cannot keep others from reading. */
static void
share_modes(access, sharing, disp, existed, writable, acc, deny)
u32 access, sharing;
unsigned disp;
int existed, writable, *acc, *deny;
{
    u32 a = access;
    if (a & 0x02000000UL) a |= writable ? 0x00010027UL : 0x00000021UL;          /* MAXIMUM_ALLOWED: all that the share gives */
    if (a & 0x10000000UL) a |= 0x00010027UL;                                    /* GENERIC_ALL */
    if (a & 0x80000000UL) a |= 0x00000001UL;                                    /* GENERIC_READ */
    if (a & 0x40000000UL) a |= 0x00000006UL;                                    /* GENERIC_WRITE */
    if (a & 0x20000000UL) a |= 0x00000020UL;                                    /* GENERIC_EXECUTE */
    if (!writable) a &= ~0x00010006UL;
    if (existed && (disp == 4 || disp == 5)) a |= 0x00000002UL;
    if (existed && disp == 0) a |= 0x00010000UL;
    *acc = ((a & 0x21UL) ? SH_READ : 0) | ((a & 0x06UL) ? SH_WRITE : 0) | ((a & 0x00010000UL) ? SH_DELETE : 0);
    *deny = *acc ? (int)(~sharing & 7UL) : 0;
    if (!writable) *deny &= ~SH_READ;
}

/* Take the share locks of `path` (in the selected share). The SMBD_NO_SHARE_CHECK logical turns the check off. */
static u32
share_take(path, acc, deny, out)
const char *path;
int acc, deny;
struct fsb_sh **out;
{
    char base[MAXPATH], parent[MAXPATH], leaf[96];
    const char *slash, *name;
    u32 dlo, dhi;
    long ver;
    unsigned i, n;
    u32 s;
    *out = 0;
    if (!acc || getenv("SMBD_NO_SHARE_CHECK")) return ST_OK;
    version_split(path, base, sizeof(base), &ver);
    slash = strrchr(base, '\\');
    name = slash ? slash + 1 : base;
    n = slash ? (unsigned)(slash - base) : 0;
    memcpy(parent, base, n); parent[n] = 0;
    s = fsb_dir_id(parent, &dlo, &dhi);                         /* not fsb_stat(): that reads the directory, which a user who may only pass through it cannot */
    if (s != ST_OK) return s;
    for (i = 0; name[i] && i < sizeof(leaf) - 1; i++) leaf[i] = (char)toupper((unsigned char)name[i]);
    if (i && leaf[i - 1] == '.') i--;                           /* "NAME." and "NAME" are one file */
    leaf[i] = 0;
    return fsb_share_open(dlo, dhi, leaf, acc, deny, out);
}

/* The open takes the name `np` (a rename): its share locks go with it. A name that others have open is not replaced (STATUS_ACCESS_DENIED). */
static u32
share_move(o, np, replace)
struct openfile *o;
const char *np;
int replace;
{
    struct fsb_sh *probe, *moved;
    char a[MAXPATH], b[MAXPATH];
    long ver;
    unsigned i;
    u32 s;
    version_split(o->path, a, sizeof(a), &ver);
    version_split(np, b, sizeof(b), &ver);
    for (i = 0; a[i] && toupper((unsigned char)a[i]) == toupper((unsigned char)b[i]); i++) ;
    if (!a[i] && !b[i]) return ST_OK;                           /* the same name (a change of case, or a version of it) */
    if (replace) {                                              /* anybody there at all? */
        s = share_take(np, SH_READ | SH_WRITE | SH_DELETE, SH_READ | SH_WRITE | SH_DELETE, &probe);
        if (s != ST_OK) return s == ST_SHARING ? ST_DENIED : s;
        fsb_share_close(probe);
    }
    s = share_take(np, o->sh_acc, o->sh_deny, &moved);
    if (s != ST_OK) return s == ST_SHARING ? ST_DENIED : s;
    if (o->shlk) fsb_share_close(o->shlk);
    o->shlk = moved;
    return ST_OK;
}

static u32
cmd_create(req, len, out, outlen, tree)
const u8 *req;
unsigned long len;
u8 *out;
unsigned *outlen;
struct tree *tree;
{
    unsigned off, n, disp, opts, i, clen, action = 1;
    u32 access;
    int wr, staged = 0, form, replace = 0;
    long ver;
    char path[MAXPATH], base[MAXPATH], stream[64];
    long stagever = 0;
    struct fsb_info info;
    struct openfile *o = 0;
    struct ctxreq cr;
    u32 s, eas = ST_OK;
    struct ods_ea eae;
    int slot = -1, eahave = 0, existed = 0;
    if (len < 120 || get16(req + 64) != 57) return ST_INVALID;
    off = get16(req + 108); n = get16(req + 110);
    disp = (unsigned)get32(req + 100); opts = (unsigned)get32(req + 104);
    if (n && (off < 120 || !bounds(off, n, (unsigned)len))) return ST_INVALID;
    if (!tree->share) return ST_NOT_FOUND;
    fsb_select(tree->share->fsid);
    if (smb_path_stream(n ? req + off : (const u8 *)"", n, path, sizeof(path), stream, sizeof(stream))) return ST_NAME_INVALID;
    s = parse_contexts(req, len, &cr);
    if (s != ST_OK) return s;
    if (cr.hasea) {                                      /* ExtA: it matters only if this create makes a file (an open of an existing file ignores it) */
        eas = ea_policy(tree->share, cr.ea, cr.ealen, &eae, &eahave);
    }
    /* The stream namespace is empty: only the default stream exists. A Mac probes "file:AFP_AfpInfo"
     * and "file:com.apple.FinderInfo"; open (and overwrite) say not found. A create is a sink for a Mac on a
     * writable share (macOS cp copies extended attributes as streams, and fails if that is refused: the copy
     * is cut off after it truncated the destination); for any other client it is denied, an alternate data
     * stream would be lost without its knowing. */
    if (stream[0] && strcmp(stream, "$DATA") && strcmp(stream, ":$DATA")) {
        if (disp == 1 || disp == 4) return ST_NOT_FOUND;
        if (!c.apple || !tree->share->writable || (opts & 0x1UL)) return ST_DENIED;
        return create_sink(tree, path, out, outlen);
    }
    wr = tree->share->writable;
    access = get32(req + 88);
    if (wr && disp == 1 && !(access & 0xF0000027UL) && !(opts & 0x1UL)) {          /* an open for attributes only (no data, append, execute, delete or generic access; READ_CONTROL and the attribute bits are fine) of a name this connection is writing */
        struct openfile *m = find_writer((int)(tree - c.trees), path);               /*   (macOS cp -p sets the times by name before it closes the file, which is not there yet) */
        if (m && (!(access & 0x00010000UL) || m->staged)) return create_alias(tree, m, path, out, outlen);   /* with DELETE (a rename: rsync renames its temporary file before macOS closes it) only a file that is staged */
    }
    if ((opts & OPT_DELETE_ON_CLOSE) && !wr) return ST_DENIED;
    /* Versions (docs/smbd.md section 9.4). A plain name is the newest version and the whole file; "name;n",
     * ";" and ";0" (newest), ";-1" (oldest) name one version. The disposition decides what a write
     * does to the versions:
     *   new name, or FILE_CREATE of "name;" / "name;0"   a new file / the next version
     *   FILE_SUPERSEDE of a plain name                    the next version, the older ones stay
     *   FILE_OVERWRITE(_IF), open and write               the same version, replaced
     *   "name;n" missing, creating disposition            exactly version n
     * `stagever` is the number a stage is published as: 0 = the next version, n = exactly n. */
    form = version_split(path, base, sizeof(base), &ver);
    if (form == VF_ALL || (form != VF_NONE && (opts & 0x1UL))) return ST_NAME_INVALID;    /* a directory has no versions */
    s = fsb_stat(path, &info);
    if (s == ST_DENIED && !path[0] && disp == 1 && !(access & ~0x00120080UL)) {      /* attributes only, of a root the user may pass through but not read: enough */
        u32 lo, hi;                                                     /* to ask about the volume (SHOW DEVICE is open to all). Nothing of the directory is told. */
        if (fsb_dir_id(path, &lo, &hi) == ST_OK) {
            memset((char *)&info, 0, sizeof(info));
            info.is_dir = 1; info.id_lo = lo; info.id_hi = hi;
            s = ST_OK;
        }
    }
    if (s != ST_OK && !path[0]) {                                       /* the share root itself: say why, the client only sees a status */
        fprintf(stderr, "smbd: share %s: cannot open the root: status %08lX%s\n", tree->share->name, (unsigned long)s,
            s == ST_DENIED ? " (access denied to the logged-on VMS user)" : "");
        log_flush(stderr);
    }
    if (s != ST_OK) {
        if (disp == 1 || disp == 4 || s != ST_NOT_FOUND) return s;     /* opening what is not there; or a missing directory */
        if (!wr) return ST_DENIED;                                      /* creating needs a writable share */
        if (form == VF_OLDEST) return ST_NAME_INVALID;                  /* ";-1" names what exists */
        s = fsb_check_name(path);
        if (s != ST_OK) return s;
        s = parent_ok(base);
        if (s != ST_OK) return s;
        action = 2;                                                     /* FILE_CREATED */
        if (eas != ST_OK) return eas;                                   /* a create with an EA we cannot store fails, nothing is made */
        if (opts & 0x1UL) {                                             /* a new directory */
            s = fsb_mkdir(path);
            if (s != ST_OK) return s;
            s = fsb_stat(path, &info);
            if (s != ST_OK) return s;
        } else {
            if (form == VF_NUM) stagever = ver;                          /* exactly that version */
            s = new_info(path, &info);
            staged = 1;
        }
    } else {
        long cur = form == VF_NONE ? 0L : fsb_version(path);
        existed = 1;            /* the version a qualified name resolved to */
        if (disp == 2 && (form == VF_NONE || form == VF_NUM || form == VF_OLDEST)) return ST_COLLISION;   /* FILE_CREATE on an existing name */
        if (disp == 2 || disp == 0 || disp == 4 || disp == 5) {         /* a new stage replaces the file (or adds a version) at close */
            if (!wr || info.is_dir) return ST_DENIED;
            if (opts & 0x1UL) return ST_NOT_A_DIRECTORY;
            if (eas != ST_OK) return eas;                               /* a new stage is a new file: the same rule */
            if (disp == 4 || disp == 5 || (disp == 0 && (form == VF_NUM || form == VF_OLDEST))) {
                long n = cur ? cur : fsb_version(path);                 /* replace this version, keep its number */
                if (n > 0) { stagever = n; replace = 1; }
            }
            action = disp == 2 ? 2 : (disp == 0 ? 0 : 3);
            s = new_info(path, &info);
            staged = 1;
        } else {
            if (info.is_dir && (opts & 0x40UL)) return ST_IS_A_DIRECTORY;
            if (!info.is_dir && (opts & 0x01UL)) return ST_NOT_A_DIRECTORY;
            if (cur > 0 && form != VF_NUM && strlen(base) + 8 < sizeof(path))
                sprintf(path, "%s;%ld", base, cur);                     /* later operations act on this very version */
        }
    }
    for (i = 0; i < MAXOPENS; i++) if (!c.opens[i].used) { slot = (int)i; break; }
    if (slot < 0 && reclaim(tree->sess)) for (i = 0; i < MAXOPENS; i++) if (!c.opens[i].used) { slot = (int)i; break; }
    if (slot < 0) return ST_INSUFFICIENT;
    o = &c.opens[slot];
    memset((char *)o, 0, sizeof(*o));
    o->used = 1; o->gen = c.next_gen++; o->tree = (int)(tree - c.trees); o->share = tree->share;
    o->is_dir = info.is_dir; o->info = info;
    o->can_write = wr && (access & WRITE_BITS) != 0;
    o->acc = access;
    o->delete_pending = (opts & OPT_DELETE_ON_CLOSE) != 0;
    strcpy(o->path, path);
    share_modes(access, get32(req + 96), disp, existed, wr, &o->sh_acc, &o->sh_deny);
    s = share_take(o->path, o->sh_acc, o->sh_deny, &o->shlk);       /* before anything is made or opened */
    if (s != ST_OK) { memset((char *)o, 0, sizeof(*o)); return s; }
    if (staged) {
        s = wview_new(base, stagever, replace, &o->wv);
        if (s == ST_OK && replace) wview_truncated(o->wv);       /* an overwrite open: replaced from empty */
        o->staged = 1; o->can_write = 1;
        if (s == ST_OK && eahave) {                      /* the EA of the create states the format before the data */
            s = ea_new_file(o, &eae);
            if (s != ST_OK) { wview_close(o->wv, 0); o->wv = 0; }
        }
    } else if (info.is_dir) s = ST_OK;                   /* directory handle opened on first query */
    else {
        o->text = view_is_text(&info);
        if (o->sh_deny & SH_WRITE) fsb_deny_write(1);   /* an open that denies writers keeps local programs from writing too (until a write: edit_open) */
        s = view_open(path, &info, &o->v); o->info = info;
        fsb_deny_write(0);
    }
    if (s != ST_OK) { if (o->shlk) fsb_share_close(o->shlk); memset((char *)o, 0, sizeof(*o)); return s; }
    memset(out + 64, 0, 88);
    put16(out + 64, 89);
    put32(out + 68, (u32)action);                        /* FILE_OPENED / SUPERSEDED / CREATED / OVERWRITTEN */
    put_attrs_block(out + 72, &info);
    make_fid(o, slot, out + 128);
    memcpy(c.chain_fid, out + 128, 16); c.chain_fid_ok = 1;
    clen = (cr.mxac || cr.qfid || cr.aapl) ? build_contexts(out + 152, &cr, tree, &info) : 0;
    if (clen) { put32(out + 144, 152UL); put32(out + 148, (u32)clen); *outlen = 88 + clen; }
    else { *outlen = 89; out[152] = 0; }
    return ST_OK;
}

static u32
cmd_close(req, len, out, outlen, fid)
const u8 *req;
unsigned long len;
u8 *out;
unsigned *outlen;
const u8 *fid;
{
    struct openfile *o;
    struct wview *wv;
    unsigned flags;
    char path[MAXPATH];
    int del, publish, fsid, staged, wtext = 0;
    struct fsb_fattr pa;
    unsigned pmask, tmask;
    long tc, tw;
    u32 s = ST_OK, canon = 0;
    if (len < 88 || get16(req + 64) != 24) return ST_INVALID;
    flags = get16(req + 66);
    o = find_open(fid);
    if (!o) return ST_FILE_CLOSED;
    memset(out + 64, 0, 60);
    put16(out + 64, 60);
    if (flags & 1) { put16(out + 66, 1); put_attrs_block(out + 72, &o->info); }
    fsid = o->share->fsid;
    fsb_select(fsid);
    wv = o->wv; o->wv = 0;
    publish = !o->delete_pending;                        /* a staged file deleted on close is just discarded */
    del = o->delete_pending && !o->staged;
    strcpy(path, o->path);
    pa = o->pa; pmask = o->pmask; staged = o->staged;
    tc = o->tc; tw = o->tw; tmask = o->tmask;
    if (!o->is_dir && o->v) { view_close(o->v); o->v = 0; }
    if (wv) s = wview_close2(wv, publish, &canon, &wtext);   /* publish a stage (a new version on VMS), or close an edit */
    if (s == ST_OK && !del && pmask && !staged) fsb_set_fattr(path, &pa, pmask);   /* the EA that came while the file was written: its header now (a refusal is not an error of the close) */
    if (s == ST_OK && !del && tmask && !o->alias && !o->sink)    /* the times the client set: now, because the close of the data handle stamped the revision date (best effort: a refusal is not an error of the close) */
        fsb_set_times(path, (tmask & 1U) ? tc : 0L, (tmask & 2U) ? tw : 0L);
    if (s == ST_OK && !del && wtext) {                   /* a text file this server just wrote: its canonical size is known exactly, so a listing never needs a pass over it (docs/smbd.md section 9.3) */
        struct fsb_info fi;
        if (fsb_stat(path, &fi) == ST_OK && !fi.is_dir) tsize_put(fsb_volkey(), &fi, canon, 1);
        if (flags & 1) {                                 /* the attributes of the close: the size a stat or a read will give from now on, not the bytes the client sent (LF or CR alone become CR LF) */
            o->info.size = canon; o->info.alloc = (u32)(((unsigned long)canon + 511UL) & ~511UL);
            put_attrs_block(out + 72, &o->info);
            /* What the client holds in its cache is what it sent, not what the file now reads. macOS keeps that cache if the size and write time of the next
             * open are the ones of this reply, and fills the longer size with NULs. So the write time here is 100 ns off: no later answer (whole seconds) has it,
             * and the client reads the file again. The low word of a whole second in FILETIME is even: adding 1 does not carry. */
            put32(out + 72 + 16, get32(out + 72 + 16) | 1UL);
        }
    }
    {
        struct fsb_sh *held = o->shlk;                   /* nobody opens a file between its last close and its deletion */
        o->shlk = 0;
        close_open(o);
        if (s == ST_OK && del) s = fsb_delete(path);
        if (held) fsb_share_close(held);
    }
    c.chain_fid_ok = 0;
    *outlen = 60;
    return s;
}

/* ---- WRITE / FLUSH --------------------------------------------------- */

/* The first write to an existing file: the handle that writes it in place (a text file: that appends to it). An open that denies writers was read through an RMS
 * open that shares no writing, which would refuse this one as well: that read handle is given up first, and the writing handle shares no writing in its turn
 * (a raw file; the appending handle of a text file shares as it always did). */
static u32
edit_open(o)
struct openfile *o;
{
    struct fsb_info info;
    int deny = (o->sh_deny & SH_WRITE) != 0, had = o->v != 0;
    u32 s, got = 0;
    u8 *tail = 0;
    if (o->text && o->v && o->info.size) {               /* the end of the text as the client reads it, before anything else is opened: its write may repeat it */
        u32 n = o->info.size < 65536UL ? o->info.size : 65536UL;
        tail = (u8 *)malloc((unsigned)n);
        while (tail && got < n) {
            long r = view_read(o->v, o->info.size - n + got, tail + got, (unsigned)(n - got));
            if (r <= 0) break;
            got += (u32)r;
        }
        if (got != n) got = 0;
    }
    if (deny && had) { view_close(o->v); o->v = 0; }
    if (deny) fsb_deny_write(1);
    if (o->text) s = wview_append(o->path, o->info.size, &o->wv);
    else s = wview_edit(o->path, &o->wv);
    fsb_deny_write(0);
    if (s != ST_OK) o->wv = 0;
    if (deny && had) {                                   /* the read handle again: shared with our writer, or (no writer) as restrictive as it was */
        info = o->info;
        if (s != ST_OK) fsb_deny_write(1);
        if (view_open(o->path, &info, &o->v) != ST_OK) o->v = 0;
        fsb_deny_write(0);
    }
    if (s == ST_OK && got) wview_tail(o->wv, tail, (unsigned)got);
    free(tail);
    return s;
}

static void
size_after_write(o)
struct openfile *o;
{
    o->info.size = wview_size(o->wv);
    o->info.alloc = (o->info.size + 511UL) & ~511UL;
    o->info.mtime = (o->tmask & 2U) ? o->tw : fsb_now();
}

static void
reopen_view(o)
struct openfile *o;
{
    struct fsb_info info;
    if (!o->v || o->text || o->staged || o->is_dir) return;
    if (fsb_stat(o->path, &info) != ST_OK) return;
    view_close(o->v);
    o->v = 0;
    if (view_open(o->path, &info, &o->v) != ST_OK) o->v = 0;
}

/* An existing file about to be changed in place: hold the records of the range until write_done. */
static u32
write_guard(o, off, n)
struct openfile *o;
u32 off, n;
{
    struct u64x first, last;
    if (o->staged || !n || (!o->info.id_lo && !o->info.id_hi)) return ST_OK;       /* a stage is invisible to everyone else */
    if (!o->guard && fsb_lock_attach(o->info.id_lo, o->info.id_hi, o->path, &o->guard) != ST_OK) { o->guard = 0; return ST_INSUFFICIENT; }
    u64_set(&first, 0UL, off); u64_set(&last, 0UL, off + (n - 1));
    return fsb_lock_guard(o->guard, &first, &last);
}

static void
write_done(o)
struct openfile *o;
{
    if (o->guard) fsb_lock_unguard(o->guard);
}

static u32
cmd_write(req, len, out, outlen, fid)
const u8 *req;
unsigned long len;
u8 *out;
unsigned *outlen;
const u8 *fid;
{
    struct openfile *o;
    u32 count, off_lo, off_hi, s;
    unsigned dataoff;
    if (len < 112 || get16(req + 64) != 49) return ST_INVALID;
    dataoff = get16(req + 66); count = get32(req + 68);
    off_lo = get32(req + 72); off_hi = get32(req + 76);
    o = find_open(fid);
    if (!o) return ST_FILE_CLOSED;
    if (o->is_dir) return ST_IS_A_DIRECTORY;
    if (!o->share->writable || !o->can_write) return ST_DENIED;
    if (count > XFER || (count && (dataoff < 112 || !bounds(dataoff, (unsigned)count, (unsigned)len)))) return ST_INVALID;
    if (o->sink) {                                       /* an attribute stream: the data are dropped, all of them are counted */
        put16(out + 64, 17);
        put32(out + 68, count);
        *outlen = 16;
        return ST_OK;
    }
    if (off_hi || (u32)(off_lo + count) < off_lo) return ST_DISK_FULL;      /* beyond 4 GB: not supported */
    fsb_select(o->share->fsid);
    s = lockchk(o, off_lo, count, 1);                    /* a lock of another open on the range (a shared one of this open too) refuses the write */
    if (s != ST_OK) return s;
    if (!o->wv) {                                        /* an existing file opened for write */
        /* record files are replaced (overwrite), not patched; a write at the end of the stream, or one that repeats its end and goes on, adds records */
        if (o->text && off_lo > o->info.size) return ST_NOT_SUPPORTED;
        s = edit_open(o);
        if (s != ST_OK) return s;
    }
    if (count) {
        u32 before = o->info.size;
        s = write_guard(o, off_lo, count);
        if (s != ST_OK) return s;
        s = wview_write(o->wv, off_lo, req + dataoff, (unsigned)count);
        write_done(o);
        if (s == ST_INVALID && o->text && !o->staged) s = ST_NOT_SUPPORTED;     /* it would change records */
        if (s != ST_OK) {
            if (cfg.verbose) { printf("smbd: write refused: offset %lu length %lu of %lu%s\n", (unsigned long)off_lo, (unsigned long)count, (unsigned long)o->info.size, o->text ? " (text)" : ""); log_flush(stdout); }
            return s;
        }
        size_after_write(o);
        if (o->info.size > before) reopen_view(o);       /* the read view of this open keeps the end of file it was opened with (RMS): a read of what was just appended needs a new one */
    }
    put16(out + 64, 17);
    put32(out + 68, count);
    *outlen = 16;
    return ST_OK;
}

static u32
cmd_flush(req, len, out, outlen, fid)
const u8 *req;
unsigned long len;
u8 *out;
unsigned *outlen;
const u8 *fid;
{
    struct openfile *o;
    u32 s;
    if (len < 88 || get16(req + 64) != 24) return ST_INVALID;
    o = find_open(fid);
    if (!o) return ST_FILE_CLOSED;
    if (o->wv) {
        fsb_select(o->share->fsid);
        s = wview_flush(o->wv);
        if (s != ST_OK) return s;
    }
    put16(out + 64, 4); put16(out + 66, 0);
    *outlen = 4;
    return ST_OK;
}

/* ---- READ ------------------------------------------------------------ */

static u32
cmd_read(req, len, out, outlen, fid)
const u8 *req;
unsigned long len;
u8 *out;
unsigned *outlen;
const u8 *fid;
{
    struct openfile *o;
    u32 want, off_lo, off_hi, min;
    long got;
    if (len < 112 || get16(req + 64) != 49) return ST_INVALID;
    want = get32(req + 68); off_lo = get32(req + 72); off_hi = get32(req + 76);
    min = get32(req + 96);
    o = find_open(fid);
    if (!o) return ST_FILE_CLOSED;
    if (o->sink) return ST_EOF;                          /* an attribute stream holds nothing */
    if (o->is_dir) return ST_IS_A_DIRECTORY;
    if (!o->v) return ST_DENIED;                         /* a staged file is not readable until it is published */
    if (want > XFER) want = XFER;
    if (off_hi || off_lo >= o->info.size) return ST_EOF;
    if (want > o->info.size - off_lo) want = o->info.size - off_lo;
    fsb_select(o->share->fsid);
    if (lockchk(o, off_lo, want, 0) != ST_OK) return ST_FILE_LOCK_CONFLICT;       /* an exclusive lock of another open */
    got = view_read(o->v, off_lo, out + 80, (unsigned)want);
    if (got < 0) return ST_IO_DEVICE_ERROR;
    if (got == 0) return ST_EOF;
    if ((u32)got < min) return ST_EOF;
    put16(out + 64, 17);
    out[66] = 80; out[67] = 0;
    put32(out + 68, (u32)got); put32(out + 72, 0); put32(out + 76, 0);
    *outlen = 16 + (unsigned)got;
    return ST_OK;
}

/* ---- QUERY_DIRECTORY ------------------------------------------------- */

static unsigned
dir_fixed(cls)
unsigned cls;
{
    switch (cls) {
    case 1: return 64;
    case 2: return 68;
    case 3: return 94;
    case 12: return 12;
    case 37: return 104;
    case 38: return 80;
    }
    return 0;
}

static int
has_wild(p)
const char *p;
{
    for (; *p; p++) if (*p == '*' || *p == '?' || *p == '<' || *p == '>' || *p == '\"') return 1;
    return 0;
}

/* Next entry for the scan: "." and ".." (not at the root), then the backend. */
static u32
next_entry(o, info)
struct openfile *o;
struct fsb_info *info;
{
    u32 s;
    char p[MAXPATH];
    if (o->pend_valid) { *info = o->pend; o->pend_valid = 0; return ST_OK; }
    if (o->literal) {                                   /* Finder probes every name this way */
        if (o->lit_done) return ST_NO_MORE;
        o->lit_done = 1;
        if (strlen(o->path) + strlen(o->pattern) + 2 >= sizeof(p)) return ST_NO_MORE;
        if (o->path[0]) { strcpy(p, o->path); strcat(p, "\\"); strcat(p, o->pattern); }
        else strcpy(p, o->pattern);
        s = fsb_stat(p, info);
        if (s == ST_IO_DEVICE_ERROR) return s;
        if (s != ST_OK) {                                /* a new file this connection is still writing is not on disk yet: answer its name lookup from the writer, as CREATE does */
            struct openfile *m = find_writer(o->tree, p);   /* (macOS looks the name up while cp writes, caches "no such file" and fails the stat after cp) */
            if (!m || !m->staged) return ST_NO_MORE;
            *info = m->info;
            strncpy(info->name, o->pattern, sizeof(info->name) - 1); info->name[sizeof(info->name) - 1] = 0;
            return ST_OK;
        }
        return ST_OK;
    }
    while (o->dots < 2) {
        int which = o->dots++;
        if (!o->path[0]) continue;                       /* no dot entries at the root */
        *info = o->info; strcpy(info->name, which ? ".." : ".");
        if (wild_match(o->pattern, info->name)) return ST_OK;
    }
    if (!o->h) return ST_NO_MORE;                       /* a "." or ".." pattern: the dot entries only */
    for (;;) {
        s = fsb_readdir(o->h, info);
        if (s != ST_OK) return s;
        if (strchr(o->pattern, ';') || wild_match(o->pattern, info->name)) return ST_OK;   /* a version pattern was matched by the backend */
    }
}

/* EaSize (docs/smb-acp.md: reported for every file that has the EA, so that a copy by a Windows client takes the RMS attributes along): the length of
 * our EA for this file, from what the listing knows (no I/O); 0 for a directory and for a file without an RMS format. */
static unsigned
ea_size_of(i)
const struct fsb_info *i;
{
    struct ods_vms v;
    u8 buf[400];
    if (i->is_dir || !i->rfm || cfg.ea_refuse) return 0;
    memset((char *)&v, 0, sizeof(v));
    v.rfm = i->rfm; v.rat = i->rat; v.mrs = i->mrs; v.vfc = i->fsz; v.alq = (u32)((i->alloc + 511UL) / 512UL);
    return ods_ea_build(&v, buf, sizeof(buf));
}

static unsigned
pack_entry(p, cls, info, writable)
u8 *p;
unsigned cls;
struct fsb_info *info;
int writable;
{
    unsigned fixed = dir_fixed(cls), nl, size;
    nl = (unsigned)strlen(info->name) * 2;
    size = (fixed + nl + 7) & ~7U;
    memset(p, 0, size);
    put32(p + 4, 0);                                     /* FileIndex */
    if (cls == 12) {
        put32(p + 8, nl);
        utf16_encode(p + 12, info->name, nl + 2);
        return size;
    }
    put_times(p + 8, info);
    put64(p + 40, info->size, 0);
    put64(p + 48, info->alloc, 0);
    put32(p + 56, attrs(info));
    put32(p + 60, nl);
    if (cls == 1) { utf16_encode(p + 64, info->name, nl + 2); return size; }
    put32(p + 64, (u32)ea_size_of(info));                /* EaSize */
    if (cls == 2) { utf16_encode(p + 68, info->name, nl + 2); return size; }
    if (cls == 38) { put64(p + 72, info->id_lo, info->id_hi); utf16_encode(p + 80, info->name, nl + 2); return size; }
    /* 3 and 37: ShortNameLength 0, ShortName unused */
    if (cls == 37) {
        put64(p + 96, info->id_lo, info->id_hi);
        if (c.apple_caps & 21UL) {              /* AAPL bulk attributes (what makes Finder stop probing) */
            put32(p + 64, writable ? FULL_ACCESS : READ_ACCESS);                 /* EaSize = maximal access */
            if (c.apple_caps & 16UL) put16(p + 68, 1);                          /* v2: no extended attributes */
            if (c.apple_caps & 4UL)                                              /* Unix mode */
                put16(p + 94, info->is_dir ? (writable ? 040755 : 040555) : (writable ? 0100644 : 0100444));
        }
    }
    utf16_encode(p + fixed, info->name, nl + 2);
    return size;
}

static u32
cmd_query_directory(req, len, out, outlen, fid)
const u8 *req;
unsigned long len;
u8 *out;
unsigned *outlen;
const u8 *fid;
{
    struct openfile *o;
    unsigned cls, flags, nameoff, namelen, cap, used = 0, sz, last = 0, count = 0;
    struct fsb_info info;
    u32 s, budget = ts_list_budget;                      /* raw bytes of text this request may scan for exact sizes */
    u8 *base = out + 72;
    if (len < 96 || get16(req + 64) != 33) return ST_INVALID;
    cls = req[66]; flags = req[67];
    nameoff = get16(req + 88); namelen = get16(req + 90); cap = (unsigned)get32(req + 92);
    if (!dir_fixed(cls)) return ST_INVALID_INFO_CLASS;
    o = find_open(fid);
    if (!o) return ST_FILE_CLOSED;
    if (!o->is_dir) return ST_INVALID;
    if (cap > XFER) cap = (unsigned)XFER;
    if (flags & 0x11) {                                  /* RESTART_SCANS / REOPEN */
        if (o->h) { fsb_closedir(o->h); o->h = 0; }
        o->scan_started = 0;
    }
    fsb_select(o->share->fsid);
    if (!o->scan_started) {
        if (o->h) { fsb_closedir(o->h); o->h = 0; }
        strcpy(o->pattern, "*");
        if (namelen) {
            if (nameoff < 96 || !bounds(nameoff, namelen, (unsigned)len) ||
                smb_pattern(req + nameoff, namelen, o->pattern, sizeof(o->pattern)))
                return ST_INVALID;
        }
        o->scan_started = 1; o->dir_err = 0; o->scan_any = 0; o->dots = 0; o->pend_valid = 0; o->lit_done = 0;
        o->literal = !has_wild(o->pattern) && strcmp(o->pattern, ".") && strcmp(o->pattern, "..");
        if (!o->literal && strcmp(o->pattern, ".") && strcmp(o->pattern, "..")) {
            s = fsb_opendir(o->path, o->pattern, &o->h);
            if (s != ST_OK) { o->h = 0; o->scan_started = 0; return s; }
        }
    }
    if (o->dir_err) return o->dir_err;
    for (;;) {
        int was_pend = o->pend_valid;
        s = next_entry(o, &info);
        if (s != ST_OK) { if (s != ST_NO_MORE) o->dir_err = s; break; }     /* entries packed so far are answered first */
        if (!was_pend) tsize_note(info.mtime);                /* every entry moves the file system's "now" forward (tsize.h) */
        if (!was_pend && !info.is_dir && info.rfm) {         /* a text file's entry shows the size a client reads, not the raw end of file (docs/smbd.md section 9.3) */
            char ep[MAXPATH];
            if (strlen(o->path) + strlen(info.name) + 2 < sizeof(ep)) {
                if (o->path[0]) { strcpy(ep, o->path); strcat(ep, "\\"); strcat(ep, info.name); }
                else strcpy(ep, info.name);
                view_listing_size(ep, &info, &budget);
            }
        }
        sz = (dir_fixed(cls) + (unsigned)strlen(info.name) * 2 + 7) & ~7U;
        if (used + sz > cap) {
            o->pend = info; o->pend_valid = 1;
            if (!count) return ST_TOO_SMALL;
            break;
        }
        if (count) put32(base + last, used - last);      /* NextEntryOffset of the previous entry */
        last = used;
        used += pack_entry(base + used, cls, &info, o->share->writable);
        count++;
        if (flags & 0x02) break;                         /* RETURN_SINGLE_ENTRY */
    }
    if (!count) {                                       /* first empty answer: no such file; after that: no more */
        int first = !o->scan_any;
        if (o->dir_err) return o->dir_err;
        o->scan_any = 1;
        return first ? ST_NO_FILE : ST_NO_MORE;
    }
    o->scan_any = 1;
    put32(base + last, 0);
    put16(out + 64, 9); put16(out + 66, 72); put32(out + 68, used);
    *outlen = 8 + used;
    return ST_OK;
}

/* ---- QUERY_INFO ------------------------------------------------------ */

static u32
file_info(o, cls, p, cap, n)
struct openfile *o;
unsigned cls, cap;
u8 *p;
unsigned *n;
{
    struct fsb_info *i = &o->info;
    unsigned need;
    switch (cls) {
    case 4: need = 40; break;
    case 5: need = 24; break;
    case 6: need = 8; break;
    case 7: need = 4; break;
    case 8: need = 4; break;
    case 14: need = 8; break;
    case 16: need = 4; break;
    case 17: need = 4; break;
    case 18: need = 100 + 4; break;
    case 22: need = i->is_dir ? 0 : 24 + 14; break;
    case 34: need = 56; break;
    case 35: need = 8; break;
    default: return ST_INVALID_INFO_CLASS;
    }
    if (cap < need) return ST_INFO_LENGTH;
    memset(p, 0, need);
    switch (cls) {
    case 4: put_times(p, i); put32(p + 32, attrs(i)); break;
    case 5: put64(p, i->alloc, 0); put64(p + 8, i->size, 0); put32(p + 16, 1);
            p[21] = i->is_dir ? 1 : 0; break;
    case 6: put64(p, i->id_lo, i->id_hi); break;
    case 7: put32(p, (u32)ea_size_of(i)); break;          /* FileEaInformation */
    case 8: put32(p, o->share->writable ? FULL_ACCESS : READ_ACCESS); break;
    case 18:
        put_times(p, i); put32(p + 32, attrs(i));
        put64(p + 40, i->alloc, 0); put64(p + 48, i->size, 0); put32(p + 56, 1);
        p[61] = i->is_dir ? 1 : 0;
        put32(p + 72, (u32)ea_size_of(i));
        put64(p + 64, i->id_lo, i->id_hi);
        put32(p + 76, o->share->writable ? FULL_ACCESS : READ_ACCESS);
        break;                                           /* empty name */
    case 22:
        if (need) {
            put32(p, 0); put32(p + 4, 14);
            put64(p + 8, i->size, 0); put64(p + 16, i->alloc, 0);
            utf16_encode(p + 24, "::$DATA", 16);
        }
        break;
    case 34: put_times(p, i); put64(p + 32, i->alloc, 0); put64(p + 40, i->size, 0); put32(p + 48, attrs(i)); break;
    case 35: put32(p, attrs(i)); break;
    }
    *n = need;
    return ST_OK;
}

/* QUERY_INFO of security information (type 3): the same descriptor for every file, a self-relative one that gives Everyone (S-1-1-0) full access, and
 * names Everyone as owner and group. Access is decided by the share and the mapped VMS user, not by this answer; macOS asks for it right after it
 * creates a file (compounded with the CREATE) and fails the following stat when it is refused. Only the parts asked for in
 * AdditionalInformation (1 owner, 2 group, 4 DACL) are returned. */
static u32
sec_info(want, p, cap, n)
unsigned long want;
u8 *p;
unsigned cap, *n;
{
    static const u8 sid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };    /* S-1-1-0 */
    unsigned off = 20, o_own = 0, o_grp = 0, o_dacl = 0;
    if (want & 4UL) { o_dacl = off; off += 28; }
    if (want & 1UL) { o_own = off; off += 12; }
    if (want & 2UL) { o_grp = off; off += 12; }
    if (cap < off) return ST_INFO_LENGTH;
    memset(p, 0, off);
    p[0] = 1;                                            /* revision */
    put16(p + 2, (o_dacl ? 0x8004U : 0x8000U));          /* self-relative (+ DACL present) */
    put32(p + 4, (u32)o_own); put32(p + 8, (u32)o_grp); put32(p + 16, (u32)o_dacl);
    if (o_dacl) {
        u8 *a = p + o_dacl;
        a[0] = 2; put16(a + 2, 28); put16(a + 4, 1);     /* ACL revision 2, 28 bytes, one ACE */
        a[8] = 0; a[9] = 0; put16(a + 10, 20); put32(a + 12, 0x001F01FFUL);    /* ACCESS_ALLOWED, FILE_ALL_ACCESS */
        memcpy(a + 16, sid, 12);
    }
    if (o_own) memcpy(p + o_own, sid, 12);
    if (o_grp) memcpy(p + o_grp, sid, 12);
    *n = off;
    return ST_OK;
}

static u32
fs_info(cls, p, cap, n, wr)
unsigned cls, cap;
u8 *p;
unsigned *n;
int wr;
{
    unsigned need, nl;
    u32 total, avail, mine;
    switch (cls) {
    case 1: need = 18 + 10; break;
    case 3: need = 24; break;
    case 4: need = 8; break;
    case 5: need = 12 + 16; break;
    case 7: need = 32; break;
    case 11: need = 28; break;
    case 6: case 8: case 10: return ST_NOT_SUPPORTED;     /* defined by MS-FSCC, not offered */
    default: return ST_INVALID_INFO_CLASS;
    }
    if (cap < need) return ST_INFO_LENGTH;
    memset(p, 0, need);
    if (cls == 3 || cls == 7) {                          /* only a capacity answer asks the volume; the label, attributes and geometry do not depend on it */
        u32 s = fsb_space(&total, &avail, &mine);
        if (s != ST_OK) return s;
    }
    switch (cls) {
    case 1:                                              /* volume: label "VAXEN" */
        ft(p, 0); put32(p + 8, 0x56415845UL); put32(p + 12, 10);
        utf16_encode(p + 18, "VAXEN", 10);
        break;
    case 3: put64(p, total, 0); put64(p + 8, mine, 0); put32(p + 16, 1); put32(p + 20, 512); break;
    case 4: put32(p, 7); put32(p + 4, wr ? 0 : 0x20);    /* disk; write-protected media unless the share is writable */
            break;
    case 5:
        nl = 16;
        put32(p, c.apple ? 0x00040000UL : 0UL);          /* none; FILE_NAMED_STREAMS tells a Mac the (empty) stream namespace exists */
        put32(p + 4, 80); put32(p + 8, nl);
        utf16_encode(p + 12, "FILES11", nl);
        break;
    case 7: put64(p, total, 0); put64(p + 8, mine, 0); put64(p + 16, avail, 0);
            put32(p + 24, 1); put32(p + 28, 512); break;
    case 11:                                             /* sector sizes: 512 everywhere */
        put32(p, 512); put32(p + 4, 512); put32(p + 8, 512); put32(p + 12, 512);
        put32(p + 16, 0x2); put32(p + 20, 0); put32(p + 24, 0);   /* flags: partition aligned */
        break;
    }
    *n = need;
    return ST_OK;
}

/* ---- the DEC-ODS-1 EA (docs/smb-acp.md; every file offers it for every file, synthesized from the file header) ------------------------------ */

/* QUERY_INFO FileFullEaInformation: the RMS format of the file as a DEC-ODS-1 EA, built from what the backend reports (on VMS the native file attributes).
 * A file with no RMS format (a plain stream) and a directory have none. VAR+CR says "canonical text stream" to a client that knows the EA. */
static u32
ea_info(o, p, cap, n)
struct openfile *o;
u8 *p;
unsigned cap, *n;
{
    struct fsb_info *i = &o->info;
    struct ods_vms v;
    u8 buf[400];
    unsigned len;
    struct fsb_fattr fa;
    if (i->is_dir || cfg.ea_refuse) return ST_NO_EAS;
    memset((char *)&v, 0, sizeof(v));
    if (fsb_get_fattr(o->path, &fa) == ST_OK) {          /* every file has one, built from its header on each query */
        v.rfm = fa.rfm; v.rat = fa.rat; v.org = fa.org; v.mrs = fa.mrs; v.rsize = fa.rsize; v.vfc = fa.vfc; v.bkt = fa.bkt; v.defext = fa.defext; v.gbc = fa.gbc; v.ver = fa.ver;
        v.fpro = fa.fpro; v.has_pro = fa.has_pro;
        v.uic_member = (unsigned)(fa.uic & 0xffffUL); v.uic_group = (unsigned)(fa.uic >> 16); v.has_uic = fa.has_uic;
    } else {                                             /* a backend without them: what fsb_info knows */
        if (!i->rfm) return ST_NO_EAS;
        v.rfm = i->rfm; v.rat = i->rat; v.mrs = i->mrs; v.vfc = i->fsz;
    }
    v.alq = (u32)((i->alloc + 511UL) / 512UL);
    len = ods_ea_build(&v, buf, sizeof(buf));
    if (!len) return ST_INFO_LENGTH;
    if (len > cap) return ST_INFO_LENGTH;
    memcpy(p, buf, len);
    *n = len;
    return ST_OK;
}

/* SET_INFO FileFullEaInformation of a NEW file, before its data: the client states the format. VAR + CR (RFM VAR, RAT CR, plain sequential) is the canonical
 * text stream (stored as records, terminators stripped); anything else is raw blocks created with those RMS attributes (the ODS-2 extension, when it is
 * there, has the exact VMS values, the ODS-1 part the ODS-1 ones). The first EA wins: the client sends it again at the close with the final values, which the
 * file already has by then. An EA that arrives after data decided the format, or for an existing file, is refused (the client stores the file without it). */
/* An existing file's attributes from a DEC-ODS-1 EA: the record format and attributes, MRS and the rest of what the EA says, and the protection word. The ODS-2
 * extension, when present, has the exact VMS values and wins over the ODS-1 part. The owner (UIC) is never changed. While the file is being written the change
 * waits for the close (the ACP writes the header when its handle closes). */
static u32
set_ea_existing(o, e)
struct openfile *o;
const struct ods_ea *e;
{
    struct fsb_fattr fa;
    unsigned mask = FA_REC;
    u32 s = fsb_get_fattr(o->path, &fa);
    if (s == ST_NOT_SUPPORTED) {                          /* a backend without the attributes: start from what fsb_info knows */
        memset((char *)&fa, 0, sizeof(fa));
        fa.rfm = o->info.rfm; fa.rat = o->info.rat; fa.mrs = o->info.mrs; fa.vfc = o->info.fsz;
    } else if (s != ST_OK) return s;
    fa.rfm = ods_rfm_vms(e->rfm); fa.rat = ods_rat_vms(e->rat); fa.mrs = e->mrs;
    if (e->deq) fa.defext = e->deq;
    if (e->has_pro) { fa.fpro = e->pro; mask |= FA_PRO; }
    if (e->ext.valid) {
        if (e->ext.have & ODX_RFM) fa.rfm = e->ext.rfm;
        if (e->ext.have & ODX_RAT) fa.rat = e->ext.rat;
        if (e->ext.have & ODX_ORG) fa.org = e->ext.org;
        if (e->ext.have & ODX_MRS) fa.mrs = e->ext.mrs;
        if (e->ext.have & ODX_RSIZE) fa.rsize = e->ext.rsize;
        if (e->ext.have & ODX_VFC) fa.vfc = e->ext.vfc;
        if (e->ext.have & ODX_BKT) fa.bkt = e->ext.bkt;
        if (e->ext.have & ODX_DEFEXT) fa.defext = e->ext.defext;
        if (e->ext.have & ODX_GBC) fa.gbc = e->ext.gbc;
        if (e->ext.have & ODX_VER) fa.ver = e->ext.ver;
        if (e->ext.have & ODX_FPRO) { fa.fpro = e->ext.fpro; mask |= FA_PRO; }
    }
    if (o->wv) { o->pa = fa; o->pmask = mask; return ST_OK; }
    s = fsb_set_fattr(o->path, &fa, mask);
    if (s == ST_OK) { o->info.rfm = fa.rfm; o->info.rat = fa.rat; o->info.mrs = fa.mrs; o->info.fsz = fa.vfc; }
    return s;
}

/* the policy of docs/smb-acp.md for a list the client sends (a create context or SET_INFO):
 * all or nothing, only DEC-ODS-1. *have: our valid EA is in *e. */
static u32
ea_policy(sh, list, n, e, have)
const struct share *sh;
const u8 *list;
unsigned n;
struct ods_ea *e;
int *have;
{
    struct ods_ealist r;
    *have = 0;
    switch (ods_ea_scan(list, n, &r)) {
    case ODS_SCAN_OK: break;
    case ODS_SCAN_LIST: return ST_EA_LIST_INCONSISTENT;
    case ODS_SCAN_NAME: return ST_INVALID_EA_NAME;
    case ODS_SCAN_VALUE: return ST_INVALID;
    case ODS_SCAN_LARGE: return ST_EA_TOO_LARGE;
    default: return ST_INVALID;
    }
    if (cfg.ea_refuse && (r.ours || r.foreign)) return ST_EAS_NOT_SUPPORTED;    /* no EA store at all (SMBD_EA_REFUSE) */
    if (r.foreign && !(sh && sh->ea_ignore)) return ST_EAS_NOT_SUPPORTED;    /* STRICT: refused whole, nothing changes; IGNORE: dropped, never stored or returned */
    if (r.ours) { *e = r.ea; *have = 1; }
    return ST_OK;
}

/* the format of a NEW file, stated before its data (the create context or SET_INFO) */
static u32
ea_new_file(o, ep)
struct openfile *o;
const struct ods_ea *ep;
{
    struct ods_ea e;
    struct fsb_attrs fa;
    unsigned rfm, rat, mrs;
    int text;
    u32 s;
    e = *ep;
    if (o->ea_seen) return ST_OK;
    rfm = ods_rfm_vms(e.rfm); rat = ods_rat_vms(e.rat); mrs = e.mrs;
    memset((char *)&fa, 0, sizeof(fa));
    fa.deq = e.deq;
    if (e.ext.valid) {
        if (e.ext.have & ODX_RFM) rfm = e.ext.rfm;
        if (e.ext.have & ODX_RAT) rat = e.ext.rat;
        if (e.ext.have & ODX_MRS) mrs = e.ext.mrs;
        if (e.ext.have & ODX_VFC) fa.fsz = e.ext.vfc;
        if (e.ext.have & ODX_DEFEXT) fa.deq = e.ext.defext;
    }
    fa.rfm = rfm; fa.rat = rat; fa.mrs = mrs;
    text = rfm == 2 && rat == 2 && e.org == 0;
    if (!text && rfm == 1 && rat == 0 && mrs == 512 && !fa.fsz && !fa.deq) s = wview_set_format(o->wv, FSW_RAW, 0);       /* the default raw format */
    else s = wview_set_format(o->wv, text ? FSW_TEXT : FSW_RAW, text ? 0 : &fa);
    if (s == ST_OK) o->ea_seen = 1;
    return s;
}

static u32
set_ea(o, buf, n)
struct openfile *o;
const u8 *buf;
unsigned n;
{
    struct ods_ea e;
    int have;
    u32 s = ea_policy(o->share, buf, n, &e, &have);
    if (s != ST_OK) return s;
    if (!have) return ST_OK;                                        /* only deletions of EAs we do not hold, or foreign EAs dropped under EA=IGNORE */
    if (o->ea_seen) return ST_OK;
    if (o->is_dir) return ST_NOT_SUPPORTED;
    if (!o->wv || !o->staged) return set_ea_existing(o, &e);        /* an existing file: its header is rewritten */
    return ea_new_file(o, &e);
}

static u32
cmd_query_info(req, len, out, outlen, fid)
const u8 *req;
unsigned long len;
u8 *out;
unsigned *outlen;
const u8 *fid;
{
    struct openfile *o;
    unsigned type, cls, cap, n = 0;
    u32 s;
    if (len < 104 || get16(req + 64) != 41) return ST_INVALID;
    type = req[66]; cls = req[67]; cap = (unsigned)get32(req + 68);
    o = find_open(fid);
    if (!o) return ST_FILE_CLOSED;
    if (o->alias) { struct openfile *m = alias_master(o); if (m) o->info = m->info; }    /* the size so far and the times of the file being written */
    if (cap > XFER) cap = (unsigned)XFER;
    fsb_select(o->share->fsid);                          /* the backend keeps the root of the current operation: this open's, not the last one's */
    if (type == 1 && cls == 15) {                        /* the names the client asks for (FILE_GET_EA_INFORMATION): ours, or none */
        u32 il = get32(req + 76), fl = get32(req + 84);
        unsigned io = get16(req + 72);
        int want = 1;
        if (il && !(fl & 4UL)) {                         /* an index (SL_INDEX_SPECIFIED) is not a list of names */
            if (io < 104 || !bounds(io, (unsigned)il, (unsigned)len)) return ST_INVALID;
            want = ods_ea_names_wanted(req + io, (unsigned)il);
            if (want < 0) return ST_EA_LIST_INCONSISTENT;
        }
        s = want ? ea_info(o, out + 72, cap, &n) : ST_NO_EAS;
    }
    else if (type == 1) s = file_info(o, cls, out + 72, cap, &n);
    else if (type == 2) s = fs_info(cls, out + 72, cap, &n, o->share->writable);
    else if (type == 3) s = sec_info((unsigned long)get32(req + 80), out + 72, cap, &n);
    else return ST_NOT_SUPPORTED;                        /* quota: later */
    if (s != ST_OK) return s;
    put16(out + 64, 9); put16(out + 66, 72); put32(out + 68, n);
    *outlen = 8 + n;
    return ST_OK;
}

/* ---- SET_INFO -------------------------------------------------------- */

/* A rename of a file that is staged (not on disk yet): the name it will be published as changes. An existing name is refused unless the rename replaces it, as for
 * a file on disk. `alias` is the open that asked (an attributes-and-delete open of the name), 0 when the writer itself did. */
static u32
rename_staged(m, alias, np, replace)
struct openfile *m, *alias;
const char *np;
int replace;
{
    char base[MAXPATH];
    struct fsb_info ti;
    long ver = 0, stagever = 0;
    int form, rep = 0;
    u32 s;
    if (!m->wv) return ST_NOT_SUPPORTED;
    s = fsb_check_name(np);
    if (s != ST_OK) return s;
    form = version_split(np, base, sizeof(base), &ver);
    if (form == VF_OLDEST || form == VF_ALL) return ST_NAME_INVALID;
    s = parent_ok(base);
    if (s != ST_OK) return s;
    s = fsb_stat(np, &ti);
    if (s == ST_OK) {
        long n;
        if (ti.is_dir || !replace) return ST_COLLISION;
        n = fsb_version(np);
        if (n > 0) { stagever = n; rep = 1; }
    } else if (s != ST_NOT_FOUND) return s;
    else if (form == VF_NUM) stagever = ver;
    s = wview_retarget(m->wv, base, stagever, rep);
    if (s != ST_OK) return s;
    strcpy(m->path, (form == VF_EMPTY || form == VF_ZERO) ? base : np);
    if (alias) strcpy(alias->path, m->path);
    {   const char *leaf = strrchr(m->path, '\\');
        strncpy(m->info.name, leaf ? leaf + 1 : m->path, sizeof(m->info.name) - 1);
    }
    return ST_OK;
}

static u32
set_rename(o, buf, n, replace)
struct openfile *o;
const u8 *buf;
unsigned n;
int replace;
{
    char np[MAXPATH];
    unsigned nl;
    u32 s;
    if (n < 24) return ST_INFO_LENGTH;
    nl = (unsigned)get32(buf + 16);
    if (!nl || !bounds(20, nl, n)) return ST_INVALID;
    if (smb_path(buf + 20, nl, np, sizeof(np)) || !np[0]) return ST_NAME_INVALID;
    if (o->alias) {
        struct openfile *m = alias_master(o);
        if (!m || !m->staged) return ST_DENIED;
        s = share_move(m, np, replace);
        return s != ST_OK ? s : rename_staged(m, o, np, replace);
    }
    if (o->staged) {                                                                /* not on disk yet: it is published under the new name */
        s = share_move(o, np, replace);
        return s != ST_OK ? s : rename_staged(o, (struct openfile *)0, np, replace);
    }
    s = fsb_check_name(np);
    if (s != ST_OK) return s;
    s = parent_ok(np);
    if (s != ST_OK) return s;
    s = share_move(o, np, replace);
    if (s != ST_OK) return s;
    s = fsb_rename(o->path, np, replace);
    if (s == ST_OK) {
        char nb[MAXPATH];
        long nv;
        int nf = version_split(np, nb, sizeof(nb), &nv);
        strcpy(o->path, (nf == VF_EMPTY || nf == VF_ZERO) ? nb : np);       /* ";" and ";0" made the next version: the file is the whole name now */
    }
    return s;
}

static u32
set_eof(o, size)
struct openfile *o;
u32 size;
{
    u32 s;
    if (!o->wv) {
        if (size == o->info.size) return ST_OK;
        if (size == 0 && o->can_write && o->share->writable && !o->is_dir) {
            char base[MAXPATH];
            long ver, n;
            int form;
            /* Truncate to zero (what "echo x > file" and cp do first): stage a replacement of this very version, published at close
             * like FILE_OVERWRITE_IF at create. Works for record (text) files and for raw ones. */
            form = version_split(o->path, base, sizeof(base), &ver);
            n = form == VF_NUM ? ver : fsb_version(base);
            if (n <= 0) return ST_NOT_SUPPORTED;
            s = wview_new(base, n, 1, &o->wv);
            if (s != ST_OK) { o->wv = 0; return s; }
            wview_truncated(o->wv);
            o->staged = 1;
            size_after_write(o);
            return ST_OK;
        }
        if (o->text) return ST_NOT_SUPPORTED;                /* a record file is rewritten, not patched */
        s = edit_open(o);
        if (s != ST_OK) return s;
    }
    s = wview_set_eof(o->wv, size);
    if (s == ST_OK) size_after_write(o);
    return s;
}

static u32
cmd_set_info(req, len, out, outlen, fid)
const u8 *req;
unsigned long len;
u8 *out;
unsigned *outlen;
const u8 *fid;
{
    struct openfile *o;
    unsigned type, cls, bl, bo;
    const u8 *buf;
    u32 s;
    if (len < 96 || get16(req + 64) != 33) return ST_INVALID;
    type = req[66]; cls = req[67]; bl = (unsigned)get32(req + 68); bo = get16(req + 72);
    o = find_open(fid);
    if (!o) return ST_FILE_CLOSED;
    if (o->sink || o->alias) {                           /* no file of its own: the times go to the open that writes the file (the one the alias points to; for an attribute stream, the one of its file), */
        struct openfile *m = o->alias ? alias_master(o) : find_writer(o->tree, o->path);   /* everything else is accepted and ignored: never the file's */
        if (o->alias && type != 1) return ST_NOT_SUPPORTED;
        if (o->alias && (cls == 13 || cls == 64)) return ST_DENIED;     /* a delete by an alias would act on the file being written */
        if (o->alias && (cls == 10 || cls == 65)) {      /* a rename of a staged file (rsync's temporary file): the writer is published under the new name */
            unsigned bl2 = bl, bo2 = bo;
            if (!o->share->writable) return ST_DENIED;
            if (bl2 < 1) return ST_INFO_LENGTH;
            if (bo2 < 96 || !bounds(bo2, bl2, (unsigned)len)) return ST_INVALID;
            fsb_select(o->share->fsid);
            s = set_rename(o, req + bo2, bl2, cls == 10 ? req[bo2] != 0 : (get32(req + bo2) & 1UL) != 0);
            if (s != ST_OK) return s;
            put16(out + 64, 2); *outlen = 2;
            return ST_OK;
        }
        if (type == 1 && cls == 4 && bl >= 36 && bo >= 96 && bounds(bo, bl, (unsigned)len)) {
            if (!times_valid(req + bo)) return ST_INVALID;
            if (m) note_times(m, req + bo);
        }
        put16(out + 64, 2); *outlen = 2;
        return ST_OK;
    }
    if (!o->share->writable) return ST_DENIED;
    if (type != 1) return ST_NOT_SUPPORTED;              /* filesystem, security and quota information */
    if (bl && (bo < 96 || !bounds(bo, bl, (unsigned)len))) return ST_INVALID;
    buf = req + bo;
    fsb_select(o->share->fsid);
    switch (cls) {
    case 4:                                              /* basic: the creation and write times are kept for the close; the attributes are accepted and ignored (Finder aborts a copy if refused) */
        if (bl < 36) return ST_INFO_LENGTH;
        if (!(o->acc & (0x100UL | WRITE_BITS))) return ST_DENIED;          /* the handle was opened for neither write attributes nor write data (MS-FSCC 2.4.7) */
        if (!times_valid(buf)) return ST_INVALID;                          /* a time below -2 */
        note_times(o, buf);
        s = ST_OK; break;
    case 10: case 65:                                    /* rename (Ex: flag 1 = replace) */
        if (bl < 1) return ST_INFO_LENGTH;
        s = set_rename(o, buf, bl, cls == 10 ? buf[0] != 0 : (get32(buf) & 1UL) != 0); break;
    case 13: case 64:                                    /* disposition: delete on close */
        if (bl < 1) return ST_INFO_LENGTH;
        s = ST_OK;
        if (cls == 64 ? (get32(buf) & 1UL) : buf[0]) {
            if (o->is_dir) s = fsb_is_empty(o->path);
            if (s == ST_OK) o->delete_pending = 1;
        } else o->delete_pending = 0;
        break;
    case 15: s = bl >= 8 ? set_ea(o, buf, bl) : ST_INFO_LENGTH; break;    /* the EA list: the DEC-ODS-1 entry states the format of a new file */
    case 14: s = bl >= 8 ? ST_OK : ST_INFO_LENGTH; break;    /* position */
    case 19: s = bl >= 8 ? ST_OK : ST_INFO_LENGTH; break;    /* allocation: advisory */
    case 20:                                             /* end of file */
        if (bl < 8) return ST_INFO_LENGTH;
        if (get32(buf + 4)) return ST_DISK_FULL;
        if (o->is_dir) return ST_IS_A_DIRECTORY;
        if (!o->can_write) return ST_DENIED;
        s = set_eof(o, get32(buf)); break;
    default: return ST_INVALID_INFO_CLASS;
    }
    if (s != ST_OK) return s;
    put16(out + 64, 2);
    *outlen = 2;
    return ST_OK;
}

/* ---- IOCTL: FSCTL_VALIDATE_NEGOTIATE_INFO ----------------------------- */

static u32
cmd_ioctl(req, len, out, outlen)
const u8 *req;
unsigned long len;
u8 *out;
unsigned *outlen;
{
    u32 code;
    unsigned inoff, incnt, i, nd;
    if (len < 120 || get16(req + 64) != 57) return ST_INVALID;
    code = get32(req + 68);
    /* DFS referral: FSCTL_DFS_GET_REFERRALS (0x00060194, what Windows sends before it connects to a disk share)
     * and the _EX form (0x000601B0). We are not a DFS server: STATUS_FS_DRIVER_REQUIRED tells the client "not DFS,
     * go on". Anything else (NOT_SUPPORTED) makes Windows treat the path as unresolvable: "network path not
     * found", error 53 (seen from a Windows client on 2026-11-20 with only the _EX code handled). */
    if (code == 0x00060194UL || code == 0x000601b0UL) return ST_FS_DRIVER_REQUIRED;
    if (code != 0x00140204UL) return ST_NOT_SUPPORTED;
    inoff = (unsigned)get32(req + 88); incnt = (unsigned)get32(req + 92);
    if (inoff < 120 || incnt < 24 || !bounds(inoff, incnt, (unsigned)len)) return ST_INVALID;
    nd = get16(req + inoff + 22);
    if (get32(req + inoff) != c.client_caps || memcmp(req + inoff + 4, c.client_guid, 16) ||
        get16(req + inoff + 20) != c.client_secmode || nd != c.ndialects || incnt < 24 + nd * 2)
        return 0xc000000dUL;                             /* caller drops the connection */
    for (i = 0; i < nd; i++) if (get16(req + inoff + 24 + i * 2) != c.dialects[i]) return 0xc000000dUL;
    memset(out + 64, 0, 48 + 24);
    put16(out + 64, 49);
    put32(out + 68, code);
    memcpy(out + 72, req + 72, 16);                      /* FileId */
    put32(out + 88, 112);                                /* InputOffset */
    put32(out + 92, 0);
    put32(out + 96, 112);                                /* OutputOffset */
    put32(out + 100, 24);
    put32(out + 104, 0);                                 /* Flags */
    put32(out + 112, 0);                                 /* capabilities */
    memcpy(out + 116, server_guid, 16);
    put16(out + 132, cfg.signing_required ? 3 : 1);
    put16(out + 134, 0x0202);
    *outlen = 112 + 24 - 64;
    return ST_OK;
}

/* ---- ECHO ------------------------------------------------------------ */

static u32
cmd_echo(req, len, out, outlen)
const u8 *req;
unsigned long len;
u8 *out;
unsigned *outlen;
{
    if (len < 68 || get16(req + 64) != 4) return ST_INVALID;
    put16(out + 64, 4); put16(out + 66, 0);
    *outlen = 4;
    return ST_OK;
}

/* ---- LOCK: byte-range locks (docs/smbd.md 6a) -------------------------------------------------------------------------------------------------------
 * MS-SMB2 3.3.5.14: the first element chooses lock or unlock for the whole array. The rules of an open against itself, the exact unlock and the roll-back are
 * lockset.c; the conflicts with other opens are fsb_lock_* (the lock manager on VMS). A single lock that conflicts and does not say FAIL_IMMEDIATELY waits: it is
 * answered STATUS_PENDING (an interim response with an AsyncId) and kept in c.pend; the connection loop retries it (smb2_poll) while it keeps serving requests. */

#define LKF_SHARED 1UL
#define LKF_EXCLUSIVE 2UL
#define LKF_UNLOCK 4UL
#define LKF_FAIL_NOW 0x10UL

static int
data_access(acc)
u32 acc;
{
    /* MS-FSA / LockFileEx: the handle needs a data right (FILE_READ_DATA or FILE_WRITE_DATA, or a generic or maximum right that includes one) */
    return (acc & (0x1UL | 0x2UL | 0x80000000UL | 0x40000000UL | 0x10000000UL | 0x02000000UL)) != 0;
}

static u32
lockchk(o, off, n, write)
struct openfile *o;
u32 off, n;
int write;
{
    struct u64x f, l;
    if (o->staged || !n || (!o->info.id_lo && !o->info.id_hi)) return ST_OK;       /* a stage is invisible to everyone else */
    u64_set(&f, 0UL, off); u64_set(&l, 0UL, n);
    return ls_access(o->ls, o->info.id_lo, o->info.id_hi, &f, &l, write);
}

static void
pend_open_closed(o)
struct openfile *o;
{
    int i, slot = (int)(o - c.opens);
    for (i = 0; i < MAXPEND; i++)
        if (c.pend[i].used && c.pend[i].slot == slot && c.pend[i].gen == o->gen) c.pend[i].cancel = 1;   /* smb2_poll answers it cancelled */
}

static u32
cmd_lock(req, len, out, outlen, fid)
const u8 *req;
unsigned long len;
u8 *out;
unsigned *outlen;
const u8 *fid;
{
    struct openfile *o;
    unsigned count, i, added = 0;
    int unlocking;
    u32 s = ST_OK, fl;
    const u8 *e;
    struct u64x off, ln;
    if (len < 88 || get16(req + 64) != 48) return ST_INVALID;
    count = get16(req + 66);
    if (count == 0 || (unsigned long)count * 24UL + 88UL > len) return ST_INVALID;
    for (i = 0; i < count; i++) {                                  /* every element is checked before anything is done: a bad one has no side effect */
        fl = get32(req + 88 + 24 * i + 16);
        if (fl != LKF_UNLOCK && fl != LKF_SHARED && fl != LKF_EXCLUSIVE && fl != (LKF_SHARED | LKF_FAIL_NOW) && fl != (LKF_EXCLUSIVE | LKF_FAIL_NOW)) return ST_INVALID;
    }
    unlocking = (get32(req + 88 + 16) & LKF_UNLOCK) != 0;
    if (!unlocking && count > 1)                                   /* 3.3.5.14.2: more than one lock needs FAIL_IMMEDIATELY on each */
        for (i = 0; i < count; i++) {                              /* (a stray unlock element is dealt with when it is reached: the locks before it stay) */
            fl = get32(req + 88 + 24 * i + 16);
            if ((fl & (LKF_SHARED | LKF_EXCLUSIVE)) && !(fl & LKF_FAIL_NOW)) return ST_INVALID;
        }
    o = find_open(fid);
    if (!o) return ST_FILE_CLOSED;
    if (o->is_dir) return ST_INVALID;                              /* MS-FSA 2.1.5.8 */
    if (o->alias || o->sink || !data_access(o->acc)) return ST_DENIED;
    fsb_select(o->share->fsid);
    if (!o->ls) {
        o->ls = ls_new(o->info.id_lo, o->info.id_hi, o->staged ? 1 : 0, o->path);
        if (!o->ls) return ST_INSUFFICIENT;
    }
    for (i = 0; i < count; i++) {
        e = req + 88 + 24 * i;
        u64_set(&off, get32(e + 4), get32(e)); u64_set(&ln, get32(e + 12), get32(e + 8));
        fl = get32(e + 16);
        if (unlocking) {
            if (fl & (LKF_SHARED | LKF_EXCLUSIVE)) { s = ST_INVALID; break; }       /* earlier unlocks stay */
            s = ls_unlock(o->ls, &off, &ln);
            if (s != ST_OK) break;
        } else {
            if (fl & LKF_UNLOCK) { s = ST_INVALID; break; }                         /* earlier locks stay */
            s = ls_lock(o->ls, &off, &ln, (fl & LKF_EXCLUSIVE) != 0);
            if (s != ST_OK) { ls_rollback(o->ls, (int)added); break; }              /* the locks of this request are given back */
            added++;
        }
    }
    if (s == ST_LOCK_NOT_GRANTED && count == 1 && !(fl & LKF_FAIL_NOW) && c.single) {    /* a waiting lock */
        int k;
        for (k = 0; k < MAXPEND && c.pend[k].used; k++) ;
        if (k < MAXPEND) {
            struct pending *p = &c.pend[k];
            memset((char *)p, 0, sizeof(*p));
            p->used = 1; p->slot = (int)(o - c.opens); p->gen = o->gen; p->excl = (fl & LKF_EXCLUSIVE) != 0;
            p->off = off; p->len = ln;
            p->mid_lo = get32(req + 24); p->mid_hi = get32(req + 28);
            p->sid_lo = get32(req + 40); p->sid_hi = get32(req + 44);
            p->signed_req = (get32(req + 16) & FL_SIGNED) != 0;
            p->aid = ++c.async_next;
            put32(out + 16, get32(out + 16) | FL_ASYNC);
            put32(out + 32, p->aid); put32(out + 36, 0UL);            /* the AsyncId takes the place of ProcessId and TreeId */
            return ST_PENDING;
        }
    }
    if (s != ST_OK) return s;
    put16(out + 64, 4); put16(out + 66, 0);
    *outlen = 4;
    return ST_OK;
}

int
smb2_pending()
{
    int i, n = 0;
    for (i = 0; i < MAXPEND; i++) if (c.pend[i].used) n++;
    return n;
}

/* A complete final response frame of a waiting LOCK; 0 when its session is gone (nothing to send). */
static unsigned long
lock_final(p, status, out)
struct pending *p;
u32 status;
u8 *out;
{
    struct sess *rs = find_sess(p->sid_lo, p->sid_hi);
    unsigned long n;
    if (!rs || rs->state != 2) return 0UL;
    memset(out, 0, 73);
    memcpy(out, "\376SMB", 4);
    put16(out + 4, 64);
    put32(out + 8, status);
    put16(out + 12, CMD_LOCK);
    put16(out + 14, 1);
    put32(out + 16, FL_RESPONSE | FL_ASYNC);
    put32(out + 24, p->mid_lo); put32(out + 28, p->mid_hi);
    put32(out + 32, p->aid);
    put32(out + 40, p->sid_lo); put32(out + 44, p->sid_hi);
    if (status == ST_OK) { put16(out + 64, 4); n = 68UL; }
    else { put16(out + 64, 9); n = 73UL; }
    if (rs->signing || p->signed_req) {
        put32(out + 16, get32(out + 16) | FL_SIGNED);
        memset(out + 48, 0, 16);
        sign(out, n, rs->key, out + 48);
    }
    return n;
}

/* Retry the waiting locks; the first that has an answer (granted, cancelled, its open closed, refused for good) is built into `out` and 1 returned.
 * Called by the connection loop after each request and every 250 ms while any lock waits. */
int
smb2_poll(out, outlen)
u8 *out;
unsigned long *outlen;
{
    int i;
    unsigned long n;
    for (i = 0; i < MAXPEND; i++) {
        struct pending *p = &c.pend[i];
        struct openfile *o;
        u32 st;
        if (!p->used) continue;
        o = &c.opens[p->slot];
        if (p->cancel || !o->used || o->gen != p->gen || !o->ls) st = ST_CANCELLED;
        else {
            fsb_select(o->share->fsid);
            st = ls_lock(o->ls, &p->off, &p->len, p->excl);
            if (st == ST_LOCK_NOT_GRANTED) continue;
        }
        p->used = 0;
        n = lock_final(p, st, out);
        if (n) { *outlen = n; return 1; }
    }
    return 0;
}

/* ---- dispatch -------------------------------------------------------- */

/* Run one command. `out` is the response header; returns the total response
 * length (header + body). */
static unsigned
one_command(req, len, out, fatal)
u8 *req;
unsigned long len;
u8 *out;
int *fatal;
{
    unsigned cmd = get16(req + 12), outlen = 0;
    u32 status = ST_OK, flags = get32(req + 16);
    u32 sid_lo = get32(req + 40), sid_hi = get32(req + 44), tid = get32(req + 36);
    struct tree *tree = 0;
    u8 fid[16];
    int need_fid = 0;
    struct sess *sx = 0;

    /* Related requests inherit the session, tree and file from the chain. */
    if ((flags & FL_RELATED) && c.chain_sess >= 0 && sid_lo == MASK32 && sid_hi == MASK32) {
        sid_lo = c.sess[c.chain_sess].lo; sid_hi = c.sess[c.chain_sess].hi;
    }
    header(out, req, cmd, ST_OK);

    if (cmd == CMD_NEGOTIATE) {
        status = cmd_negotiate(req, len, out, &outlen);
        goto done;
    }
    if (cmd == CMD_ECHO) {
        status = cmd_echo(req, len, out, &outlen);
        goto done;
    }
    if (cmd == CMD_CANCEL) {                             /* a waiting lock is found by its AsyncId (an async CANCEL) or its MessageId; its final response says STATUS_CANCELLED */
        int k;
        for (k = 0; k < MAXPEND; k++)
            if (c.pend[k].used && ((flags & FL_ASYNC) ? get32(req + 32) == c.pend[k].aid
                                   : (get32(req + 24) == c.pend[k].mid_lo && get32(req + 28) == c.pend[k].mid_hi))) c.pend[k].cancel = 1;
        *fatal = 0;
        return 0;
    }
    if (cmd == CMD_SESSION_SETUP) {
        status = cmd_session_setup(req, len, out, &outlen);
        goto done;
    }

    sx = find_sess(sid_lo, sid_hi);
    if (!sx || sx->state != 2) { status = ST_USER_SESSION_DELETED; goto done; }
    c.chain_sess = (int)(sx - c.sess);
    sx->last = ++c.tick;
    put64(out + 40, sx->lo, sx->hi);                     /* a related request may carry -1 */
    if (sx->signing && !(flags & FL_SIGNED)) { status = ST_DENIED; goto done; }
    if (flags & FL_SIGNED) {
        u8 calc[16];
        sign(req, len, sx->key, calc);
        if (!constant_equal(calc, req + 48, 16)) { status = ST_DENIED; goto done; }
    }
    if (fsb_enter(sx->login) != ST_OK) { status = ST_DENIED; goto done; }   /* serve the request as this session's VMS user */

    if (cmd == CMD_LOGOFF) { status = cmd_logoff(req, len, out, &outlen, sx); goto done; }
    if (cmd == CMD_TREE_CONNECT) { status = cmd_tree_connect(req, len, out, &outlen, (int)(sx - c.sess)); goto done; }

    tree = find_tree(((flags & FL_RELATED) && tid == MASK32) ? c.chain_tree : tid);
    if (!tree || tree->sess != (int)(sx - c.sess)) { tree = 0; status = 0xc0000122UL; goto done; }   /* STATUS_NETWORK_NAME_DELETED */
    c.chain_tree = tree->id;
    put32(out + 36, tree->id);

    if (tree->pipe && cmd != CMD_TREE_DISCONNECT) {
        /* The IPC$ tree: named-pipe commands go to the RPC module, but the signed
         * validate-negotiate IOCTL that Windows sends on it first is answered here. */
        if (cmd == CMD_IOCTL && len >= 72 && !rpc_is_pipe_ioctl(get32(req + 68))) {
            status = cmd_ioctl(req, len, out, &outlen);
        } else if (cmd == CMD_CREATE || cmd == CMD_CLOSE || cmd == CMD_READ || cmd == CMD_WRITE ||
                   cmd == CMD_IOCTL || cmd == CMD_QUERY_INFO || cmd == CMD_SET_INFO) {
            status = rpc_dispatch(cmd, req, len, out, &outlen, tree->id, c.chain_fid, &c.chain_fid_ok);
        } else status = ST_NOT_SUPPORTED;
        goto done;
    }
    switch (cmd) {
    case CMD_TREE_DISCONNECT: status = cmd_tree_disconnect(req, len, out, &outlen, tree); goto done;
    case CMD_CREATE:
        status = cmd_create(req, len, out, &outlen, tree);
        c.chain_err = (status == ST_OK) ? 0UL : status;       /* what a related message after a failed CREATE gets */
        goto done;
    case CMD_CLOSE: need_fid = 72; break;
    case CMD_READ: need_fid = 80; break;
    case CMD_QUERY_DIRECTORY: need_fid = 72; break;
    case CMD_QUERY_INFO: need_fid = 24 + 64; break;
    case CMD_IOCTL: status = cmd_ioctl(req, len, out, &outlen); goto done;
    case CMD_WRITE: need_fid = 80; break;
    case CMD_FLUSH: need_fid = 72; break;
    case CMD_LOCK: need_fid = 72; break;
    case CMD_SET_INFO: need_fid = 80; break;
    default: status = ST_NOT_SUPPORTED; goto done;
    }
    if (len < (unsigned long)need_fid + 16) { status = ST_INVALID; goto done; }
    memcpy(fid, req + need_fid, 16);
    if ((flags & FL_RELATED) && all_ff(fid, 16)) {
        if (!c.chain_fid_ok) { status = c.chain_err ? c.chain_err : ST_FILE_CLOSED; goto done; }
        memcpy(fid, c.chain_fid, 16);
    } else if (!all_ff(fid, 16)) { memcpy(c.chain_fid, fid, 16); c.chain_fid_ok = 1; }
    switch (cmd) {
    case CMD_CLOSE: status = cmd_close(req, len, out, &outlen, fid); break;
    case CMD_READ: status = cmd_read(req, len, out, &outlen, fid); break;
    case CMD_QUERY_DIRECTORY: status = cmd_query_directory(req, len, out, &outlen, fid); break;
    case CMD_QUERY_INFO: status = cmd_query_info(req, len, out, &outlen, fid); break;
    case CMD_WRITE: status = cmd_write(req, len, out, &outlen, fid); break;
    case CMD_FLUSH: status = cmd_flush(req, len, out, &outlen, fid); break;
    case CMD_LOCK: status = cmd_lock(req, len, out, &outlen, fid); break;
    case CMD_SET_INFO: status = cmd_set_info(req, len, out, &outlen, fid); break;
    }
done:
    put32(out + 8, status);
    if (status != ST_OK && !(outlen && (status == ST_MORE_AUTH || status == ST_OVERFLOW))) {
        memset(out + 64, 0, 9);
        put16(out + 64, 9);
        outlen = 9;
    }
    if (status == 0xc000000dUL && cmd == CMD_IOCTL) *fatal = 1;
    if (cfg.verbose) {
        int ns = 0, nt = 0, no = 0, k;                  /* what the connection holds now: sessions, trees, open files */
        for (k = 0; k < MAXSESS; k++) if (c.sess[k].state) ns++;
        for (k = 0; k < MAXTREES; k++) if (c.trees[k].used) nt++;
        for (k = 0; k < MAXOPENS; k++) if (c.opens[k].used) no++;
        printf("smbd: cmd=%u mid=%lu -> status 0x%08lx len=%u%s [sessions %d trees %d opens %d]\n", cmd, (unsigned long)get32(req + 24),
            (unsigned long)status, 64 + outlen, (flags & FL_SIGNED) ? " (signed request)" : "", ns, nt, no);
        log_flush(stdout);
    }
    return 64 + outlen;
}

/* One frame: SMB1 multi-protocol NEGOTIATE or a (possibly compound) SMB2 chain.
 * Returns 0 (resp_len set; 0 = no reply) or -1 to close the connection. */
int
smb2_frame(in, len, out, resp_len)
u8 *in;
unsigned long len;
u8 *out;
unsigned long *resp_len;
{
    unsigned long pos = 0, total = 0, next, cmdlen;
    unsigned rl, padded;
    struct sess *rs;
    int fatal = 0;
    *resp_len = 0;

    if (len >= 4 && in[0] == 0xff && !memcmp(in + 1, "SMB", 3)) {       /* SMB1 */
        unsigned p, start;
        int d2002 = 0, d2xxx = 0;
        if (c.negotiated || len < 35 || in[4] != 0x72 || in[32] != 0) return -1;
        if (get16(in + 33) != (unsigned)len - 35) return -1;
        p = 35;
        while (p < len) {
            if (in[p++] != 2) return -1;
            start = p;
            while (p < len && in[p]) p++;
            if (p == len) return -1;
            if (p - start == 9 && !memcmp(in + start, "SMB 2.002", 9)) d2002 = 1;
            if (p - start == 9 && !memcmp(in + start, "SMB 2.???", 9)) d2xxx = 1;
            p++;
        }
        if (!d2002 && !d2xxx) return -1;
        *resp_len = negotiate_body(out, (u8 *)0, d2xxx ? 0x02ff : 0x0202);
        if (!d2xxx) { c.negotiated = 1; c.dialect = 0x0202; c.ndialects = 1; c.dialects[0] = 0x0202; }
        return 0;
    }

    c.chain_fid_ok = 0; c.chain_err = 0; c.chain_sess = -1; c.logoff_pending = -1;
    for (;;) {
        u8 *hdr = in + pos;
        unsigned long remain = len - pos;
        if (remain < 64 || memcmp(hdr, "\376SMB", 4) || get16(hdr + 4) != 64) return -1;
        next = get32(hdr + 20);
        if (next && (next < 64 || (next & 7) || next > remain)) return -1;
        cmdlen = next ? next : remain;
        if (total + OUTMAX > 4UL * XFER) return -1;
        c.single = (pos == 0 && next == 0);
        rl = one_command(hdr, cmdlen, out + total, &fatal);
        if (fatal) return -1;
        if (rl) {
            padded = next ? ((rl + 7) & ~7U) : rl;
            memset(out + total + rl, 0, padded - rl);
            put32(out + total + 20, next ? padded : 0);
            rs = find_sess(get32(out + total + 40), get32(out + total + 44));
            /* sign when the session requires it, and whenever the client signed the request (MS-SMB2 3.3.4.1.1; Windows
             * signs its VALIDATE_NEGOTIATE_INFO IOCTL even when the session does not require signing, and drops the
             * connection if the response is not signed, 3.2.5.14.12) */
            if (rs && rs->state == 2 && (rs->signing || (get32(hdr + 16) & FL_SIGNED)) && get32(out + total + 8) != ST_USER_SESSION_DELETED) {
                put32(out + total + 16, get32(out + total + 16) | FL_SIGNED);
                memset(out + total + 48, 0, 16);
                sign(out + total, padded, rs->key, out + total + 48);
            }
            total += padded;
        }
        if (!next) break;
        pos += next;
    }
    if (c.logoff_pending >= 0) { close_session(c.logoff_pending); c.logoff_pending = -1; }
    *resp_len = total;
    return 0;
}
