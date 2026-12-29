/* smbfs.c -- ACP-QIO to SMB2, directory operations first (docs/smb-acp.md).
 *
 * The VMS view of the share: the share root is the MFD [000000] (FID 4,4,0); every directory and file the ACP has shown gets a FID
 * number (nodes[], the path relative to the share). RMS asks the ACP for:
 *   - the lookup of "NAME.DIR;1" in a directory (a search for one name);
 *   - the open by FID of a directory with attribute reads (we answer the attributes, no window: nothing is held open on the server);
 *   - the wildcard search "*.*;*" with FIB$L_WCC as the search context: a search loads the directory once (SMB CREATE, QUERY_DIRECTORY
 *     until STATUS_NO_MORE_FILES, CLOSE) into memory and then hands out one matching entry per request.
 * Asynchronous throughout: the request is copied into a slot (struct rq), the SMB calls carry the slot as their user pointer, and the
 * IRP is completed from the last completion function. Plain K&R C for DEC C V6.4. */
#include "smbcore.h"
#include "smctl.h"
#include "smbfs.h"
#include "txtrec.h"
#include "odsea.h"
#include <ssdef.h>
#include <iodef.h>
#include <ctype.h>
#include <stdlib.h>

#define SMBPATH 320                                     /* a path on the server: VMS caps a file specification at 255 characters (RMS-F-ESS); the SMB path of a file is shorter than that
                                                         * (no device, no version) plus the temporary names: 320 holds it, an overflow is an error, never a cut */
#define SMBPATH 320                                     /* a path on the server: VMS caps a whole file specification at 255 characters (RMS-F-ESS), the SMB path of a file is
                                                         * shorter (no device, no version); 320 holds it with the temporary names. An overflow is an error, never a cut. */
#define MAXNODE 256
#define MAXRQ 8
#define MAXSEARCH 4
#define ENT_FIRST 64                                    /* a listing starts with this many entries and doubles as it grows: no limit but the memory */
#define NAMEMAX 56
#define MFD_NUM 4
#define SS_NOSUCHFILE 0x910UL
#define FIBMIN 10                           /* the shortest FIB we answer: FIB$L_ACCTL and FIB$W_FID (an attribute read by FID) */
#define FIBPAD 32                           /* the padded copy of a FIB shorter than 24 bytes (nothing the ACP reads is past byte 23) */

/* What the ACP knows of one file: from the directory listing (size, times) and from the first open (the classification, docs/smb-acp.md). */
/* the map of a text file served as VAR+CR records (stage R3): its packed size and longest line from one scan, and checkpoints (packed offset, raw offset of
 * the line being built, the splitter's CR/LF skip state) so that a read at any VBN starts at the nearest one */
#define TEXT_MAX (4UL * 1024UL * 1024UL)                /* a larger text file is presented raw (STM/STMLF): no scan */
#define MAXCK 160
#define TX_STOP 0xFFFF0001UL
struct tmap {
    u32 packed; unsigned maxrec; u32 lines; int nck;
    struct { u32 poff, soff; u8 skl, skc; } ck[MAXCK];
};

struct pcache;

/* a file being written (stage R6, docs/smb-acp.md): what RMS said at the create, the way the data go to the server, and the text converter */
struct wstate {
    struct ods_vms v;               /* the RMS description (CREATE's RECATTR, refreshed by the close's) */
    int text;                       /* VAR + CR records: written as the canonical text stream, no EA */
    char final[SMBPATH];                /* the name the file gets at close when it is written under a temporary one ("" otherwise) */
    int replace;
    u32 maxw;                       /* raw: the end of the highest byte written (the high-water mark) */
    u32 alloc;                      /* blocks allocated as RMS sees them (the create's EXSZ, then every extend): the server allocates by itself */
    u32 cpoff, whi;                 /* text: the packed offset converted so far (a record boundary) and the end of what has arrived */
    u8 *wbuf; unsigned wcap;        /* text: the packed bytes from cpoff */
    u8 *ob; unsigned on, ocap;      /* text: the stream waiting to go to the server */
    u32 soff;                       /* text: stream bytes sent */
    u8 hb[512]; u32 hbo; unsigned hbn; u32 nmax;   /* raw: the last block, held back (RMS writes whole blocks and re-reads the part-filled last one; the server must never see the padding, and a staged file is not readable at the VMS smbd) */
    int vlock;                      /* IO$_MODIFY stated the record attributes while the file was open: the close's FAT does not override them */
    struct txtold old;              /* text append: the old packed bytes of the buffer the old end lies in (RMS reads them first); a write over them must repeat them */
    u32 p0;                         /* text, an existing file opened for write (append): its packed size at the open; records before it are on the server already */
    int bad; unsigned long badst;                        /* a write of the text stream failed, and why: later writes of the open report the same */
    int deny;                       /* the handle was opened so that nobody else may write (an open for shared update: record locks) */
};

struct fnode {
    int used; unsigned num; int is_dir; unsigned long size; char path[SMBPATH];
    unsigned long ct_lo, ct_hi, wt_lo, wt_hi;       /* creation and write time, FILETIME */
    int cls;                                        /* 0 not classified yet, 1 raw blocks (FIX/512 or the EA's geometry), 2 text served as VAR+CR records */
    int ea;                                         /* the DEC-ODS-1 EA decided it */
    unsigned rfm, rat, mrs, rsize;                         /* RMS record format, attributes (VMS bit values) and maximum record size */
    unsigned pro; int has_pro;                      /* the EA's protection word (the VMS FPRO layout) */
    unsigned alq, deq, rev, vfc, bkt, gbc, ver, org; /* the EA's allocation and default extension, the revision count, and what the ODS-2 extension adds */
    u32 uic; int has_uic;
    u32 exp_lo, exp_hi, bak_lo, bak_hi; int has_exp, has_bak;
    int contig;
    struct tmap *tm;                                /* class 2: the packed size and checkpoints (0 until the first open scanned the file) */
    int crlf;                                       /* the sample has CR LF line ends (the raw fallback is STM, else STMLF) */
    struct wstate *ws;                              /* written under this node (0: read only) */
    u8 fid[16]; int hopen;                          /* the SMB handle held while the file is open (stage R5: handle adoption) */
    int nwin, busy;                                 /* open windows; a transfer in flight */
    struct pcache *pc;                              /* the read-ahead cache of the open file */
    struct rq *wq, *wqt;                            /* transfers waiting for the cache */
    char vname[84];                                 /* the VMS name (NAME.TYP;1) the listing gave it: the result string of an open by FID */
};
struct dent { char name[NAMEMAX]; unsigned long size; unsigned short attrs; unsigned long ct_lo, ct_hi, wt_lo, wt_hi; };
struct search {
    int used, ready;
    unsigned long cookie;
    struct fnode *dir;
    struct dent *e;
    int n, pos, cap, oom;           /* entries read, the next to serve, the room for entries, the memory ran out while reading */
    u8 fid[16];
};
struct rq {
    int used;
    struct fnode *nd;               /* a file being classified (the open of a file by FID) */
    u32 cstat;                      /* the CREATE of the classifier compound: its status */
    u8 cfid[16]; int cfid_ok;       /* the handle of that CREATE (adopted by the open, or closed) */
    unsigned ea_n, smp_n;           /* bytes of the EA list and of the first sample that came back */
    u8 ea[1024], smp[TXT_SAMPLE];
    struct acpreq a;
    struct search *s;
    char pat[80];                   /* the VMS name pattern NAME.TYP;VER */
    int wild;
    struct rq *wnext;               /* a transfer waiting behind another on the same file */
    u32 plo, phi;                   /* a transfer: the range wanted (raw offsets, or packed offsets of a text file) */
    int tries;
    struct tx *x;                   /* a text scan in flight */
    void (*next) PROTO((struct rq *));   /* a chain of SMB operations (create, close of a written file...): the step to run when the answer is in */
    u32 cst;                        /* the status of that answer */
    u8 nfid[16];                    /* the handle a CREATE of the chain returned */
    int wr, replace_try, isdir, ea_sent, ea_try;
    char path2[SMBPATH];                /* the path being created / the temporary name */
    unsigned long wwin;
    struct wstate *ws;              /* the file being created (until the node takes it) */
    unsigned long final_size, dstat;
    unsigned mpro, mrfm, mrat, mmrs, mrsize, mexctl; int mhas_pro, mhas_uic, mrec; u32 muic;   /* IO$_MODIFY: what was asked, applied once the file is classified */
    u8 *xbuf;                       /* a read in flight: the data (freed with the request) */
    u32 csize;                                        /* the end of file the server's CREATE answered (the canonical size of a text file) */
    unsigned xlen, xgot, wlen;                        /* wlen: the bytes of a write as RMS sent them (xlen may become what goes to the server) */
    u32 xstat;
};

#define ST_EOF 0xc0000011UL                                   /* STATUS_END_OF_FILE: a READ of an empty file */

static void pc_free PROTO((struct fnode *));
static void ws_free PROTO((struct fnode *));
static int fs_write PROTO((struct acpreq *, struct fnode *));

/* the open files: window -> file (stage R2) */
#define MAXOPEN 64
static struct { unsigned long win; struct fnode *nd; } opens[MAXOPEN];

static struct fnode nodes[MAXNODE];
static struct search searches[MAXSEARCH];
static struct rq rqs[MAXRQ];
static unsigned next_num = 100;
static unsigned long next_cookie = 1;
static int fsq_busy;                                    /* a file system size query is in flight (below) */
static int fsq_class = SMBC_FS_FULLSIZE;                /* FileFsFullSizeInformation, else FileFsSizeInformation */
static int fsq_retry;                                   /* the server did not know the class: ask again at once with the next one */
static unsigned long fsq_next;                          /* sconn_now() time of the next one */

void
fs_reset()
{
    int i;
    for (i = 0; i < MAXSEARCH; i++) if (searches[i].e) free(searches[i].e);
    for (i = 0; i < MAXNODE; i++) { if (nodes[i].tm) free(nodes[i].tm); pc_free(&nodes[i]); ws_free(&nodes[i]); }
    memset((char *)nodes, 0, sizeof(nodes)); memset((char *)searches, 0, sizeof(searches)); memset((char *)rqs, 0, sizeof(rqs));
    next_num = 100; next_cookie = 1;
    fsq_busy = 0; fsq_next = 0; fsq_retry = 0; fsq_class = SMBC_FS_FULLSIZE;   /* a new mount asks for the volume size at once */
}

/* ---- little helpers ---------------------------------------------------------------------------------------------- */

static unsigned
rd16(p)
const unsigned char *p;
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8);
}

static void
wr16(p, v)
unsigned char *p;
unsigned v;
{
    p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8);
}

static unsigned long
rd32(p)
const unsigned char *p;
{
    return (unsigned long)rd16(p) | ((unsigned long)rd16(p + 2) << 16);
}

static void
wr32(p, v)
unsigned char *p;
unsigned long v;
{
    wr16(p, (unsigned)(v & 0xffffUL)); wr16(p + 2, (unsigned)((v >> 16) & 0xffffUL));
}

static void
upcase(s)
char *s;
{
    for (; *s; s++) *s = (char)toupper((unsigned char)*s);
}

/* VMS wildcard match: * any run, % any one character; both strings upper case */
static int
wild(pat, str)
const char *pat, *str;
{
    for (;;) {
        if (*pat == '*') {
            while (*pat == '*') pat++;
            if (!*pat) return 1;
            for (; *str; str++) if (wild(pat, str)) return 1;
            return 0;
        }
        if (!*pat) return !*str;
        if (!*str) return 0;
        if (*pat != '%' && *pat != *str) return 0;
        pat++; str++;
    }
}

/* ---- FID nodes -------------------------------------------------------------------------------------------------------- */

static struct fnode *
node_by_num(num)
unsigned num;
{
    int i;
    static struct fnode mfd;
    if (num == MFD_NUM) { mfd.used = 1; mfd.num = MFD_NUM; mfd.is_dir = 1; mfd.path[0] = 0; return &mfd; }
    for (i = 0; i < MAXNODE; i++) if (nodes[i].used && nodes[i].num == num) return &nodes[i];
    return 0;
}

static void
node_set(n, d)
struct fnode *n;
const struct dent *d;
{
    int changed = n->size != d->size || n->wt_lo != d->wt_lo || n->wt_hi != d->wt_hi;
    n->is_dir = (d->attrs & 0x10) != 0; n->size = d->size;
    n->ct_lo = d->ct_lo; n->ct_hi = d->ct_hi; n->wt_lo = d->wt_lo; n->wt_hi = d->wt_hi;
    if (changed) { n->cls = 0; if (n->tm) { free(n->tm); n->tm = 0; } pc_free(n); }                                                                    /* the file changed: classify again at the next open */
}

/* The table is full: which node goes. A directory FID is held by RMS between the lookups of one DIRECTORY or one open, so a file that nobody has open goes
 * first (the oldest FID), a directory only when no file can go; a node with an open window, a write, a transfer or a listing in flight never goes. Taking
 * "next_num % MAXNODE" instead (measured with the 96 nodes of the first version) recycled the directory being listed as soon as it had more files than the
 * table had slots, and the listing, the next lookup and the open of a file in it failed with NOSUCHFILE (EVE: "Editing new file", an empty directory). */
static int
node_victim()
{
    int i, j, best = -1, bestdir = -1;
    for (i = 0; i < MAXNODE; i++) {
        struct fnode *n = &nodes[i];
        int pinned = n->nwin > 0 || n->busy || n->hopen || n->ws || n->wq;
        for (j = 0; j < MAXSEARCH && !pinned; j++) if (searches[j].used && searches[j].dir == n) pinned = 1;
        for (j = 0; j < MAXRQ && !pinned; j++) if (rqs[j].used && rqs[j].nd == n) pinned = 1;
        if (pinned) continue;
        if (n->is_dir) { if (bestdir < 0 || nodes[bestdir].num > n->num) bestdir = i; }
        else if (best < 0 || nodes[best].num > n->num) best = i;
    }
    if (best >= 0) return best;
    if (bestdir >= 0) return bestdir;
    return (int)(next_num % MAXNODE);                                      /* everything is in use: the old behaviour */
}

static struct fnode *
node_for_path(path, d)
const char *path;
const struct dent *d;
{
    int i, free_i = -1;
    for (i = 0; i < MAXNODE; i++) {
        if (nodes[i].used && !strcmp(nodes[i].path, path)) { node_set(&nodes[i], d); return &nodes[i]; }
        if (!nodes[i].used && free_i < 0) free_i = i;
    }
    if (free_i < 0) free_i = node_victim();                              /* table full: recycle a slot (a stale FID then names the new file) */
    if (nodes[free_i].tm) free(nodes[free_i].tm);
    pc_free(&nodes[free_i]); ws_free(&nodes[free_i]);
    memset((char *)&nodes[free_i], 0, sizeof(nodes[free_i]));
    nodes[free_i].used = 1; nodes[free_i].num = next_num++; node_set(&nodes[free_i], d);
    strncpy(nodes[free_i].path, path, sizeof(nodes[free_i].path) - 1); nodes[free_i].path[sizeof(nodes[free_i].path) - 1] = 0;
    return &nodes[free_i];
}

/* ---- request slots ------------------------------------------------------------------------------------------------------ */

static struct rq *
rq_new(a)
struct acpreq *a;
{
    int i;
    for (i = 0; i < MAXRQ; i++) if (!rqs[i].used) {
        memset((char *)&rqs[i], 0, sizeof(rqs[i]));
        rqs[i].used = 1;
        memcpy((char *)&rqs[i].a, (char *)a, sizeof(struct acpreq));
        return &rqs[i];
    }
    return 0;
}

static void
rq_done(q, status)
struct rq *q;
unsigned long status;
{
    if (q->xbuf) { free(q->xbuf); q->xbuf = 0; }
    acp_complete(&q->a, status);
    q->used = 0;
}

/* ---- a directory listing, loaded once ------------------------------------------------------------------------------- */

static void cb_dir_open PROTO((struct smbc *, struct smbc_req *));
static void cb_dir_list PROTO((struct smbc *, struct smbc_req *));
static void cb_dir_closed PROTO((struct smbc *, struct smbc_req *));
static void cb_name_closed PROTO((struct smbc *, struct smbc_req *));
static void name_lookup PROTO((struct rq *));
static void serve PROTO((struct rq *));

static struct search *
search_new(dir)
struct fnode *dir;
{
    int i, old = -1;
    for (i = 0; i < MAXSEARCH; i++) if (searches[i].used && searches[i].ready && (old < 0 || searches[i].cookie < searches[old].cookie)) old = i;
    for (i = 0; i < MAXSEARCH; i++) if (!searches[i].used) break;
    if (i == MAXSEARCH && old >= 0) { searches[old].used = 0; i = old; }                    /* RMS leaves a search open when it stops after the match (DUMP, COPY): the oldest one that is idle goes */
    if (i < MAXSEARCH) {
        if (searches[i].e) free(searches[i].e);
        memset((char *)&searches[i], 0, sizeof(searches[i]));
        searches[i].e = (struct dent *)malloc(ENT_FIRST * sizeof(struct dent));
        if (!searches[i].e) return 0;
        searches[i].cap = ENT_FIRST;
        searches[i].used = 1; searches[i].dir = dir; searches[i].cookie = next_cookie++;
        return &searches[i];
    }
    return 0;
}

static void
search_free(s)
struct search *s;
{
    s->used = 0;
    if (s->e) { free(s->e); s->e = 0; }
}

/* A directory the user may pass through but not list (VMS: execute without read): one exact name is still found in it, by opening that name alone; a
 * wildcard is refused as VMS refuses it. */
static void smb_leaf PROTO((const unsigned char *, unsigned, char *, int *, int));
static void join_path PROTO((const struct fnode *, const char *, char *, unsigned));

static void
cb_name_closed(c, r)
struct smbc *c;
struct smbc_req *r;
{
}

static void
cb_name_open(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    struct search *s = q->s;
    struct dent *d = &s->e[0];
    char leaf[96];
    int ex;
    if (r->status != ST_OK) { search_free(s); rq_done(q, r->status == ST_DENIED ? SS$_NOPRIV : SS_NOSUCHFILE); return; }
    smb_leaf((unsigned char *)q->pat, (unsigned)strlen(q->pat), leaf, &ex, (r->res.attrs & 0x10) != 0);
    if (strlen(leaf) >= NAMEMAX) { search_free(s); rq_done(q, SS_NOSUCHFILE); return; }
    strcpy(d->name, leaf); d->size = r->res.size_lo; d->attrs = (unsigned short)r->res.attrs;
    d->ct_lo = r->res.ctime_lo; d->ct_hi = r->res.ctime_hi; d->wt_lo = r->res.wtime_lo; d->wt_hi = r->res.wtime_hi;
    s->n = 1; s->pos = 0;
    memcpy(s->fid, r->res.fid, 16);
    if (smbc_close(c, conn.tid, s->fid, cb_dir_closed, q)) { s->ready = 1; serve(q); }
}

static void
name_lookup(q)
struct rq *q;
{
    char leaf[96], path[SMBPATH];
    int ex, n = (int)strlen(q->pat);
    const char *semi = strchr(q->pat, ';');
    int isdir = semi && semi - q->pat > 4 && !strncmp(semi - 4, ".DIR", 4);
    path[0] = 0;
    if (!q->wild) {
        smb_leaf((unsigned char *)q->pat, (unsigned)n, leaf, &ex, isdir);
        join_path(q->s->dir, leaf, path, sizeof(path));
    }
    if (!path[0] || smbc_create(&conn.c, conn.tid, path, 0x00120080UL, SMBC_FILE_OPEN, 0UL, cb_name_open, q)) {     /* attributes only */
        search_free(q->s); rq_done(q, SS$_NOPRIV);
    }
}

static void
cb_dir_open(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    if (r->status == ST_DENIED) { name_lookup(q); return; }
    if (r->status != ST_OK) { search_free(q->s); rq_done(q, SS_NOSUCHFILE); return; }
    memcpy(q->s->fid, r->res.fid, 16);
    if (smbc_querydir(c, conn.tid, q->s->fid, "*", SMBC_DIR_RESTART, cb_dir_list, q)) { search_free(q->s); rq_done(q, SS$_DEVREQERR); }
}

static void
cb_dir_list(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    struct search *s = q->s;
    struct smbc_dirent e;
    const u8 *p;
    unsigned left;
    int more = 0;
    if (r->status == ST_OK) {
        p = r->res.data; left = r->res.datalen;
        while (smbc_dir_next(&p, &left, &e) > 0) {
            if (!strcmp(e.name, ".") || !strcmp(e.name, "..")) continue;
            if (strlen(e.name) >= NAMEMAX) continue;                               /* a name a VMS file specification cannot hold */
            if (s->n >= s->cap) {                                                  /* no limit but the memory: the listing is the whole directory */
                struct dent *ne = (struct dent *)realloc(s->e, (unsigned)s->cap * 2U * sizeof(struct dent));
                if (!ne) { s->oom = 1; break; }
                s->e = ne; s->cap *= 2;
            }
            strcpy(s->e[s->n].name, e.name); s->e[s->n].size = e.size_lo; s->e[s->n].attrs = (unsigned short)e.attrs;
            s->e[s->n].ct_lo = e.ctime_lo; s->e[s->n].ct_hi = e.ctime_hi; s->e[s->n].wt_lo = e.wtime_lo; s->e[s->n].wt_hi = e.wtime_hi;
            s->n++;
        }
        more = 1;
    } else if (r->status == ST_DENIED && !s->n) {                                   /* opened, but not to be listed */
        smbc_close(c, conn.tid, s->fid, cb_name_closed, 0);
        name_lookup(q);
        return;
    }
    if (more && !s->oom) {
        if (!smbc_querydir(c, conn.tid, s->fid, "*", 0, cb_dir_list, q)) return;
    }
    if (smbc_close(c, conn.tid, s->fid, cb_dir_closed, q)) { if (s->oom) { search_free(s); rq_done(q, SS$_INSFMEM); return; } s->ready = 1; serve(q); }
}

static void
cb_dir_closed(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    if (q->s->oom) { search_free(q->s); rq_done(q, SS$_INSFMEM); return; }                    /* a part of the directory would be a wrong answer: no answer */
    q->s->ready = 1;
    serve(q);
}

/* ---- VMS names and attributes ------------------------------------------------------------------------------------------ */

/* "hello.txt" -> "HELLO.TXT;1", directory "sub" -> "SUB.DIR;1"; 0 if the name cannot be a VMS name */
static int
vms_name(d, out)
const struct dent *d;
char *out;
{
    char t[NAMEMAX + 8];
    const char *p;
    strcpy(t, d->name);
    if (d->attrs & 0x10) strcat(t, ".DIR");
    else if (!strchr(t, '.')) strcat(t, ".");
    for (p = t; *p; p++) if (!isalnum((unsigned char)*p) && *p != '_' && *p != '-' && *p != '$' && *p != '.') return 0;
    if (strlen(t) > 78) return 0;
    strcpy(out, t); upcase(out); strcat(out, ";1");
    return 1;
}

/* FILETIME (100 ns since 1601-01-01) -> VMS system time (100 ns since 1858-11-17): subtract 94187 days = 0x01211C7789534000; 0 stays 0 */
static void
vms_time(lo, hi, out)
unsigned long lo, hi;
unsigned char *out;
{
    unsigned long klo = 0x89534000UL, khi = 0x01211C77UL, rlo, rhi;
    if (!lo && !hi) { memset(out, 0, 8); return; }
    rlo = (lo - klo) & 0xffffffffUL;
    rhi = (hi - khi - (lo < klo ? 1UL : 0UL)) & 0xffffffffUL;
    wr32(out, rlo); wr32(out + 4, rhi);
}

/* the attributes an ACP-QIO attribute list asks for (the type code is the byte before each text: struct sa_desc.mode).
 * RECATTR is the file attribute block (FAT): byte 0 RTYPE (low nibble the record format, high nibble the organisation), byte 1 RATTRIB, word RSIZE,
 * HIBLK and EFBLK as two words (high first), word FFBYTE, MAXREC at 16. A raw file is FIX/512 (or the EA's geometry) with the exact size; a text file is
 * VAR+CR whose packed size is not known until it has been scanned (stage R3): until then the SMB size is the upper bound, as the server shows raw EOFs. */
/* the size RMS sees: the packed VAR+CR size of a scanned text file, else the SMB size (an upper bound for text not opened yet) */
static unsigned long
nd_size(nd)
struct fnode *nd;
{
    return (nd->cls == 2 && nd->tm) ? nd->tm->packed : nd->size;
}

char fs_device[24];                                     /* the unit's name (SMA3) set by the ACP, for the file specifications */

/* ATR$C_FILE_SPEC: "convert FID to file specification" (SHOW DEVICE/FILES asks for it, 512 bytes): "[DIR.SUB]NAME.TYP;1" without the device; "[000000]" for the root */
static unsigned
file_spec(nd, out)
struct fnode *nd;
char *out;
{
    char dirs[200]; const char *p = nd->path, *last = strrchr(nd->path, '\\');
    unsigned n = 0, i;
    dirs[0] = 0;
    if (last) {
        for (i = 0; p + i < last && i < sizeof(dirs) - 2; i++) dirs[i] = p[i] == '\\' ? '.' : (char)toupper((unsigned char)p[i]);
        dirs[i] = 0;
    }
    {   /* the real ACP's answer (measured on DUA0:): a word count, then "_NODE$DEV:[DIR]NAME.TYP;1" */
        char node[24]; const char *e = getenv("SYS$NODE"); unsigned k = 0;
        node[0] = 0;
        if (e) { if (*e == '_') e++; while (*e && *e != ':' && k < sizeof(node) - 1) node[k++] = *e++; node[k] = 0; }
        if (node[0]) sprintf(out, "_%s$%s:[%s]%s", node, fs_device, dirs[0] ? dirs : "000000", nd->vname[0] ? nd->vname : (last ? last + 1 : nd->path));
        else sprintf(out, "%s:[%s]%s", fs_device, dirs[0] ? dirs : "000000", nd->vname[0] ? nd->vname : (last ? last + 1 : nd->path));
    }
    n = (unsigned)strlen(out);
    return n;
}

static void
fill_attrs(a, nd)
struct acpreq *a;
struct fnode *nd;
{
    int i;
    unsigned long size = nd_size(nd), blocks = (size + 511UL) / 512UL, efblk = size / 512UL + 1UL, alloc = blocks;
    if (nd->cls != 2 && nd->ea && nd->alq > alloc) alloc = nd->alq;                         /* the allocation the file had: at least the end of file */
    acp_trace("  fill_attrs %s: size %lu blocks %lu efblk %lu ffbyte %lu rfm %u rat %u mrs %u cls %d", nd->path, size, blocks, efblk, size % 512UL, nd->rfm, nd->rat, nd->mrs, nd->cls);
    for (i = 5; i < (int)a->nd; i++) {
        unsigned char *t = acp_text(a, i);
        unsigned n = a->d[i].count;
        if (!n) continue;
        acp_trace("  attr %d code %u len %u", i, (unsigned)a->d[i].mode, n);
        a->d[i].flags = 0;
        switch (a->d[i].mode) {                                                           /* only the attributes this ACP knows are handed back: the others are inputs of RMS or things it does not have (the executive's copy-back of a buffer the caller cannot write ends the whole request with SS$_ACCVIO: measured, R2) */
        case 4: case 9: case 13: case 17: case 18: case 19: case 20: case 21: case 22: case 46: case 73: break;
        case 3: if (a->func & SA_MOD_ACCESS) continue;                                   /* the UCHAR buffer of an open: same reason */
                break;
        default: continue;
        }
        a->d[i].flags = 1;                                                                /* an output: the shim hands it back */
        memset(t, 0, n);
        switch (a->d[i].mode) {
        case 3:  if (n >= 4) wr32(t, nd->is_dir ? 0x2000UL : 0UL); break;                     /* ATR$C_UCHAR: FCH$V_DIRECTORY */
        case 4:  if (n >= 18) {                                                              /* ATR$C_RECATTR (FAT; RMS may ask for 22 of its 32 bytes) */
                     if (nd->is_dir) { t[0] = 0x02; wr16(t + 16, 32767); }                    /* a directory: variable records */
                     else {
                         unsigned mrs = nd->ea ? nd->mrs : (nd->mrs ? nd->mrs : (nd->rfm == 1 ? 512U : 32767U)), longest = nd->rsize ? nd->rsize : mrs;
                         if (nd->cls == 2 && nd->tm) { longest = nd->tm->maxrec ? nd->tm->maxrec : 1U; mrs = nd->mrs; }   /* text: the longest line of the scan is RSIZE; MAXREC (the limit RMS enforces) stays 0 = none, as a VMS file made by EDIT has it ("maximum 0, longest 9"): APPEND may add longer lines */
                         t[0] = (u8)(nd->rfm | nd->org); t[1] = (u8)nd->rat;
                         wr16(t + 2, longest);                                                /* RSIZE: the longest record (VAR), the record size (FIX) */
                         wr16(t + 4, (unsigned)(alloc >> 16)); wr16(t + 6, (unsigned)(alloc & 0xffff));          /* HIBLK (high word first) */
                         wr16(t + 8, (unsigned)(efblk >> 16)); wr16(t + 10, (unsigned)(efblk & 0xffff));          /* EFBLK */
                         wr16(t + 12, (unsigned)(size % 512UL));                              /* FFBYTE */
                         t[14] = (u8)nd->bkt; t[15] = (u8)nd->vfc;                              /* BKTSIZE, VFCSIZE */
                         wr16(t + 16, mrs);                                                   /* MAXREC */
                         if (n >= 20) wr16(t + 18, nd->deq);                                 /* DEFEXT */
                         if (n >= 22) wr16(t + 20, nd->gbc);                                 /* GBC */
                     }
                 } break;
        case 9:  if (n >= 8 && !nd->is_dir) {                                                /* ATR$C_STATBLK (RMS asks the first 10 bytes of an open): SBK$L_STLBN 0 (not contiguous), SBK$L_FILESIZE (high word first): RMS takes the allocation from it */
                     wr16(t + 4, (unsigned)(alloc >> 16)); wr16(t + 6, (unsigned)(alloc & 0xffff));
                     if (n >= 9) t[8] = 1;                                                   /* SBK$B_ACNT */
                 } break;
        case 46: { char fs[300]; unsigned ln = file_spec(nd, fs);                       /* a word count, then the text (what the real ACP returns: measured.c) */
                   if (n >= ln + 2) { wr16(t, ln); memcpy(t + 2, fs, ln); }
                 } break;
        case 73: if (n >= 2) wr16(t, 0x0201U); break;                                         /* ATR$C_FILE_SYSTEM_INFO: the structure level (ODS-2, 2.1): CREATE/DIRECTORY wants level 2 */
        case 13: if (n >= 2) wr16(t, nd->rev ? nd->rev : 1U); break;                            /* ATR$C_ASCDATES' revision number (RMS asks 2 bytes) */
        case 19: if (n >= 8 && nd->has_exp) vms_time(nd->exp_lo, nd->exp_hi, t); break;         /* ATR$C_EXPDATE: the EA's expiration, else none (zero) */
        case 20: if (n >= 8 && nd->has_bak) vms_time(nd->bak_lo, nd->bak_hi, t); break;         /* ATR$C_BAKDATE */
        case 17: if (n >= 8) vms_time(nd->ct_lo, nd->ct_hi, t); break;                          /* ATR$C_CREDATE */
        case 18: if (n >= 8) vms_time(nd->wt_lo, nd->wt_hi, t); break;                          /* ATR$C_REVDATE: the last write */
        case 22: if (n >= 2) wr16(t, nd->has_pro ? nd->pro : 0xAA00U); break;                  /* ATR$C_FPRO: the EA's protection, else system, owner all; group, world read/execute */
        case 21: if (n >= 4) wr32(t, nd->has_uic ? nd->uic : 0x00010004UL); break;             /* ATR$C_UIC: the extension's, else [1,4] */
        default: break;                                                                      /* header, statistics... zero for now */
        }
    }
}

/* ---- the first open of a file: what it is (docs/smb-acp.md) ------------------------------------------------------------ */
/* ONE compound: CREATE the file, QUERY_INFO(FileFullEaInformation) for the DEC-ODS-1 EA, READ the first 4096 bytes for the classifier, CLOSE: the ODS-1
 * classifier compounds in one frame. The EA, if valid, decides (rfm/rat/mrs); else the shared classifier (txtrec.c) looks at the sample: text is VAR+CR,
 * everything else raw FIX/512. Each member has its own completion function; the last one finishes the classification and answers the request. */

static void
open_register(win, nd)
unsigned long win;
struct fnode *nd;
{
    int i;
    for (i = 0; i < MAXOPEN; i++) if (!opens[i].win) { opens[i].win = win; opens[i].nd = nd; nd->nwin++; return; }
    acp_trace("open table full: window %08lX not registered", win);
}

static void
cb_noop(c, r)
struct smbc *c;
struct smbc_req *r;
{
}

/* ---- the read-ahead cache of an open file (stage R5, docs/smb-acp.md) ------------------------------------------------------ */
/* One cache per open file (all its windows share it): a span of the file as RMS will ask for it: raw bytes of a raw file, the packed VAR+CR records of a text
 * file. A READVBLK inside the span is answered from memory; a miss reads 64 KB (raw) or about 32 KB beyond the request (text) through the HANDLE the open
 * took (no CREATE/CLOSE per request), and a sequential text reader continues the splitter where the last fill stopped. One fill at a time per file:
 * requests that arrive meanwhile wait in a queue. */

struct pcache {
    u32 lo, hi;                     /* the span held: [lo, hi) */
    u8 *buf; unsigned cap;
    int text, valid;
    struct txtsplit ts;             /* text: the splitter state at `hi` (valid) */
    u32 soff;                       /* text: the raw offset of the next byte to read */
    u32 roff, rend;                 /* raw: the next read, the end of the fill */
    u32 ra;                         /* the read-ahead of the next fill: starts small, doubles while the reader is sequential (a jump resets it) */
};
#define PC_RAW_CAP 131072U
#define PC_TXT_CAP 262144U
#define PC_CHUNK 32768U
#define PC_AHEAD 32768UL                /* the largest read-ahead (text: packed bytes beyond the request) */
#define PC_RAWFILL 65536UL              /* the largest raw fill */
#define PC_RA0 4096UL                   /* the first fill of an open file reads this much beyond the request */

static void
pc_free(nd)
struct fnode *nd;
{
    if (!nd->pc) return;
    txt_free(&nd->pc->ts);
    if (nd->pc->buf) free(nd->pc->buf);
    free(nd->pc); nd->pc = 0;
}

/* the SMB handle held for an open file and its cache are given back */
static void
nd_release(nd)
struct fnode *nd;
{
    if (nd->hopen && conn.state == SC_UP) smbc_close(&conn.c, conn.tid, nd->fid, cb_noop, 0);
    nd->hopen = 0;
    pc_free(nd);
}

void
fs_close(win)
unsigned long win;
{
    int i;
    for (i = 0; i < MAXOPEN; i++) if (win && opens[i].win == win) {
        struct fnode *nd = opens[i].nd;
        opens[i].win = 0; opens[i].nd = 0;
        if (nd && --nd->nwin <= 0) { nd->nwin = 0; nd_release(nd); }                  /* the last window of the file: give the SMB handle and the cache back */
    }
}

/* the end of a file's first open: an ACCESS (modifier set) gives the file a window and an FCB (stage R2); a plain attribute read just completes */
/* the end of a file's first open: an ACCESS (modifier set) takes an SMB handle (kept until the last window closes) and gives the file a window and an FCB
 * (stage R2); a plain attribute read just completes */
static void cb_chain PROTO((struct smbc *, struct smbc_req *));
static unsigned long st_to_ss PROTO((u32));
static void finish_open2 PROTO((struct rq *));
static void rw_open PROTO((struct rq *));
static void cb_rw_term PROTO((struct smbc *, struct smbc_req *));

/* an existing raw file opened for write (update in place, append): a read/write handle replaces the read one, and the file gets the write state of a created one:
 * writes go to the server at once, the end of file and the EA are set at the close */
static void
cb_rw_term(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    struct wstate *ws = q->nd->ws;
    if (r->status == ST_OK && r->res.datalen == 1 && r->res.data[0] != '\n' && r->res.data[0] != '\r') {      /* the last line has no terminator: the first new record needs one before it */
        ws->ob = (u8 *)malloc(64); ws->ocap = ws->ob ? 64U : 0U;
        if (ws->ob) { ws->ob[0] = '\r'; ws->ob[1] = '\n'; ws->on = 2U; }
    }
    acp_trace("OPEN for write %s (text: appending after %lu stream bytes, %lu packed%s)", q->nd->path, q->nd->size, (unsigned long)ws->p0, ws->on ? ", a line end is added first" : "");
    finish_open2(q);
}

/* RMS record locks are local: no request tells the ACP of them (docs/smb-acp.md). The open does: FIB$L_ACCTL has WRITE and RMSLOCK when a file is opened
 * for update and shared. Such a file may then be written on this system only: other opens of the server may read (and delete, as VMS allows), not write. */
#define FIB_M_RMSLOCK 0x40000UL

static int
want_deny(a)
struct acpreq *a;
{
    unsigned long acctl;
    if (a->nd <= SA_FIB || a->d[SA_FIB].count < 4) return 0;
    acctl = rd32(acp_text(a, SA_FIB));
    return (acctl & 0x100UL) && (acctl & FIB_M_RMSLOCK);
}

#define SHARE_OF(deny) ((deny) ? (SMBC_SHARE_READ | SMBC_SHARE_DELETE) : SMBC_SHARE_ALL)

static void
rw_opened(q)
struct rq *q;
{
    struct fnode *nd = q->nd;
    struct wstate *ws;
    if (nd->ws && nd->hopen) {                                                       /* another open for write was faster: its handle serves (ours was refused if it denies) */
        if (q->cst == ST_OK) smbc_close(&conn.c, conn.tid, q->nfid, cb_noop, 0);
        if (want_deny(&q->a) && !nd->ws->deny) { rq_done(q, SS$_ACCONFLICT); return; }
        finish_open2(q);
        return;
    }
    if (q->cst != ST_OK) { rq_done(q, st_to_ss(q->cst)); return; }
    if (nd->hopen) smbc_close(&conn.c, conn.tid, nd->fid, cb_noop, 0);               /* readers of this file go on through the new handle */
    memcpy(nd->fid, q->nfid, 16); nd->hopen = 1;
    pc_free(nd);
    ws = (struct wstate *)malloc(sizeof(struct wstate));
    if (!ws) { rq_done(q, SS$_INSFMEM); return; }
    memset((char *)ws, 0, sizeof(*ws));
    ws->deny = want_deny(&q->a);
    if (nd->cls == 1 && (unsigned long)q->csize != nd->size) { nd->size = q->csize; fill_attrs(&q->a, nd); }      /* another system wrote since the lookup */
    ws->v.rfm = nd->rfm; ws->v.rat = nd->rat; ws->v.mrs = nd->mrs; ws->v.rsize = nd->rsize; ws->v.org = nd->org; ws->v.vfc = nd->vfc; ws->v.bkt = nd->bkt; ws->v.gbc = nd->gbc;
    ws->v.defext = nd->deq; ws->v.alq = nd->alq; ws->v.ver = nd->ver;
    if (nd->has_pro) { ws->v.fpro = nd->pro; ws->v.has_pro = 1; }
    if (nd->has_uic) { ws->v.uic_member = nd->uic & 0xffffU; ws->v.uic_group = (unsigned)(nd->uic >> 16); ws->v.has_uic = 1; }
    ws->maxw = nd->size;
    ws->alloc = (u32)((nd->size + 511UL) / 512UL);
    if (nd->alq > ws->alloc) ws->alloc = nd->alq;
    if (nd->cls == 2 && nd->tm) {                                                    /* VAR+CR text: new records are appended to the stream (APPEND, OPEN/APPEND) */
        ws->text = 1; ws->p0 = ws->cpoff = ws->whi = nd->tm->packed; ws->soff = q->csize; nd->size = q->csize;
        ws->alloc = (u32)((ws->p0 + 511UL) / 512UL);
        if (txt_old_init(&ws->old, ws->p0)) { free(ws); rq_done(q, SS$_INSFMEM); return; }
        if (nd->size && !smbc_read(&conn.c, conn.tid, nd->fid, (u32)nd->size - 1U, 0UL, 1UL, cb_rw_term, q)) { nd->ws = ws; return; }     /* the last byte decides whether a line end is owed */
    }
    nd->ws = ws;
    acp_trace("OPEN for write %s (rfm %u rat %u mrs %u, %lu bytes%s)", nd->path, ws->v.rfm, ws->v.rat, ws->v.mrs, nd->size, ws->text ? ", text: appending" : "");
    finish_open2(q);
}

static void
rw_open(q)
struct rq *q;
{
    q->next = rw_opened;
    if (smbc_create_share(&conn.c, conn.tid, q->nd->path, SMBC_ACC_ALL, SMBC_FILE_OPEN, SMBC_OPT_NON_DIRECTORY, SHARE_OF(want_deny(&q->a)), cb_chain, q)) rq_done(q, SS$_DEVREQERR);
}

static void
finish_open2(q)
struct rq *q;
{
    struct fnode *nd = q->nd;
    unsigned long win = 0;
    long st;
    acp_trace("OPEN %s: creating the window (fid %u, %lu blocks, %s)", nd->path, nd->num, (nd_size(nd) + 511UL) / 512UL, nd->ws ? "write" : "read");
    st = acp_newwin(nd->num, 1UL, (nd_size(nd) + 511UL) / 512UL, q->a.pid, &win, nd->ws ? 3UL : 1UL);
    acp_trace("OPEN %s fid %u: window %08lX status %08lX (class %d rfm %u rat %u)", nd->path, nd->num, win, (unsigned long)st, nd->cls, nd->rfm, nd->rat);
    if (!(st & 1)) { if (nd->nwin <= 0) nd_release(nd); rq_done(q, (unsigned long)st); return; }
    open_register(win, nd);
    acp_complete_win(&q->a, SS$_NORMAL, win);
    q->used = 0;
}

static void
cb_oh_create(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    struct fnode *nd = q->nd;
    if (r->status != ST_OK) { rq_done(q, r->status == ST_DENIED ? SS$_NOPRIV : r->status == ST_SHARING ? SS$_ACCONFLICT : SS_NOSUCHFILE); return; }
    if (nd->hopen) smbc_close(&conn.c, conn.tid, r->res.fid, cb_noop, 0);          /* another open of the file was faster: one handle is enough */
    else { memcpy(nd->fid, r->res.fid, 16); nd->hopen = 1; }
    finish_open2(q);
}

static void
finish_open(open_a, nd, q)
struct acpreq *open_a;
struct fnode *nd;
struct rq *q;
{
    if (!open_a) { rq_done(q, SS$_NORMAL); return; }
    q->nd = nd;
    if (q->a.nd > SA_FIB && q->a.d[SA_FIB].count >= 4 && (rd32(acp_text(&q->a, SA_FIB)) & 0x100UL) && !nd->ws) {      /* FIB$M_WRITE: an open for write of an existing file */
        if (nd->cls != 1 && !(nd->cls == 2 && nd->tm)) { rq_done(q, SS$_WRITLCK); return; }       /* text is appended to (not patched: tw_place refuses a write before the last block) */
        rw_open(q);
        return;
    }
    if (want_deny(&q->a) && nd->ws && !nd->ws->deny) { rq_done(q, SS$_ACCONFLICT); return; }       /* the handle in use lets others write: it cannot be changed under its users */
    if (nd->hopen) { finish_open2(q); return; }
    if (smbc_create(&conn.c, conn.tid, nd->path, SMBC_ACC_READ, SMBC_FILE_OPEN, SMBC_OPT_NON_DIRECTORY, cb_oh_create, q)) rq_done(q, SS$_DEVREQERR);
}

/* ---- READVBLK of an open file: the window turn the executive hands us (docs/smb-acp.md) ----------------------------------- */
/* The IRP (first 96 bytes in a->data): IRP$W_BOFF 48, IRP$W_BCNT 50, IRP$L_SEGVBN 72 (the first virtual block). The request becomes a range of the file
 * (raw offsets, or packed offsets of a text file) answered from the cache of the open file; the kernel shim copies the bytes into the caller's buffer. */

static void xfer_run PROTO((struct rq *));
static void wr_run PROTO((struct rq *));
static void xfer_next PROTO((struct fnode *));

static void
xfer_finish(q, st)
struct rq *q;
unsigned long st;
{
    struct fnode *nd = q->nd;
    if (st == SS$_NORMAL && nd->ws && nd->ws->text) txt_old_saw(&nd->ws->old, q->plo, q->xbuf, (u32)q->xlen);      /* an appended text file: to tell an append from an overwrite */
    if (st == SS$_NORMAL && nd->ws && nd->ws->text) {                                 /* a text file being written: its last blocks are only here (the server holds the converted stream) */
        struct wstate *ws = nd->ws;
        u32 lo = q->plo > ws->cpoff ? q->plo : ws->cpoff, hi = q->plo + q->xlen < ws->whi ? q->plo + q->xlen : ws->whi;
        if (hi > lo) memcpy(q->xbuf + (lo - q->plo), ws->wbuf + (lo - ws->cpoff), (unsigned)(hi - lo));
    }
    if (st == SS$_NORMAL) {
        long cs = acp_copyout(q->a.irp, q->xbuf, q->xlen);
        if (!(cs & 1)) { acp_trace("copyout failed: %08lX", (unsigned long)cs); st = (unsigned long)cs; }
    }
    free(q->xbuf); q->xbuf = 0;
    acp_complete_xfer(&q->a, st, (st & 1) ? q->xlen : 0UL);
    q->used = 0;
    xfer_next(nd);
}

static void
xfer_next(nd)
struct fnode *nd;
{
    struct rq *w = nd->wq;
    nd->busy = 0;
    if (!w) return;
    nd->wq = w->wnext; if (!nd->wq) nd->wqt = 0;
    nd->busy = 1;
    if (w->wr) wr_run(w); else xfer_run(w);
}

/* a raw fill: READs of up to 64 KB from the aligned start of the request, until the span covers it and 64 KB are there */
static void cb_rc_read PROTO((struct smbc *, struct smbc_req *));

static void
raw_more(q)
struct rq *q;
{
    struct fnode *nd = q->nd;
    struct pcache *pc = nd->pc;
    u32 len = pc->rend - pc->roff;
    unsigned mx = conn.c.max_read && conn.c.max_read < 65536UL ? (unsigned)conn.c.max_read : 65536U;
    if (len > mx) len = mx;
    acp_trace("  raw read %lu +%lu at %lu ms", (unsigned long)pc->roff, (unsigned long)len, (unsigned long)sconn_now());
    if (smbc_read(&conn.c, conn.tid, nd->fid, pc->roff, 0UL, len, cb_rc_read, q)) xfer_finish(q, SS$_DEVREQERR);
}

static void
cb_rc_read(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    struct pcache *pc = q->nd->pc;
    unsigned n = r->status == ST_OK ? r->res.datalen : 0;
    acp_trace("  raw read done %u bytes status %08lX at %lu ms", n, (unsigned long)r->status, (unsigned long)sconn_now());
    if (r->status != ST_OK && r->status != ST_EOF) { xfer_finish(q, SS$_DEVREQERR); return; }
    if (n) { memcpy(pc->buf + (pc->roff - pc->lo), r->res.data, n); pc->roff += n; pc->hi = pc->roff; }
    if (!n || pc->roff >= pc->rend) { if (!n) pc->rend = pc->roff; xfer_run(q); return; }
    raw_more(q);
}

/* a text fill: the splitter continues from `hi` (a sequential reader) or restarts at the checkpoint before the request, and runs until the span reaches
 * 32 KB beyond the request or the end of the file */
static void cb_tc_read PROTO((struct smbc *, struct smbc_req *));

static u32
pc_emit(ctx, rec, len)
void *ctx;
const u8 *rec;
unsigned len;
{
    struct pcache *pc = (struct pcache *)ctx;
    unsigned total = 2U + len + (len & 1U);
    u8 *d;
    if ((pc->hi - pc->lo) + total > pc->cap) return ST_NO_MEMORY;
    d = pc->buf + (pc->hi - pc->lo);
    d[0] = (u8)(len & 0xff); d[1] = (u8)(len >> 8);
    memcpy(d + 2, rec, len);
    if (len & 1U) d[2 + len] = 0;
    pc->hi += total;
    return ST_OK;
}

static void
tc_step(q)
struct rq *q;
{
    struct fnode *nd = q->nd;
    struct pcache *pc = nd->pc;
    u32 whi = q->phi < nd_size(nd) ? q->phi : nd_size(nd);
    if (pc->hi >= whi + (pc->ra < PC_AHEAD ? pc->ra : PC_AHEAD) || pc->soff >= nd->size) {
        if (pc->soff >= nd->size && pc->ts.linelen) txt_flush(&pc->ts, pc_emit, pc);       /* a last line without terminator */
        xfer_run(q);
        return;
    }
    if (pc->cap - (pc->hi - pc->lo) < 2U * PC_CHUNK + 64U) {                         /* room for a chunk's records: drop what lies before the request */
        unsigned cut = (q->plo > pc->lo ? q->plo - pc->lo : 0U) & ~511U;
        if (cut > pc->hi - pc->lo) cut = pc->hi - pc->lo;
        if (cut) { memmove(pc->buf, pc->buf + cut, (pc->hi - pc->lo) - cut); pc->lo += cut; }
        if (pc->cap - (pc->hi - pc->lo) < 2U * PC_CHUNK + 64U) { xfer_finish(q, SS$_INSFMEM); return; }
    }
    {
        u32 len = nd->size - pc->soff;
        unsigned mx = conn.c.max_read && conn.c.max_read < PC_CHUNK ? (unsigned)conn.c.max_read : PC_CHUNK;
        if (len > mx) len = mx;
        if (smbc_read(&conn.c, conn.tid, nd->fid, pc->soff, 0UL, len, cb_tc_read, q)) xfer_finish(q, SS$_DEVREQERR);
    }
}

static void
cb_tc_read(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    struct fnode *nd = q->nd;
    struct pcache *pc = nd->pc;
    unsigned n = r->status == ST_OK ? r->res.datalen : 0, feed = n;
    u32 s;
    if (r->status != ST_OK && r->status != ST_EOF) { xfer_finish(q, SS$_DEVREQERR); return; }
    if (n) {
        if (pc->soff + n >= nd->size && r->res.data[n - 1] == 0x1a) feed = n - 1;      /* DOS end of file */
        s = txt_feed(&pc->ts, r->res.data, feed, pc_emit, pc);
        pc->soff += n;
        if (s != ST_OK) { pc->valid = 0; xfer_finish(q, SS$_DEVREQERR); return; }
    } else pc->soff = nd->size;                                                       /* the server says the file ends here */
    tc_step(q);
}

static void
xfer_run(q)
struct rq *q;
{
    struct fnode *nd = q->nd;
    struct pcache *pc = nd->pc;
    u32 total = nd_size(nd), lo = q->plo, whi = q->phi < total ? q->phi : total;
    if (conn.state != SC_UP || !nd->hopen) { xfer_finish(q, conn.state != SC_UP ? SS$_LINKDISCON : SS$_FILNOTACC); return; }
    if (nd->ws && !nd->ws->text && nd->ws->hbn && q->plo >= nd->ws->hbo && q->plo < nd->ws->hbo + nd->ws->hbn) {      /* the held last block */
        unsigned k = nd->ws->hbn - (unsigned)(q->plo - nd->ws->hbo);
        if (k > q->phi - q->plo) k = q->phi - q->plo;
        memcpy(q->xbuf, nd->ws->hb + (q->plo - nd->ws->hbo), k);
        xfer_finish(q, SS$_NORMAL);
        return;
    }
    if (nd->ws && nd->ws->text && (q->plo >= nd->ws->cpoff || !nd->tm)) {            /* all of it is in the write buffer (RMS re-reads the block it is filling) */
        xfer_finish(q, q->plo >= nd->ws->cpoff ? SS$_NORMAL : SS$_ILLIOFUNC);
        return;
    }
    if (!pc) {
        pc = (struct pcache *)malloc(sizeof(struct pcache));
        if (!pc) { xfer_finish(q, SS$_INSFMEM); return; }
        memset((char *)pc, 0, sizeof(*pc));
        pc->text = nd->cls == 2; pc->cap = pc->text ? PC_TXT_CAP : PC_RAW_CAP;
        pc->buf = (u8 *)malloc(pc->cap);
        if (!pc->buf) { free(pc); xfer_finish(q, SS$_INSFMEM); return; }
        nd->pc = pc;
    }
    if (pc->hi > pc->lo && pc->lo <= lo && pc->hi >= whi) {                            /* a hit: answered from memory */
        memcpy(q->xbuf, pc->buf + (lo - pc->lo), (unsigned)(whi - lo));
        xfer_finish(q, SS$_NORMAL);
        return;
    }
    if (++q->tries > 6) { acp_trace("transfer %s vbn range %lu..%lu: no progress", nd->path, lo, whi); xfer_finish(q, SS$_DEVREQERR); return; }
    if (!pc->text) {
        u32 off0 = lo & ~511UL, len = whi - off0, ahead;
        if (pc->ra < PC_RA0) pc->ra = PC_RA0;
        else if (pc->hi > pc->lo && lo >= pc->lo && lo <= pc->hi + 4096UL) { if (pc->ra < PC_RAWFILL) pc->ra *= 2; }      /* a miss at the end of the span: sequential */
        else pc->ra = PC_RA0;                                                          /* a jump */
        ahead = pc->ra; if (ahead > PC_RAWFILL) ahead = PC_RAWFILL;
        if (len < ahead) len = ahead;
        if (len > pc->cap - 512U) len = pc->cap - 512U;
        if (off0 + len > total) len = total - off0;
        pc->lo = pc->hi = off0; pc->roff = off0; pc->rend = off0 + len;
        raw_more(q);
    } else {
        struct tmap *tm = nd->tm;
        if (pc->ra < PC_RA0) pc->ra = PC_RA0;
        else if (pc->valid && lo >= pc->lo && lo <= pc->hi) { if (pc->ra < PC_AHEAD) pc->ra *= 2; }
        else pc->ra = PC_RA0;
        if (!pc->valid || lo < pc->lo || lo > pc->hi) {                               /* a jump: restart at the checkpoint before the request */
            int i, best = 0;
            for (i = 0; i < tm->nck; i++) if (tm->ck[i].poff <= lo) best = i;
            txt_free(&pc->ts); memset((char *)&pc->ts, 0, sizeof(pc->ts));
            pc->ts.skip_lf = tm->ck[best].skl; pc->ts.skip_cr = tm->ck[best].skc;
            pc->lo = pc->hi = tm->ck[best].poff; pc->soff = tm->ck[best].soff; pc->valid = 1;
        }
        tc_step(q);
    }
}

int
fs_transfer(a)
struct acpreq *a;
{
    struct fnode *nd = 0;
    struct rq *q;
    unsigned long vbn, offset, bcnt;
    int i;
    if (!(a->flags & SA_F_RAW)) return 0;
    for (i = 0; i < MAXOPEN; i++) if (a->wind && opens[i].win == a->wind) nd = opens[i].nd;
    bcnt = rd16(a->data + 50);
    vbn = rd32(a->data + 72);
    acp_trace("TRANSFER window %08lX vbn %lu bytes %lu (file %s class %d)", a->wind, vbn, bcnt, nd ? nd->path : "?", nd ? nd->cls : -1);
    if (nd && nd->ws && (a->func & 63) != 12) return fs_write(a, nd);                    /* a write window turn (the read ones are function 12) */
    if (!nd || conn.state != SC_UP || !nd->hopen) { acp_complete_xfer(a, nd ? SS$_LINKDISCON : SS$_FILNOTACC, 0UL); return 1; }
    if ((nd->cls != 1 && !(nd->cls == 2 && nd->tm)) || !bcnt || !vbn) { acp_complete_xfer(a, SS$_ILLIOFUNC, 0UL); return 1; }
    offset = (vbn - 1UL) * 512UL;
    if (offset >= nd_size(nd) && !(nd->ws && nd->ws->text)) { acp_complete_xfer(a, SS$_ENDOFFILE, 0UL); return 1; }
    q = rq_new(a);
    if (!q) { acp_complete_xfer(a, SS$_INSFMEM, 0UL); return 1; }
    q->nd = nd; q->xlen = (unsigned)bcnt; q->plo = (u32)offset; q->phi = (u32)(offset + bcnt); q->tries = 0;
    if (nd->ws && nd->ws->text && q->plo < nd->ws->cpoff && q->phi > nd->ws->cpoff) q->phi = nd->ws->cpoff;      /* the part before the write buffer comes from the file */
    q->xbuf = (u8 *)malloc(q->xlen);
    if (!q->xbuf) { q->used = 0; acp_complete_xfer(a, SS$_INSFMEM, 0UL); return 1; }
    memset(q->xbuf, 0, q->xlen);
    if (nd->busy) {                                                                    /* a fill is under way for this file: wait for it */
        q->wnext = 0;
        if (nd->wqt) nd->wqt->wnext = q; else nd->wq = q;
        nd->wqt = q;
        return 1;
    }
    nd->busy = 1;
    xfer_run(q);
    return 1;
}

/* ---- text files: the VAR+CR record stream (stage R3, docs/smb-acp.md) --------------------------------------------------------- */
/* The packed stream of a text file is, for every line (CR LF, CR, LF CR, LF end it; the shared splitter of src/lib/txtrec.c): [count (2, little endian)]
 * [the line][a zero pad byte if the count is odd]. One job reads the file from the SMB server in chunks and feeds the splitter: a SCAN (at the first open)
 * counts the packed size and the longest line and leaves checkpoints; a READ starts at the nearest checkpoint before the wanted packed offset and copies the
 * wanted range out of the records. The checkpoint of a chunk is the raw offset where the line in progress began (every line is contiguous), the packed offset
 * before it, and the splitter's CR/LF skip flags when no line is in progress. A trailing ^Z is the DOS end of file and is not fed. */

struct tx {
    int scan, opened, borrowed;
    u32 soff, poff;                 /* next raw offset to read, packed offset of the next record */
    struct txtsplit ts;
    u8 fid[16];
    u32 cstat, rstat;
    unsigned maxrec; u32 lines;
    struct tmap *tm;
    u32 lastck;
    unsigned chunk;
    int stopped, failed, finished;
};

static void tx_close PROTO((struct rq *));
static void open_complete PROTO((struct rq *));
static void tx_done PROTO((struct rq *));

static u32
tx_emit(ctx, rec, len)
void *ctx;
const u8 *rec;
unsigned len;
{
    struct tx *x = (struct tx *)ctx;
    if (len > x->maxrec) x->maxrec = len;
    x->lines++;
    x->poff += 2U + len + (len & 1U);
    return ST_OK;
}

static void cb_tx_create PROTO((struct smbc *, struct smbc_req *));
static void cb_tx_read PROTO((struct smbc *, struct smbc_req *));
static void cb_tx_close PROTO((struct smbc *, struct smbc_req *));

/* start a job: CREATE + the first READ in one compound; the following READs follow the answers */
static int
tx_start(q, scan, soff, poff)
struct rq *q;
int scan;
u32 soff, poff;
{
    struct tx *x = (struct tx *)malloc(sizeof(struct tx));
    int rc;
    if (!x) return -1;
    memset((char *)x, 0, sizeof(*x));
    x->scan = scan; x->soff = soff; x->poff = poff;
    x->chunk = conn.c.max_read && conn.c.max_read < 65536UL ? (unsigned)conn.c.max_read : 65536U;
    q->x = x;
    if (q->nd->hopen) {                                                          /* the open's handle: no CREATE, no CLOSE */
        memcpy(x->fid, q->nd->fid, 16); x->opened = 1; x->borrowed = 1; x->cstat = ST_OK;
        if (smbc_read(&conn.c, conn.tid, x->fid, soff, 0UL, x->chunk, cb_tx_read, q)) { txt_free(&x->ts); free(x); q->x = 0; return -1; }
        return 0;
    }
    rc = smbc_compound_begin(&conn.c);
    if (!rc) rc = smbc_create(&conn.c, conn.tid, q->nd->path, SMBC_ACC_READ, SMBC_FILE_OPEN, SMBC_OPT_NON_DIRECTORY, cb_tx_create, q);
    if (!rc) rc = smbc_read(&conn.c, conn.tid, smbc_related_fid, soff, 0UL, x->chunk, cb_tx_read, q);
    if (rc) { smbc_compound_abort(&conn.c); txt_free(&x->ts); free(x); q->x = 0; return -1; }
    smbc_compound_end(&conn.c);
    return 0;
}

static void
cb_tx_create(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    q->x->cstat = r->status;
    if (r->status == ST_OK) { memcpy(q->x->fid, r->res.fid, 16); q->x->opened = 1; }
}

static void
cb_tx_read(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    struct tx *x = q->x;
    struct fnode *nd = q->nd;
    unsigned n = r->status == ST_OK ? r->res.datalen : 0, feed = n;
    u32 base = x->soff, s;
    if (x->failed || x->stopped || x->finished) { if (x->opened) tx_close(q); else tx_done(q); return; }
    if (!x->opened) { x->failed = 1; tx_done(q); return; }                          /* the CREATE failed: nothing to close */
    if (r->status != ST_OK && r->status != ST_EOF) { x->failed = 1; tx_close(q); return; }
    if (n) {
        if (x->scan && x->tm && (x->tm->nck == 0 || base - x->lastck >= 32768UL) && x->tm->nck < MAXCK) {
            x->tm->ck[x->tm->nck].poff = x->poff;
            x->tm->ck[x->tm->nck].soff = base - x->ts.linelen;                        /* the line in progress began here */
            x->tm->ck[x->tm->nck].skl = x->ts.linelen ? 0 : (u8)x->ts.skip_lf;
            x->tm->ck[x->tm->nck].skc = x->ts.linelen ? 0 : (u8)x->ts.skip_cr;
            x->tm->nck++; x->lastck = base;
        }
        if (base + n >= nd->size && r->res.data[n - 1] == 0x1a) feed = n - 1;          /* DOS end of file */
        s = txt_feed(&x->ts, r->res.data, feed, tx_emit, x);
        x->soff += n;
        if (s == TX_STOP) { x->stopped = 1; tx_close(q); return; }
        if (s != ST_OK) { x->failed = 1; x->rstat = s; tx_close(q); return; }
    }
    if (!n || x->soff >= nd->size) {                                                 /* the end of the file: a last line without terminator is a record */
        if (x->ts.linelen) {
            s = txt_flush(&x->ts, tx_emit, x);
            if (s != ST_OK && s != TX_STOP) { x->failed = 1; x->rstat = s; }
        }
        x->finished = 1; tx_close(q); return;
    }
    if (smbc_read(&conn.c, conn.tid, x->fid, x->soff, 0UL, x->chunk, cb_tx_read, q)) { x->failed = 1; tx_close(q); }
}

static void
tx_close(q)
struct rq *q;
{
    if (q->x->borrowed) { tx_done(q); return; }
    if (smbc_close(&conn.c, conn.tid, q->x->fid, cb_tx_close, q)) { q->x->failed = 1; tx_done(q); }
}

static void
cb_tx_close(c, r)
struct smbc *c;
struct smbc_req *r;
{
    tx_done((struct rq *)r->user);
}

/* the job is over: a scan installs the map and goes on with the open; a read copies the data out and completes the transfer */
static void
tx_done(q)
struct rq *q;
{
    struct tx *x = q->x;
    struct fnode *nd = q->nd;
    q->x = 0;
    if (x->scan) {
        if (!x->failed && x->tm) {
            x->tm->packed = x->poff; x->tm->maxrec = x->maxrec; x->tm->lines = x->lines;
            if (nd->tm) free(nd->tm);
            nd->tm = x->tm; x->tm = 0;
            acp_trace("SCAN %s: %lu bytes -> %lu packed, %lu lines, longest %u, %d checkpoints", nd->path, nd->size, nd->tm->packed, nd->tm->lines, nd->tm->maxrec, nd->tm->nck);
            txt_free(&x->ts); free(x);
            open_complete(q);
            return;
        }
        acp_trace("SCAN %s failed: create %08lX read %08lX", nd->path, x->cstat, x->rstat);
        if (x->rstat == ST_INVALID) {                                                /* a line longer than a record can be: present the file raw, as a stream */
            nd->cls = 1; nd->rfm = nd->crlf ? 4U : 5U; nd->rat = 2U; nd->mrs = 0;
            if (x->tm) free(x->tm);
            txt_free(&x->ts); free(x);
            open_complete(q);
            return;
        }
        if (x->tm) free(x->tm);
        txt_free(&x->ts); free(x);
        if (nd->nwin <= 0) nd_release(nd);
        rq_done(q, x->cstat == ST_OK ? SS$_DEVREQERR : SS_NOSUCHFILE);
        return;
    }
    txt_free(&x->ts); free(x);

}

/* scan the file (the first open of a text file) */
static void
tx_scan(q)
struct rq *q;
{
    struct tmap *tm = (struct tmap *)malloc(sizeof(struct tmap));
    if (!tm) { rq_done(q, SS$_INSFMEM); return; }
    memset((char *)tm, 0, sizeof(*tm));
    if (tx_start(q, 1, 0UL, 0UL) < 0) { free(tm); rq_done(q, SS$_INSFMEM); return; }
    q->x->tm = tm;
}

/* the open of a file (or its attributes): a text file is scanned first so that the attributes and the window carry the packed size */
static void md_go PROTO((struct rq *));

static void
open_complete(q)
struct rq *q;
{
    struct fnode *nd = q->nd;
    if (q->wr == 9) { md_go(q); return; }                                           /* the classification a MODIFY was waiting for */
    if ((q->a.func & SA_MOD_ACCESS) && nd->cls == 2 && !nd->tm) { tx_scan(q); return; }
    fill_attrs(&q->a, nd);
    finish_open(q->a.func & SA_MOD_ACCESS ? &q->a : 0, nd, q);
}

static void
classify_done(q)
struct rq *q;
{
    struct fnode *nd = q->nd;
    struct ods_ea e;
    acp_trace("CLASSIFY %s: create %08lX ea %u sample %u", nd->path, (unsigned long)q->cstat, q->ea_n, q->smp_n);
    if (q->cstat != ST_OK) {                                                       /* could not open it */
        rq_done(q, q->cstat == ST_DENIED ? SS$_NOPRIV : SS_NOSUCHFILE);
        return;
    }
    if (q->cfid_ok) {                                                             /* an open takes the handle as its own (adoption); an attribute read closes it */
        if ((q->a.func & SA_MOD_ACCESS) && !nd->hopen) { memcpy(nd->fid, q->cfid, 16); nd->hopen = 1; }
        else smbc_close(&conn.c, conn.tid, q->cfid, cb_noop, 0);
        q->cfid_ok = 0;
    }
    memset((char *)&nd->rfm, 0, 4 * sizeof(unsigned));
    nd->ea = 0; nd->has_pro = 0; nd->alq = nd->deq = nd->rev = nd->vfc = nd->bkt = nd->gbc = nd->ver = nd->org = 0; nd->has_uic = nd->has_exp = nd->has_bak = nd->contig = 0;
    if (q->ea_n && ods_ea_find(q->ea, q->ea_n, &e)) {
        nd->ea = 1;
        nd->rfm = ods_rfm_vms(e.rfm); nd->rat = ods_rat_vms(e.rat); nd->mrs = e.mrs; nd->rsize = e.mrs;
        nd->cls = ods_is_var_cr(&e) ? 2 : 1;
        if (e.has_pro) { nd->pro = e.pro; nd->has_pro = 1; }
        nd->alq = (unsigned)e.alq; nd->deq = e.deq; nd->contig = (e.fop & 0x80U) != 0; nd->org = 0;
        nd->rev = e.has_rev ? e.rev : 0; nd->has_exp = e.has_exp; nd->exp_lo = e.exp_lo; nd->exp_hi = e.exp_hi;
        nd->vfc = nd->bkt = nd->gbc = nd->ver = 0; nd->has_uic = 0; nd->has_bak = 0;
        if (e.ext.valid) {                                                           /* the ODS-2 extension: what RMS has and ODS-1 has not (the stream form is the ODS-1 part's) */
            struct ods_ext *x = &e.ext;
            if ((x->have & ODX_RFM) && nd->cls == 1) nd->rfm = x->rfm;
            if (x->have & ODX_RAT) { if (nd->cls == 1 || (x->rat & 2)) nd->rat = x->rat; }
            if (x->have & ODX_MRS) nd->mrs = x->mrs;
            if (x->have & ODX_RSIZE) nd->rsize = x->rsize;
            if (x->have & ODX_ORG) nd->org = x->org;
            if (x->have & ODX_VFC) nd->vfc = x->vfc;
            if (x->have & ODX_BKT) nd->bkt = x->bkt;
            if (x->have & ODX_DEFEXT) nd->deq = x->defext;
            if (x->have & ODX_GBC) nd->gbc = x->gbc;
            if (x->have & ODX_FPRO) { nd->pro = x->fpro; nd->has_pro = 1; }
            if (x->have & ODX_UIC) { nd->uic = x->uic; nd->has_uic = 1; }
            if (x->have & ODX_REV) nd->rev = x->rev;
            if (x->have & ODX_EXP) { nd->exp_lo = x->exp_lo; nd->exp_hi = x->exp_hi; nd->has_exp = 1; }
            if (x->have & ODX_BAK) { nd->bak_lo = x->bak_lo; nd->bak_hi = x->bak_hi; nd->has_bak = 1; }
            if (x->have & ODX_VER) nd->ver = x->ver;
        }
    } else if (q->smp_n && classify_text(q->smp, q->smp_n, (unsigned long)q->smp_n >= nd->size)) {
        nd->cls = 2; nd->rfm = 2; nd->rat = 2; nd->mrs = 0;                          /* text: VAR + CR */
    } else {
        nd->cls = 1; nd->rfm = 1; nd->rat = 0; nd->mrs = 512;                        /* binary, empty, doubtful: raw FIX/512 */
    }
    if (nd->tm) { free(nd->tm); nd->tm = 0; }
    {   unsigned k; nd->crlf = 0;
        for (k = 0; k + 1 < q->smp_n; k++) if (q->smp[k] == '\r' && q->smp[k + 1] == '\n') { nd->crlf = 1; break; }
    }
    if (nd->cls == 2 && nd->size > TEXT_MAX) { nd->cls = 1; nd->rfm = nd->crlf ? 4U : 5U; nd->rat = 2U; nd->mrs = 0; }   /* too big to scan: a stream, RMS reads it natively */
    open_complete(q);
}

static void
cb_cls_create(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    q->cstat = r->status;
    if (r->status == ST_OK) { memcpy(q->cfid, r->res.fid, 16); q->cfid_ok = 1; }
}

static void cls_after_ea PROTO((struct rq *));

static void
cb_cls_create_plain(c, r)                                                          /* the create alone (no EA member follows): the sample comes next */
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    q->cstat = r->status;
    if (r->status == ST_OK) { memcpy(q->cfid, r->res.fid, 16); q->cfid_ok = 1; }
    q->ea_n = 0;
    cls_after_ea(q);
}

/* Does the server store our EA? (docs/smb-acp.md.) A server with no EA store answers STATUS_EAS_NOT_SUPPORTED or STATUS_INVALID_DEVICE_REQUEST (MS-FSA 2.1.5.15.6,
 * MS-SMB2 3.3.5.9.1): then no EA is sent and none is asked for again on this mount (one ACP is one mount) and the classifier decides. STATUS_NOT_SUPPORTED is also what a
 * server says to one EA of one file (an EA after the data decided the format), so it counts only when it is all the server ever said: three in a row, no success. */
#define ST_EAS_NOT_SUPPORTED_ 0xc000004fUL
#define ST_INVALID_DEVICE_REQUEST_ 0xc0000010UL
static int ea_refused;
static unsigned ea_okn, ea_notsup;

static void
ea_note(st, what, path)
u32 st;
const char *what, *path;
{
    int refuse = 0;
    if (ea_refused) return;
    if (st == ST_OK) { ea_okn++; ea_notsup = 0; return; }
    if (st == ST_EAS_NOT_SUPPORTED_ || st == ST_INVALID_DEVICE_REQUEST_) refuse = 1;
    else if (st == ST_NOT_SUPPORTED && !ea_okn && ++ea_notsup >= 3U) refuse = 1;
    if (refuse) {
        ea_refused = 1;
        acp_trace("EA: the server has no EA store for us (%s of %s: NT status %08lX): no EA is sent or asked for again on this mount", what, path, (unsigned long)st);
    }
}

static void
cb_cls_ea(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    if (r->status == ST_EAS_NOT_SUPPORTED_ || r->status == ST_INVALID_DEVICE_REQUEST_) ea_note(r->status, "the query", q->nd->path);      /* NO_EAS_ON_FILE is normal, these two are not */
    if (r->status == ST_OK && r->res.data) { q->ea_n = r->res.datalen < sizeof(q->ea) ? r->res.datalen : (unsigned)sizeof(q->ea); memcpy(q->ea, r->res.data, q->ea_n); }
    else q->ea_n = 0;                                                               /* no EAs on the file, or none we can read: the classifier decides */
    cls_after_ea(q);
}

static void
cb_cls_read(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    if (r->status == ST_OK && r->res.data) { q->smp_n = r->res.datalen < TXT_SAMPLE ? r->res.datalen : TXT_SAMPLE; memcpy(q->smp, r->res.data, q->smp_n); }
    else q->smp_n = 0;
    classify_done(q);
}

/* the EA is in (it is the last member of the compound): a valid DEC-ODS-1 EA decides and the data are not touched; without one the first block (the sample of
 * the classifier, and only that) is read on the handle just opened */
static void
cls_after_ea(q)
struct rq *q;
{
    struct ods_ea e;
    if (!q->cfid_ok || (q->ea_n && ods_ea_find(q->ea, q->ea_n, &e))) { classify_done(q); return; }
    if (smbc_read(&conn.c, conn.tid, q->cfid, 0UL, 0UL, (u32)TXT_SAMPLE, cb_cls_read, q)) { q->smp_n = 0; classify_done(q); }
}

static void
classify_start(q)
struct rq *q;
{
    int rc = smbc_compound_begin(&conn.c);
    q->cstat = ST_OK; q->ea_n = 0; q->smp_n = 0; q->cfid_ok = 0;
    if (!rc) rc = smbc_create(&conn.c, conn.tid, q->nd->path, SMBC_ACC_READ, SMBC_FILE_OPEN, SMBC_OPT_NON_DIRECTORY, ea_refused ? cb_cls_create_plain : cb_cls_create, q);
    if (!rc && !ea_refused) rc = smbc_query_info(&conn.c, conn.tid, smbc_related_fid, 1, 15, 1024UL, cb_cls_ea, q);         /* InfoType FILE, class FileFullEaInformation (not on a server that stores none) */
    if (rc) { smbc_compound_abort(&conn.c); rq_done(q, SS$_DEVREQERR); return; }
    smbc_compound_end(&conn.c);
}

/* ---- serving one request from a loaded listing ------------------------------------------------------------------------ */

static void
serve(q)
struct rq *q;
{
    struct search *s = q->s;
    struct acpreq *a = &q->a;
    unsigned char *fib = acp_text(a, SA_FIB);
    char name[96], full[SMBPATH];
    struct fnode *nd;
    unsigned n;
    while (s->pos < s->n) {
        struct dent *d = &s->e[s->pos++];
        if (!vms_name(d, name)) continue;
        if (!wild(q->pat, name)) continue;
        if (strlen(s->dir->path) + strlen(d->name) + 2 >= sizeof(full)) continue;
        if (s->dir->path[0]) sprintf(full, "%s\\%s", s->dir->path, d->name); else strcpy(full, d->name);
        nd = node_for_path(full, d);
        strcpy(nd->vname, name);
        wr16(fib + 4, nd->num); wr16(fib + 6, 1); wr16(fib + 8, 0);                           /* FIB$W_FID */
        n = (unsigned)strlen(name);
        if (a->nd > SA_RES && a->d[SA_RES].count >= n) { memcpy(acp_text(a, SA_RES), name, n); if (a->d[SA_RESL].count >= 2) wr16(acp_text(a, SA_RESL), n); }
        if (!q->wild) { search_free(s); wr32(fib + 16, 0UL); }                                /* a single name: no context */
        else wr32(fib + 16, s->cookie);                                                       /* FIB$L_WCC */
        if ((a->func & SA_MOD_ACCESS) && !nd->is_dir) {                                      /* RMS $OPEN of a file: lookup, attributes and the open in one request */
            q->nd = nd;
            if (!nd->cls) { classify_start(q); return; }
            open_complete(q);
            return;
        }
        if (a->nd > 5) {                                                                     /* DIRECTORY/FULL, /SIZE...: the lookup carries the attribute list too */
            if (!nd->is_dir && !nd->cls) { q->nd = nd; classify_start(q); return; }          /* a file seen for the first time: classify it, answer from the compound */
            fill_attrs(a, nd);
        }
        rq_done(q, SS$_NORMAL);
        return;
    }
    wr32(fib + 16, 0UL);
    search_free(s);
    rq_done(q, SS_NOSUCHFILE);                                                                  /* nothing (more) matches */
}

/* ---- stage R6: writing (docs/smb-acp.md) ---------------------------------------------------------------------------------- */
/* The model is (IO.CRE/ENA/ACW/WVB/WAT/DAC: SMB CREATE at create time, raw formats keep the virtual byte stream and get a DEC-ODS-1 EA, VAR+CR is
 * parsed across write boundaries and goes as payload + CR LF with no EA, the end of file comes from the attributes at the close, rename through SET_INFO, delete on
 * close), with VMS semantics where they differ: one QIO creates and accesses; a create of a name with no version (or ";") makes a NEW VERSION, which on a plain
 * SMB share is a replacement: the file is written under a temporary name and renamed over the old one at the close (atomic, never delete first); an explicit
 * version of an existing name is a duplicate; writes may go anywhere within the file (VMS allows it), the stream converter of text only forward. */

#define ST_COLLISION 0xc0000035UL
#define ST_NOT_EMPTY 0xc0000101UL
#ifndef ST_DISK_FULL
#define ST_DISK_FULL 0xc000007fUL
#endif
#define FIB_M_WRITE 0x100UL
#define FNM_NEWVER 0x200U
#define FNM_SUPERSEDE 0x400U

static unsigned long
st_to_ss(s)
u32 s;
{
    switch (s) {
    case ST_DENIED: return SS$_NOPRIV;
    case ST_NOT_FOUND: case ST_NO_FILE: case ST_PATH_NOT_FOUND: return SS_NOSUCHFILE;
    case ST_COLLISION: return SS$_DUPFILENAME;
    case ST_NOT_EMPTY: return SS$_DIRNOTEMPTY;
    case ST_SHARING: return SS$_ACCONFLICT;                            /* RMS: file currently locked by another user */
    case ST_DISK_FULL: return SS$_EXDISKQUOTA;
    default: return SS$_DEVREQERR;
    }
}

static void
ws_free(nd)
struct fnode *nd;
{
    struct wstate *ws = nd->ws;
    if (!ws) return;
    if (ws->wbuf) free(ws->wbuf);
    if (ws->ob) free(ws->ob);
    txt_old_free(&ws->old);
    free(ws); nd->ws = 0;
}

static void
cb_chain(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    void (*n) PROTO((struct rq *)) = q->next;
    q->cst = r->status;
    if (r->status == ST_OK && r->cmd == SMBC_CREATE) { memcpy(q->nfid, r->res.fid, 16); q->csize = r->res.size_lo; }
    q->next = 0;
    if (n) n(q);
}

/* "R6A.TMP;" / "R6A.TMP;1" -> "r6a.tmp" (lower case names files); *explicit: a version number was given (";" and ";0" are not) */
static void
smb_leaf(name, n, out, explicit, isdir)
const unsigned char *name;
unsigned n;
char *out;
int *explicit, isdir;
{
    unsigned i, k = 0;
    int ex = 0;
    for (i = 0; i < n && name[i] != ';' && k < 90; i++) out[k++] = (char)tolower(name[i]);
    if (i < n && name[i] == ';') { unsigned v = 0; for (i++; i < n && isdigit(name[i]); i++) v = v * 10 + (unsigned)(name[i] - '0'); ex = v > 0; }
    out[k] = 0;
    if (isdir && k > 4 && !strcmp(out + k - 4, ".dir")) out[k - 4] = 0;
    k = (unsigned)strlen(out);
    if (k && out[k - 1] == '.') out[k - 1] = 0;
    *explicit = ex;
}

static void
join_path(dir, leaf, out, cap)
const struct fnode *dir;
const char *leaf;
char *out;
unsigned cap;
{
    if (strlen(dir->path) + strlen(leaf) + 2U > cap) { out[0] = 0; return; }              /* too long: the empty path tells the caller */
    if (dir->path[0]) sprintf(out, "%s\\%s", dir->path, leaf); else strcpy(out, leaf);
}


static void
cr_fail(q, st)
struct rq *q;
unsigned long st;
{
    if (q->ws) { if (q->ws->wbuf) free(q->ws->wbuf); if (q->ws->ob) free(q->ws->ob); free(q->ws); q->ws = 0; }
    rq_done(q, st);
}

/* what RMS puts in the attribute list of a create or close: the FAT (RECATTR), the protection, the owner, the file characteristics */
static void
parse_wattrs(a, v, isdir)
struct acpreq *a;
struct ods_vms *v;
int *isdir;
{
    int i;
    for (i = 5; i < (int)a->nd; i++) {
        unsigned char *t = acp_text(a, i);
        unsigned n = a->d[i].count;
        switch (a->d[i].mode) {
        case 4: if (n >= 18) {                                                       /* ATR$C_RECATTR: the FAT */
                    v->rfm = t[0] & 15U; v->org = t[0] & 0xf0U; v->rat = t[1];
                    v->rsize = rd16(t + 2); v->mrs = rd16(t + 16);                     /* FAT$W_MAXREC is the MRS (0 = no limit); FAT$W_RSIZE (offset 2) is the longest record of a VAR file and the record size of a FIX one */
                    if (!v->mrs && v->rfm == 1) v->mrs = rd16(t + 2);
                    v->bkt = t[14]; v->vfc = t[15];
                    v->alq = ((u32)rd16(t + 4) << 16) | rd16(t + 6);
                    if (n >= 20) v->defext = rd16(t + 18);
                    if (n >= 22) v->gbc = rd16(t + 20);
                } break;
        case 3: if (n >= 4 && (rd32(t) & 0x2000UL)) *isdir = 1; break;               /* ATR$C_UCHAR: FCH$V_DIRECTORY */
        case 22: if (n >= 2) { v->fpro = rd16(t); v->has_pro = 1; } break;
        case 21: if (n >= 4) {
                    u32 u = rd32(t);
                    if (u && u != 0x00010004UL) { v->uic_member = (unsigned)(u & 0xffffU); v->uic_group = (unsigned)(u >> 16); v->has_uic = 1; }
                } break;
        default: break;
        }
    }
}

static void cr_created PROTO((struct rq *));
static void cr_open_done PROTO((struct rq *));

static void
cr_try(q, path, disp)
struct rq *q;
const char *path;
u32 disp;
{
    q->next = cr_created;
    if (q->ws) q->ws->deny = !q->isdir && want_deny(&q->a);
    if (smbc_create_share(&conn.c, conn.tid, path, SMBC_ACC_ALL, disp, q->isdir ? SMBC_OPT_DIRECTORY : SMBC_OPT_NON_DIRECTORY, SHARE_OF(q->ws && q->ws->deny), cb_chain, q)) cr_fail(q, SS$_DEVREQERR);
}

/* IO$_CREATE|IO$M_CREATE: a new file or directory in the directory of the FIB's DID. */
int
fs_create(a)
struct acpreq *a;
{
    unsigned char *fib;
    struct fnode *dir;
    struct rq *q;
    char leaf[100];
    unsigned nmctl, ver_wild = 0;
    int explicit = 0, isdir = 0;
    struct ods_vms v;
    if (a->nd <= SA_NAME || a->d[SA_FIB].count < 32) return 0;
    if (conn.state != SC_UP) { acp_complete(a, SS$_LINKDISCON); return 1; }
    if (!(a->func & SA_MOD_CREATE)) return fs_enter(a);
    fib = acp_text(a, SA_FIB);
    dir = node_by_num(rd16(fib + 10));
    if (!dir || !dir->is_dir) { acp_complete(a, SS_NOSUCHFILE); return 1; }
    memset((char *)&v, 0, sizeof(v));
    parse_wattrs(a, &v, &isdir);
    nmctl = rd16(fib + 20);
    smb_leaf(acp_text(a, SA_NAME), a->d[SA_NAME].count, leaf, &explicit, isdir);
    if (!leaf[0] || strchr(leaf, '*') || strchr(leaf, '%')) { acp_complete(a, SS$_BADFILENAME); return 1; }
    (void)ver_wild;
    q = rq_new(a);
    if (!q) { acp_complete(a, SS$_INSFMEM); return 1; }
    q->nd = dir; q->isdir = isdir; q->wr = 1; q->replace_try = 0;
    q->ws = (struct wstate *)malloc(sizeof(struct wstate));
    if (!q->ws) { rq_done(q, SS$_INSFMEM); return 1; }
    memset((char *)q->ws, 0, sizeof(struct wstate));
    q->ws->v = v;
    q->ws->alloc = rd32(fib + 24);
    q->ws->text = !isdir && v.rfm == 2 && v.rat == 2 && !v.org;                     /* VAR + CR: the canonical text stream */
    q->tries = (explicit && !(nmctl & (FNM_NEWVER | FNM_SUPERSEDE))) ? 1 : 0;        /* an explicit version of an existing name is a duplicate (tries = 1) */
    join_path(dir, leaf, q->path2, sizeof(q->path2));
    if (!q->path2[0]) { cr_fail(q, SS$_BADFILENAME); return 1; }                      /* the path would not fit: an error, never a cut-off name */
    cr_try(q, q->path2, SMBC_FILE_CREATE);
    return 1;
}

static void cr_created PROTO((struct rq *));

/* the EA of a file that is not VAR+CR text is stated right after the create, before any data: a server that stores
 * files in the format the client names (this project's smbd) creates the file that way; one that cannot take it is not asked again (the close sends it once more) */
static void
cr_ea_done(q)
struct rq *q;
{
    if (q->cst != ST_OK) acp_trace("CREATE %s: the server did not take the DEC-ODS-1 EA before the data (NT status %08lX)", q->path2, (unsigned long)q->cst);
    ea_note(q->cst, "the create", q->path2);
    q->cst = ST_OK;
    cr_created(q);
}

static void
cr_created(q)
struct rq *q;
{
    struct fnode *dir = q->nd;
    struct wstate *ws = q->ws;
    if (q->cst == ST_OK && !q->ea_sent && !q->isdir && !ws->text && !ea_refused && ods_ea_wanted(&ws->v)) {
        u8 ea[400];
        unsigned n;
        q->ea_sent = 1;
        n = ods_ea_build(&ws->v, ea, sizeof(ea));
        if (n) {
            q->next = cr_ea_done;
            if (!smbc_set_info(&conn.c, conn.tid, q->nfid, 1, SMBC_INFO_FULL_EA, ea, n, cb_chain, q)) return;
            q->next = 0;
        }
    }
    if (q->cst == ST_COLLISION && !q->isdir && !q->tries && q->replace_try < 3) {   /* a new version of an existing name: write under a temporary name, rename over at the close */
        char leaf[100];
        static unsigned tmpseq;
        if (!ws->final[0]) strcpy(ws->final, q->path2);
        sprintf(leaf, "smb$%05lx%02x.tmp", (unsigned long)(sconn_now() & 0xfffffUL), (tmpseq++ + (unsigned)q->replace_try++) & 0xffU);      /* a name every server (VMS included) takes */
        join_path(dir, leaf, q->path2, sizeof(q->path2));
        if (!q->path2[0]) { cr_fail(q, SS$_BADFILENAME); return; }
        ws->replace = 1;
        cr_try(q, q->path2, SMBC_FILE_CREATE);
        return;
    }
    if (q->cst != ST_OK) { cr_fail(q, st_to_ss(q->cst)); return; }
    {
        struct dent d;
        struct fnode *nd;
        unsigned char *fib = acp_text(&q->a, SA_FIB);
        const char *base = strrchr(ws->replace ? ws->final : q->path2, '\\');
        char vn[100];
        unsigned n = 0, k;
        memset((char *)&d, 0, sizeof(d));
        base = base ? base + 1 : (ws->replace ? ws->final : q->path2);
        { const char *lp = strrchr(q->path2, '\\'); strncpy(d.name, lp ? lp + 1 : q->path2, sizeof(d.name) - 1); }
        d.attrs = q->isdir ? 0x10 : 0x80;
        nd = node_for_path(q->path2, &d);
        nd->is_dir = q->isdir; nd->size = 0; nd->cls = 1; nd->ea = 0; nd->has_pro = 0;
        nd->rfm = ws->v.rfm; nd->rat = ws->v.rat; nd->mrs = ws->v.mrs; nd->rsize = ws->v.rsize;
        for (k = 0; base[k] && n < 80; k++) vn[n++] = (char)toupper((unsigned char)base[k]);
        if (q->isdir) { strcpy(vn + n, ".DIR"); n += 4; }
        else if (!strchr(vn, '.')) vn[n++] = '.';
        strcpy(vn + n, ";1");
        strcpy(nd->vname, vn);
        wr16(fib + 4, nd->num); wr16(fib + 6, 1); wr16(fib + 8, 0);
        {
            unsigned ln = (unsigned)strlen(vn);
            if (q->a.nd > SA_RES && q->a.d[SA_RES].count >= ln) { memcpy(acp_text(&q->a, SA_RES), vn, ln); if (q->a.d[SA_RESL].count >= 2) wr16(acp_text(&q->a, SA_RESL), ln); }
        }
        if (q->isdir) {                                                              /* a directory: no window, the handle is not needed */
            smbc_close(&conn.c, conn.tid, q->nfid, cb_noop, 0);
            free(ws); q->ws = 0; q->nd = nd;
            acp_trace("CREATE directory %s fid %u", q->path2, nd->num);
            acp_complete(&q->a, SS$_NORMAL); q->used = 0;
            return;
        }
        ws_free(nd);
        memcpy(nd->fid, q->nfid, 16); nd->hopen = 1;
        nd->ws = ws; q->ws = 0; q->nd = nd;
        acp_trace("CREATE %s fid %u%s (rfm %u rat %u mrs %u text %d)", q->path2, nd->num, ws->replace ? " (a new version: written under a temporary name)" : "", ws->v.rfm, ws->v.rat, ws->v.mrs, ws->text);
        if (!(q->a.func & SA_MOD_ACCESS)) {                                          /* created without access: nothing more to do, the empty file is closed */
            smbc_close(&conn.c, conn.tid, nd->fid, cb_noop, 0); nd->hopen = 0; ws_free(nd);
            acp_complete(&q->a, SS$_NORMAL); q->used = 0;
            return;
        }
        {
            unsigned long win = 0;
            long st = acp_newwin(nd->num, 1UL, rd32(fib + 24), q->a.pid, &win, 3UL);
            if (!(st & 1)) { smbc_close(&conn.c, conn.tid, nd->fid, cb_noop, 0); nd->hopen = 0; ws_free(nd); rq_done(q, (unsigned long)st); return; }
            open_register(win, nd);
            acp_complete_win(&q->a, SS$_NORMAL, win);
            q->used = 0;
        }
    }
}

/* ---- writes -------------------------------------------------------------------------------------------------------------------- */

static void
wr_finish(q, st)
struct rq *q;
unsigned long st;
{
    struct fnode *nd = q->nd;
    free(q->xbuf); q->xbuf = 0;
    acp_complete_xfer(&q->a, st, (st & 1) ? q->wlen : 0UL);
    q->used = 0;
    xfer_next(nd);
}

static void
cb_wr_raw(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    struct fnode *nd = q->nd;
    if (r->status != ST_OK || r->res.count != q->xlen) { wr_finish(q, r->status != ST_OK ? st_to_ss(r->status) : SS$_DEVREQERR); return; }
    nd->ws->maxw = nd->ws->nmax;
    if (nd->size < nd->ws->maxw) nd->size = nd->ws->maxw;
    pc_free(nd);
    wr_finish(q, SS$_NORMAL);
}

/* VAR+CR: the packed records of a block arrive in order; a record may span writes. The bytes are kept from the converted offset on, and records are
 * converted when they lie wholly before the last block that arrived (that one may be rewritten when RMS flushes a part-filled buffer). */
static int
tw_place(ws, off, data, n)
struct wstate *ws;
u32 off;
const u8 *data;
unsigned n;
{
    unsigned need;
    if (ws->p0 && !txt_old_same(&ws->old, off, data, (u32)n)) return -3;             /* an append may repeat old bytes, never change them */
    if (off + n <= ws->cpoff) return 0;                                              /* the same bytes again (a rewritten block) */
    if (off < ws->cpoff) { data += ws->cpoff - off; n -= (unsigned)(ws->cpoff - off); off = ws->cpoff; }
    if (off > ws->whi) return -1;                                                    /* a hole: a record stream is sequential */
    need = (unsigned)(off + n - ws->cpoff);
    if (need > ws->wcap) {
        unsigned nc = ws->wcap ? ws->wcap : 65536U;
        u8 *nb;
        while (nc < need) nc *= 2;
        nb = (u8 *)realloc(ws->wbuf, nc);
        if (!nb) return -2;
        ws->wbuf = nb; ws->wcap = nc;
    }
    memcpy(ws->wbuf + (off - ws->cpoff), data, n);
    if (off + n > ws->whi) ws->whi = off + n;
    return 0;
}

static int
tw_convert(ws, limit)
struct wstate *ws;
unsigned limit;                                                                      /* bytes from cpoff that may be converted */
{
    unsigned pos = 0;
    while (pos + 2U <= limit) {
        unsigned len = (unsigned)ws->wbuf[pos] | ((unsigned)ws->wbuf[pos + 1] << 8), tot = 2U + len + (len & 1U);
        if (len > 32767U) { ws->bad = 1; return -1; }
        if (pos + tot > limit) break;
        if (ws->on + len + 2U > ws->ocap) {
            unsigned nc = ws->ocap ? ws->ocap : 65536U;
            u8 *nb;
            while (nc < ws->on + len + 2U) nc *= 2;
            nb = (u8 *)realloc(ws->ob, nc);
            if (!nb) { ws->bad = 1; return -2; }
            ws->ob = nb; ws->ocap = nc;
        }
        memcpy(ws->ob + ws->on, ws->wbuf + pos + 2, len);
        ws->ob[ws->on + len] = '\r'; ws->ob[ws->on + len + 1] = '\n';
        ws->on += len + 2U;
        pos += tot;
    }
    if (pos) { memmove(ws->wbuf, ws->wbuf + pos, (unsigned)(ws->whi - ws->cpoff) - pos); ws->cpoff += pos; }
    return (int)pos;
}

static void cb_tw_sent PROTO((struct smbc *, struct smbc_req *));

/* send what is waiting in ob (64 KB at a time) and then run q->next */
static void
tw_pump(q)
struct rq *q;
{
    struct wstate *ws = q->nd->ws;
    unsigned chunk = ws->on > 60000U ? 60000U : ws->on;
    if (!chunk) { void (*n) PROTO((struct rq *)) = q->next; q->next = 0; if (n) n(q); return; }
    if (smbc_write(&conn.c, conn.tid, q->nd->fid, ws->soff, 0UL, ws->ob, chunk, cb_tw_sent, q)) { ws->bad = 1; ws->on = 0; q->dstat = ws->badst = SS$_DEVREQERR; { void (*n) PROTO((struct rq *)) = q->next; q->next = 0; if (n) n(q); } }
}

static void
cb_tw_sent(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    struct wstate *ws = q->nd->ws;
    if (r->status != ST_OK || !r->res.count) { ws->bad = 1; ws->on = 0; q->dstat = ws->badst = st_to_ss(r->status != ST_OK ? r->status : ST_NO_MEMORY); { void (*n) PROTO((struct rq *)) = q->next; q->next = 0; if (n) n(q); } return; }
    ws->soff += r->res.count;
    memmove(ws->ob, ws->ob + r->res.count, ws->on - r->res.count);
    ws->on -= r->res.count;
    tw_pump(q);
}

static void
wr_text_done(q)
struct rq *q;
{
    wr_finish(q, q->nd->ws->bad ? (q->dstat ? q->dstat : q->nd->ws->badst ? q->nd->ws->badst : SS$_DEVREQERR) : SS$_NORMAL);
}

static void wr_run PROTO((struct rq *));

static void
cb_hold_gap(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    struct wstate *ws = q->nd->ws;
    if (r->status != ST_OK || r->res.count != ws->hbn) { wr_finish(q, r->status != ST_OK ? st_to_ss(r->status) : SS$_DEVREQERR); return; }
    ws->maxw = ws->hbo + ws->hbn; ws->hbn = 0;
    wr_run(q);                                                                       /* again, without the held block */
}

/* Raw data. The last block is never sent as it arrives: RMS writes whole blocks, the real end of file (FAT EFBLK/FFBYTE) comes only with the close, and the
 * server cannot cut a file again; so the bytes before the last block go now and the last block waits (it is also what RMS reads back when it goes on
 * filling a part-filled block). The close sends the held bytes up to the end of file. */
static void
wr_raw(q)
struct rq *q;
{
    struct fnode *nd = q->nd;
    struct wstate *ws = nd->ws;
    u32 plo = q->plo, phi = q->plo + q->xlen, base, end, newmax, tail;
    u8 *comp;
    unsigned sendlen;
    if (ws->hbn && plo > ws->hbo + ws->hbn) {                                        /* a gap after the held block: it goes first */
        if (smbc_write(&conn.c, conn.tid, nd->fid, ws->hbo, 0UL, ws->hb, ws->hbn, cb_hold_gap, q)) wr_finish(q, SS$_DEVREQERR);
        return;
    }
    base = ws->hbn && ws->hbo < plo ? ws->hbo : plo;
    end = ws->hbn && ws->hbo + ws->hbn > phi ? ws->hbo + ws->hbn : phi;
    if (!ws->hbn && end <= ws->maxw) {                                               /* inside what the server has already: written as it is */
        ws->nmax = ws->maxw;
        if (smbc_write(&conn.c, conn.tid, nd->fid, plo, 0UL, q->xbuf, q->xlen, cb_wr_raw, q)) wr_finish(q, SS$_DEVREQERR);
        return;
    }
    newmax = end > ws->maxw ? end : ws->maxw;
    tail = (newmax - 1UL) & ~511UL;                                                  /* the block that holds the last byte */
    if (tail < base) tail = base;
    comp = (u8 *)malloc(end - base);
    if (!comp) { wr_finish(q, SS$_INSFMEM); return; }
    memset(comp, 0, end - base);
    if (ws->hbn) memcpy(comp + (ws->hbo - base), ws->hb, ws->hbn);
    memcpy(comp + (plo - base), q->xbuf, q->xlen);
    sendlen = (unsigned)(tail - base);
    { unsigned hn = (unsigned)(end - tail); if (hn > 512U) hn = 512U; memcpy(ws->hb, comp + (tail - base), hn); ws->hbo = tail; ws->hbn = hn; }
    ws->nmax = tail;                                                                 /* what the server will have: up to the held block */
    if (!sendlen) { free(comp); if (nd->size < ws->hbo + ws->hbn) nd->size = ws->hbo + ws->hbn; wr_finish(q, SS$_NORMAL); return; }
    free(q->xbuf); q->xbuf = comp; q->plo = base; q->xlen = sendlen;
    if (smbc_write(&conn.c, conn.tid, nd->fid, base, 0UL, comp, sendlen, cb_wr_raw, q)) wr_finish(q, SS$_DEVREQERR);
}

static void
wr_run(q)
struct rq *q;
{
    struct fnode *nd = q->nd;
    struct wstate *ws = nd->ws;
    if (conn.state != SC_UP || !nd->hopen || !ws) { wr_finish(q, SS$_LINKDISCON); return; }
    if (ws->text) {
        int rc = tw_place(ws, q->plo, q->xbuf, q->xlen);
        unsigned lim;
        if (rc) { ws->bad = 1; wr_finish(q, rc == -1 || rc == -3 ? SS$_ILLIOFUNC : SS$_INSFMEM); return; }
        lim = (unsigned)(ws->whi & ~511UL);
        lim = lim >= 512U ? lim - 512U : 0U;                                         /* hold the last block */
        if (lim > ws->cpoff) tw_convert(ws, lim - (unsigned)ws->cpoff);
        if (ws->bad) { wr_finish(q, ws->badst ? ws->badst : SS$_DEVREQERR); return; }
        if (ws->on >= 32768U) { q->next = wr_text_done; tw_pump(q); return; }
        wr_finish(q, SS$_NORMAL);
        return;
    }
    wr_raw(q);
}

static int
fs_write(a, nd)
struct acpreq *a;
struct fnode *nd;
{
    struct rq *q;
    unsigned long vbn = rd32(a->data + 72), bcnt = rd16(a->data + 50);
    acp_trace("WRITE window %08lX vbn %lu bytes %lu (file %s)", a->wind, vbn, bcnt, nd->path);
    if (conn.state != SC_UP || !nd->hopen || !bcnt || !vbn) { acp_complete_xfer(a, conn.state != SC_UP ? SS$_LINKDISCON : SS$_ILLIOFUNC, 0UL); return 1; }
    q = rq_new(a);
    if (!q) { acp_complete_xfer(a, SS$_INSFMEM, 0UL); return 1; }
    q->nd = nd; q->wr = 1; q->xlen = q->wlen = (unsigned)bcnt; q->plo = (u32)((vbn - 1UL) * 512UL); q->phi = q->plo + (u32)bcnt;
    q->xbuf = (u8 *)malloc(q->xlen);
    if (!q->xbuf) { q->used = 0; acp_complete_xfer(a, SS$_INSFMEM, 0UL); return 1; }
    {
        long cs = acp_copyin(a->irp, q->xbuf, q->xlen);
        if (!(cs & 1)) { acp_trace("copyin failed: %08lX", (unsigned long)cs); free(q->xbuf); q->xbuf = 0; q->used = 0; acp_complete_xfer(a, (unsigned long)cs, 0UL); return 1; }
    }
    if (nd->busy) {
        q->wnext = 0;
        if (nd->wqt) nd->wqt->wnext = q; else nd->wq = q;
        nd->wqt = q;
        return 1;
    }
    nd->busy = 1;
    wr_run(q);
    return 1;
}

/* ---- the close of a written file ------------------------------------------------------------------------------------------------ */
/* IO$_DEACCESS carries the final attributes: end of file from the FAT (EFBLK, FFBYTE), the record format, the protection. Then, in this order: the rest of the text
 * stream, the end of file (raw), the DEC-ODS-1 EA (not for VAR+CR text; a refusal is logged, never an error), the rename over the old version, the CLOSE. */

static void dw_eof PROTO((struct rq *));
static void dw_hold PROTO((struct rq *));
static void dw_ea PROTO((struct rq *));
static void dw_rename PROTO((struct rq *));
static void dw_close PROTO((struct rq *));
static void dw_done PROTO((struct rq *));

/* the held last block goes to the server now, up to the end of file the FAT names (the padding of the block never leaves the ACP) */
static void
cb_dw_hold(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct rq *q = (struct rq *)r->user;
    struct wstate *ws = q->nd->ws;
    void (*n) PROTO((struct rq *)) = q->next;
    if (r->status != ST_OK || r->res.count != q->xgot) { q->dstat = st_to_ss(r->status != ST_OK ? r->status : ST_NO_MEMORY); }
    else ws->maxw = ws->hbo + q->xgot;
    ws->hbn = 0;
    q->next = 0;
    if (n) n(q);
}

static void
dw_hold(q)
struct rq *q;
{
    struct wstate *ws = q->nd->ws;
    unsigned long keep = q->final_size > ws->hbo ? q->final_size - ws->hbo : 0UL;
    void (*n) PROTO((struct rq *)) = q->next;
    if (keep > ws->hbn) keep = ws->hbn;
    if (!ws->hbn || !keep) { ws->hbn = 0; q->next = 0; if (n) n(q); return; }
    q->xgot = (unsigned)keep;
    acp_trace("CLOSE %s: the held last block, %lu bytes at %lu", q->nd->path, keep, (unsigned long)ws->hbo);
    if (smbc_write(&conn.c, conn.tid, q->nd->fid, ws->hbo, 0UL, ws->hb, (unsigned)keep, cb_dw_hold, q)) { q->dstat = SS$_DEVREQERR; ws->hbn = 0; q->next = 0; if (n) n(q); }
}

static void
dw_data_done(q)
struct rq *q;
{
    dw_eof(q);
}

static void
dw_eof(q)
struct rq *q;
{
    struct wstate *ws = q->nd->ws;
    u8 b[8];
    if (ws->text || q->final_size == ws->maxw) { dw_ea(q); return; }
    memset(b, 0, 8); put32(b, (u32)q->final_size);
    acp_trace("CLOSE %s: end of file %lu (the high-water mark was %lu)", q->nd->path, q->final_size, (unsigned long)ws->maxw);
    q->next = dw_ea;
    if (smbc_set_info(&conn.c, conn.tid, q->nd->fid, 1, SMBC_INFO_EOF, b, 8, cb_chain, q)) { q->dstat = SS$_DEVREQERR; dw_ea(q); }
}

static void
dw_ea(q)
struct rq *q;
{
    struct wstate *ws = q->nd->ws;
    u8 ea[400];
    unsigned n;
    if (q->next == 0 && q->cst != ST_OK && !ws->text && q->final_size != ws->maxw) { q->dstat = st_to_ss(q->cst); }        /* the EOF SET_INFO was refused */
    q->cst = ST_OK;
    if (ea_refused || ((ws->text || !ods_ea_wanted(&ws->v)) && !ws->vlock)) { dw_rename(q); return; }
    ws->v.alq = (u32)((q->final_size + 511UL) / 512UL);
    n = ods_ea_build(&ws->v, ea, sizeof(ea));
    if (!n) { dw_rename(q); return; }
    q->next = dw_rename;
    q->ea_try = 1;
    if (smbc_set_info(&conn.c, conn.tid, q->nd->fid, 1, SMBC_INFO_FULL_EA, ea, n, cb_chain, q)) { q->ea_try = 0; dw_rename(q); }
}

static void dw_after_close PROTO((struct rq *));

static void
dw_rename(q)
struct rq *q;
{
    struct wstate *ws = q->nd->ws;
    if (q->ea_try) { ea_note(q->cst, "the close", q->nd->path); q->ea_try = 0; }
    if (!ws->text && ods_ea_wanted(&ws->v) && q->cst != ST_OK) acp_trace("CLOSE %s: the server did not take the DEC-ODS-1 EA (status %08lX): the file is stored without it", q->nd->path, (unsigned long)q->cst);
    dw_close(q);
}

static void
dw_close(q)
struct rq *q;
{
    struct fnode *nd = q->nd;
    if (nd->nwin <= 1) {
        q->next = dw_after_close;
        nd->hopen = 0;
        if (smbc_close(&conn.c, conn.tid, nd->fid, cb_chain, q)) dw_after_close(q);
        return;
    }
    dw_after_close(q);                                                               /* other windows use the handle: it stays open (and a rename goes through it) */
}

static void dw_rn_opened PROTO((struct rq *));
static void dw_rn_done PROTO((struct rq *));

/* the new version replaces the old name: the (closed) temporary file is opened by its path and renamed, atomically replacing (the way RENAME does it) */
static void
dw_after_close(q)
struct rq *q;
{
    struct fnode *nd = q->nd;
    struct wstate *ws = nd->ws;
    if (!ws->replace) { dw_done(q); return; }
    q->next = dw_rn_opened;
    if (smbc_create(&conn.c, conn.tid, nd->path, SMBC_ACC_DELETE | 0x80UL, SMBC_FILE_OPEN, SMBC_OPT_NON_DIRECTORY, cb_chain, q)) { q->dstat = SS$_DEVREQERR; dw_done(q); }
}

static void
dw_rn_opened(q)
struct rq *q;
{
    struct wstate *ws = q->nd->ws;
    u8 b[500];
    unsigned nl;
    if (q->cst != ST_OK) { acp_trace("CLOSE %s: cannot reopen the temporary file (NT status %08lX)", q->nd->path, (unsigned long)q->cst); q->dstat = st_to_ss(q->cst); dw_done(q); return; }
    memset(b, 0, sizeof(b));
    b[0] = 1;                                                                        /* ReplaceIfExists */
    nl = utf16_encode(b + 20, ws->final, sizeof(b) - 20);
    put32(b + 16, (u32)nl);
    acp_trace("CLOSE %s: rename over %s", q->nd->path, ws->final);
    q->next = dw_rn_done;
    if (smbc_set_info(&conn.c, conn.tid, q->nfid, 1, SMBC_INFO_RENAME, b, 20U + nl, cb_chain, q)) { q->cst = ST_NO_MEMORY; dw_rn_done(q); }
}

static void
dw_rn_closed(q)
struct rq *q;
{
    dw_done(q);
}

static void
dw_rn_done(q)
struct rq *q;
{
    struct fnode *nd = q->nd;
    if (q->cst != ST_OK) { acp_trace("CLOSE %s: the rename over %s was refused: NT status %08lX (the temporary file stays)", nd->path, nd->ws->final, (unsigned long)q->cst); q->dstat = st_to_ss(q->cst); }
    q->next = dw_rn_closed;
    if (smbc_close(&conn.c, conn.tid, q->nfid, cb_chain, q)) dw_done(q);
}

static void
dw_done(q)
struct rq *q;
{
    struct fnode *nd = q->nd;
    struct wstate *ws = nd->ws;
    int i;
    unsigned long st = q->dstat ? q->dstat : SS$_NORMAL;
    if (nd->nwin <= 1 && ws->replace && !q->dstat) {                                 /* the file has its real name now; the old version's node is gone */
        for (i = 0; i < MAXNODE; i++) if (&nodes[i] != nd && nodes[i].used && !strcmp(nodes[i].path, ws->final)) { if (nodes[i].tm) free(nodes[i].tm); pc_free(&nodes[i]); nodes[i].used = 0; }
        strncpy(nd->path, ws->final, sizeof(nd->path) - 1);
        {   char *p = strrchr(nd->path, '\\'); const char *leaf = p ? p + 1 : nd->path; unsigned k, n = 0; char vn[100];
            for (k = 0; leaf[k] && n < 80; k++) vn[n++] = (char)toupper((unsigned char)leaf[k]);
            if (!strchr(vn, '.')) vn[n++] = '.';
            strcpy(vn + n, ";1"); strcpy(nd->vname, vn); }
    }
    nd->size = ws->text ? ws->soff : (unsigned long)q->final_size;
    nd->cls = 0; if (nd->tm) { free(nd->tm); nd->tm = 0; }
    pc_free(nd);
    acp_trace("CLOSE %s done: %lu bytes, status %08lX", nd->path, nd->size, st);
    fs_close(q->wwin);
    if (nd->nwin <= 0) ws_free(nd);
    acp_freewin(q->wwin);
    q->nd = 0;
    acp_complete(&q->a, st);
    q->used = 0;
}

/* IO$_DEACCESS of a window opened for write (or created): 1 if this took the request */
int
fs_deaccess(a)
struct acpreq *a;
{
    struct fnode *nd = 0;
    struct rq *q;
    struct wstate *ws;
    int i, isdir = 0;
    unsigned long efblk = 0, ffb = 0;
    for (i = 0; i < MAXOPEN; i++) if (a->wind && opens[i].win == a->wind) nd = opens[i].nd;
    if (!nd || !nd->ws) return 0;
    ws = nd->ws;
    q = rq_new(a);
    if (!q) { return 0; }
    q->nd = nd; q->wwin = a->wind; q->dstat = 0;
    {
        struct ods_vms v = ws->v;
        int got = 0;
        for (i = 5; i < (int)a->nd; i++) if (a->d[i].mode == 4 && a->d[i].count >= 14) {
            unsigned char *t = acp_text(a, i);
            efblk = ((u32)rd16(t + 8) << 16) | rd16(t + 10); ffb = rd16(t + 12); got = 1;
        }
        parse_wattrs(a, &v, &isdir);
        if ((v.rfm || v.rat || v.mrs) && !ws->vlock) { v.alq = ws->v.alq; ws->v = v; }
        q->final_size = got ? (efblk ? (efblk - 1UL) * 512UL + ffb : 0UL) : (unsigned long)(ws->hbn ? ws->hbo + ws->hbn : ws->maxw);
    }
    acp_trace("DEACCESS write window %08lX: %s EFBLK %lu FFBYTE %lu -> %lu bytes (rfm %u rat %u mrs %u)", a->wind, nd->path, efblk, ffb, q->final_size, ws->v.rfm, ws->v.rat, ws->v.mrs);
    if (ws->text) {                                                                  /* the rest of the stream, up to the end of file the FAT names */
        unsigned lim = (unsigned)q->final_size > (unsigned)ws->cpoff ? (unsigned)(q->final_size - ws->cpoff) : 0U;
        if (lim > (unsigned)(ws->whi - ws->cpoff)) lim = (unsigned)(ws->whi - ws->cpoff);
        if (lim) { int cv = tw_convert(ws, lim); if (cv >= 0 && (unsigned)cv < lim) { acp_trace("CLOSE %s: an incomplete record at the end (%u of %u bytes converted)", nd->path, (unsigned)cv, lim); } }
        q->next = dw_data_done;
        tw_pump(q);
        return 1;
    }
    q->next = dw_eof;
    dw_hold(q);
    return 1;
}


/* ---- remove, enter, delete (the staged transaction: IO.RNA then IO.ENA or IO.DEL) -------------------------------- */
/* RMS $RENAME sends IO$_DELETE of the old entry FIRST (measured: "ACP remove function failed" was this request) and the ENTER of the new name next; a DELETE
 * command sends the same IO$_DELETE alone. So a REMOVE of a file only stages: the request is answered at once, and the next request decides: an ENTER of the same
 * FID renames the file (SMB SET_INFO FileRenameInformation, atomically; a refusal leaves the old name, nothing was removed), anything else first commits the
 * delete (open with DELETE_ON_CLOSE, close) and only then is processed. A directory is removed at once (its errors must be reported). */

static struct {
    int on, busy, defer_valid;
    struct fnode *nd;
    unsigned long t0;
    unsigned fid_num;
    char path[SMBPATH];
    struct acpreq defer;
} pdel;

static void del_commit PROTO((int));

int
fs_hold()
{
    return pdel.busy;
}

static void
del_done(q)
struct rq *q;
{
    struct fnode *nd = pdel.nd;
    unsigned long st = q->cst == ST_OK ? SS$_NORMAL : st_to_ss(q->cst);
    acp_trace("DELETE %s: %s (status %08lX)", pdel.path, st == SS$_NORMAL ? "done" : "failed", st);
    if (nd && st == SS$_NORMAL) { if (nd->tm) free(nd->tm); pc_free(nd); ws_free(nd); nd->used = 0; }
    pdel.on = 0; pdel.busy = 0; pdel.nd = 0;
    if (q->wr == 7) { acp_complete(&q->a, st); q->used = 0; return; }                    /* an immediate delete of a directory: its status is the answer */
    q->used = 0;
    if (pdel.defer_valid) { pdel.defer_valid = 0; acp_replay(&pdel.defer); }
}

static void
del_closed(q)
struct rq *q;
{
    q->next = del_done;
    if (smbc_close(&conn.c, conn.tid, q->nfid, cb_chain, q)) { q->cst = ST_NO_MEMORY; del_done(q); }
}

static void
del_opened(q)
struct rq *q;
{
    if (q->cst != ST_OK) { del_done(q); return; }
    del_closed(q);
}

static void
del_start(path, isdir, q)
const char *path;
int isdir;
struct rq *q;
{
    q->next = del_opened;
    if (smbc_create(&conn.c, conn.tid, path, SMBC_ACC_DELETE | 0x80UL, SMBC_FILE_OPEN, SMBC_OPT_DELETE_ON_CLOSE | (isdir ? SMBC_OPT_DIRECTORY : SMBC_OPT_NON_DIRECTORY), cb_chain, q)) { q->cst = ST_NO_MEMORY; del_done(q); }
}

static void
del_commit(from_idle)
int from_idle;
{
    struct rq *q = 0;
    int i;
    for (i = 0; i < MAXRQ; i++) if (!rqs[i].used) { memset((char *)&rqs[i], 0, sizeof(rqs[i])); rqs[i].used = 1; q = &rqs[i]; break; }
    if (!q) { pdel.on = 0; return; }
    pdel.busy = 1;
    (void)from_idle;
    del_start(pdel.path, 0, q);
}

/* called before every request: a staged remove that this request does not continue is committed first; 1 if the request has to wait (it is replayed) */
int
fs_before(a)
struct acpreq *a;
{
    unsigned char *fib;
    if (!pdel.on) return 0;
    fib = a->nd > SA_FIB && a->d[SA_FIB].count >= 32 ? acp_text(a, SA_FIB) : 0;
    if (SA_FCODE(a->func) == 51 && !(a->func & SA_MOD_CREATE) && fib && rd16(fib + 4) == pdel.fid_num) return 0;       /* the ENTER of the staged file: a rename */
    pdel.defer = *a; pdel.defer_valid = 1;
    del_commit(0);
    return 1;
}

/* the idle commit (a DELETE command ends with nothing after it) */
void
fs_idle_commit()
{
    if (pdel.on && !pdel.busy && sconn_now() - pdel.t0 > 1500UL) del_commit(1);
}

/* IO$_DELETE */
int
fs_delete(a)
struct acpreq *a;
{
    unsigned char *fib;
    struct fnode *nd;
    struct rq *q;
    if (a->nd <= SA_NAME || a->d[SA_FIB].count < 32) return 0;
    if (conn.state != SC_UP) { acp_complete(a, SS$_LINKDISCON); return 1; }
    fib = acp_text(a, SA_FIB);
    nd = rd16(fib + 4) ? node_by_num(rd16(fib + 4)) : 0;
    if (!nd && a->d[SA_NAME].count) {                                                /* a DELETE command names the file (function 0x135, no FID) */
        struct fnode *dir = node_by_num(rd16(fib + 10));
        char leaf[100], leafd[100], want[100];
        int explicit = 0, i;
        if (dir && dir->is_dir) {
            smb_leaf(acp_text(a, SA_NAME), a->d[SA_NAME].count, leaf, &explicit, 0);
            smb_leaf(acp_text(a, SA_NAME), a->d[SA_NAME].count, leafd, &explicit, 1);
            for (i = 0; i < MAXNODE; i++) if (nodes[i].used) {
                const char *lp = strrchr(nodes[i].path, '\\'), *lf = lp ? lp + 1 : nodes[i].path;
                unsigned dl = lp ? (unsigned)(lp - nodes[i].path) : 0U;
                if (dl != (unsigned)strlen(dir->path) || (dl && strncmp(nodes[i].path, dir->path, dl))) continue;
                { unsigned k; for (k = 0; lf[k] && k < sizeof(want) - 1; k++) want[k] = (char)tolower((unsigned char)lf[k]); want[k] = 0; }
                if (!strcmp(want, leaf) || (nodes[i].is_dir && !strcmp(want, leafd))) { nd = &nodes[i]; break; }
            }
        }
    }
    if (!nd) { acp_complete(a, SS_NOSUCHFILE); return 1; }
    if (nd->hopen && nd->nwin > 0 && nd->ws) { acp_complete(a, SS$_FILALRACC); return 1; }
    if (nd->is_dir || (a->func & 0x100)) {                                           /* a directory, or a DELETE (IO$M_DELETE): done now, so that its status ("not empty"...) is the answer */
        q = rq_new(a);
        if (!q) { acp_complete(a, SS$_INSFMEM); return 1; }
        q->nd = nd; q->wr = 7;
        strncpy(pdel.path, nd->path, sizeof(pdel.path) - 1); pdel.path[sizeof(pdel.path) - 1] = 0;
        pdel.nd = nd; pdel.busy = 1; pdel.on = 1;
        del_start(nd->path, nd->is_dir, q);
        return 1;
    }
    pdel.on = 1; pdel.busy = 0; pdel.nd = nd; pdel.fid_num = nd->num; pdel.t0 = sconn_now();
    strncpy(pdel.path, nd->path, sizeof(pdel.path) - 1); pdel.path[sizeof(pdel.path) - 1] = 0;
    acp_trace("REMOVE %s staged (fid %u)", nd->path, nd->num);
    acp_complete(a, SS$_NORMAL);
    return 1;
}

/* IO$_CREATE without IO$M_CREATE: the ENTER of a name for an existing file: with the staged remove of the same file this is RENAME */
static void
en_done(q)
struct rq *q;
{
    struct fnode *nd = q->nd;
    unsigned long st = q->cst == ST_OK ? SS$_NORMAL : st_to_ss(q->cst);
    if (st == SS$_NORMAL) {
        unsigned char *fib = acp_text(&q->a, SA_FIB);
        unsigned ln;
        strncpy(nd->path, q->path2, sizeof(nd->path) - 1);
        {   const char *lp = strrchr(nd->path, '\\'); const char *leaf = lp ? lp + 1 : nd->path; unsigned k, n = 0; char vn[100];
            for (k = 0; leaf[k] && n < 80; k++) vn[n++] = (char)toupper((unsigned char)leaf[k]);
            if (!strchr(vn, '.')) vn[n++] = '.';
            strcpy(vn + n, ";1"); strcpy(nd->vname, vn);
            wr16(fib + 4, nd->num); wr16(fib + 6, 1); wr16(fib + 8, 0);
            ln = (unsigned)strlen(vn);
            if (q->a.nd > SA_RES && q->a.d[SA_RES].count >= ln) { memcpy(acp_text(&q->a, SA_RES), vn, ln); if (q->a.d[SA_RESL].count >= 2) wr16(acp_text(&q->a, SA_RESL), ln); } }
        { int i; for (i = 0; i < MAXNODE; i++) if (&nodes[i] != nd && nodes[i].used && !strcmp(nodes[i].path, nd->path)) { if (nodes[i].tm) free(nodes[i].tm); pc_free(&nodes[i]); nodes[i].used = 0; } }
        nd->cls = 0; if (nd->tm) { free(nd->tm); nd->tm = 0; }
        pdel.on = 0; pdel.nd = 0;
        acp_trace("ENTER: renamed to %s", nd->path);
    } else acp_trace("ENTER failed: status %08lX (%s stays)", (unsigned long)q->cst, nd->path);
    pdel.on = 0;                                                                     /* on a refusal the remove is not committed either: the old name stays */
    smbc_close(&conn.c, conn.tid, q->nfid, cb_noop, 0);
    acp_complete(&q->a, st); q->used = 0;
}

static void
en_opened(q)
struct rq *q;
{
    u8 b[500];
    unsigned nl;
    if (q->cst != ST_OK) { en_done(q); return; }
    memset(b, 0, sizeof(b));
    b[0] = q->tries ? 0 : 1;                                                         /* ReplaceIfExists: a name with no version gets a new version = replaces */
    nl = utf16_encode(b + 20, q->path2, sizeof(b) - 20);
    put32(b + 16, (u32)nl);
    q->next = en_done;
    if (smbc_set_info(&conn.c, conn.tid, q->nfid, 1, SMBC_INFO_RENAME, b, 20U + nl, cb_chain, q)) { q->cst = ST_NO_MEMORY; en_done(q); }
}

int
fs_enter(a)
struct acpreq *a;
{
    unsigned char *fib;
    struct fnode *nd, *dir;
    struct rq *q;
    char leaf[100];
    int explicit = 0;
    if (a->nd <= SA_NAME || a->d[SA_FIB].count < 32) return 0;
    fib = acp_text(a, SA_FIB);
    nd = node_by_num(rd16(fib + 4));
    dir = node_by_num(rd16(fib + 10));
    if (!nd || !dir || !dir->is_dir || !pdel.on || pdel.nd != nd) { acp_complete(a, SS$_ILLIOFUNC); return 1; }       /* a link (ENTER without the remove): not supported */
    smb_leaf(acp_text(a, SA_NAME), a->d[SA_NAME].count, leaf, &explicit, nd->is_dir);
    q = rq_new(a);
    if (!q) { acp_complete(a, SS$_INSFMEM); return 1; }
    q->nd = nd; q->tries = explicit && !(rd16(fib + 20) & (FNM_NEWVER | FNM_SUPERSEDE));
    join_path(dir, leaf, q->path2, sizeof(q->path2));
    if (!q->path2[0]) { q->used = 0; acp_complete(a, SS$_BADFILENAME); return 1; }
    acp_trace("ENTER %s -> %s", nd->path, q->path2);
    q->next = en_opened;
    if (smbc_create(&conn.c, conn.tid, nd->path, SMBC_ACC_DELETE | 0x80UL, SMBC_FILE_OPEN, nd->is_dir ? SMBC_OPT_DIRECTORY : SMBC_OPT_NON_DIRECTORY, cb_chain, q)) { q->cst = ST_NO_MEMORY; en_done(q); }
    return 1;
}


/* ---- IO$_MODIFY: extend, truncate, attributes ----------------------------------------------------------------------------------- */
/* Extend: nothing is allocated on the server (a write beyond the end simply extends the file); the request is answered with what was asked. Truncate: SET_INFO end of
 * file on the open handle. Attributes (SET FILE/PROTECTION, /OWNER, /ATTRIBUTES, ...): kept in the node and, for a file whose format the EA can describe, stored in
 * the DEC-ODS-1 EA (a VAR+CR text file has none: nothing to store, nothing to refuse). */

static void
md_done(q)
struct rq *q;
{
    unsigned long st = q->dstat ? q->dstat : SS$_NORMAL;
    if (q->nfid[0] | q->nfid[1] | q->nfid[2] | q->nfid[3]) smbc_close(&conn.c, conn.tid, q->nfid, cb_noop, 0);
    acp_complete(&q->a, st); q->used = 0;
}

static void
md_ea_done(q)
struct rq *q;
{
    if (q->ea_try) { ea_note(q->cst, "the modify", q->nd->path); q->ea_try = 0; }
    if (q->cst != ST_OK) { acp_trace("MODIFY %s: the server did not take the DEC-ODS-1 EA (status %08lX)", q->nd->path, (unsigned long)q->cst); q->dstat = st_to_ss(q->cst); }
    md_done(q);
}

static void
md_opened(q)
struct rq *q;
{
    struct fnode *nd = q->nd;
    struct ods_vms v;
    u8 ea[400];
    unsigned n;
    if (q->cst != ST_OK) { q->nfid[0] = q->nfid[1] = q->nfid[2] = q->nfid[3] = 0; q->dstat = st_to_ss(q->cst); md_done(q); return; }
    memset((char *)&v, 0, sizeof(v));
    v.rfm = nd->rfm; v.rat = nd->rat; v.mrs = nd->mrs; v.rsize = nd->rsize; v.org = nd->org; v.vfc = nd->vfc; v.bkt = nd->bkt; v.gbc = nd->gbc; v.defext = nd->deq; v.ver = nd->ver;
    v.alq = (u32)((nd->size + 511UL) / 512UL);
    if (nd->has_pro) { v.fpro = nd->pro; v.has_pro = 1; }
    if (nd->has_uic) { v.uic_member = nd->uic & 0xffffU; v.uic_group = (unsigned)(nd->uic >> 16); v.has_uic = 1; }
    n = ods_ea_build(&v, ea, sizeof(ea));
    if (n && ea_refused) { q->dstat = st_to_ss(ST_NOT_SUPPORTED); md_done(q); return; }     /* the attributes or the protection have no place on this server: an error, not a silent success */
    if (!n) { md_done(q); return; }
    q->ea_try = 1;
    q->next = md_ea_done;
    if (smbc_set_info(&conn.c, conn.tid, q->nfid, 1, SMBC_INFO_FULL_EA, ea, n, cb_chain, q)) { q->cst = ST_NO_MEMORY; md_ea_done(q); }
}

static void
md_trunc_done(q)
struct rq *q;
{
    if (q->cst != ST_OK) q->dstat = st_to_ss(q->cst);
    md_done(q);
}

static void
md_go(q)
struct rq *q;
{
    struct fnode *nd = q->nd;
    int attrs = 0;
    if (q->mhas_pro) { nd->pro = q->mpro; nd->has_pro = 1; attrs = 1; }
    if (q->mhas_uic) { nd->uic = q->muic; nd->has_uic = 1; attrs = 1; }
    /* SET FILE/ATTRIBUTES sends a FAT with only the fields it changes (the rest zero or garbage), and the ODS-2 ACP merges (measured: LRL/MRS alone keep FIX; RFM:VAR alone
     * keeps the sizes): a zero format, attribute or size is "unchanged", the bucket, VFC, extension and buffer fields are not taken from this request */
    if (q->mrec) {
        unsigned cur_rfm = nd->ws ? nd->ws->v.rfm : nd->rfm, cur_rat = nd->ws ? nd->ws->v.rat : nd->rat, cur_mrs = nd->ws ? nd->ws->v.mrs : nd->mrs;
        if (!q->mrfm) q->mrfm = cur_rfm;
        if (!q->mrat) q->mrat = cur_rat;
        if (!q->mmrs) q->mmrs = cur_mrs;
    }
    if (q->mrec && nd->cls == 1 && !nd->ws && (q->mrfm != nd->rfm || q->mrat != nd->rat || q->mmrs != nd->mrs)) { nd->rfm = q->mrfm; nd->rat = q->mrat; nd->mrs = q->mmrs; attrs = 1; }      /* SET FILE/ATTRIBUTES of a raw file */
    if (q->mrec && nd->ws && !nd->ws->text && (q->mrfm != nd->ws->v.rfm || q->mrat != nd->ws->v.rat || q->mmrs != nd->ws->v.mrs) && !(q->mexctl & 0x0100U)) {      /* SET FILE/ATTRIBUTES of a file that is open for write */
        nd->ws->v.rfm = q->mrfm; nd->ws->v.rat = q->mrat; nd->ws->v.mrs = q->mmrs; nd->ws->vlock = 1;
        nd->rfm = q->mrfm; nd->rat = q->mrat; nd->mrs = q->mmrs;
    }
    if (q->mrec && q->mrsize) { nd->rsize = q->mrsize; if (nd->ws) { nd->ws->v.rsize = q->mrsize; nd->ws->vlock = 1; } attrs = 1; }
    q->dstat = 0;
    if ((q->mexctl & 0x0100U) && nd->ws && nd->hopen && q->mrec) {                  /* truncate an open file */
        u8 b[8];
        memset(b, 0, 8); put32(b, (u32)q->final_size);
        nd->ws->maxw = (u32)q->final_size; nd->size = q->final_size; pc_free(nd);
        q->next = md_trunc_done;
        if (smbc_set_info(&conn.c, conn.tid, nd->fid, 1, SMBC_INFO_EOF, b, 8, cb_chain, q)) { q->cst = ST_NO_MEMORY; md_trunc_done(q); }
        return;
    }
    memset(q->nfid, 0, 16);
    if (attrs && !nd->ws && !nd->is_dir && (nd->cls == 1 || nd->ea)) {                           /* stored in the EA of a raw file */
        q->next = md_opened;
        if (smbc_create(&conn.c, conn.tid, nd->path, SMBC_ACC_ALL, SMBC_FILE_OPEN, SMBC_OPT_NON_DIRECTORY, cb_chain, q)) { q->cst = ST_NO_MEMORY; md_opened(q); }
        return;
    }
    md_done(q);                                                                      /* extend and the rest: done */
}

int
fs_modify(a)
struct acpreq *a;
{
    unsigned char *fib;
    struct fnode *nd = 0;
    struct rq *q;
    unsigned exctl;
    int i;
    unsigned long efblk = 0, ffb = 0;
    if (a->nd <= SA_FIB || a->d[SA_FIB].count < 32) return 0;
    fib = acp_text(a, SA_FIB);
    exctl = rd16(fib + 22);
    if ((exctl & 0xff00U) == 0x5300U) return 0;                                      /* our own control codes (SMBCTL) */
    if (rd16(fib + 4)) nd = node_by_num(rd16(fib + 4));
    for (i = 0; !nd && i < MAXOPEN; i++) if (a->wind > 1 && opens[i].win == a->wind) nd = opens[i].nd;
    if (!nd) { acp_complete(a, SS_NOSUCHFILE); return 1; }
    if (conn.state != SC_UP) { acp_complete(a, SS$_LINKDISCON); return 1; }
    q = rq_new(a);
    if (!q) { acp_complete(a, SS$_INSFMEM); return 1; }
    q->nd = nd; q->dstat = 0; q->mexctl = exctl;
    for (i = 5; i < (int)a->nd; i++) {
        unsigned char *t = acp_text(a, i);
        unsigned n = a->d[i].count;
        switch (a->d[i].mode) {
        case 22: if (n >= 2) { q->mpro = rd16(t); q->mhas_pro = 1; } break;
        case 21: if (n >= 4 && rd32(t)) { q->muic = rd32(t); q->mhas_uic = 1; } break;
        case 4: if (n >= 18) {
                    efblk = ((u32)rd16(t + 8) << 16) | rd16(t + 10); ffb = rd16(t + 12);
                    q->mrsize = rd16(t + 2); q->mrec = 1; q->mrfm = t[0] & 15U; q->mrat = t[1]; q->mmrs = rd16(t + 16) ? rd16(t + 16) : (t[0] & 15U) == 1 ? rd16(t + 2) : 0;
                    q->final_size = efblk ? (efblk - 1UL) * 512UL + ffb : 0UL;
                } break;
        default: break;
        }
    }
    if ((exctl & 0x0080U) && nd->ws) {                                               /* extend: the blocks asked for are "allocated" after the ones RMS knows: EXVBN is where they start */
        u32 exsz = rd32(fib + 24);
        wr32(acp_text(&q->a, SA_FIB) + 28, nd->ws->alloc + 1UL);                      /* (the request that will be completed is q's copy) */
        nd->ws->alloc += exsz;
        acp_trace("MODIFY %s: extend by %lu blocks from VBN %lu (allocation %lu)", nd->path, (unsigned long)exsz, (unsigned long)(nd->ws->alloc - exsz + 1UL), (unsigned long)nd->ws->alloc);
    }
    acp_trace("MODIFY %s: exctl %04X%s%s%s", nd->path, exctl, q->mhas_pro ? " protection" : "", q->mhas_uic ? " owner" : "", q->mrec ? " (FAT given)" : "");
    if ((q->mhas_pro || q->mhas_uic || q->mrec) && !nd->cls && !nd->is_dir) { q->wr = 9; classify_start(q); return 1; }       /* the attributes are applied once the file is classified */
    md_go(q);
    return 1;
}

/* ---- IO$_ACCESS -------------------------------------------------------------------------------------------------------- */

/* The FIB of an IO$_ACCESS is 32 bytes or more when RMS sends it, but a caller that reads the attributes of a file by its FID (GNU Emacs,
 * through the C run-time library) sends only FIB$L_ACCTL and FIB$W_FID: 10 bytes. Everything the ACP reads from the FIB past those must then be
 * zero, so a FIB shorter than 24 bytes is used from a zero-padded copy. Only an attribute read: an IO$M_ACCESS open with a short FIB (RMS sends
 * one with a 12-byte FIB for the second open of APPEND) is answered as before, "no such file", and RMS opens the file by name. The caller's FIB is not changed: the attribute read by FID sets flag 2,
 * so nothing is copied back. */
static unsigned char *
fib_padded(a, buf)
struct acpreq *a;
unsigned char *buf;                                 /* FIBPAD bytes */
{
    unsigned n = a->d[SA_FIB].count;
    if (n >= 24) return acp_text(a, SA_FIB);          /* as before: written to in place */
    memset(buf, 0, FIBPAD);
    memcpy(buf, acp_text(a, SA_FIB), n);
    return buf;
}

int
fs_access(a)
struct acpreq *a;
{
    unsigned char fibbuf[FIBPAD];
    unsigned char *fib;
    struct fnode *dir, *nd;
    struct rq *q;
    char name[96];
    unsigned n, didnum;
    unsigned long wcc;
    if (conn.state != SC_UP || a->nd <= SA_NAME || a->d[SA_FIB].count < FIBMIN) return 0;
    if (a->d[SA_FIB].count < 24 && (a->func & SA_MOD_ACCESS)) return 0;          /* a short FIB is an attribute read only: RMS's own 12-byte FIB open (APPEND) is not ours */
    fib = fib_padded(a, fibbuf);
    n = a->d[SA_NAME].count;
    {
        int k; char md[400]; md[0] = 0;
        for (k = 0; k < (int)a->nd && k < 32; k++) sprintf(md + strlen(md), " %d:%u/%u", k, (unsigned)a->d[k].mode, (unsigned)a->d[k].count);
        acp_trace("ACCESS func %04X name %u fid %u,%u,%u did %u wcc %lu nmctl %04X ;%s", (unsigned)a->func, n, rd16(fib + 4), rd16(fib + 6), rd16(fib + 8), rd16(fib + 10), rd32(fib + 16), rd16(fib + 20), md);
    }
    {
        int k; char fh[200]; fh[0] = 0;
        for (k = 0; k < 64 && k < (int)a->d[SA_FIB].count; k += 4) sprintf(fh + strlen(fh), "%08lX ", rd32(fib + k));
        acp_trace("  FIB %s sts %04X", fh, (unsigned)a->sts);
    }
    if (!n && !rd16(fib + 4) && a->wind > 1) {                                                      /* no name, no FID: the file open on this channel (RMS reads the attributes of the file it is writing) */
        int i;
        nd = 0;
        for (i = 0; i < MAXOPEN; i++) if (opens[i].win == a->wind) nd = opens[i].nd;
        if (nd) { fill_attrs(a, nd); a->d[SA_FIB].flags |= 2; acp_complete_win(a, SS$_NORMAL, a->wind); return 1; }           /* the window goes back: a zero here would clear CCB$L_WIND and the file would be closed under RMS */
    }
    if ((n <= 2 && rd16(fib + 4)) || (!n && (a->func & SA_MOD_ACCESS))) {                     /* by FID with attributes: an open (a directory, window 0) or a plain attribute read; COPY sends a two-byte name with the FID: the FID wins */
        { unsigned ln = 0; struct fnode *fn = node_by_num(rd16(fib + 4));                              /* the result string: the file's name (RMS takes its length from here) */
          if (fn && fn->vname[0]) ln = (unsigned)strlen(fn->vname);
          if (a->nd > SA_RES && a->d[SA_RES].count >= ln && ln) { memcpy(acp_text(a, SA_RES), fn->vname, ln); if (a->d[SA_RESL].count >= 2) wr16(acp_text(a, SA_RESL), ln); }
          else if (a->nd > SA_RESL && a->d[SA_RESL].count >= 2) wr16(acp_text(a, SA_RESL), 0); }
        a->d[SA_FIB].flags |= 2;                                                              /* the FID is the caller's: the FIB goes back unchanged, so nothing is copied back (COPY's FIB buffer is not writable in the copy-back's mode: SS$_ACCVIO, measured) */
        nd = node_by_num(rd16(fib + 4));
        if (!nd) { acp_complete(a, SS_NOSUCHFILE); return 1; }
        if (nd->is_dir || nd->cls) {
            if (!nd->is_dir && (a->func & SA_MOD_ACCESS)) {                                       /* the open of a file: scan (text), take the handle, give the window */
                q = rq_new(a);
                if (!q) { acp_complete(a, SS$_INSFMEM); return 1; }
                q->nd = nd; open_complete(q);
                return 1;
            }
            fill_attrs(a, nd);
            acp_complete(a, SS$_NORMAL);
            return 1;
        }
        q = rq_new(a);                                                                         /* a file seen for the first time: classify it (asynchronously) */
        if (!q) { acp_complete(a, SS$_INSFMEM); return 1; }
        q->nd = nd;
        classify_start(q);
        return 1;
    }
    if (!n || n >= sizeof(name)) return 0;
    memcpy(name, acp_text(a, SA_NAME), n); name[n] = 0;
    upcase(name);
    didnum = rd16(fib + 10);
    dir = node_by_num(didnum);
    if (!dir || !dir->is_dir) { acp_complete(a, SS_NOSUCHFILE); return 1; }
    if (didnum == MFD_NUM && !strcmp(name, "000000.DIR;1")) {                                   /* the MFD names itself */
        wr16(fib + 4, MFD_NUM); wr16(fib + 6, MFD_NUM); wr16(fib + 8, 0);
        acp_complete(a, SS$_NORMAL);
        return 1;
    }
    q = rq_new(a);
    if (!q) { acp_complete(a, SS$_INSFMEM); return 1; }
    strcpy(q->pat, name);                                                                       /* NAME.TYP; = newest = any version for the matcher */
    {
        char *sc = strchr(q->pat, ';');
        if (!sc) strcat(q->pat, ";*");
        else if (!sc[1] || !strcmp(sc, ";0") || !strcmp(sc, ";-1")) strcpy(sc, ";*");
    }
    q->wild = (rd16(fib + 20) & 0x0100) != 0 || strchr(name, '*') || strchr(name, '%');
    wcc = rd32(fib + 16);
    if (wcc) {                                                                                  /* a search in progress */
        int i;
        for (i = 0; i < MAXSEARCH; i++) if (searches[i].used && searches[i].cookie == wcc && searches[i].ready) q->s = &searches[i];
        if (!q->s) { rq_done(q, SS_NOSUCHFILE); return 1; }
        serve(q);
        return 1;
    }
    q->s = search_new(dir);
    if (!q->s) { rq_done(q, SS$_INSFMEM); return 1; }
    if (smbc_create(&conn.c, conn.tid, dir->path, SMBC_ACC_READ, SMBC_FILE_OPEN, SMBC_OPT_DIRECTORY, cb_dir_open, q)) {
        search_free(q->s); rq_done(q, SS$_DEVREQERR);
    }
    return 1;
}

/* ---- the size of the volume: SHOW DEVICE's "Total blocks" and "Free blocks" ---------------------------------------------------- */
/* QUERY_INFO of the file system on the share root: FileFsFullSizeInformation (class 7, honours the caller's quota), FileFsSizeInformation (class 3)
 * if the server does not know class 7. ONE compound: CREATE the root, QUERY_INFO and CLOSE on the file id the CREATE returns (related operations,
 * smbc_related_fid): one frame, one round trip. The result goes to the kernel shim (acp_setsize) in 512-byte blocks. Asked when the mount comes up
 * and every FSQ_EVERY ms after that. */

#define FSQ_EVERY 120000UL
#define FSQ_BLOCKS_MAX 2147483647.0                     /* a VMS volume has at most 2**31-1 blocks */


static void
cb_fsq_closed(c, r)
struct smbc *c;
struct smbc_req *r;
{
    fsq_busy = 0;
    fsq_next = fsq_retry ? 0 : sconn_now() + FSQ_EVERY;
    fsq_retry = 0;
}

static unsigned long
to_blocks(lo, hi, unitbytes)
u32 lo, hi, unitbytes;
{
    double b = ((double)hi * 4294967296.0 + (double)lo) * (double)unitbytes / 512.0;
    return (unsigned long)(b > FSQ_BLOCKS_MAX ? FSQ_BLOCKS_MAX : b);
}

static void
cb_fsq_info(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct smbc_fssize fs;
    if (r->status == ST_OK && r->res.data && smbc_fssize_parse(r->res.data, r->res.datalen, fsq_class, &fs) == 0 && fs.spau && fs.bps) {
        unsigned long unit = (unsigned long)fs.spau * fs.bps;
        acp_setsize(to_blocks(fs.total_lo, fs.total_hi, (u32)unit), to_blocks(fs.avail_lo, fs.avail_hi, (u32)unit));
    } else if (fsq_class == SMBC_FS_FULLSIZE && (r->status == ST_NOT_SUPPORTED || r->status == ST_INVALID_INFO_CLASS)) {
        fsq_class = SMBC_FS_SIZE;                                                    /* an older server: the plain size class, next round */
        fsq_retry = 1;
    }
}

static void
cb_fsq_create(c, r)
struct smbc *c;
struct smbc_req *r;
{
    /* nothing to do: the related requests behind it use the file id the server gives them; if the CREATE failed they fail the same way */
}

/* called from the main loop after every service pass: starts the query when it is due */
void
fs_poll()
{
    int rc;
    if (conn.state != SC_UP || fsq_busy || (long)(sconn_now() - fsq_next) < 0) return;
    fsq_busy = 1;
    rc = smbc_compound_begin(&conn.c);
    if (!rc) rc = smbc_create(&conn.c, conn.tid, "", 0x00100080UL, SMBC_FILE_OPEN, SMBC_OPT_DIRECTORY, cb_fsq_create, 0);   /* attributes only: a root the user may not list still has a volume */
    if (!rc) rc = smbc_query_info(&conn.c, conn.tid, smbc_related_fid, SMBC_FSINFO, fsq_class, 64, cb_fsq_info, 0);
    if (!rc) rc = smbc_close(&conn.c, conn.tid, smbc_related_fid, cb_fsq_closed, 0);
    if (rc) { smbc_compound_abort(&conn.c); fsq_busy = 0; fsq_next = sconn_now() + 5000UL; return; }
    smbc_compound_end(&conn.c);
}
