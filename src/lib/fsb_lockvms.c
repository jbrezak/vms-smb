/* VMS build of the byte-range lock backend (fsb.h, docs/smbd.md 6a.4): the distributed lock manager, multiple-granularity locking over a binary tree of ranges.
 * Included at the end of fsb_vms.c (it uses the persona state of that file).
 *
 * A file is a lock domain: the resource names are "SL" + volume key + file id + tree node. A range is covered by the minimal set of tree nodes (lockrange.c);
 * a shared lock takes each node in PR and every ancestor in CR, an exclusive lock takes the node in EX and the ancestors in CW. The compatibility matrix of the
 * lock manager then gives exactly the conflict rule of MS-FSA 2.1.4.10 between opens, with no false conflict (two ranges overlap exactly when a node of one is
 * the same as, above or below a node of the other). One open holds ONE lock per node, converted to the least upper mode its ranges need (PR with CW is PW).
 * Everything is NOQUEUE: a refusal is SS$_NOTQUEUED and the caller retries a waiting lock. The locks of a process that dies are released by the system.
 * Scope: the UIC group of the service account (the default of the lock manager: no privilege). Every connection process of the service runs in that group and
 * takes its locks in the service's own persona (lk_begin), whatever user it serves, so all the connections see each other's locks. No SYSLCK, no LCK$M_SYSTEM
 * (docs/smbd.md 6a.3). A second service account would have its own, separate, lock space. */
#include <lckdef.h>
#include <ssdef.h>

#define LKS_CR LCK$K_CRMODE
#define LKS_CW LCK$K_CWMODE
#define LKS_PR LCK$K_PRMODE
#define LKS_PW LCK$K_PWMODE
#define LKS_EX LCK$K_EXMODE

struct lksb { unsigned short status, rsv; unsigned long lkid; };

struct lknode {
    struct lrnode n;
    unsigned long lkid;
    int mode;
    int pr, ex, cr, cw;                         /* what this open's ranges ask of the node: PR / EX (the node is in the cover), CR / CW (a descendant is) */
};

struct fsb_lk {
    u32 vol, id_lo, id_hi;
    struct lknode *nodes;
    int nn, cap;
    int ranges;                                 /* ranges held (the HELD lock exists while there is one) */
    unsigned long held;                         /* the lock id of the CR lock on the file's HELD resource, 0 if none */
    int rec;                                    /* the record stream is open: a sequential file with fixed-length records */
    struct FAB fab;
    struct RAB rab;
    char spec[SPECLEN];
    unsigned mrs;
    int nospan;
    struct recspan *spans;                      /* the records each held range locked */
    int ns, scap;
};

struct recspan { struct u64x first, last; int excl; u32 r0, n; };

#define REC_RESERVE 200L                        /* locks of the process's quota (ENQLM) that record locks leave free: the tree locks, the check of every read
                                                 * and write against them and RMS itself need them (docs/smbd.md 6a.8) */

struct step { struct lrnode n; int pr, ex, cr, cw; };
#define MAXSTEPS 320

static void
lk_name(buf, vol, id_lo, id_hi, node)           /* 23 bytes: "SL", volume, file id (2 words), level, index (2 words); no node: the HELD resource */
unsigned char *buf;
u32 vol, id_lo, id_hi;
const struct lrnode *node;
{
    int i;
    u32 w[5];
    buf[0] = 'S'; buf[1] = 'L';
    w[0] = vol; w[1] = id_lo; w[2] = id_hi;
    w[3] = node ? node->idx.hi : 0UL; w[4] = node ? node->idx.lo : 0UL;
    for (i = 0; i < 3; i++) { buf[2 + 4 * i] = (unsigned char)(w[i] >> 24); buf[3 + 4 * i] = (unsigned char)(w[i] >> 16); buf[4 + 4 * i] = (unsigned char)(w[i] >> 8); buf[5 + 4 * i] = (unsigned char)w[i]; }
    buf[14] = node ? (unsigned char)node->level : 0xFF;
    for (i = 3; i < 5; i++) { buf[15 + 4 * (i - 3)] = (unsigned char)(w[i] >> 24); buf[16 + 4 * (i - 3)] = (unsigned char)(w[i] >> 16); buf[17 + 4 * (i - 3)] = (unsigned char)(w[i] >> 8); buf[18 + 4 * (i - 3)] = (unsigned char)w[i]; }
}

/* In the service account's own persona for the length of one lock operation (a mapped user's persona has other rights and may be in another group). */
static long lk_saved;

static void
lk_begin()
{
    lk_saved = entered;
    if (entered != 0) fsb_enter(0L);
}

static void
lk_end()
{
    if (lk_saved != 0) fsb_enter(lk_saved);
}

static u32
lk_status(sts, lksb)                            /* the NT status of an $ENQW: ST_OK, ST_LOCK_NOT_GRANTED (SS$_NOTQUEUED) or ST_INSUFFICIENT */
long sts;
const struct lksb *lksb;
{
    long st = (sts & 1) ? (long)lksb->status : sts;
    if (st & 1) return ST_OK;
    if (st == SS$_NOTQUEUED) return ST_LOCK_NOT_GRANTED;
    fprintf(stderr, "smbd: lock manager status %08lX\n", (unsigned long)st);
    log_flush(stderr);
    return ST_INSUFFICIENT;
}

static u32
lk_enq(vol, id_lo, id_hi, node, mode, lkid)     /* a new lock (node 0: HELD); *lkid receives its id */
u32 vol, id_lo, id_hi;
const struct lrnode *node;
int mode;
unsigned long *lkid;
{
    unsigned char name[24];
    struct dsc$descriptor_s d;
    struct lksb lksb;
    long sts;
    lk_name(name, vol, id_lo, id_hi, node);
    d.dsc$w_length = 23; d.dsc$b_dtype = DSC$K_DTYPE_T; d.dsc$b_class = DSC$K_CLASS_S; d.dsc$a_pointer = (char *)name;
    memset((char *)&lksb, 0, sizeof(lksb));
    sts = sys$enqw(0, mode, &lksb, LCK$M_NOQUEUE, &d, 0, 0, 0, 0, 0, 0);
    if (lk_status(sts, &lksb) != ST_OK) return lk_status(sts, &lksb);
    *lkid = lksb.lkid;
    return ST_OK;
}

static u32
lk_convert(lkid, mode)
unsigned long lkid;
int mode;
{
    struct lksb lksb;
    long sts;
    memset((char *)&lksb, 0, sizeof(lksb));
    lksb.lkid = lkid;
    sts = sys$enqw(0, mode, &lksb, LCK$M_CONVERT | LCK$M_NOQUEUE, 0, 0, 0, 0, 0, 0, 0);
    return lk_status(sts, &lksb);
}

static void
lk_deq(lkid)
unsigned long lkid;
{
    if (lkid) sys$deq(lkid, 0, 0, 0);
}

static int
mode_of(nd)                                     /* the lock mode the uses of a node need; -1 when it has none */
const struct lknode *nd;
{
    if (nd->ex) return LKS_EX;
    if (nd->pr && nd->cw) return LKS_PW;
    if (nd->cw) return LKS_CW;
    if (nd->pr) return LKS_PR;
    if (nd->cr) return LKS_CR;
    return -1;
}

static int
same_node(a, b)
const struct lrnode *a, *b;
{
    return a->level == b->level && a->idx.hi == b->idx.hi && a->idx.lo == b->idx.lo;
}

static struct lknode *
find_node(lk, n)
struct fsb_lk *lk;
const struct lrnode *n;
{
    int i;
    for (i = 0; i < lk->nn; i++) if (same_node(&lk->nodes[i].n, n)) return &lk->nodes[i];
    return 0;
}

/* The nodes a range touches: the cover (PR or EX) and every ancestor of it (CR or CW), each node once, ordered from the root down. Returns the count or -1. */
static int
plan(first, last, excl, steps)
const struct u64x *first, *last;
int excl;
struct step *steps;
{
    struct lrnode cover[LR_MAXNODES], p, q;
    int nc = lr_cover(first, last, cover, LR_MAXNODES), ns = 0, i, j, lv;
    struct step tmp;
    if (nc < 0) return -1;
    for (i = 0; i < nc; i++) {
        if (ns >= MAXSTEPS) return -1;
        memset((char *)&steps[ns], 0, sizeof(steps[0]));
        steps[ns].n = cover[i];
        if (excl) steps[ns].ex = 1; else steps[ns].pr = 1;
        ns++;
        p = cover[i];
        while (lr_parent(&p, &q)) {
            for (j = 0; j < ns && !same_node(&steps[j].n, &q); j++) ;
            if (j < ns) { if (excl) steps[j].cw = 1; else steps[j].cr = 1; break; }       /* known: so are its ancestors */
            if (ns >= MAXSTEPS) return -1;
            memset((char *)&steps[ns], 0, sizeof(steps[0]));
            steps[ns].n = q;
            if (excl) steps[ns].cw = 1; else steps[ns].cr = 1;
            ns++;
            p = q;
        }
    }
    for (i = 1; i < ns; i++) {                  /* by level, the root first (insertion sort: a few dozen entries) */
        tmp = steps[i]; lv = tmp.n.level;
        for (j = i - 1; j >= 0 && steps[j].n.level > lv; j--) steps[j + 1] = steps[j];
        steps[j + 1] = tmp;
    }
    return ns;
}

/* ---- records: the locks local programs see (docs/smbd.md 6a.8) ------------------------------------------------------------------------------------------
 * A second, record-mode stream on the file. Every record a range touches is locked with REA ("lock for read, others may read") and held until released (ULK):
 * the same mode for a shared and an exclusive SMB lock, so that the connection processes never collide with each other here (the tree above arbitrates between
 * them, byte by byte) while a program that wants to change the record is refused. RMS does not count: one $RELEASE frees a record, so the spans say who holds it. */

static void
rec_open(lk, path)                              /* only a sequential FIX file; anything else, or any failure, leaves the file to the tree locks alone */
struct fsb_lk *lk;
const char *path;
{
    struct stat st;
    int is_dir;
    long sts;
    if (!path[0] || lookup(path, lk->spec, &st, &is_dir) != ST_OK || is_dir) return;
    if (st.st_fab_rfm != FAB$C_FIX || !st.st_fab_mrs) return;
    if (((u32)st.st_ino[0] | ((u32)st.st_ino[2] << 16)) != lk->id_lo || (u32)st.st_ino[1] != lk->id_hi) return;   /* the name is another file by now */
    lk->fab = cc$rms_fab; lk->rab = cc$rms_rab;
    lk->fab.fab$l_fna = lk->spec; lk->fab.fab$b_fns = (unsigned char)strlen(lk->spec);
    lk->fab.fab$b_fac = FAB$M_GET;
    lk->fab.fab$b_shr = FAB$M_SHRGET | FAB$M_SHRPUT | FAB$M_SHRUPD | FAB$M_SHRDEL;          /* no UPI: with it RMS locks no records */
    sts = sys$open(&lk->fab);
    if (!(sts & 1)) { fprintf(stderr, "smbd: no record locks on %s: open status %08lX\n", lk->spec, (unsigned long)sts); log_flush(stderr); return; }
    lk->rab.rab$l_fab = &lk->fab;
    sts = (lk->fab.fab$b_org == FAB$C_SEQ && lk->fab.fab$b_rfm == FAB$C_FIX) ? sys$connect(&lk->rab) : 0L;
    if (!(sts & 1)) { sys$close(&lk->fab); return; }
    lk->mrs = lk->fab.fab$w_mrs;
    lk->nospan = (lk->fab.fab$b_rat & FAB$M_BLK) != 0;
    lk->rec = 1;
}

static long
rec_room()                                      /* the record locks this process may still take */
{
    long left = 0, sts;
    unsigned short iosb[4];
    struct { unsigned short len, code; long *buf; unsigned short *ret; long end; } item;
    item.len = 4; item.code = JPI$_ENQCNT; item.buf = &left; item.ret = 0; item.end = 0;
    sts = sys$getjpiw(0, 0, 0, &item, iosb, 0, 0);
    if (!(sts & 1) || !(iosb[0] & 1)) return 0L;
    return left > REC_RESERVE ? left - REC_RESERVE : 0L;
}

static void
rec_rfa(lk, n)
struct fsb_lk *lk;
u32 n;
{
    u32 vbn;
    unsigned off;
    lr_rfa(n, lk->mrs, lk->nospan, &vbn, &off);
    lk->rab.rab$l_rfa0 = vbn; lk->rab.rab$w_rfa4 = (unsigned short)off;
}

static int
rec_held(lk, n)                                 /* some range of this open already holds record n */
struct fsb_lk *lk;
u32 n;
{
    int i;
    for (i = 0; i < lk->ns; i++) if (n >= lk->spans[i].r0 && n - lk->spans[i].r0 < lk->spans[i].n) return 1;
    return 0;
}

static void
rec_drop(lk, r0, count)                         /* release the records of [r0, r0 + count) that no remaining span holds */
struct fsb_lk *lk;
u32 r0, count;
{
    u32 k;
    for (k = 0; k < count; k++) {
        if (rec_held(lk, r0 + k)) continue;
        rec_rfa(lk, r0 + k);
        sys$release(&lk->rab);
    }
}

/* ST_OK (also when the range has no record to lock), ST_LOCK_NOT_GRANTED (a program holds one of them), ST_INSUFFICIENT (more records than the lock quota allows). */
static u32
rec_lock(lk, first, last, excl)
struct fsb_lk *lk;
const struct u64x *first, *last;
int excl;
{
    u32 r0, r1, n, count = 0, s = ST_OK;
    long sts, room;
    int keep = 1;
    struct recspan *p;
    if (!lk->rec || !lr_records(first, last, lk->mrs, lk->nospan, &r0, &r1)) return ST_OK;
    if (lk->ns == lk->scap) {
        int cap = lk->scap ? lk->scap * 2 : 8;
        p = (struct recspan *)realloc(lk->spans, (unsigned)cap * sizeof(*p));
        if (!p) return ST_INSUFFICIENT;
        lk->spans = p; lk->scap = cap;
    }
    room = rec_room();
    for (n = r0; ; n++) {
        if (!rec_held(lk, n)) {
            rec_rfa(lk, n);
            lk->rab.rab$b_rac = RAB$C_RFA;
            lk->rab.rab$l_rop = RAB$M_REA | RAB$M_ULK;
            sts = sys$find(&lk->rab);
            if (sts == RMS$_EOF) break;                                 /* the rest of the range is past the end of the file */
            if (!(sts & 1)) {
                keep = 0;
                if (sts == RMS$_RLK) s = ST_LOCK_NOT_GRANTED;
                else if (sts == RMS$_ENQ) s = ST_INSUFFICIENT;
                else { fprintf(stderr, "smbd: no record locks on %s: record %lu status %08lX\n", lk->spec, (unsigned long)n, (unsigned long)sts); log_flush(stderr); }
                break;
            }
            if (--room < 0) {                                           /* the quota does not hold the range: refuse it, not half protect it */
                sys$release(&lk->rab); keep = 0; s = ST_INSUFFICIENT;
                fprintf(stderr, "smbd: lock refused on %s: the range has more records than the lock quota (ENQLM) allows\n", lk->spec); log_flush(stderr);
                break;
            }
        }
        count++;
        if (n == r1) break;
    }
    if (!keep) { rec_drop(lk, r0, count); return s; }
    if (count) {
        p = &lk->spans[lk->ns++];
        p->first = *first; p->last = *last; p->excl = excl; p->r0 = r0; p->n = count;
    }
    return ST_OK;
}

static void
rec_unlock(lk, first, last, excl)
struct fsb_lk *lk;
const struct u64x *first, *last;
int excl;
{
    int i;
    for (i = lk->ns - 1; i >= 0; i--) {
        struct recspan sp = lk->spans[i];
        if (sp.excl != excl || u64_cmp(&sp.first, first) || u64_cmp(&sp.last, last)) continue;
        lk->spans[i] = lk->spans[--lk->ns];
        rec_drop(lk, sp.r0, sp.n);
        return;
    }
}

u32
fsb_lock_attach(id_lo, id_hi, path, out)
u32 id_lo, id_hi;
const char *path;
struct fsb_lk **out;
{
    struct fsb_lk *lk = (struct fsb_lk *)malloc(sizeof(*lk));
    if (!lk) return ST_INSUFFICIENT;
    memset((char *)lk, 0, sizeof(*lk));
    lk->vol = fsb_volkey(); lk->id_lo = id_lo; lk->id_hi = id_hi;
    rec_open(lk, path);                          /* as the user the request is for: it is an open of their file */
    *out = lk;
    return ST_OK;
}

static void
unapply(lk, st)                                 /* take one step's uses back: release the lock of a node nobody needs, or convert it down */
struct fsb_lk *lk;
const struct step *st;
{
    struct lknode *nd = find_node(lk, &st->n);
    int m;
    if (!nd) return;
    nd->pr -= st->pr; nd->ex -= st->ex; nd->cr -= st->cr; nd->cw -= st->cw;
    m = mode_of(nd);
    if (m < 0) {
        lk_deq(nd->lkid);
        *nd = lk->nodes[--lk->nn];
    } else if (m != nd->mode) {
        if (lk_convert(nd->lkid, m) == ST_OK) nd->mode = m;
    }
}

static void tree_release();

u32
fsb_lock_try(lk, first, last, excl)
struct fsb_lk *lk;
const struct u64x *first, *last;
int excl;
{
    struct step steps[MAXSTEPS];
    int ns = plan(first, last, excl, steps), i, m, made_held = 0;
    u32 s = ST_OK;
    struct lknode *nd;
    if (ns < 0) return ST_INSUFFICIENT;
    lk_begin();
    if (lk->ranges == 0) {
        s = lk_enq(lk->vol, lk->id_lo, lk->id_hi, (const struct lrnode *)0, LKS_CR, &lk->held);
        if (s != ST_OK) { lk_end(); return s == ST_LOCK_NOT_GRANTED ? ST_INSUFFICIENT : s; }
        made_held = 1;
    }
    for (i = 0; i < ns && s == ST_OK; i++) {
        nd = find_node(lk, &steps[i].n);
        if (!nd) {
            if (lk->nn == lk->cap) {
                int cap = lk->cap ? lk->cap * 2 : 16;
                struct lknode *p = (struct lknode *)realloc(lk->nodes, (unsigned)cap * sizeof(*p));
                if (!p) { s = ST_INSUFFICIENT; break; }
                lk->nodes = p; lk->cap = cap;
            }
            nd = &lk->nodes[lk->nn++];
            memset((char *)nd, 0, sizeof(*nd));
            nd->n = steps[i].n; nd->mode = -1;
        }
        nd->pr += steps[i].pr; nd->ex += steps[i].ex; nd->cr += steps[i].cr; nd->cw += steps[i].cw;
        m = mode_of(nd);
        if (nd->lkid == 0) s = lk_enq(lk->vol, lk->id_lo, lk->id_hi, &nd->n, m, &nd->lkid);
        else if (m != nd->mode) s = lk_convert(nd->lkid, m);
        if (s == ST_OK) { nd->mode = m; continue; }
        nd->pr -= steps[i].pr; nd->ex -= steps[i].ex; nd->cr -= steps[i].cr; nd->cw -= steps[i].cw;       /* this step did not happen */
        if (nd->lkid == 0) *nd = lk->nodes[--lk->nn];
        break;
    }
    if (s != ST_OK) {
        while (--i >= 0) unapply(lk, &steps[i]);                    /* give back the steps that were taken */
        if (made_held) { lk_deq(lk->held); lk->held = 0; }
    } else lk->ranges++;
    lk_end();
    if (s == ST_OK) {
        s = rec_lock(lk, first, last, excl);
        if (s != ST_OK) tree_release(lk, first, last, excl);
    }
    return s;
}

static void
tree_release(lk, first, last, excl)
struct fsb_lk *lk;
const struct u64x *first, *last;
int excl;
{
    struct step steps[MAXSTEPS];
    int ns = plan(first, last, excl, steps), i;
    if (ns < 0 || lk->ranges <= 0) return;
    lk_begin();
    for (i = ns - 1; i >= 0; i--) unapply(lk, &steps[i]);
    if (--lk->ranges == 0) { lk_deq(lk->held); lk->held = 0; }
    lk_end();
}

void
fsb_lock_release(lk, first, last, excl)
struct fsb_lk *lk;
const struct u64x *first, *last;
int excl;
{
    rec_unlock(lk, first, last, excl);
    tree_release(lk, first, last, excl);
}

u32
fsb_lock_check(id_lo, id_hi, first, last, write)
u32 id_lo, id_hi;
const struct u64x *first, *last;
int write;
{
    struct step steps[MAXSTEPS];
    unsigned long ids[MAXSTEPS], held;
    u32 vol = fsb_volkey(), s;
    int ns, i, got = 0;
    lk_begin();
    s = lk_enq(vol, id_lo, id_hi, (const struct lrnode *)0, LKS_EX, &held);        /* the fast path: no open holds any range of this file */
    if (s == ST_OK) { lk_deq(held); lk_end(); return ST_OK; }
    ns = plan(first, last, write, steps);
    if (ns < 0) { lk_end(); return ST_FILE_LOCK_CONFLICT; }
    s = ST_OK;
    for (i = 0; i < ns && s == ST_OK; i++) {
        int m = steps[i].ex ? LKS_EX : steps[i].pr ? LKS_PR : steps[i].cw ? LKS_CW : LKS_CR;
        s = lk_enq(vol, id_lo, id_hi, &steps[i].n, m, &ids[i]);
        if (s == ST_OK) got++;
    }
    for (i = 0; i < got; i++) lk_deq(ids[i]);
    lk_end();
    return s == ST_OK ? ST_OK : (s == ST_LOCK_NOT_GRANTED ? ST_FILE_LOCK_CONFLICT : s);
}

void
fsb_lock_detach(lk)
struct fsb_lk *lk;
{
    int i;
    if (!lk) return;
    lk_begin();
    for (i = 0; i < lk->nn; i++) lk_deq(lk->nodes[i].lkid);
    lk_deq(lk->held);
    lk_end();
    if (lk->rec) sys$close(&lk->fab);          /* the close releases every record lock of the stream */
    free(lk->spans);
    free(lk->nodes);
    free(lk);
}

void
fsb_lock_share()
{
}

/* ---- a write without a lock (docs/smbd.md 6a.8) ----------------------------------------------------------------------------------------------------------
 * The records a write changes are locked (REA) for the length of the write: a program that holds one refuses the write, and none can take one meanwhile. The
 * object is its own record stream, so these locks never touch those of the open's ranges. SMBD_NO_WRITE_CHECK (a logical) turns the check off. */

u32
fsb_lock_guard(lk, first, last)
struct fsb_lk *lk;
const struct u64x *first, *last;
{
    u32 r0, r1, n;
    long sts, room, held = 0;
    if (!lk->rec || getenv("SMBD_NO_WRITE_CHECK") || !lr_records(first, last, lk->mrs, lk->nospan, &r0, &r1)) return ST_OK;
    room = rec_room();
    if (room < 1) room = 1;
    for (n = r0; ; n++) {
        if (held == room) { sys$free(&lk->rab); held = 0; }       /* more records than the quota: the rest are checked in turns, without holding all */
        rec_rfa(lk, n);
        lk->rab.rab$b_rac = RAB$C_RFA;
        lk->rab.rab$l_rop = RAB$M_REA | RAB$M_ULK;
        sts = sys$find(&lk->rab);
        if (sts == RMS$_EOF) break;                              /* the write extends the file: no records there yet */
        if (!(sts & 1)) {
            sys$free(&lk->rab);
            if (sts == RMS$_RLK) return ST_FILE_LOCK_CONFLICT;
            if (sts == RMS$_ENQ) return ST_INSUFFICIENT;
            fprintf(stderr, "smbd: write not checked against record locks of %s: status %08lX\n", lk->spec, (unsigned long)sts); log_flush(stderr);
            return ST_OK;
        }
        held++;
        if (n == r1) break;
    }
    return ST_OK;
}

void
fsb_lock_unguard(lk)
struct fsb_lk *lk;
{
    if (lk->rec) sys$free(&lk->rab);
}

/* ---- share modes (docs/smbd.md 6b) ----------------------------------------------------------------------------------------------------------------------
 * Three resources per file name, one for reading, writing and deleting: "SH" + volume key + directory file id + a 64-bit hash of the name + the kind.
 * An open that does the thing takes CW, one that does not let others do it takes PR, one that does both takes PW. CW goes with CW, PR with PR, and nothing else
 * of these three goes together: the lock manager then gives exactly the rule of MS-FSA 2.1.5.1.2.2 between any two opens. The resources are always taken in the
 * same order, so of two opens in conflict at least one succeeds. */
struct fsb_sh { unsigned long lkid[3]; int n; };

u32
fsb_share_open(dir_lo, dir_hi, leaf, acc, deny, out)
u32 dir_lo, dir_hi;
const char *leaf;
int acc, deny;
struct fsb_sh **out;
{
    unsigned char name[24];
    struct dsc$descriptor_s d;
    struct lksb lksb;
    struct fsb_sh *sh;
    u32 w[5], h1 = 2166136261UL, h2 = 5381UL, s = ST_OK;
    const char *p;
    long sts;
    int i, k;
    *out = 0;
    sh = (struct fsb_sh *)calloc(1, sizeof(*sh));
    if (!sh) return ST_INSUFFICIENT;
    for (p = leaf; *p; p++) { h1 = (h1 ^ (unsigned char)*p) * 16777619UL; h2 = h2 * 33UL + (unsigned char)*p; }
    w[0] = fsb_volkey(); w[1] = dir_lo; w[2] = dir_hi; w[3] = h1; w[4] = h2;
    name[0] = 'S'; name[1] = 'H';
    for (i = 0; i < 5; i++) { name[2 + 4 * i] = (unsigned char)(w[i] >> 24); name[3 + 4 * i] = (unsigned char)(w[i] >> 16); name[4 + 4 * i] = (unsigned char)(w[i] >> 8); name[5 + 4 * i] = (unsigned char)w[i]; }
    d.dsc$w_length = 23; d.dsc$b_dtype = DSC$K_DTYPE_T; d.dsc$b_class = DSC$K_CLASS_S; d.dsc$a_pointer = (char *)name;
    lk_begin();
    for (k = 0; k < 3 && s == ST_OK; k++) {
        int a = acc & (1 << k), n = deny & (1 << k);
        if (!a && !n) continue;
        name[22] = (unsigned char)k;
        memset((char *)&lksb, 0, sizeof(lksb));
        sts = sys$enqw(0, (a && n) ? LKS_PW : (a ? LKS_CW : LKS_PR), &lksb, LCK$M_NOQUEUE, &d, 0, 0, 0, 0, 0, 0);
        s = lk_status(sts, &lksb);
        if (s == ST_OK) sh->lkid[sh->n++] = lksb.lkid;
        else if (s == ST_LOCK_NOT_GRANTED) s = ST_SHARING;
    }
    if (s != ST_OK) while (sh->n) lk_deq(sh->lkid[--sh->n]);
    lk_end();
    if (s != ST_OK) { free(sh); return s; }
    *out = sh;
    return ST_OK;
}

void
fsb_share_close(sh)
struct fsb_sh *sh;
{
    if (!sh) return;
    lk_begin();
    while (sh->n) lk_deq(sh->lkid[--sh->n]);
    lk_end();
    free(sh);
}
