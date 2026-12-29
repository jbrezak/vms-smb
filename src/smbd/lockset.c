/* lockset.c -- see lockset.h. */
#include "lockset.h"
#include <stdlib.h>

struct lrent {
    struct u64x off, len, first, last;
    int excl, zero;
};

struct lockset {
    u32 id_lo, id_hi;
    int local;
    const char *path;
    struct fsb_lk *dom;                         /* attached at the first lock; 0 for a local set */
    int n, cap;
    struct lrent *e;
};

struct lockset *
ls_new(id_lo, id_hi, local, path)
u32 id_lo, id_hi;
int local;
const char *path;
{
    struct lockset *ls = (struct lockset *)calloc(1, sizeof(*ls));
    if (!ls) return ls;
    ls->id_lo = id_lo; ls->id_hi = id_hi; ls->local = local; ls->path = path;
    return ls;
}

void
ls_free(ls)
struct lockset *ls;
{
    if (!ls) return;
    if (ls->dom) fsb_lock_detach(ls->dom);
    free(ls->e);
    free(ls);
}

int
ls_count(ls)
const struct lockset *ls;
{
    return ls ? ls->n : 0;
}

u32
ls_lock(ls, off, len, excl)
struct lockset *ls;
const struct u64x *off, *len;
int excl;
{
    struct lrent ent;
    int i, r;
    u32 s;
    r = lr_last(off, len, &ent.last);
    if (r < 0) return ST_INVALID_LOCK_RANGE;
    ent.off = *off; ent.len = *len; ent.excl = excl; ent.zero = (r == 0);
    ent.first = *off;
    if (ls->n >= LS_MAXLOCKS) return ST_INSUFFICIENT;
    if (!ent.zero) {
        for (i = 0; i < ls->n; i++) {           /* MS-FSA 2.1.4.10, this open against itself: a new exclusive lock conflicts with every range it overlaps */
            if (ls->e[i].zero || !lr_overlap(&ent.first, &ent.last, &ls->e[i].first, &ls->e[i].last)) continue;
            if (excl) return ST_LOCK_NOT_GRANTED;
        }
        if (!ls->local) {
            if (!ls->dom) {
                s = fsb_lock_attach(ls->id_lo, ls->id_hi, ls->path, &ls->dom);
                if (s != ST_OK) return s;
            }
            s = fsb_lock_try(ls->dom, &ent.first, &ent.last, excl);
            if (s != ST_OK) return s;
        }
    }
    if (ls->n == ls->cap) {
        int cap = ls->cap ? ls->cap * 2 : 8;
        struct lrent *e = (struct lrent *)realloc(ls->e, (unsigned)cap * sizeof(*e));
        if (!e) {
            if (!ent.zero && !ls->local) fsb_lock_release(ls->dom, &ent.first, &ent.last, excl);
            return ST_INSUFFICIENT;
        }
        ls->e = e; ls->cap = cap;
    }
    ls->e[ls->n++] = ent;
    return ST_OK;
}

u32
ls_unlock(ls, off, len)
struct lockset *ls;
const struct u64x *off, *len;
{
    struct u64x last;
    int i, at = -1, r = lr_last(off, len, &last);
    if (r < 0) return ST_INVALID_LOCK_RANGE;
    for (i = 0; i < ls->n; i++) {               /* MS-FSA 2.1.5.9: the exact range; an exclusive one is taken first */
        if (u64_cmp(&ls->e[i].off, off) || u64_cmp(&ls->e[i].len, len)) continue;
        at = i;
        if (ls->e[i].excl) break;
    }
    if (at < 0) return ST_RANGE_NOT_LOCKED;
    if (!ls->e[at].zero && !ls->local) fsb_lock_release(ls->dom, &ls->e[at].first, &ls->e[at].last, ls->e[at].excl);
    for (i = at + 1; i < ls->n; i++) ls->e[i - 1] = ls->e[i];
    ls->n--;
    return ST_OK;
}

void
ls_rollback(ls, n)
struct lockset *ls;
int n;
{
    while (n-- > 0 && ls->n > 0) {
        struct lrent *e = &ls->e[--ls->n];
        if (!e->zero && !ls->local) fsb_lock_release(ls->dom, &e->first, &e->last, e->excl);
    }
}

/* ---- reads and writes ----------------------------------------------------- */

static void
dec(a)                                          /* a - 1 (a > 0) */
struct u64x *a;
{
    if (a->lo) a->lo--; else { a->lo = MASK32; a->hi = (a->hi - 1) & MASK32; }
}

static void
inc(a)                                          /* a + 1 (a < 2^64 - 1) */
struct u64x *a;
{
    a->lo = (a->lo + 1) & MASK32;
    if (!a->lo) a->hi = (a->hi + 1) & MASK32;
}

#define MAXPIECES 600

/* The parts of [first, last] that no exclusive range of this open covers. Returns the count (0: all of it is covered). */
static int
residual(ls, first, last, pf, pl)
struct lockset *ls;
const struct u64x *first, *last;
struct u64x *pf, *pl;
{
    int np = 1, i, j;
    pf[0] = *first; pl[0] = *last;
    if (!ls) return np;
    for (i = 0; i < ls->n && np; i++) {
        const struct lrent *e = &ls->e[i];
        if (!e->excl || e->zero) continue;
        for (j = 0; j < np; j++) {
            struct u64x a, b;
            if (!lr_overlap(&pf[j], &pl[j], &e->first, &e->last)) continue;
            a = pf[j]; b = pl[j];
            if (u64_cmp(&e->first, &a) <= 0 && u64_cmp(&e->last, &b) >= 0) {       /* the piece is covered: drop it */
                pf[j] = pf[np - 1]; pl[j] = pl[np - 1]; np--; j--;
            } else if (u64_cmp(&e->first, &a) <= 0) {                               /* covers the start: keep the end */
                pf[j] = e->last; inc(&pf[j]);
            } else if (u64_cmp(&e->last, &b) >= 0) {                                /* covers the end: keep the start */
                pl[j] = e->first; dec(&pl[j]);
            } else {                                                                /* inside: two pieces */
                if (np >= MAXPIECES) return -1;
                pl[j] = e->first; dec(&pl[j]);
                pf[np] = e->last; inc(&pf[np]); pl[np] = b; np++;
            }
        }
    }
    return np;
}

u32
ls_access(ls, id_lo, id_hi, off, len, write)
struct lockset *ls;
u32 id_lo, id_hi;
const struct u64x *off, *len;
int write;
{
    struct u64x first, last, pf[MAXPIECES], pl[MAXPIECES];
    int np, i, r;
    u32 s;
    if (ls && ls->local) return ST_OK;
    r = lr_last(off, len, &last);
    if (r <= 0) return ST_OK;                   /* length 0, or past the end of the 64-bit space: nothing to check */
    first = *off;
    np = residual(ls, &first, &last, pf, pl);
    if (np < 0) return ST_FILE_LOCK_CONFLICT;
    for (i = 0; i < np; i++) {
        s = fsb_lock_check(id_lo, id_hi, &pf[i], &pl[i], write);
        if (s != ST_OK) return s;
    }
    return ST_OK;
}
