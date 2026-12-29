/* lockrange.c -- see lockrange.h. */
#include "lockrange.h"

int
u64_cmp(a, b)
const struct u64x *a, *b;
{
    if (a->hi != b->hi) return a->hi < b->hi ? -1 : 1;
    if (a->lo != b->lo) return a->lo < b->lo ? -1 : 1;
    return 0;
}

void
u64_set(a, hi, lo)
struct u64x *a;
u32 hi, lo;
{
    a->hi = hi & MASK32; a->lo = lo & MASK32;
}

static void
add(r, a, b)                                    /* r = a + b mod 2^64; returns through r (r may be a); */
struct u64x *r;
const struct u64x *a, *b;
{
    u32 lo = (a->lo + b->lo) & MASK32;
    u32 carry = lo < a->lo ? 1UL : 0UL;
    r->hi = (a->hi + b->hi + carry) & MASK32;
    r->lo = lo;
}

static void
sub(r, a, b)                                    /* r = a - b mod 2^64 */
struct u64x *r;
const struct u64x *a, *b;
{
    u32 lo = (a->lo - b->lo) & MASK32;
    u32 borrow = a->lo < b->lo ? 1UL : 0UL;
    r->hi = (a->hi - b->hi - borrow) & MASK32;
    r->lo = lo;
}

static int
carry_out(a, b)                                 /* 1 if a + b >= 2^64 */
const struct u64x *a, *b;
{
    struct u64x r;
    add(&r, a, b);
    return u64_cmp(&r, a) < 0;
}

int
lr_last(off, len, last)
const struct u64x *off, *len;
struct u64x *last;
{
    struct u64x one, e;
    if (!len->hi && !len->lo) return 0;
    one.hi = 0; one.lo = 1;
    sub(&e, len, &one);                         /* len - 1 */
    if (carry_out(off, &e)) return -1;
    add(last, off, &e);
    return 1;
}

int
lr_overlap(a1, a2, b1, b2)
const struct u64x *a1, *a2, *b1, *b2;
{
    return u64_cmp(a1, b2) <= 0 && u64_cmp(b1, a2) <= 0;
}

static int
tz(a)                                           /* trailing zero bits of a non-zero word pair; 64 for zero */
const struct u64x *a;
{
    int n = 0;
    u32 w;
    if (!a->hi && !a->lo) return 64;
    w = a->lo;
    if (!w) { n = 32; w = a->hi; }
    while (!(w & 1UL)) { w >>= 1; n++; }
    return n;
}

static int
flog2(a)                                        /* floor(log2(a)) of a non-zero pair */
const struct u64x *a;
{
    int n = 0;
    u32 w = a->hi;
    if (w) n = 32; else w = a->lo;
    while (w > 1UL) { w >>= 1; n++; }
    return n;
}

static void
shr(r, a, n)                                    /* r = a >> n, 0 <= n <= 64 */
struct u64x *r;
const struct u64x *a;
int n;
{
    if (n >= 64) { r->hi = 0; r->lo = 0; }
    else if (n >= 32) { r->lo = a->hi >> (n - 32); r->hi = 0; }
    else if (n == 0) { *r = *a; }
    else { r->lo = ((a->lo >> n) | (a->hi << (32 - n))) & MASK32; r->hi = a->hi >> n; }
}

static void
shl(r, a, n)                                    /* r = a << n mod 2^64 */
struct u64x *r;
const struct u64x *a;
int n;
{
    if (n >= 64) { r->hi = 0; r->lo = 0; }
    else if (n >= 32) { r->hi = (a->lo << (n - 32)) & MASK32; r->lo = 0; }
    else if (n == 0) { *r = *a; }
    else { r->hi = ((a->hi << n) | (a->lo >> (32 - n))) & MASK32; r->lo = (a->lo << n) & MASK32; }
}

int
lr_cover(first, last, out, max)
const struct u64x *first, *last;
struct lrnode *out;
int max;
{
    struct u64x cur, d, rem, size, nxt, one;
    int n = 0, k, kt, kr;
    one.hi = 0; one.lo = 1;
    cur = *first;
    while (u64_cmp(&cur, last) <= 0) {
        sub(&d, last, &cur);                    /* remaining bytes - 1 */
        if (d.hi == MASK32 && d.lo == MASK32) kr = 64;
        else { add(&rem, &d, &one); kr = flog2(&rem); }
        kt = tz(&cur);
        k = kt < kr ? kt : kr;
        if (n >= max) return -1;
        out[n].level = 64 - k;
        shr(&out[n].idx, &cur, k);
        n++;
        if (k >= 64) break;
        shl(&size, &one, k);
        add(&nxt, &cur, &size);
        if (u64_cmp(&nxt, &cur) <= 0) break;    /* wrapped past the top */
        cur = nxt;
    }
    return n;
}

int
lr_parent(n, p)
const struct lrnode *n;
struct lrnode *p;
{
    if (n->level <= 0) return 0;
    p->level = n->level - 1;
    shr(&p->idx, &n->idx, 1);
    return 1;
}

int
lr_related(a, b)
const struct lrnode *a, *b;
{
    const struct lrnode *hi, *lo;
    struct u64x t;
    if (a->level <= b->level) { hi = a; lo = b; } else { hi = b; lo = a; }
    shr(&t, &lo->idx, lo->level - hi->level);
    return u64_cmp(&t, &hi->idx) == 0;
}

void
lr_span(n, first, last)
const struct lrnode *n;
struct u64x *first, *last;
{
    struct u64x ones, m;
    int k = 64 - n->level;
    shl(first, &n->idx, k);
    ones.hi = MASK32; ones.lo = MASK32;
    shr(&m, &ones, 64 - k);                     /* 2^k - 1 */
    if (k == 0) { m.hi = 0; m.lo = 0; }
    last->hi = (first->hi | m.hi) & MASK32; last->lo = (first->lo | m.lo) & MASK32;
}

/* ---- fixed-length records ---------------------------------------------- */

static u32
slot_of(mrs, nospan, per)                       /* the bytes one record takes; *per: records in a block when they do not span */
unsigned mrs;
int nospan;
u32 *per;
{
    u32 len = ((u32)mrs + 1UL) & ~1UL;
    *per = (nospan && len <= 512UL) ? 512UL / len : 0UL;
    return len;
}

int
lr_records(first, last, mrs, nospan, r0, r1)
const struct u64x *first, *last;
unsigned mrs;
int nospan;
u32 *r0, *r1;
{
    u32 per, len, a, z, in;
    if (!mrs || first->hi) return 0;
    len = slot_of(mrs, nospan, &per);
    a = first->lo; z = last->hi ? MASK32 : last->lo;
    if (!per) { *r0 = a / len; *r1 = z / len; return 1; }
    in = (a % 512UL) / len;                     /* per or more: the unused end of the block, so the first record is in the next one */
    *r0 = (a / 512UL) * per + (in < per ? in : per);
    in = (z % 512UL) / len;
    *r1 = (z / 512UL) * per + (in < per ? in : per - 1UL);
    return *r0 <= *r1;
}

void
lr_rfa(n, mrs, nospan, vbn, off)
u32 n;
unsigned mrs;
int nospan;
u32 *vbn;
unsigned *off;
{
    u32 per, len = slot_of(mrs, nospan, &per), q, rem;
    if (per) { *vbn = n / per + 1UL; *off = (unsigned)((n % per) * len); return; }
    q = n / 512UL; rem = (n % 512UL) * len;     /* n * len without overflowing 32 bits */
    *vbn = q * len + rem / 512UL + 1UL;
    *off = (unsigned)(rem % 512UL);
}
