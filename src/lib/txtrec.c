/* txtrec.c -- see txtrec.h */
#include "txtrec.h"
#include <stdlib.h>

/* Text unless there is evidence of binary. Binary is tested first: NUL, 1..6, 14..25,
 * 28..31 and 127 are binary; ESC (27) and 7..13 are text; ^Z (26) is text only as the
 * last byte of the whole file (`final`). Bytes >= 128 are text only if the whole sample
 * is valid UTF-8 (a BOM is fine; an incomplete sequence at the cut of a non-final sample
 * is ignored). Anything doubtful is binary: a wrong "binary" is harmless, a wrong "text"
 * corrupts silently. */
/* the byte rule of the classifier, shared with the scanner of a file that is already taken for text: NUL, 1..6, 14..25, 28..31 and 127 are binary; ^Z (26) is
 * text only as the last byte of the whole file (`last`); ESC (27) and 7..13 are text */
int
txt_binary_byte(b, last)
int b;
int last;
{
    return b == 0 || (b >= 1 && b <= 6) || (b >= 14 && b <= 25) || (b >= 28 && b <= 31) || b == 127 || (b == 26 && !last);
}

int
classify_text(s, n, final)
const u8 *s;
unsigned n;
int final;
{
    unsigned i, k, need;
    u8 b;
    for (i = 0; i < n; i++) {
        b = s[i];
        if (txt_binary_byte(b, final && i == n - 1)) return 0;
    }
    for (i = 0; i < n; ) {
        b = s[i];
        if (b < 128) { i++; continue; }
        if (b >= 0xc2 && b <= 0xdf) need = 1;
        else if (b >= 0xe0 && b <= 0xef) need = 2;
        else if (b >= 0xf0 && b <= 0xf4) need = 3;
        else return 0;
        if (i + need > n - 1) {                         /* the sequence runs past the end of the sample */
            if (final) return 0;                        /* a cut character at the real end of the file */
            break;                                      /* a non-final sample may end mid-character */
        }
        for (k = 1; k <= need; k++) if ((s[i + k] & 0xc0) != 0x80) return 0;
        if (b == 0xe0 && s[i + 1] < 0xa0) return 0;      /* overlong */
        if (b == 0xed && s[i + 1] > 0x9f) return 0;      /* surrogates */
        if (b == 0xf0 && s[i + 1] < 0x90) return 0;
        if (b == 0xf4 && s[i + 1] > 0x8f) return 0;
        i += need + 1;
    }
    return 1;
}


u32
txt_feed(t, p, n, emit, ctx)
struct txtsplit *t;
const u8 *p;
unsigned n;
txt_emit emit;
void *ctx;
{
    u32 s;
    unsigned i;
    u8 b;
    if (!t->line) { t->line = (u8 *)malloc(TXT_MAXREC); if (!t->line) return ST_NO_MEMORY; }
    for (i = 0; i < n; i++) {
        b = p[i];
        if (t->skip_lf) { t->skip_lf = 0; if (b == '\n') continue; }         /* the LF of a CR LF */
        if (t->skip_cr) { t->skip_cr = 0; if (b == '\r') continue; }         /* the CR of an LF CR */
        if (b == '\r') { s = emit(ctx, t->line, t->linelen); t->linelen = 0; if (s != ST_OK) return s; t->skip_lf = 1; }
        else if (b == '\n') { s = emit(ctx, t->line, t->linelen); t->linelen = 0; if (s != ST_OK) return s; t->skip_cr = 1; }
        else {
            if (t->linelen >= TXT_MAXREC) return ST_INVALID;                  /* an over-long line is an error, never cut */
            t->line[t->linelen++] = b;
        }
    }
    return ST_OK;
}

u32
txt_flush(t, emit, ctx)
struct txtsplit *t;
txt_emit emit;
void *ctx;
{
    u32 s = emit(ctx, t->line, t->linelen);
    t->linelen = 0;
    return s;
}

void
txt_free(t)
struct txtsplit *t;
{
    if (t->line) free(t->line);
    t->line = 0; t->linelen = 0;
}

int
txt_old_init(o, end)
struct txtold *o;
u32 end;
{
    u32 tb = end & ~511UL, back = (u32)(TXT_OLDBLKS - 1U) * 512UL;
    memset((char *)o, 0, sizeof(*o));
    o->end = end;
    o->at = tb > back ? tb - back : 0UL;
    if (end == o->at) return 0;
    o->b = (u8 *)malloc((unsigned)(end - o->at));
    return o->b ? 0 : -1;
}

void
txt_old_saw(o, off, data, n)
struct txtold *o;
u32 off;
const u8 *data;
u32 n;
{
    u32 k;
    if (!o->b) return;
    for (k = 0; k < TXT_OLDBLKS; k++) {
        u32 lo = o->at + k * 512UL, hi = lo + 512UL;
        if (lo >= o->end) break;
        if (hi > o->end) hi = o->end;
        if (off <= lo && off + n >= hi) {
            memcpy(o->b + (lo - o->at), data + (lo - off), (unsigned)(hi - lo));
            o->have[k] = 1;
        }
    }
}

int
txt_old_same(o, off, data, n)
const struct txtold *o;
u32 off;
const u8 *data;
u32 n;
{
    u32 hi = off + n < o->end ? off + n : o->end, k;
    if (off >= o->end || !n) return 1;
    if (!o->b || off < o->at) return 0;
    for (k = (off - o->at) / 512UL; o->at + k * 512UL < hi; k++) if (!o->have[k]) return 0;
    return !memcmp(data, o->b + (off - o->at), (unsigned)(hi - off));
}

void
txt_old_free(o)
struct txtold *o;
{
    if (o->b) free(o->b);
    o->b = 0;
}

