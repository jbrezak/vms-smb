/* Byte-stream view of a file: canonical text for VAR+CR, raw for the rest.
 * See docs/smbd.md section 9.2. A VAR file is a sequence of records
 *     [length: 2 bytes little-endian][data][pad byte if length is odd]
 * that may span 512-byte blocks unless RAT=BLK, where a 0xFFFF length word means
 * "no more records in this block". The canonical stream is each record's data
 * followed by CR LF. Size = sum(length + 2); it is at most the raw size (the
 * 2-byte length word becomes CR LF and pad bytes vanish). */
#include "fsb.h"
#include "tsize.h"

#define WINSZ 32768U
#define CK_MAX 256
#define CK_STEP 65536UL

struct view {
    void *h;
    u32 rawsize;
    int text, blk;
    int ioerr;                              /* a read of the file failed: what was found before it is not the file */
    u32 size;                               /* bytes a client reads */
    u8 *win; u32 win_off; unsigned win_len; /* raw read-ahead window */
    unsigned nck;                           /* checkpoints at record boundaries */
    u32 ck_text[CK_MAX], ck_raw[CK_MAX];
    u32 cur_text, cur_raw;                  /* cursor at a record boundary */
};

int
view_is_text(info)
struct fsb_info *info;
{
    return info->rfm == RFM_VAR && (info->rat & RAT_CR) != 0;
}

/* Copy up to n raw bytes at off through the window; returns the count. */
static unsigned
raw_get(v, off, out, n)
struct view *v;
u32 off;
u8 *out;
unsigned n;
{
    unsigned got = 0, k;
    long r;
    while (n && off < v->rawsize) {
        if (!(v->win_len && off >= v->win_off && off < v->win_off + v->win_len)) {
            v->win_off = off & ~511UL;
            r = fsb_read(v->h, v->win_off, v->win, WINSZ);
            v->win_len = r > 0 ? (unsigned)r : 0;
            if (r < 0) v->ioerr = 1;
            if (!v->win_len || off >= v->win_off + v->win_len) break;
        }
        k = v->win_off + v->win_len - off;
        if (k > n) k = n;
        memcpy(out, v->win + (off - v->win_off), k);
        out += k; off += k; n -= k; got += k;
    }
    return got;
}

/* The record at raw_off: returns 1 with its data offset and length and the raw
 * offset of the next record; 0 at the end of the usable data. */
static int
next_record(v, raw_off, data_off, len, next_off)
struct view *v;
u32 raw_off;
u32 *data_off, *next_off;
unsigned *len;
{
    u8 h[2];
    unsigned l;
    for (;;) {
        if (raw_off + 2 > v->rawsize) return 0;
        if (raw_get(v, raw_off, h, 2) != 2) return 0;
        l = get16(h);
        if (l == 0xffff) {                              /* block filler (RAT=BLK) */
            raw_off = (raw_off / 512UL + 1UL) * 512UL;
            continue;
        }
        if (raw_off + 2UL + l > v->rawsize) return 0;   /* truncated record */
        *data_off = raw_off + 2; *len = l;
        *next_off = raw_off + 2UL + l + (l & 1);
        return 1;
    }
}

static void
note_checkpoint(v, text, raw)
struct view *v;
u32 text, raw;
{
    if (v->nck < CK_MAX && text >= (u32)v->nck * CK_STEP && (v->nck == 0 || text > v->ck_text[v->nck - 1])) {
        v->ck_text[v->nck] = text; v->ck_raw[v->nck] = raw; v->nck++;
    }
}

u32
view_open(path, info, out)
const char *path;
struct fsb_info *info;
struct view **out;
{
    struct view *v;
    u32 s, data, next, raw, text, cached;
    unsigned len;
    void *h;
    struct fsb_info rawinfo;
    s = fsb_open(path, &h);
    if (s != ST_OK) return s;
    v = (struct view *)malloc(sizeof(*v));
    if (!v) { fsb_close(h); return ST_NO_MEMORY; }
    memset((char *)v, 0, sizeof(*v));
    v->h = h; v->rawsize = info->size; v->size = info->size;
    v->text = view_is_text(info);
    v->blk = (info->rat & RAT_BLK) != 0;
    if (v->text) {
        v->win = (u8 *)malloc(WINSZ + 512);
        if (!v->win) { fsb_close(h); free(v); return ST_NO_MEMORY; }
        rawinfo = *info;                                   /* what the size is a size OF: the raw size and revision time now (tsize.h) */
        note_checkpoint(v, 0, 0);
        if (tsize_get(fsb_volkey(), &rawinfo, &cached)) text = cached;     /* a known size: no pass (the checkpoints are made as the data is read) */
        else {
            raw = 0; text = 0;
            while (next_record(v, raw, &data, &len, &next)) {
                text += (u32)len + 2;
                raw = next;
                note_checkpoint(v, text, raw);
            }
            if (v->ioerr) { view_close(v); return ST_IO_DEVICE_ERROR; }      /* no size, and nothing cached */
            tsize_put(fsb_volkey(), &rawinfo, text, 0);
        }
        v->size = text;
        v->cur_text = 0; v->cur_raw = 0;
        info->size = text;
        info->alloc = (u32)(((unsigned long)text + 511UL) & ~511UL);
    }
    *out = v;
    return ST_OK;
}

/* A text file's entry in a listing (docs/smbd.md section 9.3): the canonical size instead of the raw end of file, which is up to about 1 % too large (a pad byte per
 * odd-length record), so that a client sees in a listing the size it will get when it copies the file. *info is what the backend listed (raw size, revision time,
 * file id) and is the cache key; a known size costs nothing, an unknown one a pass over the records (view_open does it and remembers it). *budget is the raw bytes
 * this request may still scan: a file beyond it, or larger than ts_file_max, keeps its raw size, which is still an upper bound (a client that trusts it never
 * truncates), and is looked at by a later request or when it is opened. The name is the path of the entry; a file that cannot be opened keeps its raw size. */
void
view_listing_size(path, info, budget)
const char *path;
struct fsb_info *info;
u32 *budget;
{
    u32 cached;
    struct fsb_info probe;
    struct view *v;
    if (info->is_dir || !view_is_text(info)) return;
    if (tsize_get(fsb_volkey(), info, &cached)) { info->size = cached; info->alloc = (u32)(((unsigned long)cached + 511UL) & ~511UL); return; }
    if (info->size > ts_file_max || info->size > *budget) return;
    probe = *info;
    if (view_open(path, &probe, &v) != ST_OK) return;
    view_close(v);
    *budget -= info->size;
    info->size = probe.size; info->alloc = probe.alloc;
}

long
view_read(v, off, buf, want)
struct view *v;
u32 off;
u8 *buf;
unsigned want;
{
    u32 text, raw, data, next, s;
    unsigned len, out = 0, i, take, k;
    u8 tail[2];
    if (!v->text) return fsb_read(v->h, off, buf, want);
    if (off >= v->size) return 0;
    if (want > v->size - off) want = (unsigned)(v->size - off);
    v->ioerr = 0;
    /* start at the cursor if it is not past the target, else the best checkpoint */
    if (v->cur_text <= off) { text = v->cur_text; raw = v->cur_raw; }
    else { text = 0; raw = 0; }
    for (i = 0; i < v->nck; i++)
        if (v->ck_text[i] <= off && v->ck_text[i] > text) { text = v->ck_text[i]; raw = v->ck_raw[i]; }
    tail[0] = '\r'; tail[1] = '\n';
    while (out < want) {
        if (!next_record(v, raw, &data, &len, &next)) break;
        if (text + len + 2UL <= off) { text += (u32)len + 2; raw = next; note_checkpoint(v, text, raw); continue; }
        /* this record overlaps the wanted range */
        s = (off + out > text) ? (off + out - text) : 0;            /* offset inside the record's text */
        while (s < (u32)len + 2 && out < want) {
            if (s < len) {
                take = len - (unsigned)s;
                if (take > want - out) take = want - out;
                k = raw_get(v, data + s, buf + out, take);
                if (k != take) return v->ioerr || !out ? -1L : (long)out;
            } else {
                take = 1;
                buf[out] = tail[s - len];
                k = 1;
            }
            out += take; s += take;
        }
        if (s >= (u32)len + 2) { text += (u32)len + 2; raw = next; }   /* finished the record */
        else break;
    }
    if (v->ioerr) return -1L;
    if (text >= v->cur_text) { v->cur_text = text; v->cur_raw = raw; }   /* record-boundary cursor */
    else if (off == 0) { v->cur_text = text; v->cur_raw = raw; }
    return (long)out;
}

void
view_close(v)
struct view *v;
{
    fsb_close(v->h);
    if (v->win) free(v->win);
    free(v);
}
