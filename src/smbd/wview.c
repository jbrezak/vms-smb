/* Write view: what a client's byte stream becomes on disk (docs/smbd.md section 9.2).
 *
 * A NEW file has no format yet. The first bytes (4096, or 512 at close) are held,
 * classified, and only then is the file created with its geometry:
 *   text   -> VAR + CR records, terminators CR LF / CR / LF CR / LF stripped
 *   binary -> FIX/512 raw bytes (also: ambiguous, empty, a first write not at 0)
 * so a representation is never written and then relabelled. An existing raw file can
 * be edited in place; existing record files cannot (the engine refuses them).
 * Everything here is portable; the file operations are the fsw_* backend calls. */
#include "fsb.h"
#include "txtrec.h"

#define SAMPLE 4096U

struct wview {
    struct fsw *w;
    char path[512];
    int mode;                               /* 0 undecided, FSW_RAW, FSW_TEXT */
    int inplace;
    long ver; int replace;                  /* version 0: the next; n: exactly n, over an existing n only if replace */
    u8 hold[SAMPLE]; unsigned held;         /* classification sample (undecided new file) */
    u32 eof;                                /* bytes received: the client's end of file */
    u32 declared;                           /* an end of file the client set before the format was known: a hint, applied only if the file turns out raw */
    u32 setsize; int has_setsize;           /* the end of file the client last set */
    struct txtsplit ts;                     /* the shared line splitter (txtrec.c) */
    int failed;                             /* a write failed: the stage is never published */
    int forced;                             /* the client stated the format (the DEC-ODS-1 EA) before any data: FSW_TEXT or FSW_RAW, the classifier is not used */
    struct fsb_attrs fa; int has_fa;        /* the RMS attributes of a forced raw file */
    u32 canon;                              /* text: the canonical size of the records written so far (sum of length + 2), for the size cache */
    int trunc0;                             /* the file is being replaced from empty: the client set the end of file to 0, or opened it to overwrite it (padok) */
    unsigned zpend;                         /* text: NULs after a line end held back (the zeros of a client's last page): data only if more follows, dropped at close */
    u8 *win; u32 wstart; unsigned wlen;     /* text: the last bytes of the client's stream, [wstart, wstart + wlen): to know a write that repeats them (win_has) */
};

/* A client with a page cache does not append: it writes its last page again, the old bytes followed by the new ones (macOS echo >>). Text is
 * records and cannot be patched, but such a write changes nothing before the end: what repeats the stream is skipped, what follows it is appended. The window
 * holds what can be compared (a page is far smaller); a write that reaches further back, or changes a byte, is refused. */
#define WINDOW 65536U

static void
win_add(v, at, buf, len)
struct wview *v;
u32 at;
const u8 *buf;
unsigned len;
{
    if (!len) return;
    if (!v->win) v->win = (u8 *)malloc(WINDOW);
    if (!v->win) return;                    /* no window: a repeat is refused */
    if (at != v->wstart + v->wlen) { v->wstart = at; v->wlen = 0; }
    if (len >= WINDOW) { memcpy(v->win, buf + len - WINDOW, WINDOW); v->wstart = at + (len - WINDOW); v->wlen = WINDOW; return; }
    if (v->wlen + len > WINDOW) {
        unsigned drop = v->wlen + len - WINDOW;
        memmove(v->win, v->win + drop, v->wlen - drop);
        v->wstart += drop; v->wlen -= drop;
    }
    memcpy(v->win + v->wlen, buf, len);
    v->wlen += len;
}

static int
win_has(v, off, buf, len)
struct wview *v;
u32 off;
const u8 *buf;
unsigned len;
{
    return v->win && off >= v->wstart && off - v->wstart + len <= v->wlen && !memcmp(v->win + (off - v->wstart), buf, len);
}

/* Appending to a file that is on disk, the client's page need not be the stream byte for byte: it keeps what it wrote itself ("1\n"), the file reads back as
 * records ("1\r\n"), and where the size it then sees is longer the page is filled with NULs. None of that is in a record: CRs (both sides) and NULs (the
 * client's) are passed over, every other byte must agree. *used: how many bytes of the write repeat the file; what follows them is new. */
static int
repeats_at(v, p, buf, len, used)
struct wview *v;
unsigned p;
const u8 *buf;
unsigned len, *used;
{
    unsigned i = p, j = 0, n = v->wlen;
    int nul;
    for (;;) {
        while (i < n && v->win[i] == '\r') i++;
        if (i == n) break;
        nul = 0;
        while (j < len && (buf[j] == '\r' || buf[j] == 0)) { if (!buf[j]) nul = 1; j++; }
        if (j == len) { *used = len; return 1; }
        if (buf[j] != v->win[i]) {
            if (nul && v->win[i] == '\n' && i == n - 1) break;     /* the client's last line had no end: the record has one */
            return 0;
        }
        i++; j++;
    }
    while (j < len && !buf[j]) j++;
    *used = j;
    return 1;
}

#define SLACK 64U                           /* how far a page that starts inside such a stretch may be off */

static int
repeats(v, off, buf, len, used)
struct wview *v;
u32 off;
const u8 *buf;
unsigned len, *used;
{
    unsigned p, k;
    if (!v->win || off < v->wstart || off - v->wstart > v->wlen) return 0;
    p = (unsigned)(off - v->wstart);
    if (repeats_at(v, p, buf, len, used)) return 1;
    if (off && v->wlen - p > 2 * SLACK)
        for (k = 1; k <= SLACK; k++) {
            if (k <= p && repeats_at(v, p - k, buf, len, used)) return 1;
            if (repeats_at(v, p + k, buf, len, used)) return 1;
        }
    return 0;
}

static void
win_cut(v, size)                            /* the client's stream is now `size` bytes */
struct wview *v;
u32 size;
{
    if (size < v->wstart + v->wlen) v->wlen = size > v->wstart ? (unsigned)(size - v->wstart) : 0U;
}

/* ---- text -> records --------------------------------------------------- */

static u32
wv_emit(ctx, rec, len)
void *ctx;
const u8 *rec;
unsigned len;
{
    struct wview *v = (struct wview *)ctx;
    u32 s = fsw_put(v->w, rec, len);
    if (s == ST_OK) v->canon += (u32)len + 2UL;
    return s;
}

#define feed_plain(v, p, n) txt_feed(&(v)->ts, (p), (n), wv_emit, (v))

static u32
feed_zeros(v, n)
struct wview *v;
unsigned n;
{
    static u8 zeros[256];                   /* (static: all zero) */
    u32 s = ST_OK;
    unsigned k;
    while (n && s == ST_OK) {
        k = n < sizeof(zeros) ? n : (unsigned)sizeof(zeros);
        s = feed_plain(v, zeros, k);
        n -= k;
    }
    return s;
}

/* The NULs after a last byte `last` are page padding when it ends a line, or when the client set the end of file to 0 (macOS open for write over an existing file). */
static int
padok(v, last)
struct wview *v;
int last;
{
    return last == 10 || last == 13 || v->trunc0;
}

/* Text into the line splitter. A client that overwrites a text file (macOS open(p, 'wb'): SET_INFO EndOfFile 0, then ONE write of the old size, the new text and
 * the zeros of its page, and no size afterwards) writes NULs after the last line end that are padding, not data. A run of NULs that ends a
 * write and follows a line end (or follows held-back NULs) is held back in zpend: fed first if more data comes after it (they were data), cut by a later SET_INFO
 * size, dropped at close. NULs after an unterminated line are data of that line unless the file is being replaced from empty (trunc0: the client set the end of
 * file to 0 or opened it to overwrite): that is the macOS open-for-write sequence, and the text before the NULs is the whole file. */
static u32
feed_text(v, buf, len)
struct wview *v;
const u8 *buf;
unsigned len;
{
    unsigned t = len;
    u32 s;
    if (v->inplace) return feed_plain(v, buf, len);
    while (t && buf[t - 1] == 0) t--;
    if (t) {
        if (v->zpend) {
            s = feed_zeros(v, v->zpend);
            v->zpend = 0;
            if (s != ST_OK) return s;
        }
        s = feed_plain(v, buf, t);
        if (s != ST_OK || t == len) return s;
        if (padok(v, buf[t - 1])) { v->zpend = len - t; return ST_OK; }
        return feed_zeros(v, len - t);
    }
    if (len && (v->zpend || v->ts.linelen == 0)) { v->zpend += len; return ST_OK; }
    return feed_zeros(v, len);
}

/* The classification of the bytes held when the file is closed: text that ends a line, then only NULs, is text with the padding of a page (feed_text drops it). */
static int
classify_held(v)
struct wview *v;
{
    unsigned t = v->held;
    while (t && v->hold[t - 1] == 0) t--;
    if (t && t < v->held && padok(v, v->hold[t - 1])) return classify_text(v->hold, t, 1);
    return classify_text(v->hold, v->held, 1);
}

/* ---- creating and writing ------------------------------------------------ */

/* The file is renamed while it is still staged: it will be published under the new name. */
u32
wview_retarget(v, path, ver, replace)
struct wview *v;
const char *path;
long ver;
int replace;
{
    u32 s = ST_OK;
    if (v->inplace || strlen(path) >= sizeof(v->path)) return ST_NOT_SUPPORTED;
    if (v->w) s = fsw_retarget(v->w, path, ver, replace);
    if (s != ST_OK) return s;
    strcpy(v->path, path);
    v->ver = ver; v->replace = replace;
    return ST_OK;
}

u32
wview_new(path, ver, replace, out)
const char *path;
long ver;
int replace;
struct wview **out;
{
    struct wview *v;
    if (strlen(path) >= sizeof(v->path)) return ST_INVALID;
    v = (struct wview *)malloc(sizeof(*v));
    if (!v) return ST_NO_MEMORY;
    memset((char *)v, 0, sizeof(*v));
    strcpy(v->path, path);
    v->ver = ver; v->replace = replace;
    *out = v;
    return ST_OK;
}

u32
wview_edit(path, out)
const char *path;
struct wview **out;
{
    struct wview *v;
    struct fsb_info info;
    u32 s = wview_new(path, 0L, 0, &v);
    if (s != ST_OK) return s;
    s = fsb_stat(path, &info);
    if (s == ST_OK) s = fsw_edit(path, &v->w);
    if (s != ST_OK) { free(v); return s; }
    v->mode = FSW_RAW; v->inplace = 1; v->eof = info.size;
    *out = v;
    return ST_OK;
}

/* An existing text (VAR+CR) file: a write at its canonical end adds records (APPEND, OPEN/APPEND of a client: the SMB file system's ACP and any client that
 * appends); anything else stays refused, a record file is not patched. `size` is the stream size a client reads, the sequence check of write_inner. */
u32
wview_append(path, size, out)
const char *path;
u32 size;
struct wview **out;
{
    struct wview *v;
    u32 s = wview_new(path, 0L, 0, &v);
    if (s != ST_OK) return s;
    s = fsw_append(path, &v->w);
    if (s != ST_OK) { free(v); return s; }
    v->mode = FSW_TEXT; v->inplace = 1; v->eof = size; v->canon = size; v->wstart = size;      /* the stream size a client reads is the canonical size */
    *out = v;
    return ST_OK;
}

/* Create the staged file in the decided format and replay the held sample. */
static u32
decide(v, text)
struct wview *v;
int text;
{
    u32 s = fsw_create2(v->path, text ? FSW_TEXT : FSW_RAW, !text && v->has_fa ? &v->fa : 0, v->ver, v->replace, &v->w);
    if (s != ST_OK) return s;
    v->mode = text ? FSW_TEXT : FSW_RAW;
    if (text) win_add(v, 0UL, v->hold, v->held);
    if (v->held) {
        if (text) s = feed_text(v, v->hold, v->held);
        else if (fsw_write(v->w, 0, v->hold, v->held) < 0) s = fsw_laststatus();
        v->held = 0;
    }
    if (s == ST_OK && !text && v->declared > v->eof) {      /* a presized binary file: the size the client announced */
        s = fsw_extend(v->w, v->declared);
        if (s == ST_OK) v->eof = v->declared;
    }
    v->declared = 0;
    return s;
}

static u32
write_inner(v, off, buf, len)
struct wview *v;
u32 off;
const u8 *buf;
unsigned len;
{
    u32 s;
    unsigned take;
    if (v->mode == 0 && v->forced) {                        /* the format is known: create the file now, hold nothing */
        s = decide(v, v->forced == FSW_TEXT);
        if (s != ST_OK) return s;
    }
    if (v->mode == 0) {
        if (off < v->held) {                               /* the held bytes written again, perhaps with more after them */
            take = v->held - (unsigned)off; if (take > len) take = len;
            if (!memcmp(v->hold + off, buf, take)) {
                buf += take; len -= take; off += take;
                if (!len) return ST_OK;
            }
        }
        if (off != v->held) {                              /* not a contiguous start: decisively binary */
            s = decide(v, 0);
            if (s != ST_OK) return s;
        } else {
            take = SAMPLE - v->held; if (take > len) take = len;
            memcpy(v->hold + v->held, buf, take);
            v->held += take; v->eof += take;
            buf += take; len -= take; off += take;
            if (v->held >= 512) {
                /* a client pads its last page with zeros and sets the real size afterwards (macOS cp): a zero tail is not evidence of
                 * binary yet; the bytes stay in the pending line, and the final size (or the close) settles them */
                unsigned t = v->held;
                while (t && v->hold[t - 1] == 0) t--;
                s = decide(v, t && classify_text(v->hold, t, 0));
                if (s != ST_OK) return s;
            } else return ST_OK;                            /* keep holding until 512 bytes or the close */
            if (!len) return ST_OK;
        }
    }
    if (v->mode == FSW_TEXT) {
        if (off > v->eof) return ST_INVALID;               /* text is sequential: no holes */
        if (off < v->eof && v->inplace) {                  /* the end of the file written again, with more (see repeats) */
            u32 end = off + len;
            if (!repeats(v, off, buf, len, &take)) return ST_INVALID;
            buf += take; len -= take;
            if (len) {
                s = feed_text(v, buf, len);
                if (s != ST_OK) return s;
                win_add(v, v->wstart + v->wlen, buf, len);
            }
            if (end > v->eof) v->eof = end;
            return ST_OK;
        }
        if (off < v->eof) {                                /* a repeat of the end of the stream (see WINDOW) */
            take = len;
            if (v->eof - off < take) take = (unsigned)(v->eof - off);
            if (!win_has(v, off, buf, take)) return ST_INVALID;
            buf += take; len -= take;
            if (!len) return ST_OK;
        }
        s = feed_text(v, buf, len);
        if (s != ST_OK) return s;
        win_add(v, v->inplace ? v->wstart + v->wlen : v->eof, buf, len);
        v->eof += len;
        return ST_OK;
    }
    if (len) {
        if (fsw_write(v->w, off, buf, len) < 0) return fsw_laststatus();
        if (off + len > v->eof) v->eof = off + len;
    }
    return ST_OK;
}

/* The client states the format before sending data (the DEC-ODS-1 EA of a new file: smbd.md 54.4a): VAR+CR is the canonical text stream, any other format is stored
 * raw with those attributes. Too late once the first bytes decided (ST_NOT_SUPPORTED: the data were classified already). */
u32
wview_set_format(v, format, fa)
struct wview *v;
int format;
const struct fsb_attrs *fa;
{
    if (v->inplace || v->mode != 0) return ST_NOT_SUPPORTED;
    if (format != FSW_TEXT && format != FSW_RAW) return ST_INVALID;
    v->forced = format;
    if (fa && format == FSW_RAW) { v->fa = *fa; v->has_fa = 1; }
    return ST_OK;
}

/* A failed write poisons a new file: the client was told, and publishing what
 * arrived before the failure would leave a truncated file under the real name. */
u32
wview_write(v, off, buf, len)
struct wview *v;
u32 off;
const u8 *buf;
unsigned len;
{
    u32 s;
    if (v->has_setsize && off + len > v->setsize) {           /* zeros written past the end of file the client set are page padding (macOS cp */
        unsigned keep = off >= v->setsize ? 0 : (unsigned)(v->setsize - off);   /* sets the size, then writes the whole last page): drop them */
        unsigned i;
        for (i = keep; i < len; i++) if (buf[i]) break;
        if (i == len) {
            if (!keep) return ST_OK;
            len = keep;
        }
    }
    s = write_inner(v, off, buf, len);
    if (s != ST_OK && !v->inplace) v->failed = 1;
    return s;
}

/* The end of file is set inside text that is already records (MS-FSA: a smaller size must truncate). The size is a byte of the canonical text (what the client
 * reads back: each record is its length + 2); the stage is cut in the record that holds it and the part of that record before the cut becomes the unterminated line again. */
static u32
text_cut(v, size)
struct wview *v;
u32 size;
{
    u8 *part;
    unsigned plen = 0;
    u32 kept = 0, s;
    if (v->inplace) return ST_NOT_SUPPORTED;
    if (size >= v->canon) {                                 /* inside the pending line (the client counted its own terminators): nothing to cut in the stage */
        unsigned keep = (unsigned)(size - v->canon);
        if (keep < v->ts.linelen) v->ts.linelen = keep;
        v->zpend = 0; v->eof = size;
        return ST_OK;
    }
    if (!v->w) return ST_NOT_SUPPORTED;
    part = (u8 *)malloc(TXT_MAXREC);
    if (!part) return ST_NO_MEMORY;
    s = fsw_cut_text(v->w, size, part, &plen, &kept);
    if (s == ST_OK) {
        txt_free(&v->ts);                                   /* the pending line is what was cut away; the part of the cut record is the new one */
        v->ts.skip_lf = v->ts.skip_cr = 0;
        v->zpend = 0;
        v->canon = kept;
        if (plen) s = feed_plain(v, part, plen);
        v->eof = size;
    } else v->failed = 1;                                   /* the stage is in an unknown state: never published */
    free(part);
    return s;
}

u32
wview_set_eof(v, size)
struct wview *v;
u32 size;
{
    u32 s;
    v->setsize = size; v->has_setsize = 1;
    if (size == 0) v->trunc0 = 1;
    if (v->mode == FSW_TEXT) {                              /* the text length is whatever arrives ... */
        if (size < v->eof && !v->inplace) win_cut(v, size);
        if (size < v->eof) {                                /* ... except that a client pads its last page and then sets the real size: */
            u32 cut = v->eof - size;                        /* what is cut must still be held back (zpend) or in the unterminated last line, not a record yet */
            if (cut <= v->zpend) v->zpend -= (unsigned)cut;
            else {
                cut -= v->zpend;
                if (cut > v->ts.linelen) return text_cut(v, size);
                v->zpend = 0;
                v->ts.linelen -= (unsigned)cut;
            }
            v->eof = size;
        }
        return ST_OK;
    }
    if (v->mode == 0 && size < v->eof) {                    /* data held for classification: the same padding case */
        if (v->eof != v->held || size > v->held) return ST_NOT_SUPPORTED;
        v->held = (unsigned)size; v->eof = size;
        return ST_OK;
    }
    if (v->mode == 0) {                                     /* format not decided yet: remember the size, the data decides (cp and */
        if (size > v->declared) v->declared = size;         /* Finder set the size of a copy before they write it; an empty new file */
        return ST_OK;                                       /* with a size is raw, decided at close) */
    }
    if (size < v->eof) return ST_NOT_SUPPORTED;            /* shrinking is not supported */
    if (size > v->eof) {
        s = fsw_extend(v->w, size);
        if (s != ST_OK) return s;
        v->eof = size;
    }
    return ST_OK;
}

/* The file is replaced from empty (the open truncates it, or the client set its end of file to 0): see padok. */
void
wview_truncated(v)
struct wview *v;
{
    v->trunc0 = 1;
}

/* An appending stream (wview_append): the last `len` bytes of the file as the client reads it, so that a write that repeats them is known. */
void
wview_tail(v, buf, len)
struct wview *v;
const u8 *buf;
unsigned len;
{
    if (v->mode == FSW_TEXT && len <= v->eof) win_add(v, v->eof - len, buf, len);
}

u32
wview_size(v)
struct wview *v;
{
    return v->mode == 0 && v->declared > v->eof ? v->declared : v->eof;
}

/* The same, and for a text file that was published also its canonical size (the size a client reads), so that the caller can enter it in the size cache. */
u32
wview_flush(v)
struct wview *v;
{
    return v->w ? fsw_flush(v->w) : ST_OK;
}

u32
wview_close2(v, publish, canon, is_text)
struct wview *v;
int publish;
u32 *canon;
int *is_text;
{
    u32 s = ST_OK, s2;
    if (is_text) *is_text = 0;
    if (v->failed) publish = 0;
    if (!v->inplace && publish && v->mode == 0)             /* undecided: classify what we hold, at its end */
        s = decide(v, v->forced ? v->forced == FSW_TEXT : (v->held ? classify_held(v) : 0));
    if (v->mode == FSW_TEXT && publish && s == ST_OK && v->ts.linelen) s = txt_flush(&v->ts, wv_emit, v);
    if (v->w) {
        s2 = fsw_close(v->w, publish && s == ST_OK);
        if (s == ST_OK) s = s2;
    }
    if (canon && is_text && s == ST_OK && publish && v->mode == FSW_TEXT) { *canon = v->canon; *is_text = 1; }
    txt_free(&v->ts);
    free(v->win);
    free(v);
    return s;
}

u32
wview_close(v, publish)
struct wview *v;
int publish;
{
    return wview_close2(v, publish, (u32 *)0, (int *)0);
}
