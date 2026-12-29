/* The cache of canonical text sizes: see tsize.h. */
#include "tsize.h"

u32 ts_list_budget = TS_LIST_BUDGET, ts_file_max = TS_FILE_MAX;
unsigned long ts_hits, ts_misses, ts_puts;

struct tse {
    int used;
    u32 vol, id_lo, id_hi;                  /* the key */
    u32 raw;                                /* the raw end of file the pass saw */
    long mtime;                             /* the revision time the pass saw */
    u32 size;                               /* the canonical size */
    int racy;                               /* made while its revision time was within TS_RACY of the newest revision time seen: not to be believed */
    int sure;
    unsigned long stamp;                    /* for replacement: the oldest of the four goes */
};

static struct tse tab[TS_ENTRIES];
static unsigned long clock_n;
static long newest;                         /* the newest revision time seen (tsize.h: the file system's "now", from the data, not from time()) */

void
tsize_note(mtime)
long mtime;
{
    if (mtime > newest) newest = mtime;
}

static unsigned
slot0(vol, lo, hi)
u32 vol, lo, hi;
{
    return (unsigned)((lo * 2654435761UL + hi * 40503UL + vol * 97UL) % (TS_ENTRIES / 4)) * 4;
}

static struct tse *
find(vol, i)
u32 vol;
const struct fsb_info *i;
{
    unsigned k, s = slot0(vol, i->id_lo, i->id_hi);
    for (k = 0; k < 4; k++) {
        struct tse *e = &tab[s + k];
        if (e->used && e->vol == vol && e->id_lo == i->id_lo && e->id_hi == i->id_hi) return e;
    }
    return (struct tse *)0;
}

int
tsize_get(vol, i, size)
u32 vol;
const struct fsb_info *i;
u32 *size;
{
    struct tse *e = find(vol, i);
    if (!e || e->raw != i->size || e->mtime != i->mtime) { ts_misses++; return 0; }
    tsize_note(i->mtime);
    if (e->racy) { ts_misses++; return 0; }                              /* computed too soon after the last change to be sure of: recompute */
    e->stamp = ++clock_n;
    *size = e->size;
    ts_hits++;
    return 1;
}

void
tsize_put(vol, i, size, sure)
u32 vol;
const struct fsb_info *i;
u32 size;
int sure;
{
    struct tse *e = find(vol, i);
    unsigned k, s = slot0(vol, i->id_lo, i->id_hi);
    if (!e) {
        e = &tab[s];
        for (k = 0; k < 4; k++) {
            if (!tab[s + k].used) { e = &tab[s + k]; break; }
            if (tab[s + k].stamp < e->stamp) e = &tab[s + k];
        }
    }
    e->used = 1; e->vol = vol; e->id_lo = i->id_lo; e->id_hi = i->id_hi;
    e->raw = i->size; e->mtime = i->mtime; e->size = size;
    tsize_note(i->mtime);
    e->sure = sure; e->racy = !sure && newest - i->mtime < TS_RACY;
    e->stamp = ++clock_n;
    ts_puts++;
}

void
tsize_forget()
{
    memset((char *)tab, 0, sizeof(tab));
    newest = 0;
    ts_hits = ts_misses = ts_puts = 0;
}
