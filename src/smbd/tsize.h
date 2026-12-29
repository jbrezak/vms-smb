/* The canonical size of VAR+CR text files (docs/smbd.md section 9.3). A text file is served as CR LF text, so the size a client must see (in a listing, on open, in
 * QUERY_INFO) is not the raw end of file; there is no record count in Files-11 or RMS, only a pass over the records gives it (0.21 ms per KB on the VAX). This is
 * the cache of those passes: portable, no I/O, one table per smbd process. An entry says "the file with this volume key and file id, when its raw size was R and its
 * revision time T, has canonical size S". It is believed only while the file still has R and T (every change by RMS, the ACP or this server changes one of them) and
 * only if it is not RACY: the revision time has one-second resolution, so an entry computed by a pass while the file system's clock was still within TS_RACY seconds
 * of T could have raced a writer that changed the file again in the same second without changing R or T; such an entry is never believed, the next request
 * recomputes it (the rule git uses for its index). "The file system's clock" is NOT time(): on the VAX the C RTL's time() and the st_mtime of stat() differ by
 * an hour (measured 2026-11-28: time() - st_mtime = -3600 s), so the two cannot be compared. It is the newest revision time this process has seen on any file
 * (tsize_note, called for every directory entry and every open): a lower bound of the file system's "now" that is never in the future, so the rule can only be
 * too cautious (the newest file of a quiet directory is recomputed at every listing), never wrong.
 * An entry made from what this server itself just wrote ("sure") has no pass to race with and is believed at once. */
#ifndef TSIZE_H
#define TSIZE_H
#include "fsb.h"

#define TS_ENTRIES 512                      /* slots, four-way probing */
#define TS_RACY 2L                          /* seconds */
#define TS_LIST_BUDGET 2097152UL            /* raw bytes of text a single QUERY_DIRECTORY request may scan (about 0.45 s on the VAX) */
#define TS_FILE_MAX 4194304UL               /* the largest file a listing scans; a larger one keeps its raw size (an upper bound) until it is opened */

extern u32 ts_list_budget, ts_file_max;     /* the limits above; tests and SMBD_TSIZE_BUDGET / SMBD_TSIZE_FILEMAX change them */
extern unsigned long ts_hits, ts_misses, ts_puts;

void tsize_note PROTO((long));                                              /* a revision time seen on any file: moves the file system's "now" forward */
int tsize_get PROTO((u32, const struct fsb_info *, u32 *));                 /* volume key, the file's current info (raw size, mtime, id): 1 and the canonical size, or 0 */
void tsize_put PROTO((u32, const struct fsb_info *, u32, int));             /* volume key, the info the size was computed for, canonical size, sure */
void tsize_forget PROTO((void));                                            /* empty the table (tests) */
#endif
