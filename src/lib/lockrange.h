/* lockrange.h -- 64-bit byte ranges as pairs of 32-bit words (VAX C has no 64-bit integer), and the binary tree of ranges the VMS lock manager mapping
 * uses (docs/smbd.md 6a.4). Pure functions, no I/O. */
#ifndef LOCKRANGE_H
#define LOCKRANGE_H
#include "smbcore.h"

struct u64x { u32 hi, lo; };                    /* each word holds 32 bits (u32 may be wider on a host) */

#define LR_MAXNODES 132                         /* the minimal cover of any range has at most 2 * 64 nodes */
#define LR_MAXDEPTH 64

/* A node of the tree: level 0 is the root (the whole 2^64 bytes), level 64 is one byte; idx = first byte >> (64 - level). */
struct lrnode { int level; struct u64x idx; };

int  u64_cmp PROTO((const struct u64x *, const struct u64x *));            /* -1, 0, 1 */
void u64_set PROTO((struct u64x *, u32, u32));                             /* hi, lo */

/* The last byte of the range (off, len): 1 = a range with bytes (*last set), 0 = length 0, -1 = it runs past 2^64 - 1 (STATUS_INVALID_LOCK_RANGE). */
int  lr_last PROTO((const struct u64x *off, const struct u64x *len, struct u64x *last));
/* 1 if the two non-empty ranges [a1, a2] and [b1, b2] share a byte. */
int  lr_overlap PROTO((const struct u64x *a1, const struct u64x *a2, const struct u64x *b1, const struct u64x *b2));
/* The minimal set of tree nodes that covers exactly [first, last]; returns the count. */
int  lr_cover PROTO((const struct u64x *first, const struct u64x *last, struct lrnode *out, int max));
/* The parent of a node (0 for the root). */
int  lr_parent PROTO((const struct lrnode *, struct lrnode *));
/* 1 if one node is the other or an ancestor of it. */
int  lr_related PROTO((const struct lrnode *, const struct lrnode *));
/* The first and the last byte a node covers. */
void lr_span PROTO((const struct lrnode *, struct u64x *first, struct u64x *last));

/* The records of a sequential file with fixed-length records that a byte range touches (docs/smbd.md 6a.8). mrs: the record size; every record takes an even number
 * of bytes; nospan: records do not cross 512-byte blocks. Records are counted from 0. Returns 1 with *r0 .. *r1, or 0 when the range touches no record (only the
 * unused end of a block, or past the 32-bit sizes of a file). */
int  lr_records PROTO((const struct u64x *first, const struct u64x *last, unsigned mrs, int nospan, u32 *r0, u32 *r1));
/* Where record n starts: virtual block (from 1) and offset in it, the two halves of its RFA. */
void lr_rfa PROTO((u32 n, unsigned mrs, int nospan, u32 *vbn, unsigned *off));

#endif
