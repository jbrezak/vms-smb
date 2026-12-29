/* lockset.h -- the byte-range locks of ONE open (docs/smbd.md 6a.4): the rules of an open against itself, the exact-match unlock, the roll-back, the check of
 * the open's own reads and writes. The conflicts with other opens are the backend's (fsb_lock_*). No SMB wire format here. */
#ifndef LOCKSET_H
#define LOCKSET_H
#include "fsb.h"

#define LS_MAXLOCKS 512                         /* ranges one open may hold (STATUS_INSUFFICIENT_RESOURCES beyond) */

struct lockset;

/* A lock set for a file with this identity; local = 1: the file is a stage nobody else can see, so there is no backend (the open's own table is all). */
struct lockset *ls_new PROTO((u32 id_lo, u32 id_hi, int local, const char *path));   /* path: kept, not copied (the open's) */
void ls_free PROTO((struct lockset *));                                     /* every range is released */
int  ls_count PROTO((const struct lockset *));

/* One lock (excl 1: exclusive). ST_OK; ST_LOCK_NOT_GRANTED (another open, or this open's own range the rule of MS-FSA 2.1.4.10 refuses); ST_INVALID_LOCK_RANGE;
 * ST_INSUFFICIENT. A length of 0 is held for the exact unlock and conflicts with nothing. */
u32  ls_lock PROTO((struct lockset *, const struct u64x *off, const struct u64x *len, int excl));
/* One unlock: the range must equal one held (offset and length), exclusive ones first. ST_OK, ST_RANGE_NOT_LOCKED, ST_INVALID_LOCK_RANGE. */
u32  ls_unlock PROTO((struct lockset *, const struct u64x *off, const struct u64x *len));
/* The last n ranges taken by ls_lock are given back (a request that failed half way). */
void ls_rollback PROTO((struct lockset *, int n));
/* A read (write 0) or write (1) of [off, off + len) by this open (ls may be 0: an open that never locked) against the locks of everyone: ST_OK or ST_FILE_LOCK_CONFLICT.
 * id_lo/id_hi name the file; local: a stage (always ST_OK). The open's own exclusive ranges do not stop it; its own shared ranges stop its writes. */
u32  ls_access PROTO((struct lockset *ls, u32 id_lo, u32 id_hi, const struct u64x *off, const struct u64x *len, int write));

#endif
