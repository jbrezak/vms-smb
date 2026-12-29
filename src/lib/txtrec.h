/* txtrec.h -- the text rules shared by the server's write path (src/smbd/wview.c) and the client's read path (the ACP): classify a sample as text or
 * binary, and split a text stream into lines (records). One implementation, so the two directions cannot drift apart (docs/smbd.md section 9.2,
 * docs/smb-acp.md). No I/O. */
#ifndef TXTREC_H
#define TXTREC_H
#include "smbcore.h"

#define TXT_MAXREC 16384U                   /* the longest line turned into a record; a longer one is an error, never cut */
#define TXT_SAMPLE 4096U                    /* the classifier's sample: the first 4096 bytes (512 if the file is shorter) */

/* 1 text, 0 binary. Binary is tested first: NUL, 1..6, 14..25, 28..31 and 127; ESC (27) and 7..13 are text; ^Z (26) is text only as the last byte of the
 * whole file (`final`); bytes >= 128 are text only if the whole sample is valid UTF-8 (BOM fine; a cut sequence at the end of a non-final sample is ignored).
 * Anything doubtful is binary: a wrong "binary" is harmless, a wrong "text" corrupts silently. */
int classify_text PROTO((const u8 *, unsigned, int));
int txt_binary_byte PROTO((int, int));                /* one byte of the rule above (binary: 1); `last` = the last byte of the whole file */

/* The line splitter: CR LF, CR, LF CR and LF all end a line; the terminator is not part of the record. */
typedef u32 (*txt_emit) PROTO((void *ctx, const u8 *rec, unsigned len));
struct txtsplit {
    u8 *line;                               /* the line being built (allocated on first use, TXT_MAXREC bytes) */
    unsigned linelen;
    int skip_lf, skip_cr;                   /* the second half of CR LF / LF CR is dropped */
};
u32 txt_feed PROTO((struct txtsplit *, const u8 *, unsigned, txt_emit, void *));    /* ST_OK; ST_INVALID for an over-long line; ST_NO_MEMORY; or what emit returns */
u32 txt_flush PROTO((struct txtsplit *, txt_emit, void *));                         /* a last line without terminator becomes a record */
void txt_free PROTO((struct txtsplit *));

/* Appending to a record file (the client's write path). RMS reads the buffer that holds the old end of the file, adds records and writes the whole buffer
 * back: the write starts up to 126 blocks (the largest multiblock count is 127) before the block of the old end. Those old bytes are not sent to the server,
 * which holds them already; they must be the ones that were read, else it is an update in place and is refused. */
#define TXT_OLDBLKS 128U
struct txtold {
    u8 *b;                                  /* the old bytes [at, end) of the file, as far as they were read */
    u32 at, end;                            /* at: a block boundary; end: the size of the file when it was opened */
    u8 have[TXT_OLDBLKS];                   /* which blocks of b were read */
};
int  txt_old_init PROTO((struct txtold *, u32));                          /* the size at the open; 0, or -1 out of memory */
void txt_old_saw PROTO((struct txtold *, u32, const u8 *, u32));          /* bytes of the file read at a block boundary */
int  txt_old_same PROTO((const struct txtold *, u32, const u8 *, u32));   /* a write: 1 if its part before the old end repeats what was read */
void txt_old_free PROTO((struct txtold *));

#endif
