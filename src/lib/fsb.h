/* File backend interface. The protocol core (smb2.c) never touches a file
 * directly; it calls these functions with SMB-normalised paths: printable-ASCII
 * components joined by backslashes, no leading or trailing backslash, "" = the
 * share root (names.c guarantees that, docs/smbd.md section 8.3). Implementations:
 *   fsb_posix.c  host files, for testing the protocol on the Mac
 *   fsb_vmsc.c   VMS C RTL (stat/open/read/opendir), later fsb_rms.c (RMS)
 * Every function returns an NT status (ST_OK or an error) unless noted.
 * The backend reports RAW file data; the text view (docs/smbd.md section 9.2) is a
 * separate layer above it. */
#ifndef FSB_H
#define FSB_H
#include "smbcore.h"
#include "lockrange.h"

struct fsb_info {
    char name[96];          /* last component as the backend presents it */
    int is_dir;
    u32 size;               /* raw size in bytes (end of file) */
    u32 alloc;              /* allocated bytes */
    long mtime, ctime;      /* unix seconds, UTC (0 = unknown) */
    u32 id_lo, id_hi;       /* stable file identity */
    unsigned rfm, rat, mrs; /* RMS format/attributes (docs/smbd.md section 9.2); 0 = plain stream */
    unsigned fsz;           /* the fixed control (VFC header) size */
};

/* The RMS description of a file as a client states it (the DEC-ODS-1 EA, src/lib/odsea.h): the staged file is created with it (FAB values: rfm UDF 0, FIX 1,
 * VAR 2, VFC 3, STM 4, STMLF 5, STMCR 6; rat FTN 1, CR 2, PRN 4, BLK 8). Record formats other than VAR+CR text are written as raw blocks, byte exact. */
struct fsb_attrs {
    unsigned rfm, rat, mrs, fsz, deq;
};

/* The Files-11 attributes of an existing file as the ACP keeps them (VMS values: rfm UDF 0, FIX 1, VAR 2, VFC 3, STM 4, STMLF 5, STMCR 6; rat FTN 1, CR 2, PRN 4,
 * BLK 8; org SEQ 0, REL 16, IDX 32, HSH 48; fpro the 16-bit protection word, system|owner|group|world, a set bit denies; uic group<<16|member). The server builds
 * the DEC-ODS-1 EA of every file from them and SET_INFO of the EA writes them back. */
struct fsb_fattr {
    unsigned rfm, rat, org, mrs, rsize, vfc, bkt, defext, gbc, ver, fpro;
    unsigned long uic;
    int has_pro, has_uic;
};
#define FA_REC 1                                             /* fsb_set_fattr: rfm, rat, org, mrs, vfc, bkt, defext, gbc, ver */
#define FA_PRO 2                                             /* the protection word */
u32 fsb_get_fattr PROTO((const char *, struct fsb_fattr *));  /* ST_NOT_SUPPORTED where the backend keeps no such attributes (the caller uses fsb_info) */
u32 fsb_set_fattr PROTO((const char *, const struct fsb_fattr *, unsigned));  /* write what the mask names; the file must not be open for write by us (the ACP writes the header at close) */

#define MAXSHARES 8
int fsb_add_root PROTO((const char *));                      /* register a share root: id >= 0, or -1. On VMS only the SYNTAX is
                                                              * checked: the directory is opened later, as the logged-on (mapped) VMS user,
                                                              * and the service account may not be able to open it at all */
int fsb_root_exists PROTO((const char *));                   /* 1 yes, 0 no, -1 cannot tell (no access): for SMBCTL, run by an administrator */
void fsb_select PROTO((int));                                /* make a registered root current */
u32 fsb_stat PROTO((const char *, struct fsb_info *));
u32 fsb_opendir PROTO((const char *, const char *, void **));   /* path, DOS pattern ("*" = all), handle */
u32 fsb_readdir PROTO((void *, struct fsb_info *));          /* ST_OK, ST_NO_MORE, or why the listing cannot go on */
void fsb_closedir PROTO((void *));
u32 fsb_open PROTO((const char *, void **));                 /* read-only open of a file */
long fsb_read PROTO((void *, u32, u8 *, unsigned));          /* bytes, 0 at EOF, -1 on error */
void fsb_close PROTO((void *));
u32 fsb_set_times PROTO((const char *, long, long));            /* path (a file or a directory), creation time, write time: UTC unix seconds, 0 = leave it. The creation date and the revision date of the Files-11 header (docs/smbd.md section 9.5); call it AFTER the data handle is closed, the close stamps the revision date */
long fsb_now PROTO((void));                                      /* now, in UTC seconds, on the clock that the st_mtime of the files is on. NOT time() on VMS: time() uses the logical SYS$TIMEZONE_DIFFERENTIAL, which is
                                                                  * not changed when daylight saving ends (vax 2026-11-28: -25200 = PDT, one hour wrong), while stat() uses the zone rules (SYS$LOCALTIME) */
u32 fsb_volkey PROTO((void));                                  /* a number that names the volume of the SELECTED root (file ids repeat across volumes: a cache key is volume + file id) */
u32 fsb_space PROTO((u32 *, u32 *, u32 *));                         /* total, free, free to THIS user 512-byte units of the volume of the SELECTED root (fsb_select), or of the user's disk quota on it when that is smaller; ST_OK, or an error and both zero: capacity is never invented (docs/smbd.md section 6) */

/* ---- versions (docs/smbd.md section 9.4) ----
 * Two layers. A plain name ("foo.txt") is one file, the newest version; the operations act on the
 * whole file. A qualified name ("foo.txt;3", ";", ";0" newest, ";-1" oldest) is exactly one version.
 * Every path the functions below take may end in such a suffix (names.c: version_split):
 *   fsb_stat / fsb_open / fsw_edit   the version named (the name in fsb_info carries ";n" when
 *                                    the path was qualified, with the real number)
 *   fsb_opendir pattern              names.c: pattern_version (newest of each; ";0"; ";-1"; every version)
 *   fsb_delete                       plain: every version; qualified: that version
 *   fsb_rename                       plain source: every version moves, numbers kept; qualified source:
 *                                    that version; a destination ";n" enters exactly n, any other highest+1
 * fsb_version() is the number of the version a path names (-1: no such file, or a directory). */
long fsb_version PROTO((const char *));

/* ---- who the session acts as (docs/smbd.md section 10) ----
 * A connection may carry several sessions, each with its own account. fsb_login is called once a session has
 * authenticated, with the VMS user its account maps to ("-" or NULL: no impersonation); it returns a handle (0: none
 * needed). On VMS it creates a persona ($PERSONA_CREATE) so RMS and the ACP apply that user's own protection;
 * failing to is a failed logon (never fall back to the service account). Before serving a session's request the
 * caller makes its login the identity of the process with fsb_enter(handle) (0: the service account; a failure means
 * refuse the request). fsb_release ends one session's login; fsb_logout ends them all (the connection is over). */
u32 fsb_login PROTO((const char *, long *));
u32 fsb_enter PROTO((long));
void fsb_release PROTO((long));
void fsb_logout PROTO((void));

/* ---- writing (only for shares marked writable) ----------------------------
 * New files are STAGED: written under a temporary name in the target's directory
 * (hidden from listings) and published by a rename when the client closes the
 * handle: a rename onto an existing name makes a NEW VERSION on VMS (measured on the VAX); replacing
 * a version keeps its number (the old one is removed first).
 * An abandoned stage is deleted. Existing non-record files can also be edited in
 * place. Formats (docs/smbd.md section 9.2): FSW_RAW = FIX/512 bytes with a byte-exact
 * EOF and random access; FSW_TEXT = VAR+CR records appended one at a time. */
#define FSW_RAW 1
#define FSW_TEXT 2
#define ST_DISK_FULL 0xc000007fUL
#define ST_COLLISION 0xc0000035UL
#define ST_DIR_NOT_EMPTY 0xc0000101UL
struct fsw;
u32 fsw_create2 PROTO((const char *, int, const struct fsb_attrs *, long, int, struct fsw **));   /* the same, the new file with the given RMS attributes (0: the defaults of the format) */
u32 fsw_create PROTO((const char *, int, long, int, struct fsw **));   /* stage a file for path (a plain name, no ";n"): version 0 = the
                                                                  * next version (1 if new); n > 0 = exactly version n: it must not exist,
                                                                  * unless replace (4th arg) is set, which publishes over that one version
                                                                  * and touches no other */
u32 fsw_edit PROTO((const char *, struct fsw **));               /* write an existing file in place (raw) */
u32 fsw_append PROTO((const char *, struct fsw **));             /* an existing VAR+CR file: fsw_put adds records at its end (no stage: each record is in the file when written) */
long fsw_write PROTO((struct fsw *, u32, const u8 *, unsigned)); /* raw bytes at an offset; gaps read as zero; -1 on error */
u32 fsw_put PROTO((struct fsw *, const u8 *, unsigned));         /* text: append one record */
u32 fsw_extend PROTO((struct fsw *, u32));                       /* raw: grow to a size with zeros */
u32 fsw_laststatus PROTO((void));                                /* why the last fsw_write/fsw_extend failed */
u32 fsw_retarget PROTO((struct fsw *, const char *, long, int));   /* a staged file is renamed before it is published: the name (and version, replace) it will be published as */
u32 fsw_cut_text PROTO((struct fsw *, u32, u8 *, unsigned *, u32 *));   /* text stage: cut it at byte n of the canonical text (each record = length + 2): whole records before n stay, the record that holds n is removed and its first bytes
                                                                                    * are returned in the buffer (TXT_MAXREC bytes) and the count, the canonical size kept in the last; later fsw_put calls append */
u32 fsw_flush PROTO((struct fsw *));                             /* what has been written goes to the disk */
u32 fsw_close PROTO((struct fsw *, int));                        /* publish (1) or discard (0) a staged file */
u32 fsb_check_name PROTO((const char *));                        /* may a new name be created here (backend name rules)? */
u32 fsb_mkdir PROTO((const char *));
u32 fsb_delete PROTO((const char *));                            /* file: every version; directory: must be empty */
u32 fsb_rename PROTO((const char *, const char *, int));         /* from, to, replace-if-exists */
u32 fsb_is_empty PROTO((const char *));                          /* ST_OK for an empty directory, ST_DIR_NOT_EMPTY otherwise */

/* ---- byte-range locks between the opens of different connections (docs/smbd.md 6a) ------------------------------------------------------------------
 * The backend knows only the conflicts BETWEEN opens: the rules of one open against itself live in src/smbd/lockset.c. A lock domain is one file, named by the
 * volume of the selected root and the file id (fsb_info id_lo/id_hi). Ranges are first..last byte (inclusive, 64 bits as pairs). Nothing waits here: a try
 * either holds the range or is refused, the caller retries (a waiting SMB lock is the caller's state). Host build: a table in shared memory; VMS: the lock manager. */
struct fsb_lk;
u32  fsb_lock_attach PROTO((u32 id_lo, u32 id_hi, const char *path, struct fsb_lk **));  /* ST_OK; ST_INSUFFICIENT when out of memory. path (in the selected
                                                                                          * share): VMS also locks the records of a fixed-length file (docs/smbd.md 6a.8) */
u32  fsb_lock_try PROTO((struct fsb_lk *, const struct u64x *first, const struct u64x *last, int exclusive));    /* ST_OK, ST_LOCK_NOT_GRANTED, ST_INSUFFICIENT */
void fsb_lock_release PROTO((struct fsb_lk *, const struct u64x *first, const struct u64x *last, int exclusive)); /* one range taken by fsb_lock_try with the same arguments */
u32  fsb_lock_check PROTO((u32 id_lo, u32 id_hi, const struct u64x *first, const struct u64x *last, int write));  /* a read (0) or write (1) of the range against every lock held: ST_OK or ST_FILE_LOCK_CONFLICT */
void fsb_lock_detach PROTO((struct fsb_lk *));                            /* the open ends: every range it holds is released */
u32  fsb_lock_guard PROTO((struct fsb_lk *, const struct u64x *first, const struct u64x *last));  /* a write: hold the records it changes (VMS, fixed-length files): ST_OK,
                                                                                         * ST_FILE_LOCK_CONFLICT (a program holds one), ST_INSUFFICIENT */
void fsb_lock_unguard PROTO((struct fsb_lk *));                          /* the write is done */
void fsb_lock_share PROTO((void));                                         /* host build: put the table in shared memory (before fork) */

/* ---- share modes (MS-FSA 2.1.5.1.2.2, docs/smbd.md 6b) ----------------------------------------------------------------------------------------------------
 * A file is named by the file id of its directory and its name (upper case, no version): the same for every version, for a file that is not on disk yet, and
 * through every share that reaches it. acc: what the open does; deny: what it does not let others do. An open that only touches attributes has neither and
 * takes nothing. */
#define SH_READ   1
#define SH_WRITE  2
#define SH_DELETE 4
struct fsb_sh;
u32  fsb_dir_id PROTO((const char *path, u32 *lo, u32 *hi));      /* a directory's file ID, also where it may be passed through but not read */
u32  fsb_share_open PROTO((u32 dir_lo, u32 dir_hi, const char *leaf, int acc, int deny, struct fsb_sh **));   /* ST_OK, ST_SHARING, ST_INSUFFICIENT */
void fsb_share_close PROTO((struct fsb_sh *));
void fsb_deny_write PROTO((int));          /* the files opened from now on (fsb_open, fsw_edit) do not share writing with others, local programs included (VMS) */

/* ---- wview.c: the write counterpart of the view (classifier + text parser) ---- */
struct wview;
u32 wview_new PROTO((const char *, long, int, struct wview **)); /* a new file (path, version, replace: see fsw_create), format decided from its first data */
u32 wview_set_format PROTO((struct wview *, int, const struct fsb_attrs *));   /* before the first byte: the client stated the format (EA): FSW_TEXT or FSW_RAW with attributes; the classifier is not used */
u32 wview_edit PROTO((const char *, struct wview **));           /* an existing raw file, in place */
u32 wview_append PROTO((const char *, u32, struct wview **));    /* an existing text file (its canonical size given): the client's text goes on after its end, as new records */
u32 wview_write PROTO((struct wview *, u32, const u8 *, unsigned));
void wview_tail PROTO((struct wview *, const u8 *, unsigned));   /* after wview_append: the end of the existing text as the client reads it */
u32 wview_set_eof PROTO((struct wview *, u32));
void wview_truncated PROTO((struct wview *));                 /* the file is replaced from empty (an overwrite open, or the end of file set to 0): zeros after the new text are page padding */
u32 wview_retarget PROTO((struct wview *, const char *, long, int));   /* the same, for a write view (the path without its version, the version, replace) */
u32 wview_flush PROTO((struct wview *));                          /* SMB2 FLUSH: what is in the file goes to the disk; a last line still without its end, and a new file not yet classified, stay in memory until the close */
u32 wview_close PROTO((struct wview *, int));                    /* publish (1) or discard (0) */
u32 wview_close2 PROTO((struct wview *, int, u32 *, int *));     /* the same; after a published text file also its canonical size (the size a client reads) and 1 in the last argument */
u32 wview_size PROTO((struct wview *));                          /* bytes received so far (the client's EOF) */
int classify_text PROTO((const u8 *, unsigned, int));            /* 1 = text, 0 = binary (docs/smbd.md section 9.2) */

/* ---- view.c: the byte stream a client sees (docs/smbd.md section 9.2) ----------
 * VAR + RAT=CR files read as canonical text (each record followed by CR LF);
 * every other format is the raw byte stream. view_open() fixes info->size to the
 * size of the stream a client reads (a text file needs one scan of the records)
 * and info->alloc to match. Directory listings use the raw size from fsb_stat. */
#define RFM_FIX 1
#define RFM_VAR 2
#define RAT_CR 0x02
#define RAT_BLK 0x08
struct view;
u32 view_open PROTO((const char *, struct fsb_info *, struct view **));
long view_read PROTO((struct view *, u32, u8 *, unsigned));
void view_close PROTO((struct view *));
void view_listing_size PROTO((const char *, struct fsb_info *, u32 *));   /* a text file's listing entry: its canonical size (cached, else one pass within the budget), else the raw size */
int view_is_text PROTO((struct fsb_info *));
#endif
