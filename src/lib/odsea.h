/* odsea.h -- the DEC-ODS-1 extended attribute and what it means in RMS terms.
 * An SMB server that keeps it tells the client how the file is built; it is authoritative
 * (metadata beats inference) and the file data is not examined. docs/smb-acp.md. No I/O. */
#ifndef ODSEA_H
#define ODSEA_H
#include "smbcore.h"

#define ODS_EA_NAME "DEC-ODS-1"

/* The ODS-2 extension (docs/smb-acp.md): what RMS and ODS-2 know and the ODS-1 part has no room for, appended to the same EA value behind the
 * ODS-1 part (which keeps its ODS-1 meaning and is always filled so that it matches: an ODS-1 client reads and writes such a file with the attributes both
 * systems have and never looks past its own part). It starts at byte ODS_EXT_OFF of the value: "ODS2", a version byte (1), a reserved byte (0), the length of
 * the whole extension (word), then items [type][length][value]. A reader that finds it uses it; one that does not falls back to the ODS-1 part. Never
 * contradicts the ODS-1 part; the SMB size and times stay authoritative. */
#define ODS_EXT_OFF 96U
#define ODS_EXT_MAGIC "ODS2"
#define ODX_RFM 0x0001U                 /* item 1: FAB$B_RFM (UDF 0, FIX 1, VAR 2, VFC 3, STM 4, STMLF 5, STMCR 6), 1 byte */
#define ODX_RAT 0x0002U                 /* item 2: the full VMS record attributes (FTN 1, CR 2, PRN 4, BLK 8), 1 byte */
#define ODX_ORG 0x0004U                 /* item 3: FAB$B_ORG (SEQ 0, REL 16, IDX 32, HSH 48), 1 byte */
#define ODX_MRS 0x0008U                 /* item 4: maximum record size, word */
#define ODX_VFC 0x0010U                 /* item 5: VFC header size, 1 byte */
#define ODX_BKT 0x0020U                 /* item 6: bucket size, 1 byte */
#define ODX_DEFEXT 0x0040U              /* item 7: default extension, word */
#define ODX_GBC 0x0080U                 /* item 8: global buffer count, word */
#define ODX_FPRO 0x0100U                /* item 9: the file protection, word, VMS layout (the ODS-1 word holds the same four nibbles) */
#define ODX_UIC 0x0200U                 /* item 10: owner UIC, longword (group << 16 | member) */
#define ODX_REV 0x0400U                 /* item 11: revision number, word */
#define ODX_EXP 0x0800U                 /* item 12: expiration date, FILETIME (8 bytes) */
#define ODX_BAK 0x1000U                 /* item 13: backup date, FILETIME */
#define ODX_ACL 0x2000U                 /* item 14: the ACL, the ACEs as bytes */
#define ODX_VER 0x4000U                 /* item 15: version limit, word */
#define ODX_RSIZE 0x8000U               /* item 16: FAT$W_RSIZE, longest record or FIX record size */
struct ods_ext {
    int valid;
    unsigned have;                      /* ODX_* of the items present */
    unsigned rfm, rat, org, mrs, rsize, vfc, bkt, defext, gbc, fpro, rev, ver;
    u32 uic;
    u32 exp_lo, exp_hi, bak_lo, bak_hi;
    const u8 *acl; unsigned acllen;     /* points into the value that was parsed */
};
int ods_ext_parse PROTO((const u8 *value, unsigned vlen, struct ods_ext *x));   /* 1: an ODS2 extension at ODS_EXT_OFF (items it holds in x->have) */
unsigned ods_ext_build PROTO((const struct ods_ext *x, u8 *out, unsigned cap)); /* the extension for x->have, 0 if it does not fit; to be put at ODS_EXT_OFF */

struct ods_ea {
    int valid;                      /* magic 052122, layout 1 or 2, at least 32 bytes */
    unsigned layout;                /* 1 or 2 */
    unsigned rfm, rat, org;         /* RSX values: F.RTYP (R.FIX 1, R.VAR 2, R.SEQ 3), F.RATT (FD.FTN 1, FD.CR 2, FD.BLK 4, FD.PRN 8), organisation */
    unsigned mrs;                   /* maximum record size (F.RSIZ) */
    unsigned fop;                   /* file options; 128 = contiguous */
    u32 alq;                        /* allocation quantity */
    unsigned deq;                   /* default extension */
    unsigned pro;                   /* ODS-1 protection word: nibbles system, owner, group, world; RWED, a set bit denies (the same layout as the VMS FPRO) */
    u8 uattr[32];                   /* the file header's user attribute area (H.UFAT) */
    unsigned version;
    int has_pro;                    /* the value is long enough to hold pro/uattr/version (>= 34 / 66 / 68 bytes) */
    unsigned rev; int has_rev;      /* the 82-byte form: revision count, expiration FILETIME */
    u32 exp_lo, exp_hi; int has_exp;
    const u8 *val; unsigned vlen;   /* the whole value (points into the list that was parsed) */
    struct ods_ext ext;             /* the ODS-2 extension, if the value has one (ext.valid) */
};

/* FileFullEaInformation list (what QUERY_INFO class 15 returns) -> the DEC-ODS-1 entry. 1: found and valid (*o filled), 0: no such EA, or not valid. */
int ods_ea_find PROTO((const u8 *list, unsigned n, struct ods_ea *o));

/* What a client's list holds, for the server's policy (docs/smb-acp.md): the server takes the DEC-ODS-1 EA and no other. The list is checked as MS-FSA 2.1.5.15.6 and
 * MS-FSCC 2.4.16 say: the whole list at most 64 KB - 5, entries chained by NextEntryOffset, names of at most 254 ASCII characters without 0x00-0x1F and \ / : * ? " < > | , + = [ ] ;,
 * Flags 0 or FILE_NEED_EA (0x80), a NUL after the name. Entries with a zero value length are deletions: of an EA we do not hold they change nothing and are not counted. */
#define ODS_SCAN_OK 0                   /* r->ours: a valid DEC-ODS-1 entry with a value (r->ea filled); r->foreign: entries of other names with a value */
#define ODS_SCAN_LIST 1                 /* the entries are not consistent (STATUS_EA_LIST_INCONSISTENT) */
#define ODS_SCAN_NAME 2                 /* a name or flags that are not well formed (STATUS_INVALID_EA_NAME) */
#define ODS_SCAN_VALUE 3                /* the DEC-ODS-1 value is unusable: magic, layout, under 32 bytes (STATUS_INVALID_PARAMETER) */
#define ODS_SCAN_LARGE 4                /* the list is over 64 KB - 5 (STATUS_EA_TOO_LARGE) */
struct ods_ealist { int ours; unsigned foreign; struct ods_ea ea; };
int ods_ea_scan PROTO((const u8 *list, unsigned n, struct ods_ealist *r));

/* A FILE_GET_EA_INFORMATION list (the names a QUERY_INFO asks for): 1 if it names DEC-ODS-1, or is empty (every EA); 0 otherwise. A malformed list: -1. */
int ods_ea_names_wanted PROTO((const u8 *list, unsigned n));

/* RSX -> VMS record format (FAB$B_RFM values: UDF 0, FIX 1, VAR 2, VFC 3, STM 4, STMLF 5, STMCR 6) and record attributes. The RAT bits BLK and PRN swap:
 * RSX FD.BLK 4, FD.PRN 8; VMS FAB$M_PRN 4, FAB$M_BLK 8 (FTN 1 and CR 2 are the same). R.SEQ (sequenced records) has no VMS equivalent: raw (UDF). */
unsigned ods_rfm_vms PROTO((unsigned rsx_rfm));
unsigned ods_rat_vms PROTO((unsigned rsx_rat));
unsigned ods_rat_rsx PROTO((unsigned vms_rat));         /* and back, for the EA the write path sends */

/* The write path (R6): from the RMS description of a new file build the `DEC-ODS-1` EA a server stores with it. The ODS-1 part is always filled (RFM: FIX 1,
 * VAR 2, every other VMS format 0 = undefined raw; RAT with BLK and PRN swapped; MRS; protection) and matches; the ODS-2 extension is added when the VMS
 * description has more than the ODS-1 part can say. 1 if an EA is wanted at all (a VAR+CR text file travels as the canonical text stream, no EA). */
struct ods_vms {
    unsigned rfm, rat, org, mrs, rsize, vfc, bkt, defext, gbc, fpro, ver;   /* FAB/FAT values as RMS gave them */
    u32 alq;                                                         /* allocated blocks */
    int has_pro; unsigned uic_member, uic_group; int has_uic;
};
int ods_ea_wanted PROTO((const struct ods_vms *v));
unsigned ods_ea_build PROTO((const struct ods_vms *v, u8 *out, unsigned cap));      /* the FileFullEaInformation list (one entry) for SET_INFO / a CREATE context; 0 if cap is too small */

/* a VAR+CR text file as the SMB side shows it: RFM R.VAR and FD.CR */
#define ods_is_var_cr(o) ((o)->valid && (o)->rfm == 2 && ((o)->rat & 2))

#endif
