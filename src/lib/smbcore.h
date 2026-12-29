/* smbcore.h -- portable core types and primitives for the VMS smbd.
 *
 * Everything declared here builds unchanged with VAX C on VMS and with a
 * modern host cc, so the protocol layer can be tested on the host against
 * independent SMB clients before it is ever run on the VAX.
 * Native integers are never wire structures: unsigned long is >= 32 bits and
 * every protocol word is reduced to 32 bits explicitly (VAX is little-endian,
 * but the byte-wise get/put helpers are still used so host and target match).
 */
#ifndef SMBCORE_H
#define SMBCORE_H
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

/* One platform test for the whole project. VAX C predefines VMS/vms/VAX/VAXC
 * (no leading underscores); DEC C predefines __VMS/__vax/__DECC. */
#if defined(__VMS) || defined(VMS)
#define SMB_VMS 1
#endif

typedef unsigned char u8;
typedef unsigned long u32;
#define MASK32 0xffffffffUL

/* VAX C 3.0 and later, DEC C and host compilers all accept prototypes
 * (Guide to VAX C 3.0, sec. 5.3); only a pre-3.0 compiler would not. */
#if defined(__STDC__) || defined(__DECC) || defined(VAXC) || defined(__VAXC)
#define PROTO(x) x
#else
#define PROTO(x) ()
#endif


/* wire.c */
unsigned get16 PROTO((const u8 *));
u32 get32 PROTO((const u8 *));
void put16 PROTO((u8 *, unsigned));
void put32 PROTO((u8 *, u32));
void put64 PROTO((u8 *, u32, u32));
int bounds PROTO((unsigned, unsigned, unsigned));
void filetime PROTO((u8 *, long));   /* unix seconds (UTC) -> FILETIME */
int utf16_decode PROTO((char *, unsigned, const u8 *, unsigned));
unsigned utf16_encode PROTO((u8 *, const char *, unsigned));

#include "crypto.h"

/* ---- NT status codes used by the server ---- */
#define ST_OK 0UL
#define ST_INVALID 0xc000000dUL
#define ST_DENIED 0xc0000022UL
#define ST_NOT_FOUND 0xc0000034UL
#define ST_NO_FILE 0xc000000fUL
#define ST_PATH_NOT_FOUND 0xc000003aUL
#define ST_NAME_INVALID 0xc0000033UL
#define ST_NOT_SUPPORTED 0xc00000bbUL
#define ST_BAD_HANDLE 0xc0000008UL
#define ST_FILE_CLOSED 0xc0000128UL
#define ST_NO_MORE 0x80000006UL
#define ST_OVERFLOW 0x80000005UL
#define ST_TOO_SMALL 0xc0000023UL
#define ST_MORE_AUTH 0xc0000016UL
#define ST_LOGON_FAILURE 0xc000006dUL
#define ST_EOF 0xc0000011UL
#define ST_NO_MEMORY 0xc0000017UL
#define ST_INSUFFICIENT 0xc000009aUL          /* STATUS_INSUFFICIENT_RESOURCES: no room for another session */
#define ST_BAD_NETWORK_NAME 0xc00000ccUL
#define ST_USER_SESSION_DELETED 0xc0000203UL
#define ST_INFO_LENGTH 0xc0000004UL
#define ST_INVALID_INFO_CLASS 0xc0000003UL
#define ST_NOT_A_DIRECTORY 0xc0000103UL
#define ST_IS_A_DIRECTORY 0xc00000baUL
#define ST_FS_DRIVER_REQUIRED 0xc000019cUL
#define ST_IO_DEVICE_ERROR 0xc0000185UL       /* STATUS_IO_DEVICE_ERROR: the volume cannot be queried (fsb_space), a file read fails */
#define ST_SHARING 0xc0000043UL
#define ST_PENDING 0x00000103UL               /* STATUS_PENDING: the interim response of a request that waits (a LOCK that conflicts) */
#define ST_LOCK_NOT_GRANTED 0xc0000055UL
#define ST_FILE_LOCK_CONFLICT 0xc0000054UL    /* a read or write that a lock of another open forbids */
#define ST_RANGE_NOT_LOCKED 0xc000007eUL
#define ST_INVALID_LOCK_RANGE 0xc00001a1UL
#define ST_CANCELLED 0xc0000120UL

/* ---- users.c: the account table (docs/smbd.md section 10) ---- */
#define MAXUSERS 32
struct acct {
    char name[64];               /* SMB account name, matched without regard to case */
    u8 nthash[16];               /* NTOWF = MD4(UTF-16LE(password)) */
    char vmsuser[32];                /* VMS user the session acts as; "-" = no impersonation (the service account) */
};
int users_add PROTO((const char *, const u8 *, const char *));
int users_load PROTO((const char *));            /* 0 ok, -1 cannot open, n > 0 bad line n */
const struct acct *user_find PROTO((const char *));
int users_count PROTO((void));
void users_clear PROTO((void));                  /* tests */
int hex_hash PROTO((const char *, u8 *));
int nt_hash PROTO((const char *, u8 *));         /* password -> NTOWF; 1 ok */        /* 32 hex digits -> 16 bytes; 1 ok */

/* ---- server configuration ---- */
struct smbcfg {
    char *user;                  /* SMB account name */
    u8 nthash[16];
    char *server_name;           /* NetBIOS-style name in NTLM target info */
    int signing_required;        /* 1: SMB2 signing required; 0 (default): signed only when the client asks */
    int writable;                /* -w: every share is writable (a share line can also say =rw) */
    char *model;                 /* model string sent to Macs in the AAPL answer */
    int verbose;
    int ea_refuse;               /* SMBD_EA_REFUSE: store no EA at all, not even DEC-ODS-1 (a server with no EA store: tests of the client, docs/smb-acp.md) */
};
extern struct smbcfg cfg;

/* ---- rng.c: HMAC-SHA256 DRBG seeded from an external source ---- */
int smb_random_init PROTO((void));
int smb_random PROTO((u8 *, unsigned));
int smb_seed_ratchet PROTO((void));              /* after init: replace the seed file with a fresh seed, in place (VMS) */
int smb_seed_install PROTO((const char *));      /* SMBD -I file: make the seed file from the hex digits of a file (VMS) */

/* ---- auth.c: NTLMv2 over SPNEGO ---- */
struct authstate {
    int phase;                   /* 0 none, 1 challenge sent, 2 authenticated, 3 failed */
    int authenticated;
    int raw;                     /* client uses bare NTLMSSP tokens, not SPNEGO */
    u8 challenge[8], key[16];
    u8 negotiate[512], challenge_msg[512];
    unsigned negotiate_len, challenge_len;
    const struct acct *acct;     /* who authenticated (valid when authenticated) */
};
extern struct authstate auth;
void auth_reset PROTO((void));
int auth_set_password PROTO((const char *));
int auth_set_hash PROTO((const char *));
unsigned auth_negotiate PROTO((u8 *));
u32 auth_session PROTO((const u8 *, unsigned, u8 *, unsigned *));

/* ---- smb2.c: the protocol engine ---- */
void smb2_init PROTO((void));
void smb2_end PROTO((void));
int smb2_frame PROTO((u8 *, unsigned long, u8 *, unsigned long *));
int smb2_pending PROTO((void));                        /* waiting LOCK requests (docs/smbd.md 6a): the connection loop must poll while any */
int smb2_poll PROTO((u8 *, unsigned long *));          /* the next final response of a waiting request: 1 (frame in the buffer, length set) or 0 */

/* ---- names.c: SMB path handling and wildcard matching ---- */
int smb_path PROTO((const u8 *, unsigned, char *, unsigned));
int smb_pattern PROTO((const u8 *, unsigned, char *, unsigned));
int smb_path_stream PROTO((const u8 *, unsigned, char *, unsigned, char *, unsigned));
int wild_match PROTO((const char *, const char *));
int name_equal PROTO((const char *, const char *));
void log_flush PROTO((FILE *));            /* fflush + (VMS) fsync: a log line is visible to a reader of the shared log at once */

/* Version-qualified names (docs/smbd.md section 9.4).
 * version_split() reads the version suffix of the LAST component of a path; the strict
 * grammar is ";" followed by nothing, 0, -1, *, or a decimal 1..32767 without a leading
 * zero. Anything else (";beta", ";70000", "a;1;2") is an ordinary name, never a version. */
extern int version_names;   /* 0 (default): ';' is not special, names are plain SMB names; 1: qualified names are understood */
#define VF_NONE 0       /* no suffix: the newest version, acting on the whole file */
#define VF_EMPTY 1      /* "name;"  the newest */
#define VF_NUM 2        /* "name;n" exactly version n */
#define VF_ZERO 3       /* "name;0" the newest */
#define VF_OLDEST 4     /* "name;-1" the oldest */
#define VF_ALL 5        /* "name;*" every version */
#define MAXVERSION 32767L
int version_split PROTO((const char *, char *, unsigned, long *));
/* A directory pattern: no ';' lists the newest of each name, plain names; ";0" the newest of
 * each with its real number; ";-1" the oldest of each; any other ';' pattern matches every
 * version against "name;n" (name pattern in namepat for the first three). */
#define PV_NEWEST 0
#define PV_ZERO 1
#define PV_OLDEST 2
#define PV_ALL 3
int pattern_version PROTO((const char *, char *, unsigned));

/* ---- shares.c: the share registry ---- */
#define SHARE_NAME 80
struct share {
    char name[SHARE_NAME];
    char root[300];              /* native root (VMS: DUA0:[DIR.SUB]) */
    char comment[64];
    int fsid;                    /* file-backend root id */
    int writable;                /* 1: clients may create, change, rename and delete */
    int ea_ignore;               /* 1 (=ea:ignore): EAs other than DEC-ODS-1 are accepted and dropped; 0: refused (docs/smb-acp.md) */
};
int share_add PROTO((const char *, const char *, const char *, int));   /* 0 ok, -1 bad/duplicate/full */
void shares_clear PROTO((void));                 /* tests, smbctl */
extern int shares_load_log;
int share_count PROTO((void));
struct share *share_at PROTO((int));
struct share *share_find PROTO((const char *));
int shares_load PROTO((const char *));                              /* 0 ok, else the line number of the first error */

/* ---- rpc.c: srvsvc over the IPC$ named pipe ---- */
void rpc_init PROTO((void));
void rpc_close_all PROTO((void));
void rpc_close_tree PROTO((u32));
u32 rpc_dispatch PROTO((unsigned, const u8 *, unsigned long, u8 *, unsigned *, u32, u8 *, int *));
int rpc_is_pipe_ioctl PROTO((u32));
#endif
