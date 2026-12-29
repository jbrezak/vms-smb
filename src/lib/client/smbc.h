/* smbc.h -- asynchronous SMB 2.0.2 client engine ("sans-I/O").
 *
 * Design rules (docs/smb-acp.md section 7), rules:
 *   - Asynchronous from the start. No call blocks. Every operation builds a request, records it in the request table under its
 *     MessageId BEFORE it is sent, and returns at once; the answer is routed by MessageId to the request's completion function.
 *   - The engine does no I/O. The caller moves bytes: smbc_out_pending/smbc_out_consumed (bytes to write to the TCP stream),
 *     smbc_input (bytes read from it, any amount, frames may be split or coalesced), smbc_tick (the clock, for deadlines).
 *     The same engine is driven by select() on the host and by $QIO completion ASTs in the VMS ACP.
 *   - A multi-message operation (logon: NTLM type 1 -> challenge -> type 3) is a chain of completion functions: each link sends
 *     the next one and returns; the user's function runs once, at the end.
 *   - No malloc: the request table and the buffers are fixed and supplied by the caller.
 *   - A request slot is released BEFORE its completion function runs, so the function can issue the next request at once
 *    . The completion function gets a private copy of the request record;
 *     pointers into the frame (body, data) are valid only during the call.
 * Dialects: the NEGOTIATE offers 2.0.2, 2.1, 3.0 and 3.0.2 (not 3.1.1; docs/smb-acp.md); 3.x signs with AES-128-CMAC under
 *   the key derived from the session key (SP 800-108), earlier dialects with HMAC-SHA256; SMB 3 encryption is refused, never ignored.
 * Calls return 0 or a negative SMBC_* code; results and wire statuses arrive in the completion function.
 */
#ifndef SMBC_H
#define SMBC_H
#include "smbcore.h"

#define SMBC_MAXREQ 32                  /* requests in flight (credits are the real limit) */

/* return codes of the operations */
#define SMBC_OK 0
#define SMBC_NOSLOT (-1)                /* request table full */
#define SMBC_NOCREDIT (-2)              /* the server has granted no credit for another request: retry after a completion */
#define SMBC_NOSPACE (-3)               /* output buffer full: let the caller drain it (smbc_out_consumed) and retry */
#define SMBC_BADSTATE (-4)              /* wrong phase (no session yet, already negotiated, ...) */
#define SMBC_BADARG (-5)
#define SMBC_PROTOCOL (-6)              /* smbc_input: the stream is not SMB2 (the connection must be dropped) */

/* statuses the engine makes up (never on the wire) */
#define SMBC_ST_TIMEOUT 0xc00000b5UL            /* STATUS_IO_TIMEOUT */
#define SMBC_ST_CLOSED 0xc000020cUL             /* STATUS_CONNECTION_DISCONNECTED */
#define SMBC_ST_BADHOST 0xc00000beUL            /* STATUS_BAD_NETWORK_PATH: the host name did not resolve */
#define SMBC_ST_REFUSED 0xc0000236UL            /* STATUS_CONNECTION_REFUSED */
#define SMBC_ST_UNREACH 0xc000023dUL            /* STATUS_HOST_UNREACHABLE */
#define SMBC_ST_ENCRYPT 0xc00000bbUL            /* STATUS_NOT_SUPPORTED: the server or the share requires SMB 3 encryption */
#define SMBC_ST_SIGNATURE 0xc000a000UL          /* STATUS_INVALID_SIGNATURE */
#define SMBC_ST_BADREPLY 0xc000000dUL           /* the answer did not parse */

/* commands */
#define SMBC_NEGOTIATE 0
#define SMBC_SESSION_SETUP 1
#define SMBC_LOGOFF 2
#define SMBC_TREE_CONNECT 3
#define SMBC_TREE_DISCONNECT 4
#define SMBC_CREATE 5
#define SMBC_CLOSE 6
#define SMBC_FLUSH 7
#define SMBC_READ 8
#define SMBC_WRITE 9
#define SMBC_CANCEL 12
#define SMBC_ECHO 13
#define SMBC_IOCTL 11
#define SMBC_QUERY_DIRECTORY 14
#define SMBC_QUERY_INFO 16
#define SMBC_SET_INFO 17

/* CREATE: dispositions, options, access */
#define SMBC_FILE_SUPERSEDE 0UL
#define SMBC_FILE_OPEN 1UL
#define SMBC_FILE_CREATE 2UL
#define SMBC_FILE_OPEN_IF 3UL
#define SMBC_FILE_OVERWRITE 4UL
#define SMBC_FILE_OVERWRITE_IF 5UL
#define SMBC_OPT_DIRECTORY 0x01UL
#define SMBC_OPT_NON_DIRECTORY 0x40UL
#define SMBC_SHARE_READ 1UL                 /* ShareAccess: what other opens may do while this one lasts */
#define SMBC_SHARE_WRITE 2UL
#define SMBC_SHARE_DELETE 4UL
#define SMBC_SHARE_ALL 7UL
#define SMBC_OPT_DELETE_ON_CLOSE 0x1000UL
#define SMBC_ACC_READ 0x00120089UL              /* read data, read EA, read attributes, read control, synchronize */
#define SMBC_ACC_WRITE 0x00120116UL             /* write data, append, write EA/attributes, read control, synchronize */
#define SMBC_ACC_ALL 0x001f01ffUL
#define SMBC_ACC_DELETE 0x00010000UL

/* QUERY_DIRECTORY flags */
#define SMBC_DIR_RESTART 0x01

/* What an operation delivers (the fields that apply to its command). */
struct smbc_res {
    u32 tid;                    /* TREE_CONNECT: the tree id */
    u32 share_flags;            /* TREE_CONNECT: ShareFlags (SMB2_SHAREFLAG_*) */
    u8 fid[16];                 /* CREATE: the file id */
    u32 size_lo, size_hi;       /* CREATE: end of file */
    u32 ctime_lo, ctime_hi, wtime_lo, wtime_hi;   /* CREATE: creation and last write time (FILETIME) */
    u32 attrs, action;          /* CREATE: file attributes, create action */
    const u8 *data;             /* READ: the bytes; QUERY_DIRECTORY, QUERY_INFO: the entries/information (valid during the call only) */
    unsigned datalen;
    u32 count;                  /* WRITE: bytes written; READ: the same as datalen */
};

struct smbc;
struct smbc_req;
typedef void (*smbc_cb) PROTO((struct smbc *, struct smbc_req *));

struct smbc_req {
    int used;
    unsigned cmd;
    u32 mid_lo, mid_hi;         /* MessageId */
    unsigned long deadline;     /* milliseconds on the smbc_tick clock */
    smbc_cb cb;                 /* the user's completion function */
    void *user;
    void (*h) PROTO((struct smbc *, struct smbc_req *));   /* internal link of a chain (runs before cb) */
    int stage;
    u32 status;                 /* NT status of the answer (or an SMBC_ST_* value) */
    struct smbc_res res;
    const u8 *frame; unsigned frame_len;    /* the whole answer, header included (valid during the call only) */
};

struct smbc_logon {             /* the NTLM exchange in progress */
    char user[64], domain[64];
    u8 ntowf[16];
    u8 key[16];                 /* the session key, once type 3 has been built */
    int key_ready;
    int mic_kx;                 /* the session key is the exported (random) one: the mechListMIC checksum is encrypted */
    u8 t1[48]; unsigned t1n;    /* the NEGOTIATE message sent: the MIC of the AUTHENTICATE covers it */
    smbc_cb cb; void *user_arg;
};

struct smbc {
    /* buffers supplied by the caller */
    u8 *in; unsigned in_cap, in_len;
    u8 *out; unsigned out_cap, out_len, out_off;
    /* clock and policy */
    unsigned long now;
    unsigned long timeout_ms;   /* per request, default 30000 */
    unsigned want_credits;      /* CreditRequest per message, default 4 */
    int want_sign;              /* ask for signing (SecurityMode "required") */
    int (*random) PROTO((void *, u8 *, unsigned));
    void *random_ctx;
    /* connection state */
    int negotiated, authenticated, closed;
    unsigned dialect, server_secmode;
    unsigned dialect_max;       /* the highest dialect offered: 0x0302 (default), 0x0210 or 0x0202 */
    u8 guid[16]; int have_guid; /* the ClientGuid (smbc_set_guid); random per connection if not set */
    u32 max_read, max_write, max_trans;
    u32 credits;                /* granted and not yet used */
    u32 next_mid;               /* low word of the next MessageId (the high word stays 0: 4 billion messages) */
    u32 sess_lo, sess_hi;
    u8 sess_key[16];            /* the authenticated session key */
    u8 sign_key[16];            /* the key messages are signed with: the session key (before 3.0) or the key derived from it (3.x, AES-CMAC) */
    int signing;                /* messages are signed */
    struct smbc_logon logon;
    struct smbc_req req[SMBC_MAXREQ];
    u32 last_mid;               /* MessageId of the request most recently issued (for smbc_cancel) */
    /* a compound being built (smbc_compound_begin .. smbc_compound_end): members are packed into one frame, 8-byte aligned, related to the first */
    int cmp;
    unsigned cmp_n, cmp_len;                    /* members so far, bytes of the frame so far (without the 4-byte frame header) */
    u8 *cmp_frame;
    unsigned cmp_off[4], cmp_mlen[4], cmp_slot[4];
    /* the server (smbc_negotiate answer): kept for the mount (docs/smb-acp.md; leases and oplocks need the capabilities) */
    u32 server_caps;            /* SMB2_GLOBAL_CAP_*: DFS 1, LEASING 2, LARGE_MTU 4, MULTI_CHANNEL 8, PERSISTENT_HANDLES 0x10, DIRECTORY_LEASING 0x20, ENCRYPTION 0x40 */
    u8 server_guid[16];
    /* counters (tests, diagnostics) */
    unsigned long sent, received, inflight_peak;
};

void smbc_init PROTO((struct smbc *, u8 *, unsigned, u8 *, unsigned));
void smbc_set_guid PROTO((struct smbc *, const u8 *));              /* the persistent client UUID, 16 bytes in canonical RFC 4122 order (sent as the mixed-endian ClientGuid; servers keep state per GUID) */
void smbc_set_random PROTO((struct smbc *, int (*) PROTO((void *, u8 *, unsigned)), void *));

/* the I/O side */
unsigned smbc_out_pending PROTO((struct smbc *, const u8 **));     /* bytes waiting to be written (0: none) */
void smbc_out_consumed PROTO((struct smbc *, unsigned));            /* the caller wrote n of them */
int smbc_input PROTO((struct smbc *, const u8 *, unsigned));        /* bytes read from the stream; completion functions run from here */
void smbc_tick PROTO((struct smbc *, unsigned long));               /* the clock (ms); expired requests complete with SMBC_ST_TIMEOUT */
void smbc_closed PROTO((struct smbc *));                            /* the stream ended: every request completes with SMBC_ST_CLOSED */
unsigned smbc_inflight PROTO((const struct smbc *));

/* operations */
int smbc_negotiate PROTO((struct smbc *, smbc_cb, void *));
int smbc_logon PROTO((struct smbc *, const char *, const char *, const char *, smbc_cb, void *));
int smbc_logon_owf PROTO((struct smbc *, const char *, const char *, const u8 *, smbc_cb, void *));   /* with the NT hash (16 bytes) instead of the password */
int smbc_logoff PROTO((struct smbc *, smbc_cb, void *));
int smbc_tree_connect PROTO((struct smbc *, const char *, smbc_cb, void *));         /* "\\\\host\\share" */
int smbc_tree_disconnect PROTO((struct smbc *, u32, smbc_cb, void *));
int smbc_create PROTO((struct smbc *, u32, const char *, u32, u32, u32, smbc_cb, void *));   /* tid, path, access, disposition, options */
int smbc_create_share PROTO((struct smbc *, u32, const char *, u32, u32, u32, u32, smbc_cb, void *));   /* the same with a ShareAccess (smbc_create: SMBC_SHARE_ALL) */
int smbc_create_ea PROTO((struct smbc *, u32, const char *, u32, u32, u32, const u8 *, unsigned, smbc_cb, void *));   /* the same with an ExtA create context (an EA list); tests of the server's EA policy */
int smbc_close PROTO((struct smbc *, u32, const u8 *, smbc_cb, void *));
int smbc_read PROTO((struct smbc *, u32, const u8 *, u32, u32, u32, smbc_cb, void *));       /* tid, fid, offset lo, hi, length */
int smbc_write PROTO((struct smbc *, u32, const u8 *, u32, u32, const u8 *, u32, smbc_cb, void *));   /* tid, fid, offset lo, hi, data, length */
int smbc_flush PROTO((struct smbc *, u32, const u8 *, smbc_cb, void *));
int smbc_querydir PROTO((struct smbc *, u32, const u8 *, const char *, int, smbc_cb, void *));      /* tid, fid, pattern, flags */
int smbc_query_info PROTO((struct smbc *, u32, const u8 *, unsigned, unsigned, u32, smbc_cb, void *));   /* tid, fid, InfoType, class, output length */
/* Compound requests: operations issued between begin and end travel in ONE frame (one TCP segment, one round trip) as related operations: the
 * second and later may use smbc_related_fid for the file id (the one the first CREATE returns). Each operation still has its own MessageId and
 * completion function. If any call in between fails, smbc_compound_abort() takes the whole compound back (nothing was sent). */
extern const u8 smbc_related_fid[16];
int smbc_compound_begin PROTO((struct smbc *));
int smbc_compound_end PROTO((struct smbc *));
void smbc_compound_abort PROTO((struct smbc *));
/* IOCTL / FSCTL: tid, fid, control code, input, input length, largest output wanted. The output (valid in the completion function) is res.data/datalen;
 * a pipe answer that did not fit completes with STATUS_BUFFER_OVERFLOW (0x80000005) and the part that did. */
#define SMBC_FSCTL_PIPE_TRANSCEIVE 0x0011c017UL
int smbc_ioctl PROTO((struct smbc *, u32, const u8 *, u32, const u8 *, unsigned, u32, smbc_cb, void *));
/* SET_INFO: tid, fid, InfoType (1 file), class, the information, its length. Classes used by the file system client: 4 basic (times, attributes), 10 rename
 * (FILE_RENAME_INFORMATION: ReplaceIfExists byte, 7 reserved, RootDirectory 8, FileNameLength 4, UTF-16 name), 13 disposition (1 byte: delete on close),
 * 15 full EA (the list of entries of QUERY_INFO class 15), 19 allocation, 20 end of file (8 bytes). */
int smbc_set_info PROTO((struct smbc *, u32, const u8 *, unsigned, unsigned, const u8 *, u32, smbc_cb, void *));
#define SMBC_INFO_BASIC 4
#define SMBC_INFO_RENAME 10
#define SMBC_INFO_DISPOSITION 13
#define SMBC_INFO_FULL_EA 15
#define SMBC_INFO_ALLOCATION 19
#define SMBC_INFO_EOF 20
int smbc_echo PROTO((struct smbc *, smbc_cb, void *));
int smbc_cancel PROTO((struct smbc *, u32));                        /* by MessageId; the request still completes (usually STATUS_CANCELLED) */

/* directory entries (FileBothDirectoryInformation, class 3) */
struct smbc_dirent {
    char name[260];
    u32 size_lo, size_hi, attrs;
    u32 ctime_lo, ctime_hi, wtime_lo, wtime_hi;      /* creation and last write time, FILETIME (100 ns since 1601) */
};
int smbc_dir_next PROTO((const u8 **, unsigned *, struct smbc_dirent *));   /* 1 entry, 0 no more, -1 malformed */

/* file system size information (InfoType 2): class 3 FileFsSizeInformation, class 7 FileFsFullSizeInformation */
#define SMBC_FSINFO 2
#define SMBC_FS_SIZE 3
#define SMBC_FS_FULLSIZE 7
struct smbc_fssize {
    u32 total_lo, total_hi;     /* allocation units on the volume */
    u32 avail_lo, avail_hi;     /* available to the caller (FULLSIZE) or available (SIZE) */
    u32 spau, bps;              /* sectors per allocation unit, bytes per sector */
};
int smbc_fssize_parse PROTO((const u8 *, unsigned, int, struct smbc_fssize *));   /* 0 ok, -1 short/odd */

/* ---- smbc_srvsvc.c: share enumeration over the IPC$ srvsvc pipe (SMBCTL SHOW SHARES) ----
 * srvsvc_enum_shares opens the pipe on the IPC$ tree `tid`, binds, calls NetrShareEnum (level 1) and closes the pipe; `done` runs once, with e->status
 * ST_OK or what stopped it (an NT status or SRV_ST_*), e->share[0..n) the shares (type: 0 disk, 1 print queue, 2 device, 3 IPC, + 0x80000000 for a
 * special/hidden one), e->total what the server has, e->werror the RPC return value (0, or 234 more data). */
#define SRV_MAX 64
#define SRV_ST_BADREPLY 0xc000000dUL            /* the answer did not parse */
#define SRV_ST_FAULT 0xc0000001UL               /* the server answered with an RPC FAULT PDU */
#define SRV_ST_FRAGMENT 0xc0000002UL            /* a fragmented answer (not supported) */
#define SRV_ST_REFUSED 0xc0000022UL             /* the BIND was not accepted */
#define SRV_ST_WERROR 0xc0000003UL              /* the call returned a Win32 error (e->werror, 5 = access denied) */
struct srv_share { char name[80], comment[120]; u32 type; };
struct srv_enum;
typedef void (*srv_cb) PROTO((struct smbc *, struct srv_enum *));
struct srv_enum {
    struct srv_share share[SRV_MAX];
    unsigned n;
    u32 total, werror, status;
    u32 tid; u8 fid[16]; int opened;
    char server[72];
    srv_cb done; void *user;
};
int srvsvc_enum_shares PROTO((struct smbc *, u32, const char *, struct srv_enum *, srv_cb, void *));

/* ---- smbc_auth.c: NTLMv2 client over SPNEGO ---- */
int smbc_ntowf PROTO((const char *, u8 *));
unsigned smbc_ntlm_type1 PROTO((u8 *));
int smbc_ntlm_type3 PROTO((const u8 *, unsigned, const u8 *, unsigned, const char *, const char *, const u8 *,
    int (*) PROTO((void *, u8 *, unsigned)), void *, u8 *, unsigned, unsigned *, u8 *));
unsigned smbc_spnego_init PROTO((u8 *, const u8 *, unsigned));
unsigned smbc_spnego_resp PROTO((u8 *, const u8 *, unsigned));
unsigned smbc_spnego_resp_mic PROTO((u8 *, const u8 *, unsigned, const u8 *));
void smbc_mechlist_mic PROTO((const u8 *, int, int, u8 *));
int smbc_spnego_server_mic PROTO((const u8 *, unsigned, u8 *));
int smbc_spnego_unwrap PROTO((const u8 *, unsigned, const u8 **, unsigned *));
#endif
