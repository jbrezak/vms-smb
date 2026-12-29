/* smctl.h -- the control interface between SMBCTL and the SMB client ACP (docs/smb-acp.md).
 *
 * The mount parameters: the server, the
 * share, the user, the authentication key (the 16-byte NTLMv2 OWF, key type 0: the password itself never leaves SMBCTL), the
 * caller's flags (trace), the unit, the mounting owner and the client UUID. The replies carry what the ML.* and ST.* records do:
 * server, share, user, the live session flags (connected, negotiated, authenticated, signing, tree), the dialect, health.
 * Never a credential. Same names with the prefix SM_Q_ (request block, MC.*), SM_R_ (reply record, ML.* and ST.*).
 *
 * VMS has no IO.CTL. The control requests are IO$_MODIFY QIOs on a mounted SMAn: unit: the FIB (P1) carries the control code in
 * FIB$W_CNTRLFUNC, P2 describes the request block (input), P3/P4 receive the length and the bytes of the reply (output); the ACP
 * completes them like any ACP-QIO. All multi-byte fields are little endian; the layouts are fixed and versioned. The ACP side is
 * src/acp/smbacp.mar (DO_CONTROL), which mirrors the constants. Portable C: the host tests pack and parse the same blocks. */
#ifndef SMCTL_H
#define SMCTL_H
#include "smbcore.h"

#define SM_CVR          1           /* contract version */
#define SM_K_STATUS     0x5301      /* FIB$W_CNTRLFUNC: reply = one record */
#define SM_K_MOUNTS     0x5302      /* the same record for SHOW MOUNTS */
#define SM_K_MOUNT      0x5303      /* request = mount block, reply = one record */
#define SM_K_TRACE      0x5304      /* request = a word 0/1 in SM_Q_FLAGS of a mount block with no names; not implemented yet */

#define SM_OP_MOUNT     1           /* SM_Q_OPR */
#define SM_KT_OWF       0           /* SM_Q_KTYPE: 16-byte NTLMv2 OWF */
#define SM_KT_ASK       1           /* '*': password acquisition deferred; SMBCTL prompts itself, so never sent */
#define SM_MF_TRACE     0x0001      /* SM_Q_FLAGS */
#define SM_MF_PRIVATE   0x0002      /* SM_Q_FLAGS: a private mount (allocated to the mounting job; no system logical name) */

/* Space of the control path. Nothing is allocated in the driver: the stock ACP$MODIFY FDT routine builds one AIB packet in nonpaged pool for
 * every control QIO (AIB header 0x4C bytes + one 8-byte descriptor per item + the texts: FIB 96, request, RESL 2, reply, plus a mode byte
 * each) and charges it to the caller's BYTLM; the ACP holds one copy of the mount block (SM_Q_SIZE) and builds the reply in a static
 * buffer. Estimates, bytes:
 *     mount block                       216  [MC.SIZ 98]
 *     SHOW MOUNTS record (SM_R_SIZE)    244  [ML.SIZ 90, with the cache counters]
 *     SHOW STATUS record (SM_R_SIZE)    244  [ST.SIZ 122, with the VMSTAT snapshot]
 *     planned: cache counters 12, open grants 8, cache mode and server flags 4, unit statistics 32, arena list 330 [AL.*]
 *     => every record stays under 512; SM_CMX is the contract ceiling for a reply
 * One control QIO at the ceiling therefore costs about 0x4C + 5*8 + 96 + 216 + 2 + 1024 + 5 = 1.5 KB of nonpaged pool for its lifetime
 * (microseconds: it is completed at once). SMBCTL asks with a SM_CMX buffer and takes whatever length the ACP returns (RESL). */
#define SM_CMX          1024        /* largest reply the contract allows */
#define SM_RQMX         512         /* largest request block SMBCTL sends (the mount block is SM_Q_SIZE) */

#define SM_SMX          63          /* longest server name */
#define SM_HMX          63          /* longest share name  */
#define SM_UMX          32          /* longest user name   */
#define SM_KMX          16          /* longest key         */
#define SM_DMX          176         /* the packed server, share, user, key bytes together */

/* the mount block (request of SM_K_MOUNT) */
#define SM_Q_VER        0           /* word: SM_CVR */
#define SM_Q_LEN        2           /* word: SM_Q_SIZE */
#define SM_Q_UNIT       4           /* word: unit number n of SMAn: */
#define SM_Q_OPR        6           /* word: SM_OP_MOUNT */
#define SM_Q_FLAGS      8           /* word: SM_MF_* */
#define SM_Q_SVL        10          /* word: server length */
#define SM_Q_SHL        12          /* word: share length */
#define SM_Q_USL        14          /* word: user length */
#define SM_Q_KYL        16          /* word: key length */
#define SM_Q_KTY        18          /* word: key type */
#define SM_Q_DAT        20          /* server, share, user, key packed in this order, SM_DMX bytes at most */
#define SM_Q_OWN        196         /* long: the mounting process's UIC */
#define SM_Q_UID        200         /* 16 bytes: the client UUID, persistent per node */
#define SM_Q_SIZE       216

/* the reply record (SM_K_STATUS, SM_K_MOUNTS, SM_K_MOUNT) */
#define SM_R_VER        0           /* word */
#define SM_R_LEN        2           /* word: SM_R_SIZE */
#define SM_R_UNIT       4           /* word: unit number */
#define SM_R_CNT        6           /* word: 1 if a mount identity is held, else 0 */
#define SM_R_FLG        8           /* word: SM_S_* session flags */
#define SM_R_DIAL       10          /* word: negotiated SMB dialect (0x0202, 0x0210, 0x0300...), 0 = none yet */
#define SM_R_SVL        12          /* word */
#define SM_R_SHL        14          /* word */
#define SM_R_USL        16          /* word */
#define SM_R_DAT        18          /* server, share, user packed, SM_DMX bytes */
#define SM_R_REQS       194         /* long: ACP-QIO requests handled */
#define SM_R_PID        198         /* long: process id of the ACP */
#define SM_R_UID        202         /* 16 bytes: the client UUID of this connection */
#define SM_R_STAGE      218         /* word: where the connection is (SM_C_*) */
#define SM_R_NTST       220         /* long: the NT status (or SMBC_ST_*) that stopped it, 0 = none */
#define SM_R_ECS        224         /* long: idle-health probes (SMB2 ECHO) sent */
#define SM_R_ECO        228         /* long: probes answered */
#define SM_R_IDL        232         /* long: seconds since an SMB message was last sent or received */
#define SM_R_EIV        236         /* word: probe interval, seconds (idle time before a probe) */
#define SM_R_KAF        238         /* word: bit 0 SO_KEEPALIVE accepted by the socket, bit 1 the TCP options (no-delay, keepalive times) */
#define SM_R_CAP        240         /* long: the server's capabilities from the NEGOTIATE answer (SMB2_GLOBAL_CAP_*: DFS 1, LEASING 2, LARGE_MTU 4, MULTI_CHANNEL 8,
                                     * PERSISTENT_HANDLES 0x10, DIRECTORY_LEASING 0x20, ENCRYPTION 0x40): oplocks and leases depend on them; the dialect is SM_R_DIAL */
#define SM_R_SIZE       244

#define SM_C_IDLE       0           /* SM_R_STAGE (src/lib/client/smbconn.h SC_*) */
#define SM_C_CONNECTING 1
#define SM_C_NEGOTIATE  2
#define SM_C_LOGON      3
#define SM_C_TREE       4
#define SM_C_UP         5
#define SM_C_FAILED     6

#define SM_S_CON        0x0001      /* transport connected    */
#define SM_S_NEG        0x0002      /* protocol negotiated    (ST.NEG) */
#define SM_S_AUT        0x0004      /* session authenticated  (ST.AUT) */
#define SM_S_SGN        0x0008      /* signing enabled        (ST.SGN) */
#define SM_S_TRE        0x0010      /* tree connected         (ST.TRE) */
#define SM_S_GUE        0x0020      /* guest session          (ST.GUE) */
#define SM_S_NUL        0x0040      /* anonymous session      (ST.NUL) */
#define SM_S_ENC        0x0080      /* encryption             (ST.ENC) */
#define SM_S_HLT        0x1000      /* idle-health probe says disconnected (ML.HLT) */
#define SM_S_F11        0x2000      /* the server announced Files-11 versions (ML.F11) */
#define SM_S_PRV        0x0100      /* the unit is a private mount */
#define SM_S_TRC        0x4000      /* trace is on for this unit (ML.TRC) */

/* a decoded reply record */
struct sm_rec {
    unsigned unit, count, flags, dialect, stage;
    unsigned long reqs, pid, ntstatus;
    unsigned long echos_sent, echos_ok, idle;       /* idle-health probes (flag SM_S_HLT is the verdict) */
    unsigned echo_iv, kaf;
    unsigned long caps;                             /* the server's SMB2_GLOBAL_CAP_* */
    char server[SM_SMX + 1], share[SM_HMX + 1], user[SM_UMX + 1];
    unsigned char uuid[16];
};

/* helpers (src/lib/smctl.c) */
unsigned smctl_pack_mount PROTO((unsigned char *, unsigned, const char *, const char *, const char *, const unsigned char *, unsigned long, const unsigned char *, unsigned));
                                    /* block, unit, server, share, user, owf (16, or 0 for none), owner UIC, uuid (16), flags -> SM_Q_SIZE, 0 on a bad argument */
int smctl_parse_record PROTO((const unsigned char *, unsigned, struct sm_rec *));
void smctl_volume_label PROTO((const char *, const char *, char *));   /* server, share -> the 12-character volume label: the first 12 characters of the share, upper case, blank padded (NUL at 12) */
int smctl_split_unc PROTO((const char *, char *, char *));      /* "//server/share" (or \\server\share) -> server, share; 1 ok */
#define SM_LNMX         160         /* room for a logical name made by smctl_logical_name */
#define SM_LNM_SEP      '-'         /* between the host and the share in SMB$HOST-SHARE (a dot cannot be used as a DCL device name, a hyphen can: docs/smb-acp.md) */
int smctl_logical_name PROTO((const char *, const char *, char *));   /* server (may carry :port), share -> "SMB$HOST-SHARE": the system logical name the ACP defines for a mount; 0 if there is no host or share */
void smctl_make_uuid PROTO((unsigned char *));                  /* a fresh random-looking RFC 4122 version 4 UUID (time, process; not for secrets) */
int smctl_uuid_text PROTO((const unsigned char *, char *));     /* 16 bytes -> 36 chars + NUL */
int smctl_uuid_parse PROTO((const char *, unsigned char *));    /* 36 chars -> 16 bytes; 1 ok */

#endif
