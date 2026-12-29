/* smacp.h -- the request as the user-mode ACP sees it (src/acp/smbacp.mar, ACP_FETCH_K / ACP_COMPLETE_K; offsets AR_* there).
 * A request is copied out of the kernel's AIB packet: up to SA_NDESC descriptors with their texts (the window return, the FIB, the name, the
 * result length and string, attribute lists), at longword offsets in data[]. The ACP changes what it wants to hand back (window, FIB, RESL,
 * RES, attributes) in place and calls complete with iost1 set. */
#ifndef SMACP_H
#define SMACP_H

#define SA_NDESC 32
#define SA_DSIZE 3072

struct sa_desc {
    unsigned short count;           /* bytes of text (0: the descriptor is unused) */
    unsigned short off;             /* where the text starts in data[] */
    unsigned char mode;             /* the access-mode byte the executive keeps with the text */
    unsigned char flags;
    unsigned short pad;
};

struct acpreq {
    unsigned long irp;              /* the IRP: the handle to complete it with */
    unsigned short func;            /* IRP$W_FUNC: function code (low 6 bits) and modifiers */
    unsigned short sts;             /* IRP$W_STS */
    unsigned short nd;              /* descriptors copied */
    unsigned short flags;
    unsigned long pid;              /* the requesting process (internal pid) */
    unsigned short unit;            /* the unit the request came on */
    unsigned short pad1;
    unsigned long iost1, iost2;     /* completion: status for the IOSB */
    unsigned long wind;             /* IRP$L_WIND: the window of the open file (0 or 1 when there is none) */
    struct sa_desc d[SA_NDESC];
    unsigned char data[SA_DSIZE];
};
/* offsets as the shim sees them: irp 0, func 4, sts 6, nd 8, flags 10, pid 12, unit 16, iost1 20, iost2 24, d 32, data 288 */

#define SA_F_CREDIT 4               /* acpreq.flags: the shim gives one count of the requester's open file quota (FILCNT) back: an open that returns no window */
#define SA_F_RAW 1                  /* acpreq.flags: not an AIB request (a transfer or a window turn): data[0..95] are the first 96 bytes of the IRP */
#define SA_FCODE(f) ((f) & 0x3f)    /* IO$S_FCODE = 6 */
#define SA_MOD_ACCESS 0x40          /* IO$M_ACCESS */
#define SA_MOD_CREATE 0x80          /* IO$M_CREATE */

/* descriptor indexes of the ACP-QIO standard layout (docs/smb-acp.md) */
#define SA_WINDOW 0
#define SA_FIB 1
#define SA_NAME 2
#define SA_RESL 3
#define SA_RES 4

#endif
