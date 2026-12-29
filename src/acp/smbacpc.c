/* smbacpc.c -- the user-mode part of the SMB client ACP (docs/smb-acp.md). Runs in the process SMBMOUNT creates; the kernel-mode
 * part is the shim in smbacp.mar (ACP_ATTACH_K, ACP_FETCH_K, ACP_COMPLETE_K, ACP_DONE_K), called through $CMKRNL. This program never
 * touches a kernel structure: it gets a copy of each request (struct acpreq, src/acp/smacp.h), answers it, and hands the copy back.
 * Mount and dismount requests never get here (the shim answers them). The logical name SMB$<host>-<share> (system table, executive mode) names the
 * unit while it is mounted: defined when the connection comes up (check_pending), removed when the last volume is gone (main). Request handling so far:
 *   IO$_ACCESS    the lookup of 000000.DIR;1 in the MFD (4,4,0): the first request RMS makes for SMA0:[000000]; anything else NOSUCHFILE
 *   IO$_MODIFY    the SMBCTL control interface (src/lib/smctl.h): SM_K_MOUNT, SM_K_MOUNTS, SM_K_STATUS
 * The SMB connection (build/host/smbc*.c, src/lib/client/smbconn.c) runs on $QIO ASTs; the mainline never polls. Plain K&R C for DEC C V6.4. */
#include "smbcore.h"
#include "smctl.h"
#include "smacp.h"
#include "smbconn.h"
#include "smbfs.h"
#include <starlet>
#include <ssdef.h>
#include <iodef.h>
#include <jpidef.h>
#include <lnmdef.h>
#include <descrip.h>
#include <stdlib.h>
#include <stdarg.h>

extern int KLOG_LOCK();
extern int ACP_ATTACH_K();
extern int ACP_FETCH_K();
extern int ACP_COMPLETE_K();
extern int ACP_DONE_K();
extern int ACP_SETSIZE_K();
extern int ACP_SETDEV_K();
extern int ACP_NEWWIN_K();
extern int ACP_FREEWIN_K();
extern int ACP_COPYOUT_K();
extern int ACP_COPYIN_K();

static struct acpreq req;
static unsigned char id_rec[SM_Q_SIZE];
static int id_set;
static unsigned long requests, my_pid;
struct sconn conn;                                      /* the SMB connection of the one mount (one unit for now) */
static struct acpreq pend;                              /* the SM_K_MOUNT request, held until the connection is up or failed */
static int pend_valid, rng_ready;

static long
kcall(fn, arg)
int (*fn)();
unsigned long arg;
{
    unsigned long args[2];
    args[0] = arg ? 1 : 0; args[1] = arg;
    return sys$cmkrnl(fn, args);
}

static void
w16(p, v)
unsigned char *p;
unsigned long v;
{
    p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8);
}

static void
w32(p, v)
unsigned char *p;
unsigned long v;
{
    w16(p, v & 0xffffUL); w16(p + 2, (v >> 16) & 0xffffUL);
}

static unsigned long
r16(p)
const unsigned char *p;
{
    return (unsigned long)p[0] | ((unsigned long)p[1] << 8);
}

unsigned char *
acp_text(r, i)
struct acpreq *r;
int i;
{
    return r->data + r->d[i].off;
}

static unsigned char *
text(r, i)
struct acpreq *r;
int i;
{
    return r->data + r->d[i].off;
}

/* The executive takes one count of the requester's open file quota (JIB$W_FILCNT) for every open or create (a function with IO$M_ACCESS or IO$M_CREATE) and
 * leaves the giving back to the ACP (measured on vax: a failed open, a directory or attribute open that has no window and the close of an open file each
 * left the count one lower for good until the process ended, and the FTP login of a user ran out at 300 files: SYSTEM-F-EXQUOTA). The shim gives one count
 * back with the completion of an open that failed or gave no window, and of the DEACCESS of a window. */
static void
acp_credit(r, status, win)
struct acpreq *r;
unsigned long status, win;
{
    if ((SA_FCODE(r->func) == IO$_ACCESS || SA_FCODE(r->func) == IO$_CREATE) && (r->func & (SA_MOD_ACCESS | SA_MOD_CREATE)) && (!(status & 1) || !win))
        r->flags |= SA_F_CREDIT;
    else if (SA_FCODE(r->func) == IO$_DEACCESS && r->wind > 1UL && (status & 1))
        r->flags |= SA_F_CREDIT;
}

/* the window return (descriptor 0) is zero unless this ACP opens files; the executive copies it to CCB$L_WIND when it completes the request */
void
acp_complete(r, status)
struct acpreq *r;
unsigned long status;
{
    if (r->nd > SA_WINDOW && r->d[SA_WINDOW].count >= 4) {
        /* the window return goes to CCB$L_WIND: a request on a channel that has a window (MODIFY, an attribute read) must hand it back, a zero would close the file
         * under RMS; only a DEACCESS and a request that has no window return zero */
        unsigned long w = (r->wind > 1 && SA_FCODE(r->func) != IO$_DEACCESS) ? r->wind : 0UL;
        w32(text(r, SA_WINDOW), w);
    }
    acp_credit(r, status, (r->wind > 1UL && SA_FCODE(r->func) != IO$_DEACCESS) ? r->wind : 0UL);
    acp_trace("DONE func %04X status %08lX flags %u wind %08lX", (unsigned)r->func, status, (unsigned)r->flags, r->wind);
    r->iost1 = status;
    kcall(ACP_COMPLETE_K, (unsigned long)r);
}

/* MOUNT /TRACE: one line per request in SYS$MANAGER:SMBnACP.LOG (what RMS sent, what the ACP answered) */
static FILE *trace_f;

void
acp_trace(const char *fmt, ...)
{
    va_list ap;
    if (!(id_set && (id_rec[SM_Q_FLAGS] & 1))) return;
    if (!trace_f) {
        char name[60];
        sprintf(name, "SYS$MANAGER:SMB%uACP.LOG", (unsigned)r16(id_rec + SM_Q_UNIT));
        trace_f = fopen(name, "w", "shr=get");
        if (!trace_f) return;
    }
    va_start(ap, fmt);
    vfprintf(trace_f, fmt, ap);
    va_end(ap);
    fputc('\n', trace_f); fflush(trace_f); fsync(fileno(trace_f));                   /* (RMS buffers a sequential file: the reader sees it only after the $FLUSH) */
}

/* the server's dialect and capabilities where DCL and the driver can see them: UCB$L_DEVDEPEND = dialect << 16 | capabilities (F$GETDVI "DEVDEPEND") */
static void
publish_server()
{
    unsigned long args[2];
    args[0] = 1; args[1] = ((unsigned long)conn.c.dialect << 16) | (conn.c.server_caps & 0xffffUL);
    sys$cmkrnl(ACP_SETDEV_K, args);
}

/* the volume size from the server's file system information -> SHOW DEVICE (UCB$L_MAXBLOCK, VCB$L_FREE) */
void
acp_setsize(total, nfree)
unsigned long total, nfree;
{
    unsigned long args[3];
    args[0] = 2; args[1] = total; args[2] = nfree;
    sys$cmkrnl(ACP_SETSIZE_K, args);
}

/* an open file: its FCB and window in the kernel (docs/smb-acp.md); the window address goes back to the caller in the window descriptor */
long
acp_newwin(fid_num, fid_seq, blocks, pid, win, access)
unsigned long fid_num, fid_seq, blocks, pid, *win, access;
{
    unsigned long args[7];
    args[0] = 6; args[1] = fid_num; args[2] = fid_seq; args[3] = blocks; args[4] = pid; args[5] = (unsigned long)win; args[6] = access;
    return sys$cmkrnl(ACP_NEWWIN_K, args);
}

void
acp_freewin(win)
unsigned long win;
{
    unsigned long args[2];
    args[0] = 1; args[1] = win;
    sys$cmkrnl(ACP_FREEWIN_K, args);
}

/* the data of a read goes into the caller's buffer (kernel: IOC$MOVTOUSER through the IRP's page table entries) */
long
acp_copyout(irp, buf, len)
unsigned long irp, len;
unsigned char *buf;
{
    unsigned long args[4];
    args[0] = 3; args[1] = irp; args[2] = (unsigned long)buf; args[3] = len;
    return sys$cmkrnl(ACP_COPYOUT_K, args);
}

/* the data of a write out of the caller's buffer (kernel: IOC$MOVFRUSER) */
long
acp_copyin(irp, buf, len)
unsigned long irp, len;
unsigned char *buf;
{
    unsigned long args[4];
    args[0] = 3; args[1] = irp; args[2] = (unsigned long)buf; args[3] = len;
    return sys$cmkrnl(ACP_COPYIN_K, args);
}

/* complete a transfer: the IOSB gets the status and the byte count (high word of the first longword) */
void
acp_complete_xfer(r, status, count)
struct acpreq *r;
unsigned long status, count;
{
    acp_trace("DONE xfer irp %08lX status %08lX bytes %lu", r->irp, status, count);
    r->iost1 = (status & 0xffffUL) | ((count & 0xffffUL) << 16);
    kcall(ACP_COMPLETE_K, (unsigned long)r);
}

/* complete with a window in the window return (descriptor 0): the stock FDT copies it to CCB$L_WIND */
void
acp_complete_win(r, status, win)
struct acpreq *r;
unsigned long status, win;
{
    if (r->nd > SA_WINDOW && r->d[SA_WINDOW].count >= 4) w32(text(r, SA_WINDOW), win);
    acp_credit(r, status, win);
    acp_trace("DONE func %04X status %08lX window %08lX (fib flags %u nd %u)", (unsigned)r->func, status, win, (unsigned)r->d[1].flags, (unsigned)r->nd);
    r->iost1 = status;
    kcall(ACP_COMPLETE_K, (unsigned long)r);
}

static void
complete(r, status)
struct acpreq *r;
unsigned long status;
{
    acp_complete(r, status);
}

static void
do_access(r)
struct acpreq *r;
{
    unsigned char *fib;
    if (fs_access(r)) return;                            /* the SMB-backed file system took it (the connection is up) */
    if (id_set && conn.state != SC_UP) { complete(r, SS$_LINKDISCON); return; }       /* the mount's connection is gone: say so, not "no such file" */
    if (r->nd <= SA_NAME || r->d[SA_NAME].count != 12 || memcmp(text(r, SA_NAME), "000000.DIR;1", 12) || r->d[SA_FIB].count < 16) {
        complete(r, SS$_NOSUCHFILE);
        return;
    }
    fib = text(r, SA_FIB);
    fib[4] = 4; fib[5] = 0; fib[6] = 4; fib[7] = 0; fib[8] = 0; fib[9] = 0;      /* FIB$W_FID = (4,4,0) */
    complete(r, SS$_NORMAL);
}

/* ---- the control interface ------------------------------------------------------------------------------ */

static void
build_record(r, rec)
struct acpreq *r;
unsigned char *rec;
{
    unsigned sl = 0, hl = 0, ul = 0;
    unsigned fl = 0;
    memset(rec, 0, SM_R_SIZE);
    w16(rec + SM_R_VER, SM_CVR); w16(rec + SM_R_LEN, SM_R_SIZE);
    w16(rec + SM_R_UNIT, r->unit); w16(rec + SM_R_CNT, id_set ? 1 : 0);
    w32(rec + SM_R_REQS, requests); w32(rec + SM_R_PID, my_pid);
    if (id_set) {
        sl = (unsigned)r16(id_rec + SM_Q_SVL); hl = (unsigned)r16(id_rec + SM_Q_SHL); ul = (unsigned)r16(id_rec + SM_Q_USL);
        if (id_rec[SM_Q_FLAGS] & 1) fl |= SM_S_TRC;
        if (id_rec[SM_Q_FLAGS] & SM_MF_PRIVATE) fl |= SM_S_PRV;
        if (conn.state != SC_IDLE) {
            if (conn.fd >= 0) fl |= SM_S_CON;
            if (conn.c.negotiated) fl |= SM_S_NEG;
            if (conn.c.authenticated) fl |= SM_S_AUT;
            if (conn.c.signing) fl |= SM_S_SGN;
            if (conn.state == SC_UP || conn.was_up) fl |= SM_S_TRE;                        /* a lost mount stays "connected" in the flags ... */
            if (conn.hlt || (conn.state == SC_FAILED && conn.was_up)) fl |= SM_S_HLT;      /* ... with the health verdict "disconnected" */
            w32(rec + SM_R_ECS, conn.echos_sent); w32(rec + SM_R_ECO, conn.echos_ok);
            w32(rec + SM_R_IDL, conn.last_act && conn.state == SC_UP ? (sconn_now() - conn.last_act) / 1000UL : 0);
            w16(rec + SM_R_EIV, conn.echo_ms / 1000UL); w16(rec + SM_R_KAF, conn.kaf);
            w32(rec + SM_R_CAP, conn.c.server_caps);
            w16(rec + SM_R_DIAL, conn.c.dialect);
            w16(rec + SM_R_STAGE, conn.state);
            w32(rec + SM_R_NTST, conn.ntstatus);
        }
        w16(rec + SM_R_FLG, fl);
        w16(rec + SM_R_SVL, sl); w16(rec + SM_R_SHL, hl); w16(rec + SM_R_USL, ul);
        memcpy(rec + SM_R_DAT, id_rec + SM_Q_DAT, sl + hl + ul);                  /* the names, never the key that follows them */
        memcpy(rec + SM_R_UID, id_rec + SM_Q_UID, 16);
    }
}

/* begin the connection described by id_rec; 0 if it cannot even start (the failure is in conn) */
static int
start_connection()
{
    char server[SM_SMX + 1], share[SM_HMX + 1], user[SM_UMX + 1];
    unsigned sl = (unsigned)r16(id_rec + SM_Q_SVL), hl = (unsigned)r16(id_rec + SM_Q_SHL), ul = (unsigned)r16(id_rec + SM_Q_USL), kl = (unsigned)r16(id_rec + SM_Q_KYL);
    unsigned char owf[16];
    memset((char *)&conn, 0, sizeof(conn));
    conn.fd = -1;
    memcpy(server, id_rec + SM_Q_DAT, sl); server[sl] = 0;
    memcpy(share, id_rec + SM_Q_DAT + sl, hl); share[hl] = 0;
    memcpy(user, id_rec + SM_Q_DAT + sl + hl, ul); user[ul] = 0;
    memset(owf, 0, sizeof(owf));
    if (kl == 16) memcpy(owf, id_rec + SM_Q_DAT + sl + hl + ul, 16);
    if (!ul || kl != 16) { conn.state = SC_FAILED; conn.ntstatus = 0xC000006DUL; return 0; }      /* anonymous/guest mounts: not yet */
    if (!rng_ready) {
        if (!getenv("SMBD_ENTROPY_SOURCE") && !getenv("SMBC$ENTROPY")) putenv("SMBD_ENTROPY_SOURCE=SYS$SYSDEVICE:[TCPIP$SMB]SEED.HEX");
        else if (getenv("SMBC$ENTROPY")) { static char env[200]; sprintf(env, "SMBD_ENTROPY_SOURCE=%.160s", getenv("SMBC$ENTROPY")); putenv(env); }
        rng_ready = smb_random_init();
        if (!rng_ready) { conn.state = SC_FAILED; conn.ntstatus = 0xC0000001UL; return 0; }
    }
    {   char *colon = strchr(server, ':');                                              /* //host:port/share (a test server on another port) */
        int port = 445;
        if (colon) { port = atoi(colon + 1); *colon = 0; if (port <= 0 || port > 65535) port = 445; }
        if (sconn_start(&conn, server, port, share, user, owf, id_rec + SM_Q_UID) < 0) { memset(owf, 0, sizeof(owf)); return 0; }
    }
    memset(owf, 0, sizeof(owf));
    return 1;
}

/* ---- the system logical name SMB$<short host>-<share> = SMAn: (docs/smb-acp.md) ----------------------------------------------------------------
 * Defined when the mount's connection is up, deleted when the unit is dismounted. An existing name that translates to something else is redefined (a stale
 * one of an earlier mount, or of another unit of the same share: the newest mount wins); the delete takes the name away only while it still translates to
 * this unit, so the dismount of the older of two mounts of one share does not remove the newer's name. The ACP runs with every privilege (SYSNAM). The name
 * is made in EXECUTIVE mode like the logicals the installers define: a $CRELNM from user mode would make a user-mode name, so the work is done by lnm_exec()
 * called through $CMEXEC. */
static char lnm_name[SM_LNMX + 1];                      /* "" when none was defined */
static char lnm_value[16];                              /* SMAn: */

struct lnmop { int op; const char *name, *value; unsigned long sts; int changed; };

static int
lnm_exec(o)                                             /* runs in executive mode */
struct lnmop *o;
{
    $DESCRIPTOR(tabnam, "LNM$SYSTEM_TABLE");
    struct dsc$descriptor_s nm;
    struct { unsigned short len, code; void *buf; unsigned short *rlen; } it[2];
    char cur[200];
    unsigned short curlen = 0;
    unsigned char acmode = 1;                           /* PSL$C_EXEC */
    unsigned long sts;
    int have;
    nm.dsc$w_length = (unsigned short)strlen(o->name); nm.dsc$b_dtype = DSC$K_DTYPE_T; nm.dsc$b_class = DSC$K_CLASS_S; nm.dsc$a_pointer = (char *)o->name;
    it[0].len = sizeof(cur) - 1; it[0].code = LNM$_STRING; it[0].buf = cur; it[0].rlen = &curlen;
    it[1].len = 0; it[1].code = 0; it[1].buf = 0; it[1].rlen = 0;
    sts = sys$trnlnm(0, &tabnam, &nm, &acmode, it);
    have = (sts & 1) != 0;
    if (have) cur[curlen < sizeof(cur) ? curlen : sizeof(cur) - 1] = 0;
    o->changed = 0;
    if (o->op == 1) {                                   /* define, or update when it differs */
        if (have && !strcmp(cur, o->value)) { o->sts = SS$_NORMAL; return SS$_NORMAL; }
        it[0].len = (unsigned short)strlen(o->value); it[0].code = LNM$_STRING; it[0].buf = (void *)o->value; it[0].rlen = 0;
        sts = sys$crelnm(0, &tabnam, &nm, &acmode, it);             /* an executive-mode name of the same name is replaced */
        o->changed = (sts & 1) != 0;
    } else {                                            /* delete, but only while it still names this unit */
        if (!have || strcmp(cur, o->value)) sts = SS$_NORMAL;
        else { sts = sys$dellnm(&tabnam, &nm, &acmode); o->changed = (sts & 1) != 0; }
    }
    o->sts = sts;
    return (int)sts;
}

static void
lnm_run(op)
int op;                                                 /* 1 define/update, 2 delete */
{
    struct lnmop o;
    unsigned long args[2], sts;
    if (!lnm_name[0]) return;
    o.op = op; o.name = lnm_name; o.value = lnm_value; o.sts = 0; o.changed = 0;
    args[0] = 1; args[1] = (unsigned long)&o;
    sts = sys$cmexec(lnm_exec, args);
    if (!(sts & 1)) o.sts = sts;
    acp_trace("logical name %s %s = %s: status %08lX%s", lnm_name, op == 1 ? "define" : "delete", lnm_value, o.sts, o.changed ? "" : " (nothing changed)");
    if (op == 2) lnm_name[0] = 0;
}

static void
lnm_define()
{
    char server[SM_SMX + 1], share[SM_HMX + 1];
    unsigned sl = (unsigned)r16(id_rec + SM_Q_SVL), hl = (unsigned)r16(id_rec + SM_Q_SHL);
    if (sl > SM_SMX || hl > SM_HMX) return;
    memcpy(server, id_rec + SM_Q_DAT, sl); server[sl] = 0;
    memcpy(share, id_rec + SM_Q_DAT + sl, hl); share[hl] = 0;
    if (!smctl_logical_name(server, share, lnm_name)) { lnm_name[0] = 0; return; }
    sprintf(lnm_value, "SMA%u:", (unsigned)r16(id_rec + SM_Q_UNIT));
    lnm_run(1);
}

/* the held mount request is answered when the sequence ends */
static void
check_pending()
{
    unsigned char rec[SM_R_SIZE];
    unsigned n;
    if (!pend_valid || (conn.state != SC_UP && conn.state != SC_FAILED)) return;
    if (conn.state == SC_UP) {
        publish_server();
        if (!(id_rec[SM_Q_FLAGS] & SM_MF_PRIVATE)) lnm_define();                      /* a private mount's name is the mounting job's: SMBCTL defines it there */
    }
    build_record(&pend, rec);
    n = pend.d[SA_RES].count < SM_R_SIZE ? pend.d[SA_RES].count : SM_R_SIZE;
    memcpy(text(&pend, SA_RES), rec, n);
    if (pend.d[SA_RESL].count >= 2) w16(text(&pend, SA_RESL), n);
    pend_valid = 0;
    complete(&pend, SS$_NORMAL);
}

static void
do_control(r)
struct acpreq *r;
{
    unsigned code, n;
    unsigned char rec[SM_R_SIZE];
    if (r->nd <= SA_RES || r->d[SA_FIB].count < 24) { complete(r, SS$_NOSUCHFILE); return; }
    code = (unsigned)r16(text(r, SA_FIB) + 22);                                  /* FIB$W_CNTRLFUNC */
    if (code == SM_K_MOUNT) {
        const unsigned char *q = text(r, SA_NAME);
        unsigned sl, hl, ul, kl;
        if (r->d[SA_NAME].count != SM_Q_SIZE || r16(q + SM_Q_VER) != SM_CVR || r16(q + SM_Q_LEN) != SM_Q_SIZE || r16(q + SM_Q_OPR) != SM_OP_MOUNT) {
            complete(r, SS$_BADPARAM); return;
        }
        sl = (unsigned)r16(q + SM_Q_SVL); hl = (unsigned)r16(q + SM_Q_SHL); ul = (unsigned)r16(q + SM_Q_USL); kl = (unsigned)r16(q + SM_Q_KYL);
        if (sl > SM_SMX || hl > SM_HMX || ul > SM_UMX || kl > SM_KMX || sl + hl + ul + kl > SM_DMX) { complete(r, SS$_BADPARAM); return; }
        if (pend_valid || (conn.state != SC_IDLE && conn.state != SC_FAILED)) { complete(r, SS$_DEVACTIVE); return; }
        memcpy(id_rec, q, SM_Q_SIZE);
        id_set = 1;
        fs_reset();
        sprintf(fs_device, "SMA%u", (unsigned)r16(id_rec + SM_Q_UNIT));
        if (!start_connection()) {                                               /* no random source or no user: stage failed, answered now */
            build_record(r, rec);
            n = r->d[SA_RES].count < SM_R_SIZE ? r->d[SA_RES].count : SM_R_SIZE;
            memcpy(text(r, SA_RES), rec, n);
            if (r->d[SA_RESL].count >= 2) w16(text(r, SA_RESL), n);
            complete(r, SS$_NORMAL);
            return;
        }
        memcpy((char *)&pend, (char *)r, sizeof(pend));                          /* answered by check_pending() when the connection is up or has failed */
        pend_valid = 1;
        return;
    } else if (code != SM_K_STATUS && code != SM_K_MOUNTS) {
        complete(r, SS$_NOSUCHFILE);
        return;
    }
    build_record(r, rec);
    n = r->d[SA_RES].count < SM_R_SIZE ? r->d[SA_RES].count : SM_R_SIZE;
    memcpy(text(r, SA_RES), rec, n);
    if (r->d[SA_RESL].count >= 2) w16(text(r, SA_RESL), n);
    complete(r, SS$_NORMAL);
}

static void handle PROTO((struct acpreq *));

void
acp_replay(r)
struct acpreq *r;
{
    handle(r);
}

static void
handle(r)
struct acpreq *r;
{
    if (id_set && (id_rec[SM_Q_FLAGS] & 1)) {                                          /* MOUNT /TRACE */
        int k; char md[400]; md[0] = 0;
        for (k = 0; k < (int)r->nd && k < 32; k++) sprintf(md + strlen(md), " %d:%u/%u", k, (unsigned)r->d[k].mode, (unsigned)r->d[k].count);
        acp_trace("REQ func %04X (code %u) nd %u%s", (unsigned)r->func, (unsigned)SA_FCODE(r->func), (unsigned)r->nd, md);
        if (r->nd > SA_FIB && r->d[SA_FIB].count >= 32) {                                 /* the FIB (first 64 bytes) and the name, for every request */
            unsigned char *f = text(r, SA_FIB); char fh[200]; char nm[100]; unsigned ln = r->nd > SA_NAME ? r->d[SA_NAME].count : 0, q;
            fh[0] = 0;
            for (q = 0; q < 64 && q < r->d[SA_FIB].count; q += 4) sprintf(fh + strlen(fh), "%08lX ", (unsigned long)f[q] | ((unsigned long)f[q + 1] << 8) | ((unsigned long)f[q + 2] << 16) | ((unsigned long)f[q + 3] << 24));
            if (ln > 90) ln = 90;
            for (q = 0; q < ln; q++) nm[q] = text(r, SA_NAME)[q] >= 32 && text(r, SA_NAME)[q] < 127 ? (char)text(r, SA_NAME)[q] : '.';
            nm[ln] = 0;
            acp_trace("  fib %s name [%s]", fh, nm);
        }
    }
    if (fs_before(r)) return;                                                          /* a staged remove is committed first; this request is replayed after it */
    switch (SA_FCODE(r->func)) {
    case IO$_DELETE: if (!fs_delete(r)) complete(r, SS$_NOSUCHFILE); break;
    case IO$_ACCESS: do_access(r); break;
    case IO$_MODIFY: if (!fs_modify(r)) do_control(r); break;
    case IO$_CREATE: if (!fs_create(r)) complete(r, SS$_ILLIOFUNC); break;
    case IO$_DEACCESS: if (fs_deaccess(r)) break; fs_close(r->wind); acp_freewin(r->wind); complete(r, SS$_NORMAL); break;          /* the close of an open file: its window and FCB (ignored for a directory's) */
    default:
        if (r->flags & SA_F_RAW) {                                                      /* a transfer or window turn: record what the executive sends (docs/smb-acp.md) */
            char hex[300];
            int k; hex[0] = 0;
            for (k = 0; k < 96; k += 4) sprintf(hex + strlen(hex), "%08lX ", (unsigned long)r->data[k] | ((unsigned long)r->data[k + 1] << 8) | ((unsigned long)r->data[k + 2] << 16) | ((unsigned long)r->data[k + 3] << 24));
            acp_trace("RAW IRP (func %04X wind %08lX): %s", (unsigned)r->func, r->wind, hex);
            fs_transfer(r);
        } else complete(r, SS$_NOSUCHFILE);
        break;
    }
}

int
main()
{
    long sts;
    struct { unsigned short len, code; void *buf; void *rlen; } items[2];
    unsigned short iosb[4];
    items[0].len = 4; items[0].code = JPI$_PID; items[0].buf = &my_pid; items[0].rlen = 0;
    items[1].len = 0; items[1].code = 0; items[1].buf = 0; items[1].rlen = 0;
    sys$getjpiw(0, 0, 0, items, iosb, 0, 0);
    KLOG_LOCK();                                         /* the logger runs at IPL 31: its code must be locked */
    sts = kcall(ACP_ATTACH_K, 0UL);
    if (!(sts & 1)) return (int)sts;
    for (;;) {
        sts = fs_hold() ? 0 : kcall(ACP_FETCH_K, (unsigned long)&req);                  /* a staged remove is being committed: the next request waits for it */
        if (sts == 1) { requests++; handle(&req); sconn_service(&conn); fs_poll(); check_pending(); continue; }
        if (!fs_hold() && kcall(ACP_DONE_K, 0UL) == 1) break;         /* the last volume is gone */
        fs_idle_commit();
        /* nothing queued: run what the socket ASTs delivered, then sleep. Three things wake the process: a request queued to the ACP
         * (IOC$WAKACP), a socket completion AST, the 1 s deadline timer; a wake that arrives before $HIBER is latched, none is lost. */
        sconn_service(&conn);
        fs_poll();
        sconn_service(&conn);                            /* the query's first request goes out now, not at the next wake-up */
        check_pending();
        sys$hiber();
    }
    lnm_run(2);                                          /* the unit is gone: so is its logical name */
    sconn_close(&conn);
    return 1;
}
