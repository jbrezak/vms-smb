/* smbctl_acp.c -- SMBCTL's side of the client ACP control interface (smctl.h, docs/smb-acp.md). VMS only: the host build gets stubs.
 *
 *   acp_unit_name(n, name)         "SMA<n>:"
 *   acp_unit_state(n)              -1 no such device (driver not loaded or no such unit), 0 unit exists, not mounted, 1 mounted
 *   acp_control(n, code, req, reqlen, rep, repcap, &replen)   one control QIO (IO$_MODIFY, FIB$W_CNTRLFUNC = code); 0 or a VMS status
 *   acp_owner_uic()                the UIC of the calling process (the mount owner)
 *   acp_mount_unit(&unit, label12)  the privileged part of MOUNT, built in (src/ctl/smbmount.mar, entry SMB_MOUNT, needs CMKRNL): assign the template unit
 *                                  SMA0:, mount the clone (SMAn:, n >= 1) and ACP; returns the unit number; 0 or a status
 *   acp_priv_drop()                SMBCTL is installed with CMKRNL, WORLD and READALL (docs/smb-acp.md section 9): they are switched off at the start of the program ...
 *   acp_priv(on, which)            ... and on again only around the mount plumbing (ACP_P_MOUNT) and the read of the seed file (ACP_P_SEED)
 *   acp_authorized(ACP_A_*)        the caller's AUTHORIZED SYSNAM (MOUNT/SYSTEM) or GRPNAM (MOUNT/GROUP): an installed privilege does not count
 *   acp_job_logical(name, value, define)   define or delete a name in LNM$JOB, executive mode (the logical of a private mount)
 *   acp_next_unit(ctx)             the next existing clone number n >= 1 of SMAn: from $DEVICE_SCAN (ctx = two longwords, zero at the start), 0 at the end. Clones are numbered up and the
 *                                  numbers are never reused, so a fixed range cannot be scanned
 * Plain K&R C. */
#include "smbcore.h"
#include "smctl.h"
#include "smbctl_acp.h"

#ifdef SMB_VMS
#include <starlet>
#include <descrip.h>
#include <iodef.h>
#include <ssdef.h>
#include <dvidef.h>
#include <lib$routines.h>
#include <jpidef.h>
#include <prvdef.h>
#include <lnmdef.h>

void
acp_unit_name(n, name)
int n;
char *name;
{
    sprintf(name, "SMA%d:", n);
}

int
acp_unit_state(n)
int n;
{
    char name[16];
    struct dsc { unsigned short len, type; char *ptr; } d;
    struct { unsigned short len, code; void *buf; void *rlen; } items[3];
    unsigned long devchar = 0, ucbsts = 0;
    unsigned short iosb[4];
    long sts;
    acp_unit_name(n, name);
    d.len = (unsigned short)strlen(name); d.type = 0x010e; d.ptr = name;              /* DSC$K_DTYPE_T, DSC$K_CLASS_S */
    items[0].len = 4; items[0].code = DVI$_DEVCHAR; items[0].buf = &devchar; items[0].rlen = 0;
    items[1].len = 4; items[1].code = DVI$_STS; items[1].buf = &ucbsts; items[1].rlen = 0;
    items[2].len = 0; items[2].code = 0; items[2].buf = 0; items[2].rlen = 0;
    sts = sys$getdviw(0, 0, &d, items, iosb, 0, 0, 0);
    if (!(sts & 1) || !(iosb[0] & 1)) return -1;
    if (ucbsts & 0x2000UL) return -2;                                                  /* UCB$V_TEMPLATE: SMA0: itself, mounts are its clones */
    return (devchar & 0x00080000UL) ? 1 : 0;                                           /* DEV$M_MNT */
}

long
acp_control(n, code, req, reqlen, rep, repcap, replen)
int n;
unsigned code;
const unsigned char *req;
unsigned reqlen;
unsigned char *rep;
unsigned repcap;
unsigned *replen;
{
    char name[16];
    struct dsc { unsigned short len, type; char *ptr; } d;
    struct dsc2 { unsigned long len; char *ptr; } fibd, named, resd;
    unsigned char fib[96];                                    /* FIB$K_LENGTH */
    unsigned short chan, rl = 0, iosb[4];
    unsigned char rq[SM_RQMX];
    long sts;
    *replen = 0;
    if (reqlen > sizeof(rq) || repcap > SM_CMX) return SS$_BADPARAM;
    acp_unit_name(n, name);
    d.len = (unsigned short)strlen(name); d.type = 0x010e; d.ptr = name;
    sts = sys$assign(&d, &chan, 0, 0);
    if (!(sts & 1)) return sts;
    memset((char *)fib, 0, sizeof(fib));
    fib[22] = (unsigned char)code; fib[23] = (unsigned char)(code >> 8);       /* FIB$W_CNTRLFUNC (overlays FIB$W_EXCTL) */
    memcpy(rq, req, reqlen);                                  /* a writable copy: the FDT probes the name for write */
    fibd.len = sizeof(fib); fibd.ptr = (char *)fib;
    named.len = reqlen; named.ptr = (char *)rq;
    resd.len = repcap; resd.ptr = (char *)rep;
    memset((char *)iosb, 0, sizeof(iosb));
    sts = sys$qiow(0, chan, IO$_MODIFY, iosb, 0, 0, &fibd, &named, &rl, &resd, 0, 0);
    sys$dassgn(chan);
    if (!(sts & 1)) return sts;
    if (!(iosb[0] & 1)) return iosb[0];
    *replen = rl;
    return 0;
}

int
acp_next_unit(ctx)
unsigned long *ctx;
{
    char buf[64];
    unsigned short len = 0;
    struct { unsigned short len, type; char *ptr; } res, srch;
    long sts;
    for (;;) {
        char *p;
        int n = 0;
        res.len = sizeof(buf) - 1; res.type = 0x010e; res.ptr = buf;
        srch.len = 5; srch.type = 0x010e; srch.ptr = "*SMA*";                 /* names are "_SMA7:" (the pattern has no colon and needs the leading *) */
        sts = sys$device_scan(&res, &len, &srch, 0, ctx);
        if (!(sts & 1)) { ctx[0] = ctx[1] = 0; return 0; }
        buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = 0;
        p = strstr(buf, "SMA");
        if (!p || (p != buf && p[-1] != '_' && p[-1] != '$')) continue;
        for (p += 3; *p >= '0' && *p <= '9'; p++) n = n * 10 + (*p - '0');
        if (n > 0 && (*p == ':' || *p == 0)) return n;                                   /* SMA0: is the template */
    }
}

unsigned long
acp_owner_uic()
{
    unsigned long uic = 0;
    struct { unsigned short len, code; void *buf; void *rlen; } items[2];
    unsigned short iosb[4];
    items[0].len = 4; items[0].code = JPI$_UIC; items[0].buf = &uic; items[0].rlen = 0;
    items[1].len = 0; items[1].code = 0; items[1].buf = 0; items[1].rlen = 0;
    sys$getjpiw(0, 0, 0, items, iosb, 0, 0);
    return uic;
}

long
acp_dismount_unit(n, private)
int n, private;
{
    char name[16], line[48];
    struct dsc { unsigned short len, type; char *ptr; } cmd, nl;
    long sts, st2 = 0;
    acp_unit_name(n, name);
    if (private) {                                              /* a private mount is the calling process's: dismount it here (a spawned DISMOUNT did not find it), holding a channel so that
                                                                   the deassign afterwards deletes the clone, as the DCL command does */
        unsigned short chan;
        struct { unsigned short len, type; char *ptr; } dd;
        dd.len = (unsigned short)strlen(name); dd.type = 0x010e; dd.ptr = name;
        sts = sys$assign(&dd, &chan, 0, 0);
        if (!(sts & 1)) return sts;
        sts = sys$dismou(&dd, 1);                               /* DMT$M_NOUNLOAD */
        sys$dassgn(chan);
        return (sts & 1) ? 0 : sts;
    }
    sprintf(line, "DISMOUNT/NOUNLOAD %s", name);                /* the DCL command: it holds a channel while it works, and the deassign at its end deletes the clone */
    cmd.len = (unsigned short)strlen(line); cmd.type = 0x010e; cmd.ptr = line;
    nl.len = 3; nl.type = 0x010e; nl.ptr = "NL:";
    sts = lib$spawn(&cmd, 0, &nl, 0, 0, 0, &st2, 0, 0, 0, 0, 0);
    if (!(sts & 1)) return sts;
    return (st2 & 1) ? 0 : st2;
}

/* ---- privileges (docs/smb-acp.md section 9) ------------------------------------------------------------------------------------------------------------------ */
/* the quadword privilege mask of ACP_P_* flags. PRV$M_CMKRNL and PRV$M_SYSNAM exist, PRV$M_READALL does not (it is in the second longword and the C header has only the
   bit field), so the mask is built through the header's own struct. */
static void
priv_mask(which, m)
int which;
unsigned long *m;
{
    union prvdef p;
    m[0] = m[1] = 0;
    if (which & ACP_P_MOUNT) m[0] |= PRV$M_CMKRNL | PRV$M_WORLD;               /* WORLD: the mount wakes and, when it fails, deletes the ACP, a detached process of another UIC */
    if (which & ACP_P_SEED) {
        memset((char *)&p, 0, sizeof(p));
        p.prv$v_readall = 1;
        { unsigned long q[2]; q[0] = q[1] = 0; memcpy((char *)q, (char *)&p, sizeof(p) < 8 ? sizeof(p) : 8); m[0] |= q[0]; m[1] |= q[1]; }
    }
}

void
acp_priv_drop()
{
    unsigned long m[2];
    priv_mask(ACP_P_MOUNT | ACP_P_SEED, m);
    sys$setprv(0, m, 0, 0);                                    /* an unprivileged user's image never had them enabled: the error is of no interest */
}

/* enable (on != 0) or disable the privileges; 0 or the VMS status. SS$_NOTALLPRIV (the image is not installed with them) is reported to the caller. */
long
acp_priv(on, which)
int on, which;
{
    unsigned long m[2];
    unsigned long sts;
    priv_mask(which, m);
    sts = sys$setprv(on ? 1 : 0, m, 0, 0);
    if (on && (sts & 1) && !(acp_has_priv(which))) return SS$_NOPRIV;
    return (sts & 1) ? 0 : (long)sts;
}

int
acp_has_priv(which)                                            /* is every privilege of `which` enabled in the process now (JPI$_CURPRIV) */
int which;
{
    unsigned long cur[2], want[2];
    struct { unsigned short len, code; void *buf; void *rlen; } items[2];
    unsigned short iosb[4];
    cur[0] = cur[1] = 0;
    items[0].len = 8; items[0].code = JPI$_CURPRIV; items[0].buf = cur; items[0].rlen = 0;
    items[1].len = 0; items[1].code = 0; items[1].buf = 0; items[1].rlen = 0;
    sys$getjpiw(0, 0, 0, items, iosb, 0, 0);
    priv_mask(which, want);
    return (cur[0] & want[0]) == want[0] && (cur[1] & want[1]) == want[1];
}

#ifndef PRV$M_GRPNAM
#define PRV$M_GRPNAM 0x8
#endif

int
acp_authorized(what)                                           /* the caller's AUTHORIZED privilege (an installed one does not count): ACP_A_SYSNAM or ACP_A_GRPNAM */
int what;
{
    unsigned long auth[2];
    struct { unsigned short len, code; void *buf; void *rlen; } items[2];
    unsigned short iosb[4];
    auth[0] = auth[1] = 0;
    items[0].len = 8; items[0].code = JPI$_AUTHPRIV; items[0].buf = auth; items[0].rlen = 0;
    items[1].len = 0; items[1].code = 0; items[1].buf = 0; items[1].rlen = 0;
    if (!(sys$getjpiw(0, 0, 0, items, iosb, 0, 0) & 1) || !(iosb[0] & 1)) return 0;
    return (auth[0] & (what == ACP_A_GRPNAM ? PRV$M_GRPNAM : PRV$M_SYSNAM)) != 0;
}

/* ---- the job logical name of a private mount: SMB$<host>-<share> = SMAn: in LNM$JOB (the mounting session's name, not the system's) --------------------------------------
 * Made in EXECUTIVE mode so that it survives the end of the SMBCTL image (a user-mode name is deleted at image rundown); the job table is deleted with the job. The call is made
 * from kernel mode ($CMKRNL, the same window as the mount: CMKRNL is installed and enabled only around it) because $CMEXEC needs the CMEXEC privilege. */
struct jlnm { int define; const char *name, *value; unsigned long sts; };

static int
jlnm_kernel(o)                                          /* runs in kernel mode */
struct jlnm *o;
{
    $DESCRIPTOR(tabnam, "LNM$JOB");
    struct dsc$descriptor_s nm;
    struct { unsigned short len, code; void *buf; unsigned short *rlen; } it[2];
    unsigned char acmode = 1;                           /* PSL$C_EXEC */
    nm.dsc$w_length = (unsigned short)strlen(o->name); nm.dsc$b_dtype = DSC$K_DTYPE_T; nm.dsc$b_class = DSC$K_CLASS_S; nm.dsc$a_pointer = (char *)o->name;
    if (o->define) {
        it[0].len = (unsigned short)strlen(o->value); it[0].code = LNM$_STRING; it[0].buf = (void *)o->value; it[0].rlen = 0;
        it[1].len = 0; it[1].code = 0; it[1].buf = 0; it[1].rlen = 0;
        o->sts = sys$crelnm(0, &tabnam, &nm, &acmode, it);
    } else o->sts = sys$dellnm(&tabnam, &nm, &acmode);
    return (int)o->sts;
}

long
acp_job_logical(name, value, define)
const char *name, *value;
int define;
{
    struct jlnm o;
    unsigned long args[2], sts;
    o.define = define; o.name = name; o.value = value; o.sts = 0;
    sts = acp_priv(1, ACP_P_MOUNT);
    if (sts) return sts;
    args[0] = 1; args[1] = (unsigned long)&o;
    sts = sys$cmkrnl(jlnm_kernel, args);
    acp_priv(0, ACP_P_MOUNT);
    return (sts & 1) ? ((o.sts & 1) ? 0 : (long)o.sts) : (long)sts;
}

extern long SMB_MOUNT();

long
acp_mount_unit(unit, label, private)
int *unit;
const char *label;
int private;
{
    unsigned long u = 0;
    long sts = acp_priv(1, ACP_P_MOUNT);                       /* CMKRNL, only for the kernel-mode plumbing of the mount */
    if (sts) return sts;
    sts = SMB_MOUNT(&u, label, private ? 1L : 0L);
    acp_priv(0, ACP_P_MOUNT);
    if (!(sts & 1)) return sts;
    *unit = (int)u;
    return 0;
}

#else /* host build: there is no SMA0: */

void acp_unit_name(n, name) int n; char *name; { sprintf(name, "SMA%d:", n); }
int acp_unit_state(n) int n; { (void)n; return -1; }
long acp_control(n, code, req, reqlen, rep, repcap, replen)
int n; unsigned code; const unsigned char *req; unsigned reqlen; unsigned char *rep; unsigned repcap; unsigned *replen;
{ (void)n; (void)code; (void)req; (void)reqlen; (void)rep; (void)repcap; *replen = 0; return 1L; }
long acp_dismount_unit(n, private) int n, private; { (void)n; (void)private; return 0L; }
long acp_mount_unit(unit, label, private) int *unit; const char *label; int private; { (void)label; (void)private; *unit = 1; return 1L; }
long acp_job_logical(name, value, define) const char *name, *value; int define; { (void)name; (void)value; (void)define; return 0L; }
unsigned long acp_owner_uic() { return 0UL; }
int acp_next_unit(ctx) unsigned long *ctx; { (void)ctx; return 0; }
void acp_priv_drop() { }
long acp_priv(on, which) int on, which; { (void)on; (void)which; return 0L; }
int acp_has_priv(which) int which; { (void)which; return 1; }
int acp_authorized(what) int what; { (void)what; return 1; }
#endif
