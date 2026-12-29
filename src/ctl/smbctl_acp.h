/* smbctl_acp.h -- see smbctl_acp.c */
#ifndef SMBCTL_ACP_H
#define SMBCTL_ACP_H
void acp_unit_name PROTO((int, char *));
int acp_unit_state PROTO((int));              /* -1 no such unit, -2 the template unit (SMA0:), 0 not mounted, 1 mounted */
long acp_control PROTO((int, unsigned, const unsigned char *, unsigned, unsigned char *, unsigned, unsigned *));
long acp_mount_unit PROTO((int *, const char *, int));   /* mount a new unit (clone of the template) with the 12-byte volume label; private != 0: allocated to this process, job mount list (a system mount otherwise); its number in *unit; 0 or a VMS status */
long acp_job_logical PROTO((const char *, const char *, int));   /* define (1) or delete (0) a name in the job logical name table, executive mode; 0 or a VMS status */
long acp_dismount_unit PROTO((int, int));        /* the system dismount ($DISMOU) of a unit (private != 0: the calling process's own private mount); 0 or a VMS status */
unsigned long acp_owner_uic PROTO((void));
int acp_next_unit PROTO((unsigned long *));      /* the next existing clone SMAn: (n >= 1) of a $DEVICE_SCAN; the argument is two longwords, zero at the start; 0 at the end */
#define ACP_P_MOUNT 1                            /* CMKRNL and WORLD: the kernel-mode plumbing of a mount, which wakes and deletes the ACP (a detached process of another UIC) */
#define ACP_P_SEED  2                            /* READALL: the server's seed file (SYS$SYSDEVICE:[TCPIP$SMB]SEED.HEX is readable by the service identity only) */
void acp_priv_drop PROTO((void));                /* switch CMKRNL and READALL off (SMBCTL is installed with them: docs/smb-acp.md section 9) */
long acp_priv PROTO((int, int));                 /* (on, ACP_P_*): enable or disable; 0, or a VMS status (SS$_NOPRIV: the image does not have it) */
int acp_has_priv PROTO((int));                   /* every ACP_P_* of the argument is enabled now */
#define ACP_A_SYSNAM 1                           /* MOUNT/SYSTEM needs SYSNAM, MOUNT/GROUP needs GRPNAM: the stock MOUNT's rules */
#define ACP_A_GRPNAM 2
int acp_authorized PROTO((int));                 /* the caller's AUTHORIZED privilege (ACP_A_*; an installed privilege does not count) */
#endif
