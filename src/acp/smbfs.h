/* smbfs.h -- the file-system half of the user-mode ACP: ACP-QIO requests turned into SMB2 requests (async: a request is held in a slot,
 * its IRP completed from the SMB completion function). See smbfs.c. */
#ifndef SMBFS_H
#define SMBFS_H
#include "smacp.h"
#include "smbconn.h"

extern struct sconn conn;                               /* the mount's connection (smbacpc.c) */
void acp_complete PROTO((struct acpreq *, unsigned long));   /* hand the (modified) request back with this IOSB status (smbacpc.c) */
unsigned char *acp_text PROTO((struct acpreq *, int));

void fs_reset PROTO((void));                            /* a new mount: forget FIDs and searches */
extern char fs_device[24];                                                       /* the unit name, for ATR$C_FILE_SPEC */
long acp_copyout PROTO((unsigned long, unsigned char *, unsigned long));      /* data into the caller's buffer (smbacp.mar) */
void acp_complete_xfer PROTO((struct acpreq *, unsigned long, unsigned long));       /* status and byte count of a transfer */
int fs_create PROTO((struct acpreq *));                                           /* IO$_CREATE|IO$M_CREATE: a new file or directory */
int fs_enter PROTO((struct acpreq *));                                           /* IO$_CREATE without CREATE: the ENTER of a name (RENAME) */
int fs_modify PROTO((struct acpreq *));                                           /* IO$_MODIFY: extend, truncate, attributes (0: one of our control codes) */
int fs_delete PROTO((struct acpreq *));                                           /* IO$_DELETE: stages the remove of a file */
int fs_before PROTO((struct acpreq *));                                          /* before a request: commits a staged remove (1: the request waits and is replayed) */
int fs_hold PROTO((void));                                                       /* a commit is in flight: no new request is taken */
void fs_idle_commit PROTO((void));
void acp_replay PROTO((struct acpreq *));                                        /* the ACP runs a request again (after a commit) */
int fs_deaccess PROTO((struct acpreq *));                                        /* the close of a window opened for write: 1 if it took the request */
int fs_transfer PROTO((struct acpreq *));                                        /* a window turn / transfer request (READVBLK of an open file) */
void fs_close PROTO((unsigned long));                                            /* the window of an open file is gone */
long acp_newwin PROTO((unsigned long, unsigned long, unsigned long, unsigned long, unsigned long *, unsigned long));  /* ... window, access (1 read, 3 read/write) */
long acp_copyin PROTO((unsigned long, unsigned char *, unsigned long));            /* the data of a write out of the caller's buffer */    /* an open file's FCB and window (smbacp.mar) */
void acp_freewin PROTO((unsigned long));
void acp_complete_win PROTO((struct acpreq *, unsigned long, unsigned long));    /* complete with a window address in the window descriptor */
void acp_trace PROTO((const char *, ...));              /* MOUNT /TRACE: a line in SYS$MANAGER:SMBnACP.LOG (smbacpc.c) */
void fs_poll PROTO((void));                             /* start the periodic volume size query when it is due (SHOW DEVICE blocks) */
void acp_setsize PROTO((unsigned long, unsigned long)); /* total and free 512-byte blocks to the UCB/VCB (smbacpc.c) */
int fs_access PROTO((struct acpreq *));                 /* IO$_ACCESS: 1 if taken (completed now or held), 0 if not ours */
#endif
