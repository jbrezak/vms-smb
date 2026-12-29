/* smbconn.h -- one SMB client connection for the ACP: TCP + the engine (smbc.h) + the mount sequence negotiate, logon, tree connect.
 * Two I/O layers behind one interface:
 *   host (macOS/Linux): BSD sockets, non-blocking after the connect, sconn_pump(s, ms) is one select cycle.
 *   VMS (SMB_VMS):      TCP/IP Services $QIO with completion ASTs (docs/smb-acp.md): the socket is a device socket
 *                       (TCPIP$DEVICE:), the connect is IO$_ACCESS, one IO$_READVBLK and one IO$_WRITEVBLK are outstanding, a 1 s
 *                       $SETIMR drives the engine's deadlines. The AST routines only set a flag and $WAKE the process; the
 *                       mainline (sconn_service) runs the engine, so the engine is never re-entered. Nothing in the VMS path waits.
 * Both: the caller runs sconn_service(s) whenever it may have work (after any wake-up). */
#ifndef SMBCONN_H
#define SMBCONN_H
#include "smbc.h"

/* VMS has two socket layers: $QIO with ASTs (SC_QIO, the default: the ACP, privileged) and plain BSD sockets with select() (define SC_BSD: SMBCTL, which
 * runs as an ordinary user and may block). The host build is always BSD. */
#if defined(SMB_VMS) && !defined(SC_BSD)
#define SC_QIO 1
#endif

#define SC_IDLE 0
#define SC_CONNECTING 1
#define SC_NEGOTIATING 2
#define SC_LOGON 3
#define SC_TREE 4
#define SC_UP 5
#define SC_FAILED 6

#define SC_BUF 70000
#define SC_ECHO_MS 60000UL              /* idle time before the health probe */

struct sconn {
    struct smbc c;
    u8 in[SC_BUF], out[SC_BUF];
    int fd, state;
    char server[72], share[72], user[40], domain[8];
    u8 owf[16];
    u32 tid;
    unsigned long ntstatus;         /* 0 or the NT status (or SMBC_ST_*) that stopped the sequence */
    unsigned long errno_;           /* the socket error, if the TCP connect failed */
    unsigned long t0;               /* ms clock at the start (for the whole-sequence limit) */
    /* health (docs/smb-acp.md): a probe goes out when nothing was sent or received for echo_ms */
    unsigned long last_act;         /* ms clock of the last SMB message sent or received */
    unsigned long echo_ms;          /* idle time before an ECHO probe (SC_ECHO_MS; the host test shortens it) */
    unsigned long echos_sent, echos_ok;
    int echo_out;                   /* a probe is outstanding */
    int hlt;                        /* 1: the probe failed, or the connection dropped after it was up (SHOW MOUNTS: "disconnected") */
    int dead;                       /* the probe failed: the mainline closes the connection (set from the completion function) */
    int was_up;                     /* the mount sequence completed at least once */
#ifdef SC_QIO
    /* $QIO state. The AST routines write only the *done flags (and the IOSBs); the mainline owns everything else. */
    unsigned short chan;            /* the socket's channel (fd holds the same number while it is open, else -1) */
    struct sc_iosb { unsigned short status, count; unsigned long info; } cios, rios, wios;
    volatile int cdone, rdone, wdone, tdone;   /* set by the ASTs */
    int cbusy, rbusy, wbusy, tbusy;            /* a QIO / timer is outstanding (mainline view) */
    unsigned wlen, woff;                       /* bytes in wbuf, and how many of them have been written */
    unsigned long sa[4];                       /* the remote sockaddr_in (16 bytes) for IO$_ACCESS */
    struct { unsigned short length, type; void *address; } item;
    unsigned char rbuf[8192], wbuf[8192];
    unsigned long nreads, nwrites, nticks;     /* counters (SHOW STATUS later) */
    int kaf;                                   /* the keepalive socket options were accepted (bit 0 SO_KEEPALIVE, bit 1 the TCP options) */
#endif
};

/* start: connect (blocking, bounded by the system) and send the NEGOTIATE; 0 or -1 (state SC_FAILED, errno_ set) */
int sconn_start PROTO((struct sconn *, const char *server, int port, const char *share, const char *user, const u8 *owf, const u8 *uuid));
                                                        /* uuid: the persistent client UUID (16 bytes, canonical order) for the ClientGuid, or 0 for a random one */
void sconn_pump PROTO((struct sconn *, int ms));        /* host: one select/read/write cycle of at most ms milliseconds; VMS: same as sconn_service */
void sconn_service PROTO((struct sconn *));             /* run what the completions delivered and post new I/O; never waits */
void sconn_close PROTO((struct sconn *));
unsigned long sconn_now PROTO((void));                  /* ms clock */
const char *sconn_state_name PROTO((int));

#endif
