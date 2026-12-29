/* smbconn.c -- see smbconn.h */
#include "smbcore.h"
#include "smbconn.h"
#ifdef SMB_VMS
#include <types.h>
#include <socket.h>
#include <in.h>
#include <inet.h>
#include <netdb.h>
#include <time.h>
#include <unixio.h>
#include <errno.h>
#else
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#endif

#ifdef SMB_VMS
#include <starlet>
#include <ssdef.h>
#include <math.h>
#endif
#if defined(SMB_VMS) && defined(SC_BSD)
#include <ioctl.h>                      /* FIONBIO: the BSD socket variant (SMBCTL, unprivileged) */
#endif
#ifdef SC_QIO
#include <iodef.h>
#include <descrip.h>
#include <lib$routines.h>
#include <tcpip$inetdef.h>
#define SC_SOCK_NAME 4                  /* TCPIP$C_SOCK_NAME: the item type of a socket address in IO$_ACCESS */
#define SC_TICK_MS 1000                 /* the deadline timer */
#endif

unsigned long
sconn_now()
{
#ifdef SMB_VMS
    /* wall clock in ms since the first call (clock() is CPU time on VMS: it stands still while the ACP sleeps, so no deadline or idle probe
     * would ever fire). SYS$GETTIM: 64-bit time in 100 ns units; the difference to the first reading fits a double exactly; the result
     * wraps after 49 days like the engine's other 32-bit millisecond values. */
    static unsigned long b0, b1;
    static int have_base;
    unsigned long q[2], lo, hi;
    double d;
    sys$gettim(q);
    if (!have_base) { b0 = q[0]; b1 = q[1]; have_base = 1; }
    lo = q[0] - b0; hi = q[1] - b1 - (q[0] < b0 ? 1UL : 0UL);
    d = ((double)hi * 4294967296.0 + (double)lo) / 10000.0;
    return (unsigned long)fmod(d, 4294967296.0);
#else
    struct timeval tv;
    gettimeofday(&tv, 0);
    return (unsigned long)tv.tv_sec * 1000UL + (unsigned long)tv.tv_usec / 1000UL;
#endif
}

const char *
sconn_state_name(st)
int st;
{
    switch (st) {
    case SC_IDLE: return "idle";
    case SC_CONNECTING: return "connecting";
    case SC_NEGOTIATING: return "negotiating";
    case SC_LOGON: return "logon";
    case SC_TREE: return "tree connect";
    case SC_UP: return "connected";
    default: return "failed";
    }
}

static int
rnd(ctx, b, n)
void *ctx;
u8 *b;
unsigned n;
{
    return smb_random(b, n);
}

static void
fail(s, status)
struct sconn *s;
unsigned long status;
{
    s->ntstatus = status;
    s->state = SC_FAILED;
}

static void
cb_tree(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct sconn *s = (struct sconn *)r->user;
    if (r->status != ST_OK) { fail(s, r->status); return; }
    s->tid = r->res.tid;
    s->state = SC_UP;
    s->was_up = 1; s->hlt = 0;
    s->last_act = sconn_now();
}

/* the idle-health probe's answer: a good one clears the health flag, anything else (timeout, error, closed) marks the connection dead */
static void
cb_echo(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct sconn *s = (struct sconn *)r->user;
    s->echo_out = 0;
    if (r->status == ST_OK) { s->echos_ok++; s->hlt = 0; return; }
    s->hlt = 1; s->dead = 1; s->ntstatus = r->status;           /* the mainline does the close: not from inside the engine */
}

/* run after the engine: a dead probe closes the connection (every outstanding request completes with SMBC_ST_CLOSED), an idle one gets a probe */
static void
health(s)
struct sconn *s;
{
    if (s->state == SC_UP && s->dead) {
        unsigned long st = s->ntstatus;
        s->dead = 0;
        smbc_closed(&s->c);
        fail(s, st);
        return;
    }
    if (s->state != SC_UP || s->echo_out || !s->echo_ms) return;
    if (sconn_now() - s->last_act >= s->echo_ms && smbc_echo(&s->c, cb_echo, s) == SMBC_OK) {
        s->echo_out = 1; s->echos_sent++;
    }
}

static void
cb_logon(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct sconn *s = (struct sconn *)r->user;
    char unc[160];
    int rc;
    if (r->status != ST_OK) { fail(s, r->status); return; }
    sprintf(unc, "\\\\%s\\%s", s->server, s->share);
    s->state = SC_TREE;
    rc = smbc_tree_connect(c, unc, cb_tree, s);
    if (rc) fail(s, SMBC_ST_BADREPLY);
}

static void
cb_negotiate(c, r)
struct smbc *c;
struct smbc_req *r;
{
    struct sconn *s = (struct sconn *)r->user;
    int rc;
    if (r->status != ST_OK) { fail(s, r->status); return; }
    s->state = SC_LOGON;
    rc = smbc_logon_owf(c, s->user, s->domain, s->owf, cb_logon, s);
    if (rc) fail(s, SMBC_ST_BADREPLY);
}

static int
resolve(s, server, port, a)
struct sconn *s;
const char *server;
int port;
struct sockaddr_in *a;
{
    struct hostent *h;
    char host[80];
    unsigned i;
    memset((char *)a, 0, sizeof(*a));
    a->sin_family = AF_INET; a->sin_port = htons((unsigned short)port);
    for (i = 0; server[i] && i < sizeof(host) - 1; i++) host[i] = (server[i] >= 'A' && server[i] <= 'Z') ? (char)(server[i] + 32) : server[i];
    host[i] = 0;                                                     /* DNS names are case-insensitive; the VAX resolver is not (DCL upcases unquoted words) */
    server = host;
    a->sin_addr.s_addr = inet_addr(server);
    if ((unsigned long)a->sin_addr.s_addr == 0xffffffffUL) {                  /* not a dotted address: a name (this lookup can block) */
        h = gethostbyname(server);
        if (!h || h->h_addrtype != AF_INET || !h->h_addr_list[0]) { s->errno_ = 1; fail(s, SMBC_ST_BADHOST); return -1; }
        memcpy((char *)&a->sin_addr, h->h_addr_list[0], 4);
    }
    return 0;
}

#ifdef SC_QIO

/* ---- VMS: $QIO with ASTs ---------------------------------------------------------------------------------- */

/* the IOSB status of a failed connect -> an NT status SMBCTL can explain */
static unsigned long
connect_status(st)
unsigned long st;
{
    switch (st & 0xffffUL) {
    case SS$_CONNECFAIL & 0xffff: case SS$_REJECT & 0xffff: return SMBC_ST_REFUSED;
    case SS$_UNREACHABLE & 0xffff: return SMBC_ST_UNREACH;
    case SS$_TIMEOUT & 0xffff: return SMBC_ST_TIMEOUT;
    default: return SMBC_ST_CLOSED;
    }
}

static void ast_c(s) struct sconn *s; { s->cdone = 1; sys$wake(0, 0); }
static void ast_r(s) struct sconn *s; { s->rdone = 1; sys$wake(0, 0); }
static void ast_w(s) struct sconn *s; { s->wdone = 1; sys$wake(0, 0); }
static void ast_t(s) struct sconn *s; { s->tdone = 1; sys$wake(0, 0); }

struct sc_item { unsigned short length, type; void *address; };

/* keepalive and no-delay through IO$_SETMODE p5 (the $QIO form of setsockopt, TCP/IP Services Sockets API 2.8): an outer item
 * TCPIP$C_SOCKOPT (socket level) or TCPIP$C_TCPOPT (TCP level) points at an array of option items. Best effort: the result is only recorded.
 * With SO_KEEPALIVE a peer that vanished without a FIN is found after idle + interval * count = 60 + 15 * 4 s, as in smbd.c. */
static void
set_options(s)
struct sconn *s;
{
    int one = 1, idle = 60, intvl = 15, cnt = 4;
    struct sc_item so[1], to[4], outer;
    struct sc_iosb sios;
    int st;
    so[0].length = 4; so[0].type = TCPIP$C_KEEPALIVE; so[0].address = &one;
    outer.length = sizeof(so); outer.type = TCPIP$C_SOCKOPT; outer.address = so;
    memset((char *)&sios, 0, sizeof(sios));
    st = sys$qiow(0, s->chan, IO$_SETMODE, &sios, 0, 0, 0, 0, 0, 0, &outer, 0);
    if ((st & 1) && (sios.status & 1)) s->kaf |= 1;
    to[0].length = 4; to[0].type = TCPIP$C_TCP_NODELAY; to[0].address = &one;
    to[1].length = 4; to[1].type = TCPIP$C_TCP_KEEPIDLE; to[1].address = &idle;
    to[2].length = 4; to[2].type = TCPIP$C_TCP_KEEPINTVL; to[2].address = &intvl;
    to[3].length = 4; to[3].type = TCPIP$C_TCP_KEEPCNT; to[3].address = &cnt;
    outer.length = sizeof(to); outer.type = TCPIP$C_TCPOPT; outer.address = to;
    memset((char *)&sios, 0, sizeof(sios));
    st = sys$qiow(0, s->chan, IO$_SETMODE, &sios, 0, 0, 0, 0, 0, 0, &outer, 0);
    if ((st & 1) && (sios.status & 1)) s->kaf |= 2;
}

/* stop all I/O on the channel and release it; waits (briefly) for the cancelled QIOs' ASTs so none can run on a recycled structure */
static void
teardown(s)
struct sconn *s;
{
    int i;
    float tenth = 0.1;
    if (!s->chan) { s->fd = -1; return; }
    sys$cantim((unsigned long)s, 0);
    s->tbusy = 0; s->tdone = 0;
    sys$cancel(s->chan);
    for (i = 0; i < 100 && (s->cbusy || s->rbusy || s->wbusy); i++) {
        if (s->cdone) { s->cdone = 0; s->cbusy = 0; }
        if (s->rdone) { s->rdone = 0; s->rbusy = 0; }
        if (s->wdone) { s->wdone = 0; s->wbusy = 0; }
        if (s->cbusy || s->rbusy || s->wbusy) lib$wait(&tenth);
    }
    s->cbusy = s->rbusy = s->wbusy = 0; s->cdone = s->rdone = s->wdone = 0;
    sys$dassgn(s->chan);
    s->chan = 0; s->fd = -1;
}

int
sconn_start(s, server, port, share, user, owf, uuid)
struct sconn *s;
const char *server, *share, *user;
int port;
const u8 *owf, *uuid;
{
    struct sockaddr_in a;
    $DESCRIPTOR(dev, "TCPIP$DEVICE:");
    struct { unsigned short prot; unsigned char type, af; } sockchar;
    struct sc_iosb sios;
    int st;
    memset((char *)s, 0, sizeof(*s));
    s->fd = -1;
    strncpy(s->server, server, sizeof(s->server) - 1); strncpy(s->share, share, sizeof(s->share) - 1);
    strncpy(s->user, user, sizeof(s->user) - 1);
    if (owf) memcpy(s->owf, owf, 16);
    s->state = SC_CONNECTING;
    s->t0 = sconn_now();
    s->last_act = s->t0; s->echo_ms = SC_ECHO_MS;
    if (resolve(s, server, port, &a) < 0) return -1;
    st = sys$assign(&dev, &s->chan, 0, 0);
    if (!(st & 1)) { s->errno_ = (unsigned long)st; s->chan = 0; fail(s, SMBC_ST_CLOSED); return -1; }
    s->fd = (int)s->chan;
    sockchar.prot = 6; sockchar.type = 1; sockchar.af = 2;                       /* TCPIP$C_TCP, TCPIP$C_STREAM, TCPIP$C_AF_INET */
    memset((char *)&sios, 0, sizeof(sios));
    st = sys$qiow(0, s->chan, IO$_SETMODE, &sios, 0, 0, &sockchar, 0, 0, 0, 0, 0);          /* the socket itself: local, no network wait */
    if (st & 1) st = sios.status;
    if (!(st & 1)) { s->errno_ = (unsigned long)st; teardown(s); fail(s, SMBC_ST_CLOSED); return -1; }
    set_options(s);
    memcpy((char *)s->sa, (char *)&a, 16);
    s->item.length = 16; s->item.type = SC_SOCK_NAME; s->item.address = s->sa;
    smbc_init(&s->c, s->in, sizeof(s->in), s->out, sizeof(s->out));
    smbc_set_random(&s->c, rnd, 0);
    if (uuid) smbc_set_guid(&s->c, uuid);
    smbc_tick(&s->c, sconn_now());
    s->cbusy = 1;
    st = sys$qio(0, s->chan, IO$_ACCESS, &s->cios, ast_c, s, 0, 0, &s->item, 0, 0, 0);         /* the connect completes by AST */
    if (!(st & 1)) { s->cbusy = 0; s->errno_ = (unsigned long)st; teardown(s); fail(s, SMBC_ST_CLOSED); return -1; }
    return 0;
}

static void
post_read(s)
struct sconn *s;
{
    int st;
    if (s->rbusy || s->chan == 0 || s->state == SC_FAILED || s->state == SC_CONNECTING) return;
    memset((char *)&s->rios, 0, sizeof(s->rios));
    s->rdone = 0; s->rbusy = 1;
    st = sys$qio(0, s->chan, IO$_READVBLK, &s->rios, ast_r, s, s->rbuf, sizeof(s->rbuf), 0, 0, 0, 0);
    if (!(st & 1)) { s->rbusy = 0; s->errno_ = (unsigned long)st; smbc_closed(&s->c); fail(s, SMBC_ST_CLOSED); }
}

/* the engine's output goes into wbuf (a stable copy: the engine compacts its own buffer) and out with one write at a time */
static void
post_write(s)
struct sconn *s;
{
    const u8 *p;
    unsigned n;
    int st;
    if (s->wbusy || s->chan == 0 || s->state == SC_FAILED || s->state == SC_CONNECTING) return;
    if (s->woff >= s->wlen) {
        n = smbc_out_pending(&s->c, &p);
        if (!n) return;
        if (n > sizeof(s->wbuf)) n = sizeof(s->wbuf);
        memcpy((char *)s->wbuf, (char *)p, n);
        smbc_out_consumed(&s->c, n);
        s->wlen = n; s->woff = 0;
        s->last_act = sconn_now();                                               /* a message went out */
    }
    memset((char *)&s->wios, 0, sizeof(s->wios));
    s->wdone = 0; s->wbusy = 1;
    st = sys$qio(0, s->chan, IO$_WRITEVBLK, &s->wios, ast_w, s, s->wbuf + s->woff, s->wlen - s->woff, 0, 0, 0, 0);
    if (!(st & 1)) { s->wbusy = 0; s->errno_ = (unsigned long)st; smbc_closed(&s->c); fail(s, SMBC_ST_CLOSED); }
}

static void
post_timer(s)
struct sconn *s;
{
    long q[2];
    if (s->tbusy || s->chan == 0 || s->state == SC_FAILED) return;
    q[0] = -10000L * SC_TICK_MS; q[1] = -1L;                                     /* delta time, 100 ns units */
    s->tdone = 0;
    if (sys$setimr(0, q, ast_t, (unsigned long)s, 0) & 1) s->tbusy = 1;
}

void
sconn_service(s)
struct sconn *s;
{
    if (s->state == SC_IDLE) return;
    if (s->tdone) { s->tdone = 0; s->tbusy = 0; s->nticks++; }
    if (s->cdone) {                                                              /* the connect finished */
        s->cdone = 0; s->cbusy = 0;
        if (s->state == SC_CONNECTING) {
            if (!(s->cios.status & 1)) { s->errno_ = s->cios.status; fail(s, connect_status(s->cios.status)); }
            else {
                s->state = SC_NEGOTIATING;
                smbc_tick(&s->c, sconn_now());                                   /* the request deadlines start now, not at the connect */
                if (smbc_negotiate(&s->c, cb_negotiate, s)) fail(s, SMBC_ST_BADREPLY);
            }
        }
    }
    if (s->rdone) {
        s->rdone = 0; s->rbusy = 0; s->nreads++;
        if (s->state != SC_FAILED) {
            if (!(s->rios.status & 1) || s->rios.count == 0) {                   /* SS$_LINKDISCON and every other failure: end of stream, no new read */
                s->errno_ = s->rios.status;
                smbc_closed(&s->c);                                              /* every request completes with SMBC_ST_CLOSED */
                if (s->state != SC_FAILED) fail(s, SMBC_ST_CLOSED);
            } else {
                smbc_tick(&s->c, sconn_now());
                s->last_act = sconn_now();                                       /* a message came in */
                if (smbc_input(&s->c, s->rbuf, s->rios.count) < 0) fail(s, SMBC_ST_BADREPLY);
            }
        }
    }
    if (s->wdone) {
        s->wdone = 0; s->wbusy = 0; s->nwrites++;
        if (s->state != SC_FAILED) {
            if (!(s->wios.status & 1)) { s->errno_ = s->wios.status; smbc_closed(&s->c); fail(s, SMBC_ST_CLOSED); }
            else s->woff += s->wios.count;                                       /* a partial write continues from woff */
        }
    }
    if (s->state != SC_FAILED && s->state != SC_CONNECTING) smbc_tick(&s->c, sconn_now());
    if (s->state != SC_UP && s->state != SC_FAILED && sconn_now() - s->t0 > 60000UL) { smbc_closed(&s->c); fail(s, SMBC_ST_TIMEOUT); }
    health(s);                                                                   /* the idle probe, or the close after a dead one */
    if (s->state == SC_FAILED) { teardown(s); return; }
    post_read(s);
    post_write(s);
    post_timer(s);
}

void
sconn_pump(s, ms)
struct sconn *s;
int ms;
{
    sconn_service(s);                                           /* never waits: the caller hibernates and the ASTs wake it */
}

void
sconn_close(s)
struct sconn *s;
{
    s->dead = 0;
    if (s->state != SC_IDLE && s->state != SC_FAILED) smbc_closed(&s->c);        /* the probe and any request still out complete with SMBC_ST_CLOSED */
    s->echo_out = 0;
    teardown(s);
    s->state = SC_IDLE;
}

#else

int
sconn_start(s, server, port, share, user, owf, uuid)
struct sconn *s;
const char *server, *share, *user;
int port;
const u8 *owf, *uuid;
{
    struct sockaddr_in a;
    int one = 1;
    memset((char *)s, 0, sizeof(*s));
    s->fd = -1;
    strncpy(s->server, server, sizeof(s->server) - 1); strncpy(s->share, share, sizeof(s->share) - 1);
    strncpy(s->user, user, sizeof(s->user) - 1);
    if (owf) memcpy(s->owf, owf, 16);
    s->state = SC_CONNECTING;
    s->t0 = sconn_now();
    s->last_act = s->t0; s->echo_ms = SC_ECHO_MS;
    if (resolve(s, server, port, &a) < 0) return -1;
    s->fd = socket(AF_INET, SOCK_STREAM, 0);
    if (s->fd < 0 || connect(s->fd, (struct sockaddr *)&a, sizeof(a)) < 0) {
        s->errno_ = (unsigned long)errno;
        if (s->fd >= 0) close(s->fd);
        s->fd = -1;
        fail(s, errno == ECONNREFUSED ? SMBC_ST_REFUSED : (errno == EHOSTUNREACH || errno == ENETUNREACH) ? SMBC_ST_UNREACH : errno == ETIMEDOUT ? SMBC_ST_TIMEOUT : SMBC_ST_CLOSED);
        return -1;
    }
#ifdef SMB_VMS
    ioctl(s->fd, FIONBIO, &one);
#else
    setsockopt(s->fd, IPPROTO_TCP, TCP_NODELAY, (char *)&one, sizeof(one));
    fcntl(s->fd, F_SETFL, fcntl(s->fd, F_GETFL, 0) | O_NONBLOCK);
#endif
    smbc_init(&s->c, s->in, sizeof(s->in), s->out, sizeof(s->out));
    smbc_set_random(&s->c, rnd, 0);
    if (uuid) smbc_set_guid(&s->c, uuid);
    smbc_tick(&s->c, sconn_now());
    s->state = SC_NEGOTIATING;
    if (smbc_negotiate(&s->c, cb_negotiate, s)) { fail(s, SMBC_ST_BADREPLY); return -1; }
    return 0;
}

void
sconn_pump(s, ms)
struct sconn *s;
int ms;
{
    fd_set rf, wf;
    struct timeval tv;
    const u8 *p;
    unsigned n;
    u8 buf[8192];
    int got, w;
    if (s->fd < 0 || s->state == SC_IDLE || s->state == SC_FAILED) return;
    n = smbc_out_pending(&s->c, &p);
    FD_ZERO(&rf); FD_ZERO(&wf);
    FD_SET(s->fd, &rf);
    if (n) FD_SET(s->fd, &wf);
    tv.tv_sec = ms / 1000; tv.tv_usec = (ms % 1000) * 1000;
    if (select(s->fd + 1, &rf, n ? &wf : 0, 0, &tv) < 0) return;
    smbc_tick(&s->c, sconn_now());
    if (n && FD_ISSET(s->fd, &wf)) {
        w = (int)send(s->fd, (char *)p, n, 0);
        if (w > 0) { smbc_out_consumed(&s->c, (unsigned)w); s->last_act = sconn_now(); }
    }
    if (FD_ISSET(s->fd, &rf)) {
        got = (int)recv(s->fd, (char *)buf, sizeof(buf), 0);
        if (got <= 0) {
            if (got == 0 || (errno != EAGAIN && errno != EINTR && errno != EWOULDBLOCK)) {
                smbc_closed(&s->c);                        /* every request completes with SMBC_ST_CLOSED */
                if (s->state != SC_UP) { if (s->state != SC_FAILED) fail(s, SMBC_ST_CLOSED); }
                else s->state = SC_FAILED, s->ntstatus = SMBC_ST_CLOSED;
            }
        } else {
            s->last_act = sconn_now();
            if (smbc_input(&s->c, buf, (unsigned)got) < 0) fail(s, SMBC_ST_BADREPLY);
        }
    }
    health(s);
    if (s->state != SC_UP && s->state != SC_FAILED && sconn_now() - s->t0 > 60000UL) fail(s, SMBC_ST_TIMEOUT);
}

void
sconn_service(s)
struct sconn *s;
{
    sconn_pump(s, 0);
}

void
sconn_close(s)
struct sconn *s;
{
    s->dead = 0;
    if (s->state != SC_IDLE && s->state != SC_FAILED) smbc_closed(&s->c);
    s->echo_out = 0;
    if (s->fd >= 0) close(s->fd);
    s->fd = -1;
    s->state = SC_IDLE;
}

#endif
