/* smbd.c -- SMB 2.0.2 server: transport, configuration, connection loop.
 *
 * The protocol is in smb2.c, authentication in auth.c, files behind fsb.h.
 *
 *   smbd [options] [port]        standalone listener (default port 1445)
 *     -m                         (host build) serve each connection in its own process (the lock tests need two connections at once)
 *     -k                         keep serving after a connection (default: one-shot,
 *                                the first connection that sends a frame; probe
 *                                connections that send nothing do not count)
 *     -r ROOT                    share root (default: logical SMBD_ROOT); with -s NAME the
 *                                share name (default: SMBD_SHARE, else "share")
 *     -f FILE                    share registry file, one "name root [=rw|=ro] [comment]" per line
 *                                (default: logical SMBD$SHARES); adds to -r
 *     -V                         understand version-qualified names "NAME;n" (docs/smbd.md section 9.4; off: plain SMB names;
 *                                env SMBD_VERSION_NAMES)
 *     -U FILE                    user mapping file, "ntname ntowf vmsuser|-" per line
 *                                (default: logical SMBD$USERS) -- the only source of identities
 *                                in the installed service (docs/smbd.md)
 *     -u USER                    one SMB account, no impersonation (default: SMBD_USER; tests)
 *     -P PASSWORD                its password (host/test use; visible in ps)
 *     -H HEX32                   its NT hash (32 hex digits)
 *     -S required|optional       require SMB2 signing, or leave it to the negotiation (default; env SMBD_SIGNING)
 *     -w                         make every share writable (a share-file line can say =rw)
 *     -v                         log authentication failures
 *   Credentials may also come from a file named by SMBD_HASH_FILE (first 32 hex
 *   digits) so they stay off the command line.
 *   VMS: logical SMBD_AUX_SERVICE=1 takes the connection handed over by the
 *   TCP/IP Services auxiliary server instead of listening (docs/smbd.md); it requires
 *   SMBD$USERS and refuses SMBD_USER.
 *
 * Client-compatibility rules (docs/smbd.md section 8.1): a connection that closes before
 * any frame is a probe (macOS Finder), not the end of the run; a read that returns
 * short is not a close.
 */
#include "smbcore.h"
#include "fsb.h"
#include "tsize.h"
#include <errno.h>

#ifdef SMB_VMS
#include <in.h>
#include <inet.h>
#include <socket.h>
#include <tcpip$inetdef.h>
#include <unixio.h>
#else
#include <signal.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#endif

#ifndef TCP_NODELAY
#define TCP_NODELAY 1
#endif
#ifndef IPPROTO_TCP
#define IPPROTO_TCP 6
#endif

#define MAXFRAME 65648UL                  /* 64 KB WRITE + headers (docs/smbd.md section 12) */
#define RESPMAX (4UL * 65536UL + 4096UL)

struct smbcfg cfg;
static u8 request[MAXFRAME + 4];
static u8 response[RESPMAX];

static int
recv_all(fd, p, n)
int fd;
u8 *p;
unsigned long n;
{
    int got;
    while (n) {
        got = recv(fd, (char *)p, n > 32768UL ? 32768 : (int)n, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return -1;
        p += got; n -= (unsigned long)got;
    }
    return 0;
}

static int
send_all(fd, p, n)
int fd;
u8 *p;
unsigned long n;
{
    int sent;
    while (n) {
        sent = send(fd, (char *)p, n > 32768UL ? 32768 : (int)n, 0);
        if (sent < 0 && errno == EINTR) continue;
        if (sent <= 0) return -1;
        p += sent; n -= (unsigned long)sent;
    }
    return 0;
}

/* Small replies are one packet each (the length prefix rides in the first send);
 * Nagle would hold them back waiting for an ACK. */
static void
nodelay(fd)
int fd;
{
    int one = 1, v;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (char *)&one, sizeof(one));
    /* Keepalive: a client that vanishes (power off, cable, a sleeping laptop) never sends a FIN, and each connection is a whole
     * process under a service with a connection limit: without probes the dead connection holds its slot until the service's
     * inactivity time. With them the read fails after about idle + interval * count seconds and the process ends. The system
     * default is 75 s idle, 75 s apart, 8 probes (about 11 minutes); these are tighter. */
    (void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, (char *)&one, sizeof(one));
#ifdef SMB_VMS                                            /* TCPIP$INETDEF.H names them TCPIP$C_TCP_KEEP... */
    v = 60; (void)setsockopt(fd, IPPROTO_TCP, TCPIP$C_TCP_KEEPIDLE, (char *)&v, sizeof(v));
    v = 15; (void)setsockopt(fd, IPPROTO_TCP, TCPIP$C_TCP_KEEPINTVL, (char *)&v, sizeof(v));
    v = 4; (void)setsockopt(fd, IPPROTO_TCP, TCPIP$C_TCP_KEEPCNT, (char *)&v, sizeof(v));
#else
#ifdef TCP_KEEPIDLE
    v = 60; (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, (char *)&v, sizeof(v));
#endif
#ifdef TCP_KEEPINTVL
    v = 15; (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, (char *)&v, sizeof(v));
#endif
#ifdef TCP_KEEPCNT
    v = 4; (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, (char *)&v, sizeof(v));
#endif
#endif
    (void)v;
}

/* Serve one connection. Returns the number of frames seen (0 = a probe). */
static int
serve(fd)
int fd;
{
    u8 head[4];
    unsigned long total, rlen;
    int frames = 0;
    nodelay(fd);
    smb2_init();
    auth_reset();
    if (!smb_random_init()) {
        printf("smbd: no entropy source (SMBD_ENTROPY_SOURCE); refusing connection\n");
        log_flush(stdout);
        return 1;
    }
    if (!getenv("SMBD_SEED_KEEP")) {                /* the seed is used up: the file now holds a new one, drawn from the DRBG */
        int rr = smb_seed_ratchet();
        if (rr != 1) {
            printf("smbd: warning: the seed file was not replaced after use (%s)\n",
                   rr < 0 ? "not in the 129-byte form: run @SMB_SEED to make it" : "cannot be written: the service account needs WRITE");
            log_flush(stdout);
        }
    }
    for (;;) {
        if (smb2_pending()) {                       /* a LOCK waits: wait for the next request, but at most 250 ms, then retry the waiting locks */
            fd_set rd;
            struct timeval tv;
            int n;
            FD_ZERO(&rd); FD_SET(fd, &rd);
            tv.tv_sec = 0; tv.tv_usec = 250000L;
            n = select(fd + 1, &rd, (fd_set *)0, (fd_set *)0, &tv);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) break;
            if (n == 0) {
                while (smb2_poll(response + 4, &rlen)) {
                    response[0] = 0; response[1] = (u8)(rlen >> 16); response[2] = (u8)(rlen >> 8); response[3] = (u8)rlen;
                    if (send_all(fd, response, rlen + 4)) goto done;
                }
                continue;
            }
        }
        if (recv_all(fd, head, 4)) break;
        frames++;                                   /* any header = not a probe */
        total = ((unsigned long)head[1] << 16) | ((unsigned long)head[2] << 8) | head[3];
        if (head[0] != 0 || total < 4 || total > MAXFRAME) {
            printf("smbd: bad frame header type=%u len=%lu, closing\n", head[0], total);
            log_flush(stdout);
            break;
        }
        if (recv_all(fd, request, total)) break;
        if (smb2_frame(request, total, response + 4, &rlen)) {
            printf("smbd: protocol error, closing\n"); log_flush(stdout);
            break;
        }
        if (rlen) {
            response[0] = 0;
            response[1] = (u8)(rlen >> 16); response[2] = (u8)(rlen >> 8); response[3] = (u8)rlen;
            if (send_all(fd, response, rlen + 4)) break;
        }
        while (smb2_pending() && smb2_poll(response + 4, &rlen)) {          /* a lock may be granted, or cancelled, by this request */
            response[0] = 0; response[1] = (u8)(rlen >> 16); response[2] = (u8)(rlen >> 8); response[3] = (u8)rlen;
            if (send_all(fd, response, rlen + 4)) goto done;
        }
    }
done:
    smb2_end();                                     /* a dropped connection leaves no stage behind */
    return frames;
}

static void
usage()
{
    fprintf(stderr, "usage: smbd [-k] [-v] [-r root [-s share]] [-f sharefile] [-u user] [-P password | -H hash32] [-U userfile] [-S required|optional] [-w] [-V] [port]\n       smbd -I hexfile    (make the seed file named by SMBD_ENTROPY_SOURCE from a file of hex digits)\n");
}

static char *
first_line(path, buf, cap)
char *path, *buf;
unsigned cap;
{
    FILE *f = fopen(path, "r");
    unsigned n;
    if (!f) return (char *)0;
    if (!fgets(buf, (int)cap, f)) { fclose(f); return (char *)0; }
    fclose(f);
    n = (unsigned)strlen(buf);
    while (n && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) buf[--n] = 0;
    return buf;
}

int
main(argc, argv)
int argc;
char **argv;
{
    int listener, client, one = 1, keep = 0, multi = 0, i, frames, have_cred = 0;
    unsigned long port = 1445;
    char *end, *root, hashline[64], *e, *sharename, *shares_file, *users_file;
    int rc;
    struct sockaddr_in a;

#ifndef SMB_VMS
    signal(SIGPIPE, SIG_IGN);
#endif
#ifdef SMB_VMS
    /* SMBD_LOGDIR (a directory spec, e.g. SYS$SYSDEVICE:[TCPIP$SMB.LOG]): this process makes its own SMBD.LOG and SMBD.ERR
     * (a new version each, so connections never collide) opened SHARED FOR READING, so a log can be read while its
     * connection is still open (the RTL's own SYS$OUTPUT file is opened exclusively: RMS-E-FLK). */
    if ((e = getenv("SMBD_LOGDIR")) != 0 && strlen(e) < 200) {
        char name[256];
        sprintf(name, "%sSMBD.LOG", e);
        /* A failed freopen CLOSES the stream: reopen it on NL: so that no later printf touches a closed FILE. The error log is
         * opened first, so that the reason for a failure of the main log can still be written to it. */
        sprintf(name, "%sSMBD.ERR", e);
        if (!freopen(name, "w", stderr, "shr=get", "rat=cr", "rfm=var")) freopen("NL:", "w", stderr);
        sprintf(name, "%sSMBD.LOG", e);
        if (!freopen(name, "w", stdout, "shr=get", "rat=cr", "rfm=var")) {
            fprintf(stderr, "smbd: cannot open %s: errno %d, vaxc$errno %08lX\n", name, errno, (unsigned long)vaxc$errno);
            log_flush(stderr);
            freopen("NL:", "w", stdout);
        }
    }
#endif
    setvbuf(stdout, (char *)0, _IOLBF, 0);
    cfg.signing_required = 0;                        /* signing is negotiated: used when the client asks for it */
    sharename = getenv("SMBD_SHARE");
    if (!sharename) sharename = "share";
    shares_file = getenv("SMBD$SHARES");
    cfg.user = getenv("SMBD_USER");
    users_file = getenv("SMBD$USERS");
    cfg.model = getenv("SMBD_MODEL");
    if (!cfg.model) cfg.model = "VMS";
    if (getenv("SMBD_WRITABLE")) cfg.writable = 1;
    if (getenv("SMBD_EA_REFUSE")) cfg.ea_refuse = 1;
    if (getenv("SMBD_TSIZE_BUDGET")) ts_list_budget = (u32)atol(getenv("SMBD_TSIZE_BUDGET"));      /* tests: the bytes of text a listing request may scan */
    if (getenv("SMBD_TSIZE_FILEMAX")) ts_file_max = (u32)atol(getenv("SMBD_TSIZE_FILEMAX"));      /* tests: the largest file a listing scans */
    if (getenv("SMBD_VERSION_NAMES")) version_names = 1;
    if (getenv("SMBD_VERBOSE")) cfg.verbose = 1;                 /* the service cannot take -v: a line per request in SMBD.LOG */
    if ((e = getenv("SMBD_SIGNING")) != 0) {                 /* the service cannot take -S: the run procedure sets this */
        if (!name_equal(e, "optional") && !name_equal(e, "required")) { fprintf(stderr, "smbd: SMBD_SIGNING must be optional or required\n"); return 2; }
        cfg.signing_required = name_equal(e, "required");     /* (DCL DEFINE upper-cases an unquoted value) */
    }
    cfg.server_name = getenv("SMBD_NAME");
    root = getenv("SMBD_ROOT");
    if ((e = getenv("SMBD_HASH_FILE")) != 0) {
        if (!first_line(e, hashline, sizeof(hashline)) || !auth_set_hash(hashline)) {
            fprintf(stderr, "smbd: bad SMBD_HASH_FILE\n"); return 2;
        }
        have_cred = 1;
    }

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-I") && i + 1 < argc) {                 /* install the seed file (SMBD_ENTROPY_SOURCE) from a file of hex digits, and stop */
            if (smb_seed_install(argv[i + 1])) { printf("smbd: seed file made\n"); return 0; }
            fprintf(stderr, "smbd: cannot make the seed file (SMBD_ENTROPY_SOURCE set? at least 64 hex digits in %s?)\n", argv[i + 1]);
            return 2;
        }
        if (!strcmp(argv[i], "-k")) keep = 1;
        else if (!strcmp(argv[i], "-m")) multi = 1;           /* host build only: one child process per connection, as the VMS service does */
        else if (!strcmp(argv[i], "-v")) cfg.verbose = 1;
        else if (!strcmp(argv[i], "-w")) cfg.writable = 1;
        else if (!strcmp(argv[i], "-V")) version_names = 1;
        else if (!strcmp(argv[i], "-r") && i + 1 < argc) root = argv[++i];
        else if (!strcmp(argv[i], "-s") && i + 1 < argc) sharename = argv[++i];
        else if (!strcmp(argv[i], "-f") && i + 1 < argc) shares_file = argv[++i];
        else if (!strcmp(argv[i], "-u") && i + 1 < argc) cfg.user = argv[++i];
        else if (!strcmp(argv[i], "-U") && i + 1 < argc) users_file = argv[++i];
        else if (!strcmp(argv[i], "-P") && i + 1 < argc) {
            if (!auth_set_password(argv[++i])) { fprintf(stderr, "smbd: bad password\n"); return 2; }
            have_cred = 1;
        } else if (!strcmp(argv[i], "-H") && i + 1 < argc) {
            if (!auth_set_hash(argv[++i])) { fprintf(stderr, "smbd: bad hash\n"); return 2; }
            have_cred = 1;
        } else if (!strcmp(argv[i], "-S") && i + 1 < argc) {
            ++i;
            if (!strcmp(argv[i], "required")) cfg.signing_required = 1;
            else if (!strcmp(argv[i], "optional")) cfg.signing_required = 0;
            else { usage(); return 2; }
        } else if (argv[i][0] != '-') {
            port = strtoul(argv[i], &end, 10);
            if (*end || !port || port > 65535UL) { usage(); return 2; }
        } else { usage(); return 2; }
    }
    if (root && share_add(sharename, root, "", 0)) {
        fprintf(stderr, "smbd: cannot use share %s root %s\n", sharename, root); return 2;
    }
    shares_load_log = 1;
    if (shares_file && (rc = shares_load(shares_file)) != 0) {
        /* A bad line loses only its own share (it is logged above); an unreadable file, or no share left, stops us. */
        if (rc < 0) { fprintf(stderr, "smbd: share file %s: cannot open\n", shares_file); return 2; }
        if (!share_count()) { fprintf(stderr, "smbd: share file %s: no usable share (first bad line %d)\n", shares_file, rc); return 2; }
    }
    if (cfg.user && have_cred && users_add(cfg.user, cfg.nthash, "-")) {     /* the single-account form: no impersonation */
        fprintf(stderr, "smbd: bad account name %s\n", cfg.user); return 2;
    }
    if (users_file && (rc = users_load(users_file)) != 0) {
        fprintf(stderr, "smbd: user file %s: %s\n", users_file, rc < 0 ? "cannot open" : "bad line");
        if (rc > 0) fprintf(stderr, "smbd: line %d\n", rc);
        return 2;
    }
    if (!users_count() || !share_count()) {
        fprintf(stderr, "smbd: need an account (-u with -P/-H, or a user file -U) and at least one share\n");
        usage();
        return 2;
    }

#ifdef SMB_VMS
    {
        char *aux = getenv("SMBD_AUX_SERVICE");
        if (aux && !strcmp(aux, "1")) {
            if (!users_file || !users_count() || cfg.user) {   /* the installed service takes its identities from the mapping file only */
                fprintf(stderr, "smbd: the service needs a user mapping file (SMBD$USERS) and no SMBD_USER\n"); return 2;
            }
            client = socket(TCPIP$C_AUXS, SOCK_STREAM, 0);
            if (client < 0) { perror("auxiliary socket"); return 1; }
            printf("smbd: accepted auxiliary socket\n"); log_flush(stdout);
            frames = serve(client);
            printf("smbd: connection closed after %d frame(s)\n", frames);
            close(client);
            return 0;
        }
    }
#endif

    memset((char *)&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) { perror("socket"); return 1; }
    (void)setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, (char *)&one, sizeof(one));
    if (bind(listener, (struct sockaddr *)&a, sizeof(a)) || listen(listener, 2)) {
        perror("bind/listen"); close(listener); return 1;
    }
#ifndef SMB_VMS
    if (multi) fsb_lock_share();                        /* the lock table is shared by the connection processes */
#endif
    printf("smbd: listening on port %lu%s, %d share(s)\n", port, keep ? " (keep serving)" : " (one-shot)", share_count());
    log_flush(stdout);
    for (;;) {
        client = accept(listener, 0, 0);
        if (client < 0) {
            if (errno == EINTR) continue;
            perror("accept"); break;
        }
#ifndef SMB_VMS
        if (multi) {                                        /* the child serves, the parent goes on accepting: state shared between connections is in shared memory */
            pid_t pid = fork();
            if (pid == 0) { close(listener); frames = serve(client); close(client); _exit(0); }
            close(client);
            if (pid > 0) { signal(SIGCHLD, SIG_IGN); continue; }
        }
#endif
        frames = serve(client);
        close(client);
        if (!frames) {
            printf("smbd: probe connection (no frames), waiting for the next\n");
            log_flush(stdout);
            continue;
        }
        printf("smbd: connection closed after %d frame(s)\n", frames);
        log_flush(stdout);
        if (!keep) break;
    }
    close(listener);
    printf("smbd: test listener: done\n");
    return 0;
}
