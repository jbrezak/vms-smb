/* SMBCTL -- maintain the smbd configuration: the share registry and the user mappings.
 *
 * The commands have the shape of the TCP/IP Services management commands (the NFS server's
 * ADD/SHOW/REMOVE EXPORT and PROXY): a verb, an object, parameters and /QUALIFIERS, keywords
 * abbreviated to three characters, /NOxxx to negate:
 *
 *     ADD SHARE name root [/COMMENT="text"] [/WRITE] [/EA=IGNORE|STRICT]
 *     SET SHARE name [root] [/COMMENT="text"] [/WRITE | /NOWRITE] [/EA=IGNORE|STRICT]
 *     SHOW SHARE [name]
 *     REMOVE SHARE name
 *     ADD USER name {/VMS_USER=vmsuser | /NOVMS_USER} [/HASH=hex32]     (asks for the password)
 *     SET USER name [/VMS_USER=vmsuser | /NOVMS_USER] [/PASSWORD] [/HASH=hex32]
 *     SHOW USER [name] [/FULL]
 *     REMOVE USER name
 *     SHOW SERVER | HELP | EXIT
 *
 * With no arguments it prompts (SMBCTL>) and takes the same commands a line at a time.
 * They edit the two text files smbd reads when a connection starts, so a change shows in the
 * next connection:
 *     SMBD$SHARES   name root [=rw|=ro] [=ea:ignore|=ea:strict] [comment]   (src/lib/shares.c)
 *     SMBD$USERS    ntname ntowf vmsuser | -                  (src/lib/users.c)
 * Hand-written comments and layout in those files survive an edit. The edited file is written
 * as a new file and renamed over the old one (a new version on VMS, then older versions are purged: an old
 * version of the users file would keep old password hashes); a bad line is refused before anything is replaced.
 * The NT hash is computed here from a password read with echo off; a password is never taken
 * from the command line (DCL lower-cases it and it would show up in history and logs). */
#include "smbcore.h"
#include "fsb.h"
#include "smctl.h"
#include "smbctl_acp.h"
#include "smbconn.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#ifdef SMB_VMS
#include <stat.h>
#include <unixio.h>
#include <starlet>
#include <descrip.h>
#include <iodef.h>
#include <ssdef.h>
#include <uaidef.h>
#include <climsgdef.h>
#include <lbrdef.h>
#include <rmsdef.h>
#else
#include <sys/stat.h>
#include <strings.h>
#include <unistd.h>
#endif

struct smbcfg cfg;                       /* shares.c reads cfg.writable */

#ifdef SMB_VMS
#define CHECKFILE "SYS$SCRATCH:SMBCTL_CHECK.TMP"
#else
#define CHECKFILE "SMBCTL_CHECK.TMP"
#endif
#define MAXLINES 600
#define LINELEN 400
#define MAXARGS 12

static char *lines[MAXLINES];
static int nlines;
static char *sharefile, *userfile;
static int failed;

/* ---- small helpers ------------------------------------------------------ */

static void
err(fmt, a, b)
char *fmt, *a, *b;
{
    printf("SMBCTL-E-");
    printf(fmt, a, b);
    printf("\n");
    failed = 1;
}

static int
ieq(a, b)
const char *a, *b;
{
    return name_equal(a, b);
}

/* A word matches a keyword when it is at least `min` characters of it (SHARE, SHA, SHAR...). */
static int
kw(word, keyword, min)
const char *word, *keyword;
unsigned min;
{
    unsigned n = (unsigned)strlen(word), i;
    if (n < min || n > strlen(keyword)) return 0;
    for (i = 0; i < n; i++) if (toupper((u8)word[i]) != toupper((u8)keyword[i])) return 0;
    return 1;
}

static int
blank_or_comment(line)
const char *line;
{
    while (*line == ' ' || *line == '\t') line++;
    return !*line || *line == ';' || *line == '#' || *line == '!';
}

/* The i-th blank-separated token of a line (copied; 0 if there is none). */
static int
token(line, idx, out, cap)
const char *line;
int idx;
char *out;
unsigned cap;
{
    unsigned n;
    while (1) {
        while (*line == ' ' || *line == '\t') line++;
        if (!*line) return 0;
        n = 0;
        while (line[n] && line[n] != ' ' && line[n] != '\t') n++;
        if (idx-- == 0) {
            if (n >= cap) n = cap - 1;
            memcpy(out, line, n); out[n] = 0;
            return 1;
        }
        line += n;
    }
}

/* The rest of the line after the first `skip` tokens (the comment of a share). */
static const char *
rest_after(line, skip)
const char *line;
int skip;
{
    unsigned n;
    while (skip-- > 0) {
        while (*line == ' ' || *line == '\t') line++;
        n = 0;
        while (line[n] && line[n] != ' ' && line[n] != '\t') n++;
        line += n;
    }
    while (*line == ' ' || *line == '\t') line++;
    return line;
}

/* ---- the files: read all lines, change them, write them back --------------- */

static void
free_lines()
{
    while (nlines > 0) free(lines[--nlines]);
}

static int
load(path)
const char *path;
{
    FILE *f = fopen(path, "r");
    char buf[LINELEN];
    unsigned n;
    free_lines();
    if (!f) {
        int missing = errno == ENOENT;
#ifdef SMB_VMS
        if (errno == EVMSERR) missing = vaxc$errno == RMS$_FNF || vaxc$errno == SS$_NOSUCHFILE;
#endif
        if (missing) return 0;                           /* no file yet: it is created by the first change */
        err("cannot read %s: %s", (char *)path, strerror(errno));      /* protection, device, ...: say that, never "no such file" */
        return -1;
    }
    while (fgets(buf, sizeof(buf), f)) {
        n = (unsigned)strlen(buf);
        while (n && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = 0;
        if (nlines >= MAXLINES) { fclose(f); err("%s has too many lines", (char *)path, ""); return -1; }
        lines[nlines] = (char *)malloc(n + 1);
        if (!lines[nlines]) { fclose(f); return -1; }
        strcpy(lines[nlines++], buf);
    }
    fclose(f);
    return 0;
}

/* The line whose first token is `key` (any case); -1 if none. */
static int
find(key)
const char *key;
{
    char first[SHARE_NAME + 8];
    int i;
    for (i = 0; i < nlines; i++) {
        if (blank_or_comment(lines[i])) continue;
        if (token(lines[i], 0, first, sizeof(first)) && ieq(first, key)) return i;
    }
    return -1;
}

static void
put_line(idx, text)
int idx;
const char *text;                                        /* 0 = delete; idx < 0 = append */
{
    char *copy = text ? (char *)malloc(strlen(text) + 1) : (char *)0;
    int i;
    if (text) {
        if (!copy) return;
        strcpy(copy, text);
    }
    if (idx < 0) {
        if (nlines < MAXLINES) lines[nlines++] = copy;
        return;
    }
    free(lines[idx]);
    if (text) { lines[idx] = copy; return; }
    for (i = idx; i < nlines - 1; i++) lines[i] = lines[i + 1];
    nlines--;
}

/* Delete a file and, on VMS, every version of it. */
static void
remove_all_versions(path)
const char *path;
{
#ifdef SMB_VMS
    char all[320];
    sprintf(all, "%s;*", path);
    remove(all);
#else
    remove(path);
#endif
}

static int
write_all(path)
const char *path;
{
    char tmp[300];
    int fd, i;
    FILE *f;
    if (strlen(path) + 5 >= sizeof(tmp)) return -1;
    strcpy(tmp, path); strcat(tmp, "_NEW");
    remove_all_versions(tmp);
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    close(fd);
    chmod(tmp, 0600);                                    /* owner only (no group, no world): the file holds hashes (on VMS the service reads it through the ACE the directory hands to new files) */
    f = fopen(tmp, "w");
    if (!f) { remove_all_versions(tmp); return -1; }
    for (i = 0; i < nlines; i++) fprintf(f, "%s\n", lines[i]);
    if (fclose(f)) { remove_all_versions(tmp); return -1; }
    if (rename(tmp, path)) { remove_all_versions(tmp); return -1; }   /* onto an existing name: a new version on VMS */
    remove_all_versions(tmp);                            /* VMS: open() made version 1 and fopen() version 2; only the newest was renamed */
#ifdef SMB_VMS
    {                                                    /* keep ONE version (one version is kept): an old */
        char cmd[330];                                   /* version of the users file still holds the old password hashes */
        sprintf(cmd, "PURGE/NOLOG/KEEP=1 %s", path);
        system(cmd);
    }
#endif
    return 0;
}

/* Check one candidate line on its own with the server's own parser, before anything is replaced. */
static int
valid_share_line(text)
const char *text;
{
    FILE *f = fopen(CHECKFILE, "w");
    int rc;
    if (!f) return 0;
    fprintf(f, "%s\n", text);
    fclose(f);
    shares_clear();
    rc = shares_load(CHECKFILE);
    remove(CHECKFILE);
    shares_clear();
    return rc == 0;
}

static int
valid_user_line(text)
const char *text;
{
    FILE *f = fopen(CHECKFILE, "w");
    int rc;
    if (!f) return 0;
    fprintf(f, "%s\n", text);
    fclose(f);
    users_clear();
    rc = users_load(CHECKFILE);
    remove(CHECKFILE);
    users_clear();
    return rc == 0;
}

/* ---- platform: a password without echo, a VMS account check ----------------- */

#ifdef SMB_VMS
static int
read_secret(prompt, buf, cap)
const char *prompt;
char *buf;
unsigned cap;
{
    static unsigned short chan;
    $DESCRIPTOR(tt, "TT");
    unsigned short iosb[4];
    long sts;
    unsigned n;
    if (!chan && !(sys$assign(&tt, &chan, 0, 0) & 1)) return 0;
    sts = sys$qiow(0, chan, IO$_READPROMPT | IO$M_NOECHO, iosb, 0, 0, buf, cap - 1, 0, 0, (char *)prompt, strlen(prompt));
    printf("\n");
    if (!(sts & 1) || !(iosb[0] & 1)) return 0;
    n = iosb[1];
    buf[n] = 0;
    return 1;
}

/* 1: the account exists; 0: it does not; -1: could not tell (reading the authorization file takes SYSPRV). */
static int
vms_user_status(name, disabled)
const char *name;
int *disabled;
{
    struct dsc$descriptor_s d;
    struct { unsigned short length, code; void *buffer; void *retlen; } item[2];
    unsigned long flags = 0;
    long sts;
    char up[40];
    unsigned i;
    for (i = 0; name[i] && i < sizeof(up) - 1; i++) up[i] = (char)toupper((u8)name[i]);
    up[i] = 0;
    d.dsc$w_length = (unsigned short)strlen(up); d.dsc$b_dtype = DSC$K_DTYPE_T; d.dsc$b_class = DSC$K_CLASS_S; d.dsc$a_pointer = up;
    memset((char *)item, 0, sizeof(item));
    item[0].length = 4; item[0].code = UAI$_FLAGS; item[0].buffer = &flags;
    sts = sys$getuai(0, 0, &d, item, 0, 0, 0);
    if (sts == SS$_NOSUCHUSER) return 0;
    if (!(sts & 1)) return -1;
    *disabled = (flags & UAI$M_DISACNT) != 0;
    return 1;
}
#else
static int
read_secret(prompt, buf, cap)
const char *prompt;
char *buf;
unsigned cap;
{
    const char *test = getenv("SMBCTL_PASSWORD");        /* host build only: lets the tests run without a terminal */
    char *p;
    if (test) { strncpy(buf, test, cap - 1); buf[cap - 1] = 0; return 1; }
    p = getpass(prompt);
    if (!p) return 0;
    strncpy(buf, p, cap - 1); buf[cap - 1] = 0;
    return 1;
}

static int
vms_user_status(name, disabled)                          /* host build: SMBCTL_TEST_VMS_USERS=a,b,c stands in for the authorization file */
const char *name;
int *disabled;
{
    const char *list = getenv("SMBCTL_TEST_VMS_USERS");
    unsigned n = (unsigned)strlen(name);
    *disabled = 0;
    if (!list) return -1;
    while (*list) {
        if (!strncasecmp(list, name, n) && (list[n] == ',' || list[n] == 0)) return 1;
        while (*list && *list != ',') list++;
        if (*list == ',') list++;
    }
    return 0;
}
#endif

/* A new password, asked for twice. */
static int
ask_hash(out)
u8 *out;
{
    char one[300], two[300];
    int ok;
    if (!read_secret("New SMB password: ", one, sizeof(one))) return 0;
    if (!read_secret("Verify: ", two, sizeof(two))) return 0;
    if (strcmp(one, two)) { err("the two passwords differ", "", ""); return 0; }
    ok = nt_hash(one, out);
    memset(one, 0, sizeof(one)); memset(two, 0, sizeof(two));
    if (!ok) err("a password is 1 to 256 printable ASCII characters", "", "");
    return ok;
}


/* ---- the command line --------------------------------------------------------- */

struct cmd {
    int n;
    char *w[MAXARGS];                    /* words, without qualifiers */
    char *comment, *vmsuser, *hash;      /* /COMMENT=, /VMS_USER=, /HASH= */
    int write;                           /* /WRITE 1, /NOWRITE -1, neither 0 */
    int ea;                              /* /EA=IGNORE 1, /EA=STRICT -1 (docs/smb-acp.md), neither 0 */
    int novms, password, full, force;    /* /NOVMS_USER, /PASSWORD, /FULL, /FORCE */
    int trace, cache, dcache;            /* MOUNT: /TRACE, /CACHE=mode, /DCACHE=file */
    int system, group;                   /* MOUNT: /SYSTEM (a public mount: needs SYSNAM) and /GROUP (a group mount: needs GRPNAM), as MOUNT/SYSTEM and MOUNT/GROUP */
};

static int
qualifier(c, q)
struct cmd *c;
char *q;
{
    char *eq = strchr(q, '=');
    char key[24];
    unsigned n = eq ? (unsigned)(eq - q) - 1 : (unsigned)strlen(q) - 1;
    int neg = 0;
    if (n == 0 || n >= sizeof(key)) return 0;
    memcpy(key, q + 1, n); key[n] = 0;
    if (n > 3 && toupper((u8)key[0]) == 'N' && toupper((u8)key[1]) == 'O') { neg = 1; memmove(key, key + 2, n - 1); }
    if (kw(key, "WRITE", 3) && !eq) c->write = neg ? -1 : 1;
    else if (kw(key, "EA", 2) && !neg && eq && ieq(eq + 1, "IGNORE")) c->ea = 1;
    else if (kw(key, "EA", 2) && !neg && eq && ieq(eq + 1, "STRICT")) c->ea = -1;
    else if (kw(key, "VMS_USER", 3) && neg && !eq) c->novms = 1;
    else if (kw(key, "VMS_USER", 3) && !neg && eq && eq[1]) c->vmsuser = eq + 1;
    else if (kw(key, "COMMENT", 3) && !neg && eq) c->comment = eq + 1;
    else if (kw(key, "HASH", 3) && !neg && eq && eq[1]) c->hash = eq + 1;
    else if (kw(key, "PASSWORD", 3) && !neg && !eq) c->password = 1;
    else if (kw(key, "FULL", 3) && !neg && !eq) c->full = 1;
    else if (kw(key, "FORCE", 3) && !neg && !eq) c->force = 1;
    else if (kw(key, "TRACE", 3) && !eq) c->trace = neg ? 0 : 1;
    else if (kw(key, "SYSTEM", 3) && !neg && !eq) c->system = 1;
    else if (kw(key, "GROUP", 3) && !neg && !eq) c->group = 1;
    else if (kw(key, "CACHE", 3) && !neg && eq) c->cache = 1;
    else if (kw(key, "DCACHE", 3) && !neg) c->dcache = 1;
    else return 0;
    return 1;
}

/* The short list of the commands: what is shown when the help library is not installed (and on the host). The full text is SMBCTL.HLP (HELP SMBCTL). */
static void
show_usage()
{
    printf("SMBCTL maintains the smbd share registry and user mappings (logicals SMBD$SHARES, SMBD$USERS) and mounts shares of other SMB servers (SMAn: units).\n");
    printf("  ADD SHARE name root [/COMMENT=\"text\"] [/WRITE] [/EA=IGNORE]    new share; read-only unless /WRITE\n");
    printf("  SET SHARE name [root] [/COMMENT=\"text\"] [/WRITE | /NOWRITE] [/EA=IGNORE | /EA=STRICT]\n");
    printf("  SHOW SHARE [name]                  list the shares, or show one\n");
    printf("  REMOVE SHARE name\n");
    printf("  ADD USER name /VMS_USER=vmsuser | /NOVMS_USER [/HASH=hex32] [/FORCE]   map an SMB account to a VMS user; asks for the password (twice, no echo)\n");
    printf("  SET USER name [/VMS_USER=vmsuser | /NOVMS_USER] [/PASSWORD] [/HASH=hex32] [/FORCE]\n");
    printf("  SHOW USER [name] [/FULL]           the mappings (hashes are never shown); /FULL checks the VMS users\n");
    printf("  REMOVE USER name\n");
    printf("  SHOW SERVER                        the server's configuration\n");
    printf("  MOUNT \"//server/share\" [user [password]] [SMAn:] [/SYSTEM|/GROUP] [/TRACE]   mount a share (also \\\\server\\share without quotes)\n");
    printf("  SHOW MOUNTS | SHOW STATUS | SHOW SHARES //server user | SHOW CLIENT | SET CLIENT ID\n");
    printf("  Dismount with the system command DISMOUNT SMAn:\n");
    printf("  HELP [topic] | EXIT\n");
    printf("Keywords can be abbreviated to three characters. Put text whose case matters (a /COMMENT) in quotes.\n");
    printf("Changes to shares and users apply to the next connection; the files are kept as new versions (the old ones remain).\n");
}

#ifdef SMB_VMS
/* Help in the VMS way: the same text as $ HELP SMBCTL, from the library SMB_HELP_INSTALL.COM registers (HELP SMBCTL MOUNT at the SMBCTL> prompt is
 * HELP MOUNT). A line goes to stdout; no prompting for subtopics (a caller types the next HELP). Returns 1 when the library answered. */
static unsigned long
help_line(d)
struct dsc$descriptor_s *d;
{
    printf("%.*s\n", (int)d->dsc$w_length, d->dsc$a_pointer);
    return 1;
}

static int
help_library(key)
const char *key;
{
    struct dsc$descriptor_s kd, ld;
    unsigned long width = 79, flags = 0, sts;
    static char lib[] = "SYS$HELP:SMBHELP";
    kd.dsc$w_length = (unsigned short)strlen(key); kd.dsc$b_dtype = DSC$K_DTYPE_T; kd.dsc$b_class = DSC$K_CLASS_S; kd.dsc$a_pointer = (char *)key;
    ld.dsc$w_length = (unsigned short)strlen(lib); ld.dsc$b_dtype = DSC$K_DTYPE_T; ld.dsc$b_class = DSC$K_CLASS_S; ld.dsc$a_pointer = lib;
    sts = lbr$output_help(help_line, &width, &kd, &ld, &flags, 0);
    return (int)(sts & 1);
}
#endif

/* HELP [topic ...]: the library text when it is installed, else the short list */
static void
show_help(c)
struct cmd *c;
{
#ifdef SMB_VMS
    char key[LINELEN];
    int i;
    strcpy(key, "SMBCTL");
    for (i = 1; i < c->n && strlen(key) + strlen(c->w[i]) + 2 < sizeof(key); i++) { strcat(key, " "); strcat(key, c->w[i]); }
    if (help_library(key)) return;
    printf("(no help library: $ @SYS$SYSDEVICE:[TCPIP$SMB]SMB_HELP_INSTALL as SYSTEM installs it)\n");
#endif
    show_usage();
}

/* ---- SHARE --------------------------------------------------------------------- */

static int
share_mode_and_comment(line, rw, ea, comment)
const char *line;
int *rw, *ea;
const char **comment;
{
    char mode[12], eatok[12];
    int has = token(line, 2, mode, sizeof(mode)) && (ieq(mode, "=rw") || ieq(mode, "=ro"));
    int hasea = has && token(line, 3, eatok, sizeof(eatok)) && (ieq(eatok, "=ea:ignore") || ieq(eatok, "=ea:strict"));
    *rw = has && ieq(mode, "=rw");
    *ea = hasea && ieq(eatok, "=ea:ignore");
    *comment = rest_after(line, (has ? 3 : 2) + (hasea ? 1 : 0));
    return has;
}

static void
print_share(line)
const char *line;
{
    char name[SHARE_NAME + 8], root[300];
    const char *comment;
    int rw, ea;
    token(line, 0, name, sizeof(name)); token(line, 1, root, sizeof(root));
    share_mode_and_comment(line, &rw, &ea, &comment);
    printf("  %-20s %-5s %-44s %s%s\n", name, rw ? "write" : "read", root, ea ? "[EA=IGNORE] " : "", comment);
}

static void
store_share(c, name, root, comment, rw, ea, idx)
struct cmd *c;
const char *name, *root, *comment;
int rw, ea, idx;
{
    char text[LINELEN];
    if (strlen(name) + strlen(root) + strlen(comment) + 24 >= sizeof(text)) { err("the line is too long", "", ""); return; }
    sprintf(text, "%s %s %s%s%s%s", name, root, rw ? "=rw" : "=ro", ea ? " =ea:ignore" : "", *comment ? " " : "", comment);
    if (!valid_share_line(text)) {
        err("not a valid share: names are 1-79 printable characters without \\ / : * ? \" < > | (and not IPC$); the root must be an existing directory", "", "");
        return;
    }
    switch (fsb_root_exists(root)) {                     /* as the administrator running SMBCTL: the service checks nothing at startup */
    case 0: err("the root directory %s does not exist", (char *)root, ""); return;
    case -1: printf("SMBCTL-W-ROOT, cannot check %s from this account; make sure the VMS users mapped to it can read it\n", root); break;
    default: break;
    }
    put_line(idx, text);
    if (write_all(sharefile)) { err("cannot write %s", sharefile, ""); return; }
    printf("SMBCTL-I-%s, share %s %s (%s)\n", idx >= 0 ? "SET" : "ADDED", name, idx >= 0 ? "changed" : "added", rw ? "read-write" : "read-only");
    printf("SMBCTL-I-ACCESS, a client acts as its mapped VMS user, whose own protection decides what it may open in %s\n", root);
    (void)c;
}

static void
do_share(verb, c)
int verb;                                /* 'A'dd, 'S'et, s'H'ow, 'R'emove */
struct cmd *c;
{
    char name[SHARE_NAME + 8], oldroot[300];
    const char *root, *comment, *oldcomment;
    int idx, rw, ea, i, k = 0;
    if (c->hash || c->password || c->vmsuser || c->novms || c->force) { err("that qualifier does not apply to a share", "", ""); return; }
    if (load(sharefile) < 0) return;
    if (verb == 'H' && c->n == 0) {
        printf("  %-20s %-5s %-44s %s\n", "Share", "Mode", "Root", "Comment");
        for (i = 0; i < nlines; i++) if (!blank_or_comment(lines[i])) { print_share(lines[i]); k++; }
        if (!k) printf("  (no shares)\n");
        return;
    }
    if (c->n < 1) { err("a share name is required", "", ""); return; }
    idx = find(c->w[0]);
    if (verb == 'H') {
        if (idx < 0) { err("no share %s", c->w[0], ""); return; }
        print_share(lines[idx]);
        return;
    }
    if (verb == 'R') {
        if (idx < 0) { err("no share %s", c->w[0], ""); return; }
        put_line(idx, (char *)0);
        if (write_all(sharefile)) { err("cannot write %s", sharefile, ""); return; }
        printf("SMBCTL-I-REMOVED, share %s removed\n", c->w[0]);
        return;
    }
    if (c->n > 2) { err("too many parameters", "", ""); return; }
    if (verb == 'A') {
        if (idx >= 0) { err("share %s exists (use SET SHARE)", c->w[0], ""); return; }
        if (c->n < 2) { err("ADD SHARE needs a root directory", "", ""); return; }
        store_share(c, c->w[0], c->w[1], c->comment ? c->comment : "", c->write > 0, c->ea > 0, -1);
        return;
    }
    if (idx < 0) { err("no share %s (use ADD SHARE)", c->w[0], ""); return; }
    token(lines[idx], 0, name, sizeof(name)); token(lines[idx], 1, oldroot, sizeof(oldroot));
    share_mode_and_comment(lines[idx], &rw, &ea, &oldcomment);
    root = c->n > 1 ? c->w[1] : oldroot;
    comment = c->comment ? c->comment : oldcomment;
    if (c->write > 0) rw = 1;
    if (c->write < 0) rw = 0;
    if (c->ea > 0) ea = 1;
    if (c->ea < 0) ea = 0;
    store_share(c, name, root, comment, rw, ea, idx);
}

/* ---- USER ---------------------------------------------------------------------------- */

static void
print_user(line, full)
const char *line;
int full;
{
    char name[64], hash[40], vmsuser[40], note[80];
    int st, disabled = 0;
    token(line, 0, name, sizeof(name)); token(line, 1, hash, sizeof(hash)); token(line, 2, vmsuser, sizeof(vmsuser));
    note[0] = 0;
    if (full && strcmp(vmsuser, "-")) {
        st = vms_user_status(vmsuser, &disabled);
        strcpy(note, st < 0 ? "(not checked)" : st == 0 ? "NO SUCH VMS USER" : disabled ? "DISABLED (DISUSER)" : "ok");
    }
    printf("  %-20s %-24s %-14s %s\n", name, strcmp(vmsuser, "-") ? vmsuser : "(service account)", strlen(hash) == 32 ? "password set" : "BAD HASH", note);
}

static void
do_user(verb, c)
int verb;
struct cmd *c;
{
    char name[64], oldhash[40], oldvms[40], hex[40], text[LINELEN], vmsbuf[40];
    const char *vmsuser;
    u8 h[16];
    int idx, i, st, disabled = 0, k = 0, ask;
    if (c->comment || c->write) { err("that qualifier does not apply to a user", "", ""); return; }
    if (load(userfile) < 0) return;
    if (verb == 'H' && c->n == 0) {
        printf("  %-20s %-24s %-14s\n", "SMB account", "VMS user", "Password");
        for (i = 0; i < nlines; i++) if (!blank_or_comment(lines[i])) { print_user(lines[i], c->full); k++; }
        if (!k) printf("  (no users: nobody can log on)\n");
        return;
    }
    if (c->n < 1) { err("a user name is required", "", ""); return; }
    idx = find(c->w[0]);
    if (verb == 'H') {
        if (idx < 0) { err("no user %s", c->w[0], ""); return; }
        print_user(lines[idx], c->full);
        return;
    }
    if (verb == 'R') {
        if (idx < 0) { err("no user %s", c->w[0], ""); return; }
        put_line(idx, (char *)0);
        if (write_all(userfile)) { err("cannot write %s", userfile, ""); return; }
        printf("SMBCTL-I-REMOVED, user %s removed\n", c->w[0]);
        return;
    }
    if (c->n > 1) { err("too many parameters (a password is never given on the command line: /PASSWORD asks, /HASH=hex32 imports)", "", ""); return; }
    if (c->vmsuser && c->novms) { err("/VMS_USER and /NOVMS_USER together", "", ""); return; }
    if (verb == 'A') {
        if (idx >= 0) { err("user %s exists (use SET USER)", c->w[0], ""); return; }
        if (!c->vmsuser && !c->novms) { err("ADD USER needs /VMS_USER=name or /NOVMS_USER: the VMS user is always written down", "", ""); return; }
        strncpy(name, c->w[0], sizeof(name) - 1); name[sizeof(name) - 1] = 0;
        oldhash[0] = 0; oldvms[0] = 0;
    } else {
        if (idx < 0) { err("no user %s (use ADD USER)", c->w[0], ""); return; }
        token(lines[idx], 0, name, sizeof(name)); token(lines[idx], 1, oldhash, sizeof(oldhash)); token(lines[idx], 2, oldvms, sizeof(oldvms));
        if (!c->vmsuser && !c->novms && !c->password && !c->hash) { err("SET USER needs a qualifier: /VMS_USER=, /NOVMS_USER, /PASSWORD or /HASH=", "", ""); return; }
    }
    if (c->novms) vmsuser = "-";
    else if (c->vmsuser) {
        for (i = 0; c->vmsuser[i] && i < (int)sizeof(vmsbuf) - 1; i++) vmsbuf[i] = (char)toupper((u8)c->vmsuser[i]);
        vmsbuf[i] = 0;
        vmsuser = vmsbuf;
    } else vmsuser = oldvms;
    ask = (verb == 'A' && !c->hash) || c->password;
    if (c->hash) {
        if (!hex_hash(c->hash, h)) { err("/HASH takes 32 hexadecimal digits", "", ""); return; }
    } else if (ask) {
        if (!ask_hash(h)) return;
    }
    if (c->hash || ask) {
        for (i = 0; i < 16; i++) sprintf(hex + i * 2, "%02x", h[i]);
        memset(h, 0, sizeof(h));
    } else strcpy(hex, oldhash);
    if (strcmp(vmsuser, "-")) {                          /* the VMS account must exist; if we cannot look, say so */
        st = vms_user_status(vmsuser, &disabled);
        if (st == 0 && !c->force) { err("there is no VMS user %s (/FORCE records it anyway)", (char *)vmsuser, ""); return; }
        if (st < 0) printf("SMBCTL-W-UNVERIFIED, could not check that VMS user %s exists (reading the authorization file takes SYSPRV)\n", vmsuser);
        if (disabled) printf("SMBCTL-W-DISUSER, VMS user %s is disabled (DISUSER): logons will fail\n", vmsuser);
    }
    sprintf(text, "%s %s %s", name, hex, vmsuser);
    if (!valid_user_line(text)) {
        err("not a valid account: the name is 1-63 printable characters, the VMS user 1-31 of letters, digits, $ and _", "", "");
        memset(text, 0, sizeof(text)); return;
    }
    put_line(verb == 'S' ? idx : -1, text);
    memset(text, 0, sizeof(text)); memset(hex, 0, sizeof(hex));
    if (write_all(userfile)) { err("cannot write %s", userfile, ""); return; }
    printf("SMBCTL-I-%s, user %s %s (VMS user %s)\n", verb == 'S' ? "SET" : "ADDED", name, verb == 'S' ? "changed" : "added", strcmp(vmsuser, "-") ? vmsuser : "none: the service account");
    (void)k;
}

static void
show_server()
{
    int i, ns = 0, nu = 0;
    if (load(sharefile) < 0) return;
    for (i = 0; i < nlines; i++) if (!blank_or_comment(lines[i])) ns++;
    if (load(userfile) < 0) return;
    for (i = 0; i < nlines; i++) if (!blank_or_comment(lines[i])) nu++;
    printf("  shares file: %s  (%d share(s))\n  users file:  %s  (%d user(s))\n", sharefile, ns, userfile, nu);
}

/* ---- dispatch ---------------------------------------------------------------------- */

/* Returns 0 for EXIT. */
/* ---- the client file system: MOUNT, SHOW MOUNTS, SHOW STATUS, SHOW SHARES, SHOW CLIENT, SET CLIENT ID ----------------------- */
/* The parameters: MOUNT <UNC> <user> *|<password> <device>
 * [/TRACE] [/DCACHE=file[:blocks]] [/CACHE=mode]; the NTLMv2 OWF is sent, never the password; the client UUID is persistent. */


static int
is_unit_word(w)
const char *w;
{
    return (w[0] == 'S' || w[0] == 's') && (w[1] == 'M' || w[1] == 'm') && (w[2] == 'A' || w[2] == 'a') && w[3] >= '0' && w[3] <= '9' && w[4] == ':' && !w[5];
}

/* The client UUID of this node: one line in a file, made on first use. */
static const char *
client_id_file()
{
    static char path[300];
    const char *e = getenv("SMBC$CLIENTID");
    if (e && *e) return e;
#ifdef SMB_VMS
    return "SYS$MANAGER:SMBC_CLIENTID.DAT";
#else
    e = getenv("HOME");
    sprintf(path, "%s/.smbc_clientid", e && *e ? e : ".");
    return path;
#endif
}

/* 1: loaded from the file; 2: there was none (first run) or none usable, a new one was made and saved; 0: made but could not be saved (it changes
 * with the next run). renew: always make a new one. */
static int
client_uuid(out, renew)
unsigned char *out;
int renew;
{
    char line[80];
    FILE *f;
    if (!renew && (f = fopen(client_id_file(), "r")) != 0) {
        int ok = fgets(line, sizeof(line), f) != 0 && smctl_uuid_parse(line, out);
        fclose(f);
        if (ok) return 1;
    }
    smctl_make_uuid(out);
    if ((f = fopen(client_id_file(), "w")) != 0) {
        smctl_uuid_text(out, line);
        fprintf(f, "%s\n", line);
        fclose(f);
        return 2;
    }
    return 0;
}

/* The client UUID for a command that needs it: made on the first run, and said so. The server keeps state per
 * ClientGuid, so a UUID that is not saved (it changes every run) is worth a warning. */
static void
client_id(out)
unsigned char *out;
{
    int how = client_uuid(out, 0);
    char text[40];
    if (how == 1) return;
    smctl_uuid_text(out, text);
    if (how == 2) printf("SMBCTL-I-NEWCLIENTID, created the client UUID %s (saved in %s)\n", text, client_id_file());
    else printf("SMBCTL-W-CLIENTID, the client UUID %s could not be saved in %s: it will be a different client the next time\n", text, client_id_file());
}

static void
show_client(renew)
int renew;
{
    unsigned char u[16];
    char text[40];
    int how = client_uuid(u, renew);
    smctl_uuid_text(u, text);
    printf("%s%s%s%s\n", renew ? "New client UUID " : "Client UUID ", text, how ? "" : " (could not be saved)", (how == 2 && !renew) ? " (created)" : "");
}

static const char *
dialect_name(d)
unsigned d;
{
    switch (d) {
    case 0x0202: return "SMB 2.0.2";
    case 0x0210: return "SMB 2.1";
    case 0x0300: return "SMB 3.0";
    case 0x0302: return "SMB 3.0.2";
    case 0x0311: return "SMB 3.1.1";
    case 0: return "no dialect yet";
    default: return "SMB ?";
    }
}

/* query one mounted unit; 1 and the record if the ACP answered */
static int
query_unit(n, code, r)
int n;
unsigned code;
struct sm_rec *r;
{
    unsigned char rep[SM_CMX];
    unsigned got = 0;
    long sts = acp_control(n, code, (const unsigned char *)"", 0, rep, sizeof(rep), &got);
    if (sts == 0x840UL) { printf("SMA%d: a private mount of another user (not shown)\n", n); return 0; }          /* SS$_DEVALLOC: the unit is allocated to someone else's job */
    if (sts) { printf("SMBCTL-W-ACP, SMA%d: does not answer (status %08lX)\n", n, (unsigned long)sts); return 0; }
    if (!smctl_parse_record(rep, got, r)) {
        printf("SMBCTL-W-ACP, SMA%d: sent a reply this SMBCTL does not understand (%u bytes)\n", n, got);
        return 0;
    }
    return 1;
}

/* the SHOW MOUNTS line: SM0: //server/share SMB 2.1, user=name, security=signing, healthy */
static void
print_mount_line(name, r)
const char *name;
struct sm_rec *r;
{
    const char *sec = (r->flags & SM_S_NUL) ? "none" : (r->flags & SM_S_GUE) ? "none" : (r->flags & SM_S_SGN) ? (r->dialect >= 0x0300 ? "sign-cmac" : "sign-hmac") : "none";
    const char *who = (r->flags & SM_S_NUL) ? "anonymous" : (r->flags & SM_S_GUE) ? "guest" : r->user;
    printf("%s //%s/%s %s, user=%s, security=%s, %s%s\n", name, r->server, r->share, dialect_name(r->dialect), who[0] ? who : "(none)", sec,
        (r->flags & SM_S_TRE) ? ((r->flags & SM_S_HLT) ? "disconnected" : "healthy") : "not connected", (r->flags & SM_S_F11) ? ", files-11" : "");
}

static void
show_mounts()
{
    int n, st, any = 0;
    unsigned long ctx[2];
    char name[16];
    struct sm_rec r;
    ctx[0] = ctx[1] = 0;
    while ((n = acp_next_unit(ctx)) > 0) {
        st = acp_unit_state(n);
        if (st < 1) continue;                               /* no such unit, the template, or not mounted */
        any = 1;
        acp_unit_name(n, name);
        if (!query_unit(n, SM_K_MOUNTS, &r)) continue;
        if (r.count) print_mount_line(name, &r);
        else printf("%s mounted, no mount identity\n", name);
        printf("     %s, %lu requests, ACP pid %08lX%s\n", (r.flags & SM_S_PRV) ? "private" : "system", r.reqs, r.pid, (r.flags & SM_S_TRC) ? ", trace" : "");
        if (r.count && r.dialect) {
            char cap[120];
            cap[0] = 0;
            if (r.caps & 0x02UL) strcat(cap, " leasing");
            if (r.caps & 0x20UL) strcat(cap, " directory-leasing");
            if (r.caps & 0x04UL) strcat(cap, " large-mtu");
            if (r.caps & 0x08UL) strcat(cap, " multichannel");
            if (r.caps & 0x10UL) strcat(cap, " persistent-handles");
            if (r.caps & 0x40UL) strcat(cap, " encryption");
            if (r.caps & 0x01UL) strcat(cap, " dfs");
            printf("     server dialect %s, capabilities %08lX:%s\n", dialect_name(r.dialect), r.caps, cap[0] ? cap : " none");
        }
        if (r.count && r.echo_iv)
            printf("     idle probe (ECHO) after %u s: %lu sent, %lu answered, %lu s since the last message; keepalive %s%s\n", r.echo_iv, r.echos_sent, r.echos_ok, r.idle,
                (r.kaf & 1) ? "on" : "off", (r.flags & SM_S_HLT) ? ", server lost" : "");
    }
    if (!any) printf("No SMB mounts\n");
}

static void
show_status()
{
    int n, st, units = 0, mounted = 0;
    char name[16], text[40];
    struct sm_rec r;
    unsigned char u[16];
    int loaded = acp_unit_state(0) != -1;                   /* the template unit SMA0: exists when the driver is loaded */
    unsigned long ctx[2];
    ctx[0] = ctx[1] = 0;
    while ((n = acp_next_unit(ctx)) > 0) {
        st = acp_unit_state(n);
        if (st < 0) continue;
        units++;
        acp_unit_name(n, name);
        if (st == 0) { printf("%s not mounted\n", name); continue; }
        mounted++;
        if (query_unit(n, SM_K_STATUS, &r))
            printf("%s mounted, ACP pid %08lX, %lu requests handled, %s\n", name, r.pid, r.reqs,
                r.count ? ((r.flags & SM_S_TRE) ? "connected" : "identity set, not connected") : "no mount identity");
    }
    if (!loaded) printf("SMB client file system: driver not loaded (no SMA0:)\n");
    else printf("SMB client file system: driver loaded, %d mount%s\n", mounted, mounted == 1 ? "" : "s");
    client_id(u);
    smctl_uuid_text(u, text);
    printf("Client UUID %s\n", text);
}

static const char *
nt_status_text(st)
unsigned long st;
{
    switch (st) {
    case 0: return "";
    case 0xC000006DUL: return ": logon failure";
    case 0xC000006AUL: return ": wrong password";
    case 0xC0000022UL: return ": access denied";
    case 0xC00000CCUL: return ": no such share";
    case 0xC000020CUL: return ": the connection closed or could not be made";
    case 0xC00000BEUL: return ": the host name did not resolve (the VAX uses DNS or its host table, not mDNS: a .local name does not work; use the DNS name or the address)";
    case 0xC0000236UL: return ": connection refused (nothing listens on port 445 there)";
    case 0xC000023DUL: return ": host unreachable";
    case 0xC00000B5UL: return ": timed out";
    case 0xC0000072UL: return ": account disabled";
    case 0xC000A000UL: return ": bad signature";
    default: return "";
    }
}

/* A DCL global symbol for the command procedure that ran SMBCTL (LIB$SET_SYMBOL, table 2 = global; no effect when SMBCTL is not run from DCL or on the host). */
static void
set_dcl_symbol(name, value)
const char *name, *value;
{
#ifdef SMB_VMS
    struct dsc$descriptor_s nd, vd;
    long table = 2;
    nd.dsc$w_length = (unsigned short)strlen(name); nd.dsc$b_dtype = DSC$K_DTYPE_T; nd.dsc$b_class = DSC$K_CLASS_S; nd.dsc$a_pointer = (char *)name;
    vd.dsc$w_length = (unsigned short)strlen(value); vd.dsc$b_dtype = DSC$K_DTYPE_T; vd.dsc$b_class = DSC$K_CLASS_S; vd.dsc$a_pointer = (char *)value;
    (void)lib$set_symbol(&nd, &vd, &table);
#endif
}

/* MOUNT //server/share [user [password]] [SMAn:] [/TRACE] */
static void
do_mount(c)
struct cmd *c;
{
    char server[SM_SMX + 1], share[SM_HMX + 1], pw[300];
    const char *user = "", *pass = 0;
    unsigned char req[SM_Q_SIZE], owf[SM_KMX], rep[SM_CMX], uuid[16];
    int i, unit = -1, st, npos = 0, private;
    unsigned got = 0;
    long sts;
    char name[16], label[16], lnm[SM_LNMX + 1];
    struct sm_rec r;
    if (c->n < 1 || !smctl_split_unc(c->w[0], server, share)) { err("MOUNT needs //server/share", "", ""); return; }
    for (i = 1; i < c->n; i++) {
        if (is_unit_word(c->w[i])) unit = c->w[i][3] - '0';
        else if (npos == 0) { user = c->w[i]; npos++; }
        else if (npos == 1) { pass = c->w[i]; npos++; }
        else { err("too many arguments: %s", c->w[i], ""); return; }
    }
    if (c->cache || c->dcache) { err("/CACHE and /DCACHE are not available yet (the ACP has no cache)", "", ""); return; }
    /* The stock MOUNT's rules: /SYSTEM needs SYSNAM, /GROUP needs GRPNAM (the caller's authorized privileges: SMBCTL's own installed CMKRNL never stands in for them), a private
       mount needs neither (docs/smb-acp.md section 9). */
    if (c->system && c->group) { err("/SYSTEM and /GROUP cannot be used together", "", ""); return; }
    if (c->system && !acp_authorized(ACP_A_SYSNAM)) { err("/SYSTEM needs the SYSNAM privilege", "", ""); failed = 1; return; }
    if (c->group && !acp_authorized(ACP_A_GRPNAM)) { err("/GROUP needs the GRPNAM privilege", "", ""); failed = 1; return; }
    if (c->group) { err("/GROUP mounts are not implemented yet", "", ""); return; }
    private = !c->system;                                  /* the default: allocated to the user's job, ended with the session; /SYSTEM makes it public */
    if (unit > 0) { err("the unit is chosen by the system (a new SMAn: is cloned from the template SMA0:): leave the device out", "", ""); return; }
    st = acp_unit_state(0);
    if (st == -1) { err("SMA0: does not exist (is the SMB client driver loaded?)", "", ""); return; }
    if (st != -2) { err("SMA0: is not the template unit (reload the SMB client driver)", "", ""); return; }
    if (user[0] && (!pass || !strcmp(pass, "*"))) {
        if (!read_secret("SMB password: ", pw, sizeof(pw))) { err("no password", "", ""); return; }
        pass = pw;
    }
    memset(owf, 0, sizeof(owf));
    if (user[0] && pass && !nt_hash(pass, owf)) { err("a password is 1 to 256 printable ASCII characters", "", ""); memset(pw, 0, sizeof(pw)); return; }
    memset(pw, 0, sizeof(pw));
    client_id(uuid);                                      /* made on the first run, saved, and the mount sends it as its ClientGuid */
    smctl_volume_label(server, share, label);
    sts = acp_mount_unit(&unit, label, private);                 /* clone SMA0:, allocate it (private), mount the clone, start its ACP (CMKRNL, only in this call) */
    if (sts) { printf("SMBCTL-E-MOUNT, the mount failed (status %08lX); SMBCTL must be installed with CMKRNL (SMBC_STARTUP.COM does it) and the logical name SMBC$ACP must be defined\n", (unsigned long)sts); failed = 1; memset(owf, 0, sizeof(owf)); return; }
    acp_unit_name(unit, name);
    if (!smctl_pack_mount(req, (unsigned)unit, server, share, user, user[0] ? owf : (const unsigned char *)0, acp_owner_uic(), uuid, (c->trace ? SM_MF_TRACE : 0) | (private ? SM_MF_PRIVATE : 0))) {
        err("a name is too long", "", ""); memset(owf, 0, sizeof(owf)); return;
    }
    sts = acp_control(unit, SM_K_MOUNT, req, SM_Q_SIZE, rep, sizeof(rep), &got);
    memset(req, 0, sizeof(req)); memset(owf, 0, sizeof(owf));
    if (sts) { printf("SMBCTL-E-MOUNT, %s did not take the mount block (status %08lX)\n", name, (unsigned long)sts); failed = 1; return; }
    if (!smctl_parse_record(rep, got, &r)) { err("%s sent a reply this SMBCTL does not understand", name, ""); return; }
    print_mount_line(name, &r);
    if (!(r.flags & SM_S_TRE)) {
        printf("SMBCTL-E-NOTCONNECTED, the connection did not come up (stage %u, status %08lX%s)\n", r.stage, r.ntstatus, nt_status_text(r.ntstatus));
        failed = 1;
        sts = acp_dismount_unit(unit, private);                    /* a mount that cannot connect is not left behind */
        if (sts) printf("SMBCTL-W-DISMOUNT, %s could not be dismounted (status %08lX): DISMOUNT it\n", name, (unsigned long)sts);
        else printf("SMBCTL-I-DISMOUNTED, %s dismounted\n", name);
        return;
    }
    if (smctl_logical_name(server, share, lnm)) {
        if (private) {                                         /* the session's name for the unit; a system mount's is made by the ACP */
            sts = acp_job_logical(lnm, name, 1);
            if (sts) printf("SMBCTL-W-LOGICAL, the job logical name %s was not defined (status %08lX)\n", lnm, (unsigned long)sts);
        }
        if (!private || !sts) {
            printf("SMBCTL-I-LOGICAL, %s = %s (%s table)\n", lnm, name, private ? "job" : "system");
            set_dcl_symbol("SMBCTL_LOGICAL", lnm);
        }
    }
    set_dcl_symbol("SMBCTL_DEVICE", name);                     /* what a command procedure needs after MOUNT: F$TRNLNM is not needed, the symbols say the unit and its logical name */
}

/* SHOW SHARES //server [user [password]]: the shares the server offers, from NetrShareEnum on its IPC$ srvsvc pipe (docs/smb-acp.md). Not the ACP's
 * business: SMBCTL makes its own connection (the BSD socket variant of src/lib/client/smbconn.c: an ordinary user may run it) with the node's client UUID. */
static int shares_done;

static void
cb_shares_done(c, e)
struct smbc *c;
struct srv_enum *e;
{
    shares_done = 1;
}

static const char *
share_type_text(t)
u32 t;
{
    switch (t & 0x0fffffffUL) {
    case 0: return "Disk";
    case 1: return "Print queue";
    case 2: return "Device";
    case 3: return "IPC";
    default: return "?";
    }
}

static int
entropy_ready()
{
#ifdef SMB_VMS
    if (!getenv("SMBD_ENTROPY_SOURCE")) {                                  /* the DRBG's seed file: the server's, or SMBC$ENTROPY (docs/smbd.md section 11) */
        static char env[200];
        const char *e = getenv("SMBC$ENTROPY");
        sprintf(env, "SMBD_ENTROPY_SOURCE=%.160s", e && *e ? e : "SYS$SYSDEVICE:[TCPIP$SMB]SEED.HEX");
        putenv(env);
    }
#endif
    {
        int ok;
        long sts = acp_priv(1, ACP_P_SEED);                                  /* READALL only while the seed file is opened (installed image; an ordinary user cannot read it) */
        ok = smb_random_init();
        if (!sts) acp_priv(0, ACP_P_SEED);
        return ok;
    }
}

static void
show_shares(c)
struct cmd *c;
{
    static struct sconn s;
    static struct srv_enum e;
    char server[SM_SMX + 1], share[SM_HMX + 1], unc[SM_SMX + 8], pw[300];
    const char *user = 0, *pass = 0;
    unsigned char owf[16], uuid[16];
    unsigned long t0;
    unsigned i;
    if (c->n < 1) { err("SHOW SHARES needs //server", "", ""); return; }
    sprintf(unc, "%s/x", c->w[0]);
    if (!smctl_split_unc(unc, server, share)) { err("SHOW SHARES needs //server", "", ""); return; }
    if (c->n > 3) { err("too many arguments: %s", c->w[3], ""); return; }
    if (c->n > 1) user = c->w[1];
    if (c->n > 2) pass = c->w[2];
    if (!user) { err("SHOW SHARES needs a user (and a password): SHOW SHARES //server user [password]; anonymous enumeration is not supported yet", "", ""); return; }
    if (!pass || !strcmp(pass, "*")) {
        if (!read_secret("SMB password: ", pw, sizeof(pw))) { err("no password", "", ""); return; }
        pass = pw;
    }
    if (!nt_hash(pass, owf)) { err("a password is 1 to 256 printable ASCII characters", "", ""); memset(pw, 0, sizeof(pw)); return; }
    memset(pw, 0, sizeof(pw));
    if (!entropy_ready()) { err("no random source: define SMBC$ENTROPY (a file of at least 64 hex digits) or run SMBCTL where the SMB server's seed file is readable", "", ""); memset(owf, 0, sizeof(owf)); return; }
    client_id(uuid);
    shares_done = 0; t0 = sconn_now();
    if (sconn_start(&s, server, 445, "IPC$", user, owf, uuid) < 0) {
        printf("SMBCTL-E-CONNECT, //%s: the connection failed (status %08lX%s)\n", server, s.ntstatus, nt_status_text(s.ntstatus));
        failed = 1; memset(owf, 0, sizeof(owf)); return;
    }
    memset(owf, 0, sizeof(owf));
    while (s.state != SC_UP && s.state != SC_FAILED && sconn_now() - t0 < 30000UL) sconn_pump(&s, 50);
    if (s.state != SC_UP) {
        printf("SMBCTL-E-CONNECT, //%s: no session (stage %s, status %08lX%s)\n", server, sconn_state_name(s.state), s.ntstatus, nt_status_text(s.ntstatus));
        failed = 1; sconn_close(&s); return;
    }
    if (srvsvc_enum_shares(&s.c, s.tid, server, &e, cb_shares_done, 0)) { err("cannot start the share enumeration", "", ""); failed = 1; sconn_close(&s); return; }
    while (!shares_done && s.state == SC_UP && sconn_now() - t0 < 60000UL) sconn_pump(&s, 20);
    if (!shares_done || e.status != 0) {
        printf("SMBCTL-E-SHARES, //%s: the share list could not be read (status %08lX%s%s)\n", server, !shares_done ? SMBC_ST_TIMEOUT : (unsigned long)e.status,
            (e.status == SRV_ST_WERROR && e.werror == 5UL) ? ": access denied (this account may not enumerate shares)" : "", !shares_done ? ": timed out" : "");
        failed = 1; sconn_close(&s); return;
    }
    printf("Shares on //%s (%s, %s):\n  %-18s %-18s %s\n", server, dialect_name(s.c.dialect), s.c.dialect >= 0x0300 ? "AES-CMAC signing" : (s.c.signing ? "HMAC signing" : "unsigned"), "Name", "Type", "Comment");
    for (i = 0; i < e.n; i++) {
        char ty[40];
        sprintf(ty, "%s%s", share_type_text(e.share[i].type), (e.share[i].type & 0x80000000UL) ? " (special)" : "");
        printf("  %-18s %-18s %s\n", e.share[i].name, ty, e.share[i].comment);
    }
    printf("%u share%s%s\n", e.n, e.n == 1 ? "" : "s", e.werror == 234UL ? " (the server has more than it returned)" : "");
    sconn_close(&s);
}

static int
execute(c)
struct cmd *c;
{
    int verb, i;
    char *obj;
    if (c->n == 0) return 1;
    if (kw(c->w[0], "HELP", 1) || !strcmp(c->w[0], "?")) { show_help(c); return 1; }
    if (kw(c->w[0], "EXIT", 3) || kw(c->w[0], "QUIT", 1)) return 0;
    if (kw(c->w[0], "MOUNT", 3)) verb = 'M';
    else if (kw(c->w[0], "ADD", 3)) verb = 'A';
    else if (kw(c->w[0], "SET", 3)) verb = 'S';
    else if (kw(c->w[0], "SHOW", 3)) verb = 'H';
    else if (kw(c->w[0], "REMOVE", 3)) verb = 'R';
    else { err("unknown command %s (HELP lists them)", c->w[0], ""); return 1; }
    if (kw(c->w[0], "MOUNT", 3)) {                        /* the client file system: not a share/user verb */
        for (i = 1; i < c->n; i++) c->w[i - 1] = c->w[i];
        c->n -= 1;
        do_mount(c);
        return 1;
    }
    if (c->n >= 2 && kw(c->w[0], "SHOW", 3) && kw(c->w[1], "CLIENT", 3)) { show_client(0); return 1; }
    if (c->n >= 3 && kw(c->w[0], "SET", 3) && kw(c->w[1], "CLIENT", 3) && kw(c->w[2], "ID", 2)) { show_client(1); return 1; }
    if (c->n >= 2 && kw(c->w[0], "SHOW", 3) && (kw(c->w[1], "MOUNTS", 3) || kw(c->w[1], "STATUS", 3) || kw(c->w[1], "SHARES", 6))) {
        obj = c->w[1];
        if (kw(obj, "MOUNTS", 3)) show_mounts();
        else if (kw(obj, "STATUS", 3)) show_status();
        else { for (i = 2; i < c->n; i++) c->w[i - 2] = c->w[i]; c->n -= 2; show_shares(c); }
        return 1;
    }
    if (c->n < 2) { err("%s what? SHARE, USER or SERVER", c->w[0], ""); return 1; }
    obj = c->w[1];
    for (i = 2; i < c->n; i++) c->w[i - 2] = c->w[i];
    c->n -= 2;
    if ((kw(obj, "SHARE", 3) || kw(obj, "USER", 3) || kw(obj, "SERVER", 3)) && (!sharefile || !userfile)) {
        printf("SMBCTL-F-NOLOGICALS, define SMBD$SHARES and SMBD$USERS (the files the server reads; see docs/smbd.md)\n");
        failed = 1;
        return 1;
    }
    if (kw(obj, "SHARE", 3)) do_share(verb, c);
    else if (kw(obj, "USER", 3)) do_user(verb, c);
    else if (kw(obj, "SERVER", 3) && verb == 'H') show_server();
    else err("%s is not an object of this command (SHARE, USER or SERVER)", obj, "");
    return 1;
}

static void
parse_words(words, count, c)
char **words;
int count;
struct cmd *c;
{
    int i;
    memset((char *)c, 0, sizeof(*c));
    for (i = 0; i < count; i++) {
        if (words[i][0] == '/' && words[i][1] && !strchr(words[i] + 1, '/')) {      /* /ADD, not a host path like /tmp/x */
            if (!qualifier(c, words[i])) { err("unknown or misused qualifier %s", words[i], ""); c->n = 0; return; }
        } else if (c->n < MAXARGS) c->w[c->n++] = words[i];
    }
}

#ifdef SMB_VMS
/* ---- the command as DCL parsed it (SMBCTL.CLD) ----------------------------------------------------------------------------------------- */

static unsigned long
cli_status(name)
const char *name;
{
    struct dsc$descriptor_s d;
    d.dsc$w_length = (unsigned short)strlen(name); d.dsc$b_dtype = DSC$K_DTYPE_T; d.dsc$b_class = DSC$K_CLASS_S; d.dsc$a_pointer = (char *)name;
    return cli$present(&d);
}

/* the next value of a parameter or qualifier into buf (0 when there is no more); DCL has stripped the quotes and kept the case of a quoted value */
static int
cli_next(name, buf, cap)
const char *name;
char *buf;
unsigned cap;
{
    struct dsc$descriptor_s d, v;
    unsigned short len = 0;
    unsigned long sts;
    d.dsc$w_length = (unsigned short)strlen(name); d.dsc$b_dtype = DSC$K_DTYPE_T; d.dsc$b_class = DSC$K_CLASS_S; d.dsc$a_pointer = (char *)name;
    v.dsc$w_length = (unsigned short)(cap - 1); v.dsc$b_dtype = DSC$K_DTYPE_T; v.dsc$b_class = DSC$K_CLASS_S; v.dsc$a_pointer = buf;
    sts = cli$get_value(&d, &v, &len);
    if (!(sts & 1)) return 0;
    buf[len] = 0;
    return 1;
}

static char cli_pool[4096];
static unsigned cli_used;

static char *
cli_keep(text, pre)
const char *text, *pre;
{
    unsigned n = (unsigned)(strlen(pre) + strlen(text) + 1);
    char *p;
    if (cli_used + n > sizeof(cli_pool)) return 0;
    p = cli_pool + cli_used;
    strcpy(p, pre); strcat(p, text);
    cli_used += n;
    return p;
}

static const struct { const char *name; int value; } cli_quals[] = {
    { "COMMENT", 1 }, { "WRITE", 0 }, { "EA", 1 }, { "VMS_USER", 1 }, { "HASH", 1 }, { "PASSWORD", 0 }, { "FULL", 0 }, { "FORCE", 0 }, { "TRACE", 0 },
    { "SYSTEM", 0 }, { "GROUP", 0 }, { "CACHE", 1 }, { "DCACHE", 1 }
};

/* Fill *c from the command DCL parsed: 1 done (c->n 0: no verb parameter, the SMBCTL> prompt), 0 when SMBCTL was not started through its DCL verb
 * (a foreign command or RUN: the words come from the C library's argv). The words and qualifiers are the ones the foreign-command parser makes, so the
 * rest of the program cannot tell. */
static int
cli_fill(c)
struct cmd *c;
{
    char val[LINELEN], name[8], qn[16];
    unsigned i;
    int n;
    if (!cli_next("$VERB", val, sizeof(val)) || !(ieq(val, "SMBCTL") || ieq(val, "SMBC"))) return 0;      /* (DCL gives the verb as the table keeps it: SMBC) */
    memset((char *)c, 0, sizeof(*c));
    for (n = 1; n <= 6; n++) {
        sprintf(name, "P%d", n);
        if (!(cli_status(name) & 1)) continue;
        while (cli_next(name, val, sizeof(val))) {
            if (c->n >= MAXARGS) { err("too many parameters", "", ""); return 1; }
            c->w[c->n] = cli_keep(val, "");
            if (!c->w[c->n]) { err("the command is too long", "", ""); c->n = 0; return 1; }
            c->n++;
        }
    }
    for (i = 0; i < sizeof(cli_quals) / sizeof(cli_quals[0]); i++) {
        unsigned long st = cli_status(cli_quals[i].name);
        char *q;
        if (st == CLI$_NEGATED || st == CLI$_LOCNEG) {
            sprintf(qn, "/NO%s", cli_quals[i].name);
            q = cli_keep(qn, "");
        } else if (st & 1) {
            if (cli_quals[i].value && cli_next(cli_quals[i].name, val, sizeof(val))) {
                if (!strcmp(cli_quals[i].name, "EA")) strcpy(val, (val[0] == 'S' || val[0] == 's') ? "STRICT" : "IGNORE");     /* DCL gives the keyword as typed */
                sprintf(qn, "/%s=", cli_quals[i].name);
                q = cli_keep(val, qn);
            } else {
                sprintf(qn, "/%s", cli_quals[i].name);
                q = cli_keep(qn, "");
            }
        } else continue;
        if (!q) { err("the command is too long", "", ""); c->n = 0; return 1; }
        if (!qualifier(c, q)) { err("unknown or misused qualifier %s", q, ""); c->n = 0; return 1; }
    }
    return 1;
}
#endif

/* One interactive line: blank-separated words; "quoted text" keeps its blanks and case, also after /COMMENT=. */
static int
interactive_line(line)
char *line;
{
    char *words[MAXARGS * 2], *p = line, *out;
    int count = 0, quoted;
    struct cmd c;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (!*p) break;
        if (count >= MAXARGS * 2 - 1) break;
        words[count++] = out = p;
        quoted = 0;
        while (*p && (quoted || (*p != ' ' && *p != '\t' && *p != '\n' && *p != '\r'))) {
            if (*p == '"') { quoted = !quoted; p++; continue; }
            *out++ = *p++;
        }
        if (*p) p++;
        *out = 0;
    }
    parse_words(words, count, &c);
    if (!c.n) return 1;
    return execute(&c);
}

/* The image's exit status. On VMS a status of 2 is an error with no message, which DCL shows as "%NONAME-E-NOMSG, Message number 00000002"; the errors
 * were already printed, so a failure exits with STS$M_INHIB_MSG (0x10000000) + severity error: DCL sets $STATUS and prints nothing. (The host keeps 1 and 2.) */
static int
exit_status()
{
#ifdef SMB_VMS
    return failed ? 0x10000002 : 1;
#else
    return failed ? 2 : 1;
#endif
}

int
main(argc, argv)
int argc;
char **argv;
{
    char line[LINELEN];
    struct cmd c;
    acp_priv_drop();                                     /* installed with CMKRNL, WORLD and READALL: off until the mount plumbing and the seed read need them */
    sharefile = getenv("SMBD$SHARES");
    userfile = getenv("SMBD$USERS");
#ifdef SMB_VMS
    if (cli_fill(&c)) {                                  /* the DCL verb SMBCTL (SMBCTL.CLD): the command is already parsed */
        if (c.n) execute(&c);
        else goto prompt;
        return exit_status();
    }
#endif
    if (argc > 1) {                                      /* one command, from the DCL command line (a foreign command) */
        parse_words(argv + 1, argc - 1, &c);
        if (c.n) execute(&c);
        return exit_status();
    }
#ifdef SMB_VMS
prompt:
#endif
    for (;;) {
        printf("SMBCTL> "); fflush(stdout);
        if (!fgets(line, sizeof(line), stdin)) break;
        if (!interactive_line(line)) break;
    }
    return exit_status();
}
