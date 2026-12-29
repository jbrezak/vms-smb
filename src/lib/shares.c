/* Share registry: named shares, each with its own file-backend root.
 *
 * Shares come from a configuration file (one per line) and/or the command line:
 *     name  root-spec  [=rw|=ro]  [=ea:ignore|=ea:strict]  [comment...]    e.g.  data  DUA0:[DATA]  =rw  Data files
 * A share is read-only unless it says =rw (or the server runs with -w).
 * Blank lines and lines starting with ';' or '#' are ignored. The name is 1..80
 * printable ASCII characters without spaces, backslash, slash or colon; "IPC$"
 * is reserved (the pipe share is built in); names are unique without regard to
 * case. The root is passed to the file backend unchanged. */
#include "smbcore.h"
#include "fsb.h"

static struct share shares[MAXSHARES];
static int nshares;

void
shares_clear()
{
    memset((char *)shares, 0, sizeof(shares));
    nshares = 0;
}

int
share_count()
{
    return nshares;
}

struct share *
share_at(i)
int i;
{
    return (i >= 0 && i < nshares) ? &shares[i] : (struct share *)0;
}

struct share *
share_find(name)
const char *name;
{
    int i;
    for (i = 0; i < nshares; i++) if (name_equal(name, shares[i].name)) return &shares[i];
    return (struct share *)0;
}

static int
valid_name(s)
const char *s;
{
    unsigned n = (unsigned)strlen(s), i;
    if (n == 0 || n >= SHARE_NAME) return 0;
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch < 33 || ch > 126 || ch == '\\' || ch == '/' || ch == ':' || ch == '*' || ch == '?' || ch == '"' || ch == '<' || ch == '>' || ch == '|')
            return 0;
    }
    return !name_equal(s, "IPC$");
}

int
share_add(name, root, comment, writable)
const char *name, *root, *comment;
int writable;
{
    struct share *sh;
    int id;
    if (nshares >= MAXSHARES || !valid_name(name) || share_find(name)) return -1;
    if (strlen(root) >= sizeof(sh->root)) return -1;
    id = fsb_add_root(root);
    if (id < 0) return -1;
    sh = &shares[nshares++];
    memset((char *)sh, 0, sizeof(*sh));
    strcpy(sh->name, name);
    strcpy(sh->root, root);
    strncpy(sh->comment, comment && *comment ? comment : "VMS files", sizeof(sh->comment) - 1);
    sh->fsid = id;
    sh->writable = writable || cfg.writable;
    return 0;
}

int shares_load_log;                       /* 1: say on stderr which lines were ignored (the server's log) */

/* Loads every good line. A bad line (name, root syntax, duplicate, too many shares) is skipped, so one of them
 * cannot take the whole registry down; the return value is the number of the FIRST bad line (0: none), -1 if the
 * file cannot be opened. SMBCTL refuses any file for which this is not 0. */
int
shares_load(path)
const char *path;
{
    FILE *f = fopen(path, "r");
    char line[400], name[SHARE_NAME], root[300];
    char *p, *q;
    int lineno = 0, rw, ea, bad = 0;
    unsigned n;
    if (!f) return -1;
    while (fgets(line, sizeof(line), f)) {
        lineno++;
        n = (unsigned)strlen(line);
        while (n && (line[n - 1] == '\n' || line[n - 1] == '\r' || line[n - 1] == ' ' || line[n - 1] == '\t')) line[--n] = 0;
        p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == ';' || *p == '#') continue;
        q = p; while (*q && *q != ' ' && *q != '\t') q++;
        if (!*q || (unsigned)(q - p) >= sizeof(name)) { if (!bad) bad = lineno; if (shares_load_log) fprintf(stderr, "smbd: share file %s: line %d ignored (needs a name and a root)\n", path, lineno); continue; }
        memcpy(name, p, (unsigned)(q - p)); name[q - p] = 0;
        while (*q == ' ' || *q == '\t') q++;
        p = q; while (*q && *q != ' ' && *q != '\t') q++;
        if (q == p || (unsigned)(q - p) >= sizeof(root)) { if (!bad) bad = lineno; if (shares_load_log) fprintf(stderr, "smbd: share file %s: line %d ignored (bad root)\n", path, lineno); continue; }
        memcpy(root, p, (unsigned)(q - p)); root[q - p] = 0;
        while (*q == ' ' || *q == '\t') q++;
        rw = 0;
        if (!strncmp(q, "=rw", 3) && (q[3] == 0 || q[3] == ' ' || q[3] == '\t')) { rw = 1; q += 3; }
        else if (!strncmp(q, "=ro", 3) && (q[3] == 0 || q[3] == ' ' || q[3] == '\t')) q += 3;
        while (*q == ' ' || *q == '\t') q++;
        ea = 0;                                                         /* =ea:ignore: EAs other than DEC-ODS-1 are accepted and dropped (docs/smb-acp.md) */
        if (!strncmp(q, "=ea:ignore", 10) && (q[10] == 0 || q[10] == ' ' || q[10] == '\t')) { ea = 1; q += 10; }
        else if (!strncmp(q, "=ea:strict", 10) && (q[10] == 0 || q[10] == ' ' || q[10] == '\t')) q += 10;
        while (*q == ' ' || *q == '\t') q++;
        if (share_add(name, root, q, rw)) {
            if (!bad) bad = lineno;
            if (shares_load_log) fprintf(stderr, "smbd: share file %s: line %d ignored (share %s: bad or duplicate name, bad root, or too many shares)\n", path, lineno, name);
        } else if (ea) share_find(name)->ea_ignore = 1;
    }
    fclose(f);
    return bad;
}
