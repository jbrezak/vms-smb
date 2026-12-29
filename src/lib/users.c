/* Account table: who may log on, with which NT hash, and as which VMS user.
 *
 * File format (SMBD$USERS / -U), one account per line, '!' ';' or '#' start a comment:
 *     ntname   ntowf-32-hex   vmsuser | -
 * The VMS user is always named here, never derived from the name the client sends (it may
 * be the same word, but it is written down); "-" means "do not impersonate" (the session
 * runs as the account smbd itself runs under). Only accounts in this file can log on. The NTOWF is MD4 of the UTF-16LE
 * password (an NT hash tool makes one); the file is as sensitive as a password file. */
#include "smbcore.h"
#include <ctype.h>

static struct acct table[MAXUSERS];
static int nusers;

static int
unhex(c)
int c;
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int
hex_hash(hex, out)
const char *hex;
u8 *out;
{
    unsigned i;
    int a, b;
    if (strlen(hex) != 32) return 0;
    for (i = 0; i < 16; i++) {
        a = unhex((u8)hex[i * 2]); b = unhex((u8)hex[i * 2 + 1]);
        if (a < 0 || b < 0) return 0;
        out[i] = (u8)((a << 4) | b);
    }
    return 1;
}

static int
name_ok(s, max)
const char *s;
unsigned max;
{
    unsigned n = (unsigned)strlen(s), i;
    if (!n || n > max) return 0;
    for (i = 0; i < n; i++) if ((u8)s[i] <= 32 || (u8)s[i] > 126 || s[i] == '\\' || s[i] == '/') return 0;
    return 1;
}

static int
vms_ok(s)
const char *s;
{
    unsigned n = (unsigned)strlen(s), i;
    if (!strcmp(s, "-")) return 1;
    if (!n || n > 31) return 0;
    for (i = 0; i < n; i++)
        if (!(isalnum((u8)s[i]) || s[i] == '_' || s[i] == '$')) return 0;
    return 1;
}

static void
wipe(p, n)
void *p;
unsigned n;
{
    volatile u8 *q = (volatile u8 *)p;
    while (n--) *q++ = 0;
}

/* NT hash = MD4(UTF-16LE(password)); ASCII passwords only (1..256 printable). */
int
nt_hash(password, out)
const char *password;
u8 *out;
{
    struct hashctx h;
    u8 pair[2];
    unsigned i, n = (unsigned)strlen(password);
    if (n == 0 || n > 256) return 0;
    for (i = 0; i < n; i++) if ((u8)password[i] < 32 || (u8)password[i] > 126) return 0;
    hash_init(&h, 4);
    pair[1] = 0;
    for (i = 0; i < n; i++) { pair[0] = (u8)password[i]; hash_update(&h, 4, pair, 2); }
    hash_final(&h, 4, out);
    wipe(&h, sizeof(h));
    return 1;
}

const struct acct *
user_find(name)
const char *name;
{
    int i;
    for (i = 0; i < nusers; i++) if (name_equal(table[i].name, name)) return &table[i];
    return (const struct acct *)0;
}

void
users_clear()
{
    memset((char *)table, 0, sizeof(table));
    nusers = 0;
}

int
users_count()
{
    return nusers;
}

int
users_add(name, hash, vmsuser)
const char *name;
const u8 *hash;
const char *vmsuser;
{
    struct acct *a;
    if (nusers >= MAXUSERS || !name_ok(name, 63) || !vms_ok(vmsuser) || user_find(name)) return -1;
    a = &table[nusers];
    strcpy(a->name, name);
    memcpy(a->nthash, hash, 16);
    strcpy(a->vmsuser, vmsuser);
    nusers++;
    return 0;
}

int
users_load(path)
const char *path;
{
    FILE *f = fopen(path, "r");
    char line[256], *tok[4], *p;
    int lineno = 0, n;
    u8 hash[16];
    if (!f) return -1;
    while (fgets(line, sizeof(line), f)) {
        lineno++;
        if (!strchr(line, '\n') && !feof(f)) { fclose(f); return lineno; }       /* an over-long line */
        n = 0; p = line;
        while (n < 4) {
            while (*p == ' ' || *p == '\t') p++;
            if (!*p || *p == '\n' || *p == '\r') break;
            if (n == 0 && (*p == '!' || *p == ';' || *p == '#')) break;
            tok[n++] = p;
            while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') p++;
            if (*p) *p++ = 0;
        }
        if (n == 0) continue;
        if (n != 3 || !hex_hash(tok[1], hash)) { fclose(f); return lineno; }
        if (users_add(tok[0], hash, tok[2])) { fclose(f); return lineno; }
    }
    fclose(f);
    memset(hash, 0, sizeof(hash));
    return 0;
}
