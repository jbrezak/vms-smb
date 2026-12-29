/* SMB path and wildcard handling. Names reach the file backend only after this
 * module has reduced them to printable ASCII components joined by backslashes,
 * with no drive, device, "." or ".." component (docs/smbd.md section 8.3). The
 * backend maps them to a native file spec and enforces its own name rules. */
#include "smbcore.h"
#ifdef SMB_VMS
#include <unixio.h>
#endif

/* Flush a log stream so that a line can be read while the process is still running: RMS keeps its own write buffer, which
 * fflush does not empty on VMS; fsync ($FLUSH) does. */
void
log_flush(f)
FILE *f;
{
    fflush(f);
#ifdef SMB_VMS
    fsync(fileno(f));
#endif
}

#define MAXCOMPONENT 80

static int
upc(c)
int c;
{
    return (c >= 'a' && c <= 'z') ? c - 'a' + 'A' : c;
}

int
name_equal(a, b)
const char *a, *b;
{
    while (*a && *b) {
        if (upc((u8)*a) != upc((u8)*b)) return 0;
        a++; b++;
    }
    return *a == *b;
}

/* DOS wildcards: * and < match any run, ? and > one character (> also none at
 * the end), " matches a dot. Case-insensitive. "*.*" matches every name,
 * including one without a type. */
static int
wm(p, n)
const char *p, *n;
{
    while (*p) {
        if (*p == '*' || *p == '<') {
            while (*p == '*' || *p == '<') p++;
            if (!*p) return 1;
            for (;;) {
                if (wm(p, n)) return 1;
                if (!*n) return 0;
                n++;
            }
        }
        if (!*n) {
            if (*p == '>' || *p == '"') { p++; continue; }
            return 0;
        }
        if (*p == '?' || *p == '>') { p++; n++; continue; }
        if (*p == '"') {
            if (*n != '.') return 0;
            p++; n++; continue;
        }
        if (upc((u8)*p) != upc((u8)*n)) return 0;
        p++; n++;
    }
    return *n == 0;
}

int
wild_match(pat, name)
const char *pat, *name;
{
    if (strlen(pat) > 255 || strlen(name) > 255) return 0;
    if (!strcmp(pat, "*.*") || !strcmp(pat, "*")) return 1;
    return wm(pat, name);
}

/* ---- version-qualified names ---------------------------------------- */

/* Off until the F11V capability exists (the user's decision: the server follows plain SMB file naming,
 * and the qualified layer of smb-versions.md comes with the announcement). While it is off, version_split
 * and pattern_version see no versions at all: "a;1" is just a name. smbd -V / SMBD_VERSION_NAMES turn it on. */
int version_names;

/* Recognise what follows the ';' of a component. Returns a VF_ form or -1 (not a version). */
static int
suffix_form(t, ver)
const char *t;
long *ver;
{
    long v = 0;
    unsigned i;
    *ver = 0;
    if (!*t) return VF_EMPTY;
    if (!strcmp(t, "0")) return VF_ZERO;
    if (!strcmp(t, "-1")) return VF_OLDEST;
    if (!strcmp(t, "*")) return VF_ALL;
    if (t[0] < '1' || t[0] > '9') return -1;
    for (i = 0; t[i]; i++) {
        if (t[i] < '0' || t[i] > '9' || i >= 5) return -1;
        v = v * 10 + (t[i] - '0');
    }
    if (v < 1 || v > MAXVERSION) return -1;
    *ver = v;
    return VF_NUM;
}

int
version_split(path, base, cap, ver)
const char *path;
char *base;
unsigned cap;
long *ver;
{
    const char *comp = strrchr(path, '\\');
    const char *semi;
    int form;
    unsigned n;
    comp = comp ? comp + 1 : path;
    *ver = 0;
    if (strlen(path) >= cap) { base[0] = 0; return VF_NONE; }
    strcpy(base, path);
    if (!version_names) return VF_NONE;
    semi = strchr(comp, ';');
    if (!semi || semi == comp) return VF_NONE;               /* a name never starts with its version */
    form = suffix_form(semi + 1, ver);
    if (form < 0) { *ver = 0; return VF_NONE; }
    n = (unsigned)(semi - path);
    base[n] = 0;
    return form;
}

int
pattern_version(pat, namepat, cap)
const char *pat;
char *namepat;
unsigned cap;
{
    const char *semi = strchr(pat, ';');
    unsigned n;
    int mode;
    if (strlen(pat) >= cap) { namepat[0] = 0; return PV_NEWEST; }
    strcpy(namepat, pat);
    if (!semi || !version_names) return PV_NEWEST;
    if (!strcmp(semi, ";0")) mode = PV_ZERO;
    else if (!strcmp(semi, ";-1")) mode = PV_OLDEST;
    else return PV_ALL;
    n = (unsigned)(semi - pat);
    namepat[n] = 0;
    return mode;
}

static int
decode(in, len, out, cap, wild)
const u8 *in;
unsigned len;
char *out;
unsigned cap;
int wild;
{
    unsigned i, n, comp;
    int c;
    if ((len & 1) || len / 2 >= cap) return -1;
    n = 0; comp = 0;
    for (i = 0; i < len / 2; i++) {
        c = (int)get16(in + i * 2);
        if (c < 32 || c > 126) return -1;
        if (c == '\\') {
            if (n == 0 || out[n - 1] == '\\') continue;   /* leading or repeated */
            comp = 0;
        } else {
            if (c == '/' || c == ':' || c == '|') return -1;
            if (!wild && (c == '*' || c == '?' || c == '<' || c == '>' || c == '"')) return -1;
            if (++comp > MAXCOMPONENT) return -1;
        }
        out[n++] = (char)c;
    }
    while (n && out[n - 1] == '\\') n--;
    out[n] = 0;
    /* a listing pattern may be exactly "." or ".." (they match the dot entries) */
    if (wild && ((n == 1 && out[0] == '.') || (n == 2 && out[0] == '.' && out[1] == '.'))) return 0;
    /* no "." or ".." component */
    for (i = 0; i <= n; ) {
        unsigned j = i;
        while (j < n && out[j] != '\\') j++;
        if ((j - i == 1 && out[i] == '.') || (j - i == 2 && out[i] == '.' && out[i + 1] == '.'))
            return -1;
        i = j + 1;
    }
    return 0;
}

int
smb_path(in, len, out, cap)
const u8 *in;
unsigned len;
char *out;
unsigned cap;
{
    return decode(in, len, out, cap, 0);
}

/* A file name may carry an NTFS stream suffix ("file:stream:$DATA", "file::$DATA").
 * The suffix of the LAST component is split off into `stream` (without the leading
 * colon; "" when there is none); the rest is decoded like smb_path(). */
int
smb_path_stream(in, len, out, cap, stream, scap)
const u8 *in;
unsigned len;
char *out;
unsigned cap;
char *stream;
unsigned scap;
{
    char tmp[512], *colon, *slash;
    unsigned i, n;
    int c;
    if ((len & 1) || len / 2 >= sizeof(tmp) || len / 2 >= cap) return -1;
    for (i = 0; i < len / 2; i++) {
        c = (int)get16(in + i * 2);
        if (c < 32 || c > 126) return -1;
        tmp[i] = (char)c;
    }
    tmp[len / 2] = 0;
    stream[0] = 0;
    slash = strrchr(tmp, '\\');
    colon = strchr(slash ? slash + 1 : tmp, ':');
    if (colon) {
        n = (unsigned)strlen(colon + 1);
        if (n >= scap) return -1;
        strcpy(stream, colon + 1);
        *colon = 0;
        len = (unsigned)strlen(tmp) * 2;
        {
            u8 w[1024];
            for (i = 0; i < len / 2; i++) put16(w + i * 2, (u8)tmp[i]);
            return decode(w, len, out, cap, 0);
        }
    }
    return decode(in, len, out, cap, 0);
}

int
smb_pattern(in, len, out, cap)
const u8 *in;
unsigned len;
char *out;
unsigned cap;
{
    return decode(in, len, out, cap, 1);
}
