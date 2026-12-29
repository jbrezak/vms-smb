/* VMS file backend: C RTL stat()/opendir() for metadata, RMS block I/O for
 * byte-exact reads (docs/smbd.md section 9.2).
 *
 * SMB path "dir\sub\file.txt" under the share root DUA0:[SMB.SHARE]
 * becomes DUA0:[SMB.SHARE.DIR.SUB]FILE.TXT (no version = newest).
 * Facts used here were measured on the target:
 *   - stat() needs no read access, returns raw RMS size, UTC unix times, file id,
 *     record format/attributes; works on directory specs and picks the newest
 *     version of a version-less name;
 *   - readdir() returns every version as NAME.EXT;VER, newest first within a name;
 *   - a subdirectory is the file NAME.DIR in its parent.
 * Names are matched without regard to case and presented in lower case.
 * ODS-2 names: NAME.TYPE, each 1..39 of A-Z 0-9 $ - _ ; directories have no dot.
 */
#include "fsb.h"
#include "vmsdot.h"
#include <ctype.h>
#include <dirent.h>
#include <stat.h>
#include <rms>
#include <starlet>
#include <descrip.h>
#include <dvidef.h>
#include <ssdef.h>
#include <iodef.h>
#include <impdef.h>
#include <jpidef.h>
#include <prvdef.h>
#include <fibdef.h>
#include <errno.h>
#include <unixio.h>
#include <unistd.h>

#define NCOMP 8
#define COMPLEN 84
#define SPECLEN 300

static char rootdir[SPECLEN];          /* current root: "DUA0:[SMB.SHARE" -- closing bracket added on use */
static char rootdev[40];
static int deny_write;               /* fsb_deny_write */
static unsigned rootdepth;
static int rootmfd;                    /* the root is the master file directory [000000]: its subdirectories are [NAME], never [000000.NAME] */
static struct { char dir[SPECLEN]; char dev[40]; unsigned depth; int mfd; } roots[MAXSHARES];
static int nroots;

struct comps { int n; char c[NCOMP][COMPLEN]; };

int
fsb_add_root(dir)
const char *dir;
{
    unsigned n = (unsigned)strlen(dir), i;
    char *colon;
    if (nroots >= MAXSHARES || n < 5 || n >= SPECLEN - 2 || dir[n - 1] != ']') return -1;
    strcpy(roots[nroots].dir, dir);
    roots[nroots].dir[n - 1] = 0;                        /* drop the closing bracket */
    colon = strchr(roots[nroots].dir, ':');
    if (colon && (unsigned)(colon - roots[nroots].dir) < sizeof(roots[0].dev) - 2) {
        memcpy(roots[nroots].dev, roots[nroots].dir, (unsigned)(colon - roots[nroots].dir) + 1);
        roots[nroots].dev[colon - roots[nroots].dir + 1] = 0;
    } else roots[nroots].dev[0] = 0;
    roots[nroots].mfd = 0;
    {   char *br = strchr(roots[nroots].dir, '[');                  /* [0,0] and [000000] (any case) name the MFD: stored as [000000] */
        if (br && (!strcmp(br + 1, "0,0") || !strcmp(br + 1, "000000") || !strcmp(br + 1, "0,000000") || !strcmp(br + 1, "000000,0"))) {
            strcpy(br + 1, "000000");
            roots[nroots].mfd = 1;
        }
    }
    roots[nroots].depth = 1;
    for (i = 0; roots[nroots].dir[i]; i++) if (roots[nroots].dir[i] == '.') roots[nroots].depth++;
    /* No opendir() here: the root is opened as the mapped VMS user at CREATE, and a root that only that user
     * may open (their own directory) is a legitimate share. The service account, which loads this file, may
     * not see it. (A root the service could not open used to stop the service for everyone: 2026-11-20.) */
    return nroots++;
}

int
fsb_root_exists(dir)
const char *dir;
{
    DIR *d = opendir(dir);
    if (d) { closedir(d); return 1; }
    return (errno == EPERM || errno == EACCES) ? -1 : 0;
}

void
fsb_select(id)
int id;
{
    if (id < 0 || id >= nroots) return;
    strcpy(rootdir, roots[id].dir);
    strcpy(rootdev, roots[id].dev);
    rootdepth = roots[id].depth;
    rootmfd = roots[id].mfd;
}

static int
valid_part(s, n)
const char *s;
unsigned n;
{
    unsigned i;
    if (n == 0 || n > 39) return 0;
    for (i = 0; i < n; i++) {
        int ch = (unsigned char)s[i];
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '$' || ch == '-' || ch == '_'))
            return 0;
    }
    return 1;
}

/* Upper-case component check: directory (no dot) or file (NAME.TYPE, type may be empty). */
static int
valid_comp(s, is_dir)
const char *s;
int is_dir;
{
    const char *dot = strchr(s, '.');
    if (is_dir) return !dot && valid_part(s, (unsigned)strlen(s));
    if (!dot) return valid_part(s, (unsigned)strlen(s));
    if (strchr(dot + 1, '.')) return 0;
    return valid_part(s, (unsigned)(dot - s)) && (dot[1] == 0 || valid_part(dot + 1, (unsigned)strlen(dot + 1)));
}

static int
split(path, cs)
const char *path;
struct comps *cs;
{
    unsigned n;
    const char *p = path;
    cs->n = 0;
    while (*p) {
        if (cs->n >= NCOMP) return -1;
        n = 0;
        while (*p && *p != '\\') {
            if (n >= COMPLEN - 1) return -1;
            cs->c[cs->n][n++] = (char)toupper((unsigned char)*p);
            p++;
        }
        cs->c[cs->n][n] = 0;
        {   char mapped[COMPLEN];                           /* ".name" is stored as "$NAME" (vmsdot.h); a name that does not fit stays and is refused later */
            if (vmsdot_in(cs->c[cs->n], mapped, sizeof(mapped)) == 1) strcpy(cs->c[cs->n], mapped);
        }
        cs->n++;
        if (*p == '\\') p++;
    }
    return 0;
}

/* Directory spec for the first k components of the path (k = 0: the share root). */
static int
dirspec(cs, k, out)
struct comps *cs;
int k;
char *out;
{
    int i;
    if (rootdepth + (unsigned)k > 8) return -1;
    strcpy(out, rootdir);
    if (rootmfd && k > 0) *strchr(out, '[') = 0, strcat(out, "[");        /* DUA0:[000000] -> DUA0:[ ; the first component follows without a dot */
    for (i = 0; i < k; i++) {
        if (!valid_comp(cs->c[i], 1)) return -1;
        if (strlen(out) + strlen(cs->c[i]) + 3 >= SPECLEN) return -1;
        if (!(rootmfd && i == 0)) strcat(out, ".");
        strcat(out, cs->c[i]);
    }
    strcat(out, "]");
    return 0;
}

static void
lower_name(from, to, cap)
const char *from;
char *to;
unsigned cap;
{
    unsigned i = 0;
    while (*from && *from != ';' && i < cap - 1) { to[i++] = (char)tolower((unsigned char)*from); from++; }
    if (i && to[i - 1] == '.') i--;                       /* "README." is the file "readme" */
    to[i] = 0;
}

static void
fill(st, name, info)
struct stat *st;
const char *name;
struct fsb_info *info;
{
    memset((char *)info, 0, sizeof(*info));
    lower_name(name, info->name, sizeof(info->name));
    vmsdot_out(info->name);                               /* a stored "$NAME" is shown as ".name" (vmsdot.h; the case is already lower) */
    info->is_dir = S_ISDIR(st->st_mode) ? 1 : 0;
    info->size = info->is_dir ? 0 : (u32)st->st_size;
    info->alloc = info->is_dir ? 0 : (u32)(((unsigned long)st->st_size + 511UL) & ~511UL);
    info->mtime = (long)st->st_mtime;
    info->ctime = (long)st->st_ctime;
    info->id_lo = (u32)st->st_ino[0] | ((u32)st->st_ino[2] << 16);
    info->id_hi = (u32)st->st_ino[1];
    info->rfm = (unsigned)st->st_fab_rfm;
    info->rat = (unsigned)st->st_fab_rat;
    info->mrs = (unsigned)st->st_fab_mrs;
    info->fsz = (unsigned)st->st_fab_fsz;
}

/* A status of a failing disk, controller or device (not of a bad request): the client is told it was an I/O error. */
static int
io_sts(sts)
long sts;
{
    return sts == RMS$_RER || sts == RMS$_WER || sts == SS$_PARITY || sts == SS$_FORCEDERROR || sts == SS$_DATACHECK || sts == SS$_DRVERR ||
           sts == SS$_CTRLERR || sts == SS$_UNSAFE || sts == SS$_DEVOFFLINE || sts == SS$_MEDOFL || sts == SS$_VOLINV || sts == SS$_DEVNOTMOUNT;
}

/* The same after a C library call that failed (errno as it left it). */
static int
io_errno()
{
    return errno == EIO || (errno == EVMSERR && io_sts((long)vaxc$errno));
}

/* ---- versions (docs/smbd.md section 9.4) --------------------------------------------
 * A plain name is the newest version (RMS picks it) and the whole file; "NAME.TYP;n" is one. Measured
 * on the target: stat/open/remove/rename accept an explicit ";n"; rename() onto
 * an explicit version that exists fails (EIO), so a replaced version is moved aside first (replace_version); rename() to
 * "NAME.TYP;n" makes exactly that version; rename() to a plain name makes the next one. */
#define MAXV 256

/* Version numbers of NAME.EXT (leaf with its dot) in a directory, oldest first. */
static int
versions_of(dirspec_, leaf, vers, max)
const char *dirspec_, *leaf;
long *vers;
int max;
{
    DIR *d = opendir(dirspec_);
    struct dirent *e;
    char *semi;
    int n = 0, i, j;
    long t;
    unsigned ll = (unsigned)strlen(leaf);
    if (!d) return 0;
    while ((e = readdir(d)) != NULL && n < max) {
        semi = strchr(e->d_name, ';');
        if (!semi || (unsigned)(semi - e->d_name) != ll || strncmp(e->d_name, leaf, ll)) continue;
        vers[n++] = atol(semi + 1);
    }
    closedir(d);
    for (i = 1; i < n; i++)                                /* insertion sort, ascending */
        for (j = i; j > 0 && vers[j - 1] > vers[j]; j--) { t = vers[j]; vers[j] = vers[j - 1]; vers[j - 1] = t; }
    return n;
}

/* A file leaf as a spec component: "NAME" -> "NAME.". */
static void
dotted(leaf, out)
const char *leaf;
char *out;
{
    strcpy(out, leaf);
    if (!strchr(out, '.')) strcat(out, ".");
}

/* Why a stat() failed: a protection or privilege failure (errno EPERM/EACCES; measured, vaxc$errno SS$_NOPRIV)
 * is ACCESS DENIED, not "not found": the client must be told it may not look, and the log can say why. */
static u32
stat_failure(err, notfound)
int err;
u32 notfound;
{
    if (io_errno()) return ST_IO_DEVICE_ERROR;           /* a header that cannot be read is not a missing file */
    return (err == EPERM || err == EACCES) ? ST_DENIED : notfound;
}

/* Find what a path names. spec receives the native spec to open or list; for a version-qualified
 * name it carries the explicit version, and *ver_out is that number. */
static u32
lookup_ex(path, spec, st, is_dir, ver_out, form_out)
const char *path;
char *spec;
struct stat *st;
int *is_dir;
long *ver_out;
int *form_out;
{
    struct comps cs;
    char parent[SPECLEN], lb[COMPLEN], leaf[COMPLEN + 2];
    const char *last;
    long vers[MAXV], ver;
    int rc, form, nv, i;
    *ver_out = 0; *form_out = VF_NONE;
    if (split(path, &cs)) return ST_NOT_FOUND;
    if (cs.n == 0) {
        if (dirspec(&cs, 0, spec)) return ST_NOT_FOUND;
        rc = stat(spec, st);
        *is_dir = 1;
        return rc ? stat_failure(errno, ST_NOT_FOUND) : ST_OK;
    }
    if (dirspec(&cs, cs.n - 1, parent)) return ST_PATH_NOT_FOUND;
    form = version_split(cs.c[cs.n - 1], lb, sizeof(lb), &ver);
    *form_out = form;
    last = lb;
    if (form == VF_ALL) return ST_NAME_INVALID;
    if (form == VF_NONE && !strchr(last, '.') && valid_comp(last, 1)) {     /* a directory? */
        if (!dirspec(&cs, cs.n, spec) && stat(spec, st) == 0 && S_ISDIR(st->st_mode)) {
            *is_dir = 1;
            return ST_OK;
        }
    }
    if (valid_comp(last, 0) && strlen(parent) + strlen(last) + 10 < SPECLEN) {
        dotted(last, leaf);
        strcpy(spec, parent); strcat(spec, leaf);
        if (form != VF_NONE) {                                              /* resolve to an explicit version */
            nv = versions_of(parent, leaf, vers, MAXV);
            if (nv == 0) {
                if (stat(parent, st) == 0) return ST_NOT_FOUND;
                return stat_failure(errno, ST_PATH_NOT_FOUND);
            }
            if (form == VF_NUM) {
                for (i = 0; i < nv; i++) if (vers[i] == ver) break;
                if (i == nv) return ST_NOT_FOUND;
            } else i = form == VF_OLDEST ? 0 : nv - 1;                      /* ";-1" the oldest; ";" and ";0" the newest */
            *ver_out = vers[i];
            sprintf(spec + strlen(spec), ";%ld", vers[i]);
        }
        if (stat(spec, st) == 0) {
            *is_dir = S_ISDIR(st->st_mode) ? 1 : 0;
            return ST_OK;
        }
        if (errno == EPERM || errno == EACCES) return ST_DENIED;
        if (io_errno()) return ST_IO_DEVICE_ERROR;
    }
    if (stat(parent, st) == 0) return ST_NOT_FOUND;
    return stat_failure(errno, ST_PATH_NOT_FOUND);
}

static u32
lookup(path, spec, st, is_dir)
const char *path;
char *spec;
struct stat *st;
int *is_dir;
{
    long ver;
    int form;
    return lookup_ex(path, spec, st, is_dir, &ver, &form);
}

u32
fsb_stat(path, info)
const char *path;
struct fsb_info *info;
{
    char spec[SPECLEN];
    struct stat st;
    int is_dir, form;
    long ver;
    u32 s = lookup_ex(path, spec, &st, &is_dir, &ver, &form);
    const char *base;
    if (s != ST_OK) return s;
    base = strrchr(path, '\\');
    fill(&st, *path ? (base ? base + 1 : path) : "", info);
    if (form != VF_NONE && !is_dir && strlen(info->name) < sizeof(info->name) - 8)
        sprintf(info->name + strlen(info->name), ";%ld", ver);       /* a qualified name answers with the real number */
    return ST_OK;
}

u32
fsb_dir_id(path, lo, hi)
const char *path;
u32 *lo, *hi;
{
    struct comps cs;
    char spec[SPECLEN], es[255];
    struct FAB fab;
    struct NAM nam;
    unsigned short did[3];
    long sts;
    if (split(path, &cs) || dirspec(&cs, (int)cs.n, spec)) return ST_PATH_NOT_FOUND;
    fab = cc$rms_fab; nam = cc$rms_nam;
    fab.fab$l_fna = spec; fab.fab$b_fns = (unsigned char)strlen(spec); fab.fab$l_nam = &nam;
    nam.nam$l_esa = es; nam.nam$b_ess = sizeof es;
    sts = sys$parse(&fab);                               /* looks the directory up: execute access on the way is enough */
    if (!(sts & 1)) return sts == RMS$_PRV ? ST_DENIED : ST_PATH_NOT_FOUND;
    memcpy((char *)did, (char *)&nam.nam$w_did_num, 6);
    *lo = (u32)did[0] | ((u32)did[2] << 16);             /* as fill() makes the ID from st_ino */
    *hi = (u32)did[1];
    return ST_OK;
}

/* The number of the version a path names (the newest for a plain name); -1 if none or a directory. */
long
fsb_version(path)
const char *path;
{
    char spec[SPECLEN], parent[SPECLEN], lb[COMPLEN], leaf[COMPLEN + 2];
    struct comps cs;
    struct stat st;
    long vers[MAXV], ver;
    int is_dir, form, nv;
    u32 s = lookup_ex(path, spec, &st, &is_dir, &ver, &form);
    if (s != ST_OK || is_dir) return -1L;
    if (ver) return ver;
    if (split(path, &cs) || cs.n == 0 || dirspec(&cs, (int)cs.n - 1, parent)) return -1L;
    version_split(cs.c[cs.n - 1], lb, sizeof(lb), &ver);
    dotted(lb, leaf);
    nv = versions_of(parent, leaf, vers, MAXV);
    return nv ? vers[nv - 1] : -1L;
}

/* ---- directories ---------------------------------------------------- */

struct vdir {
    DIR *d;
    char pat[128];                         /* DOS pattern applied before the (costly) stat (name part unless mode is PV_ALL) */
    char spec[SPECLEN];
    char last[COMPLEN + 8];                /* previous NAME.TYPE, to collapse versions */
    int mode;                              /* PV_*: see names.c pattern_version */
    char held[COMPLEN + 8], heldbase[COMPLEN + 8];   /* PV_OLDEST: the oldest seen so far of the current name */
};

u32
fsb_opendir(path, pattern, handle)
const char *path, *pattern;
void **handle;
{
    char spec[SPECLEN], namepat[128], patbuf[128];
    struct stat st;
    int is_dir;
    struct vdir *v;
    u32 s = lookup(path, spec, &st, &is_dir);
    if (s != ST_OK) return s;
    if (!is_dir) return ST_NOT_A_DIRECTORY;
    v = (struct vdir *)malloc(sizeof(*v));
    if (!v) return ST_NO_MEMORY;
    v->d = opendir(spec);
    if (!v->d) { s = io_errno() ? ST_IO_DEVICE_ERROR : ST_DENIED; free(v); return s; }
    strcpy(v->spec, spec);
    {   char mp[128];                                       /* a pattern is matched against the stored names, so a leading dot is mapped as a stored name is (vmsdot.h) */
        if (strlen(pattern) < sizeof(mp) && vmsdot_in(pattern, mp, sizeof(mp)) == 1) pattern = strcpy(patbuf, mp);
    }
    v->mode = pattern_version(pattern, namepat, sizeof(namepat));
    strncpy(v->pat, v->mode == PV_ALL ? pattern : namepat, sizeof(v->pat) - 1); v->pat[sizeof(v->pat) - 1] = 0;
    v->last[0] = 0; v->held[0] = 0; v->heldbase[0] = 0;
    *handle = v;
    return ST_OK;
}

/* One directory entry (NAME.EXT;VER as readdir gives it): ST_OK if the pattern lists it. */
static u32
vdir_one(v, dname, info)
struct vdir *v;
const char *dname;
struct fsb_info *info;
{
    struct stat st;
    char base[COMPLEN + 8], full[SPECLEN], shown[COMPLEN + 24], tag[16];
    char *semi;
    long ver = 1;
    unsigned n;
    strcpy(base, dname);
    semi = strchr(base, ';');
    if (semi) { ver = atol(semi + 1); *semi = 0; }
    n = (unsigned)strlen(base);
    if (base[0] == '.') return ST_NOT_FOUND;    /* a null name ("._X"): valid_part refuses it, so it could be listed but never opened (bug 3) */
    sprintf(tag, ";%ld", ver);
    /* Filter by the presented name before the stat. A ".DIR" entry is presented without
     * its type when it is a directory (known only after the stat), so test both forms. */
    lower_name(base, shown, sizeof(shown));
    if (v->mode == PV_NEWEST) {
        if (!wild_match(v->pat, shown)) {
            if (!(n > 4 && !strcmp(base + n - 4, ".DIR"))) return ST_NOT_FOUND;
            base[n - 4] = 0; lower_name(base, shown, sizeof(shown)); base[n - 4] = '.';
            if (!wild_match(v->pat, shown)) return ST_NOT_FOUND;
        }
    } else {
        if (n > 4 && !strcmp(base + n - 4, ".DIR")) return ST_NOT_FOUND;     /* a directory has no versions */
        if (v->mode == PV_ALL) strcat(shown, tag);
        if (!wild_match(v->pat, shown)) return ST_NOT_FOUND;
    }
    strcpy(full, v->spec); strcat(full, dname);
    if (stat(full, &st)) {
        if (!io_errno()) return ST_NOT_FOUND;               /* deleted since readdir, or not ours to see */
        /* The header cannot be read: the name is still listed (without sizes and times), so that it does not just vanish; opening it says why. */
        memset((char *)&st, 0, sizeof(st));
        if (n > 4 && !strcmp(base + n - 4, ".DIR")) st.st_mode = S_IFDIR;
        { const char *p; unsigned h = 1; for (p = dname; *p; p++) h = h * 31U + (unsigned char)*p; st.st_ino[0] = (unsigned short)h; st.st_ino[1] = (unsigned short)(h >> 16); }
    }
    if (S_ISDIR(st.st_mode) && n > 4 && !strcmp(base + n - 4, ".DIR")) base[n - 4] = 0;
    fill(&st, base, info);
    if (v->mode != PV_NEWEST && !S_ISDIR(st.st_mode) && strlen(info->name) < sizeof(info->name) - 8)
        strcat(info->name, tag);                              /* a version listing names each entry with its number */
    return ST_OK;
}

u32
fsb_readdir(handle, info)
void *handle;
struct fsb_info *info;
{
    struct vdir *v = (struct vdir *)handle;
    struct dirent *e;
    char base[COMPLEN + 8], prev[COMPLEN + 8];
    char *semi;
    unsigned n;
    while (errno = 0, (e = readdir(v->d)) != NULL) {
        n = (unsigned)strlen(e->d_name);
        if (n >= sizeof(base) || strlen(v->spec) + n + 1 >= SPECLEN) continue;
        strcpy(base, e->d_name);
        semi = strchr(base, ';');
        if (semi) *semi = 0;
        if (!strncmp(base, "SMBD$", 5)) continue;              /* a staged write in progress */
        if (v->mode == PV_ALL) {
            if (vdir_one(v, e->d_name, info) == ST_OK) return ST_OK;
            continue;
        }
        if (v->mode == PV_OLDEST) {                           /* versions come newest first: the last of a name is its oldest */
            if (v->held[0] && strcmp(base, v->heldbase)) {
                strcpy(prev, v->held);
                strcpy(v->held, e->d_name); strcpy(v->heldbase, base);
                if (vdir_one(v, prev, info) == ST_OK) return ST_OK;
                continue;
            }
            strcpy(v->held, e->d_name); strcpy(v->heldbase, base);
            continue;
        }
        if (!strcmp(base, v->last)) continue;                /* an older version */
        strcpy(v->last, base);
        if (vdir_one(v, e->d_name, info) == ST_OK) return ST_OK;
    }
    if (io_errno()) return ST_IO_DEVICE_ERROR;              /* not the end of the directory */
    if (v->mode == PV_OLDEST && v->held[0]) {
        strcpy(prev, v->held); v->held[0] = 0;
        if (vdir_one(v, prev, info) == ST_OK) return ST_OK;
    }
    return ST_NO_MORE;
}

void
fsb_closedir(handle)
void *handle;
{
    struct vdir *v = (struct vdir *)handle;
    closedir(v->d);
    free(v);
}

/* ---- files: RMS block I/O -------------------------------------------- */

struct vfile {
    struct FAB fab;
    struct RAB rab;
};

static u8 iobuf[64 * 512 + 512];

u32
fsb_open(path, handle)
const char *path;
void **handle;
{
    char spec[SPECLEN];
    struct stat st;
    int is_dir;
    struct vfile *f;
    long sts;
    u32 s = lookup(path, spec, &st, &is_dir);
    if (s != ST_OK) return s;
    if (is_dir) return ST_IS_A_DIRECTORY;
    f = (struct vfile *)malloc(sizeof(*f));
    if (!f) return ST_NO_MEMORY;
    f->fab = cc$rms_fab;
    f->rab = cc$rms_rab;
    f->fab.fab$l_fna = f->fab.fab$l_dna = (char *)0;
    f->fab.fab$l_fna = (char *)malloc(strlen(spec) + 1);
    if (!f->fab.fab$l_fna) { free(f); return ST_NO_MEMORY; }
    strcpy(f->fab.fab$l_fna, spec);
    f->fab.fab$b_fns = (unsigned char)strlen(spec);
    f->fab.fab$b_fac = FAB$M_BIO | FAB$M_GET;
    f->fab.fab$b_shr = deny_write ? (FAB$M_SHRGET | FAB$M_UPI) : (FAB$M_SHRGET | FAB$M_SHRPUT | FAB$M_SHRUPD | FAB$M_UPI);
    sts = sys$open(&f->fab);
    if (!(sts & 1)) {
        free(f->fab.fab$l_fna); free(f);
        return sts == RMS$_PRV ? ST_DENIED : (sts == RMS$_FLK ? ST_SHARING : ST_NOT_FOUND);
    }
    f->rab.rab$l_fab = &f->fab;
    sts = sys$connect(&f->rab);
    if (!(sts & 1)) { sys$close(&f->fab); free(f->fab.fab$l_fna); free(f); return ST_INVALID; }
    *handle = f;
    return ST_OK;
}

/* Raw bytes at a byte offset, through whole-block reads. */
long
fsb_read(handle, offset, buf, len)
void *handle;
u32 offset;
u8 *buf;
unsigned len;
{
    struct vfile *f = (struct vfile *)handle;
    unsigned long vbn, skew, blocks, got_total = 0, take;
    unsigned have;
    long sts;
    while (len) {
        vbn = offset / 512UL + 1UL;
        skew = offset % 512UL;
        blocks = (skew + len + 511UL) / 512UL;
        if (blocks > 64UL) blocks = 64UL;
        f->rab.rab$l_bkt = vbn;
        f->rab.rab$l_ubf = (char *)iobuf;
        f->rab.rab$w_usz = (unsigned short)(blocks * 512UL);
        sts = sys$read(&f->rab);
        if (sts == RMS$_EOF) break;
        if (!(sts & 1)) return -1L;                           /* never the part before the error: a client takes a short answer for data */
        have = f->rab.rab$w_rsz;
        if (have <= skew) break;
        take = have - skew;
        if (take > len) take = len;
        memcpy(buf, iobuf + skew, take);
        buf += take; len -= (unsigned)take; offset += (u32)take; got_total += take;
        if (have < blocks * 512UL) break;                     /* short block: end of the file */
    }
    return (long)got_total;
}

void
fsb_close(handle)
void *handle;
{
    struct vfile *f = (struct vfile *)handle;
    sys$disconnect(&f->rab);
    sys$close(&f->fab);
    free(f->fab.fab$l_fna);
    free(f);
}

/* ---- free space ------------------------------------------------------ */

/* The VMS system clock is LOCAL time; the C RTL's time() turns it into UTC with the logical SYS$TIMEZONE_DIFFERENTIAL, which nobody changes when daylight saving
 * starts or ends (-25200 = PDT on 2026-11-28, when it is PST), while stat() turns the revision date into UTC with the zone rules in SYS$LOCALTIME (US/PACIFIC).
 * mktime() uses the same rules as stat(): the broken-down local time of the system clock through mktime() is the UTC that is consistent with every st_mtime. */
long
fsb_now()
{
    unsigned short tb[7];
    unsigned long q[2];
    struct tm t;
    time_t r;
    sys$gettim(q);
    sys$numtim(tb, q);
    memset((char *)&t, 0, sizeof(t));
    t.tm_year = (int)tb[0] - 1900; t.tm_mon = (int)tb[1] - 1; t.tm_mday = (int)tb[2];
    t.tm_hour = (int)tb[3]; t.tm_min = (int)tb[4]; t.tm_sec = (int)tb[5];
    t.tm_isdst = -1;
    r = mktime(&t);
    return r == (time_t)-1 ? (long)time((time_t *)0) : (long)r;
}

u32
fsb_volkey()
{
    u32 h = 5381UL;
    const char *p;
    char full[72];
    unsigned short n = 0;
    struct { unsigned short length, code; void *buffer; void *retlen; } item[2];
    unsigned long iosb[2];
    struct dsc$descriptor_s dev;
    /* the device itself, not the way a share was registered: "dua0:", "DUA0:" and a logical name for it must give one key, or locks and share modes of two
     * shares that reach the same file would not see each other */
    memset((char *)item, 0, sizeof(item));
    item[0].length = sizeof(full) - 1; item[0].code = DVI$_FULLDEVNAM; item[0].buffer = full; item[0].retlen = &n;
    dev.dsc$w_length = (unsigned short)strlen(rootdev); dev.dsc$b_dtype = DSC$K_DTYPE_T; dev.dsc$b_class = DSC$K_CLASS_S; dev.dsc$a_pointer = rootdev;
    if ((sys$getdviw(0, 0, &dev, item, iosb, 0, 0, 0) & 1) && (iosb[0] & 1) && n) { full[n] = 0; p = full; }
    else p = rootdev;
    for (; *p; p++) h = h * 33UL + (unsigned char)toupper((unsigned char)*p);
    return h;
}

void
fsb_deny_write(on)
int on;
{
    deny_write = on;
}

/* What the disk quota of the user being served still allows on a volume: permanent quota and overdraft less usage, never more than is free. The ACP's
 * "examine quota" (what SHOW QUOTA uses; one's own record needs no privilege). Quotas off, EXQUOTA held, or an answer that cannot be had: the free count.
 * *quota gets permanent quota plus overdraft, or 0 when no such limit is known (also without a quota record). */
static u32
quota_left(dev, freeblocks, quota)
struct dsc$descriptor_s *dev;
unsigned long freeblocks, *quota;
{
    struct { unsigned long flags, uic, usage, perm, over, spare[3]; } in, out;
    struct { unsigned long len; void *addr; } fibd, ind, outd;
    struct { unsigned short length, code; void *buffer; void *retlen; } item[3];
    unsigned long uic = 0, priv[2], limit;
    unsigned char fib[64];
    unsigned short chan, rl = 0, iosb[4];
    long sts;
    *quota = 0;
    memset((char *)item, 0, sizeof(item));
    priv[0] = priv[1] = 0;
    item[0].length = 4; item[0].code = JPI$_UIC;     item[0].buffer = &uic;
    item[1].length = 8; item[1].code = JPI$_CURPRIV; item[1].buffer = priv;
    sts = sys$getjpiw(0, 0, 0, item, 0, 0, 0);
    if (!(sts & 1) || (priv[0] & (1UL << 19))) return (u32)freeblocks;
    if (!(sys$assign(dev, &chan, 0, 0) & 1)) return (u32)freeblocks;
    memset((char *)fib, 0, sizeof(fib));
    fib[22] = (unsigned char)FIB$C_EXA_QUOTA;                       /* FIB$W_CNTRLFUNC */
    memset((char *)&in, 0, sizeof(in)); memset((char *)&out, 0, sizeof(out));
    in.uic = uic;
    fibd.len = sizeof(fib); fibd.addr = fib;
    ind.len = sizeof(in);   ind.addr = &in;
    outd.len = sizeof(out); outd.addr = &out;
    sts = sys$qiow(0, chan, IO$_ACPCONTROL, iosb, 0, 0, &fibd, &ind, &rl, &outd, 0, 0);
    if (sts & 1) sts = iosb[0];
    sys$dassgn(chan);
    if (sts == SS$_NODISKQUOTA) return 0;                           /* no record: this user may allocate nothing */
    if (!(sts & 1)) return (u32)freeblocks;
    limit = out.perm + out.over;
    if (limit < out.perm) limit = 0xffffffffUL;
    *quota = limit;
    if (out.usage >= limit) return 0;
    return (u32)(limit - out.usage < freeblocks ? limit - out.usage : freeblocks);
}

u32
fsb_space(total, avail, caller)
u32 *total, *avail, *caller;
{
    struct { unsigned short length, code; void *buffer; void *retlen; } item[3];
    unsigned long maxblock = 0, freeblocks = 0, quota = 0, iosb[2];
    struct dsc$descriptor_s dev;
    long sts;
    *total = 0; *avail = 0; *caller = 0;
    if (!rootdev[0]) return ST_IO_DEVICE_ERROR;
    memset((char *)item, 0, sizeof(item));
    iosb[0] = iosb[1] = 0;
    item[0].length = 4; item[0].code = DVI$_MAXBLOCK;   item[0].buffer = &maxblock;
    item[1].length = 4; item[1].code = DVI$_FREEBLOCKS; item[1].buffer = &freeblocks;
    dev.dsc$w_length = (unsigned short)strlen(rootdev);
    dev.dsc$b_dtype = DSC$K_DTYPE_T;
    dev.dsc$b_class = DSC$K_CLASS_S;
    dev.dsc$a_pointer = rootdev;
    sts = sys$getdviw(0, 0, &dev, item, iosb, 0, 0, 0);
    if ((sts & 1) && !(iosb[0] & 1)) sts = (long)iosb[0];                 /* the service queued: the completion status is in the IOSB */
    if (!(sts & 1)) return (sts == SS$_NOPRIV) ? ST_DENIED : ST_IO_DEVICE_ERROR;
    if (!maxblock || freeblocks > maxblock) return ST_IO_DEVICE_ERROR;    /* not an answer to give */
    *total = maxblock; *avail = freeblocks;
    *caller = quota_left(&dev, freeblocks, &quota);
    /* A quota below the size of the volume is the size of the disk this user has (MS-FSCC 2.5.4: the total is what is available to the user); with the
     * volume's total, a client's "used" (total less free) was nearly the whole volume. Free is then the same for both counts, so that none exceeds the total. */
    if (quota && quota < maxblock) { *total = quota; *avail = *caller; }
    return ST_OK;
}


/* ---- writing ---------------------------------------------------------
 * Measured on the target:
 *  - a block-I/O $WRITE of rsz bytes sets the end of file to exactly the last byte
 *    written, also when it extends a file; $PUT of records to VAR+CR makes the file
 *    the text policy wants;
 *  - rename() of a temp file onto an existing name creates a NEW VERSION (and onto an explicit
 *    "NAME;n" that exists it fails: replace_version moves the old one aside first);
 *  - remove("NAME.EXT;*") deletes every version; remove("NAME.EXT") only the newest;
 *  - a directory made by mkdir() lacks the Delete right: chmod() first, then rename()
 *    and remove()/rmdir() of NAME.DIR work; rmdir of a non-empty one fails ENOTEMPTY. */

struct fsw {
    struct FAB fab;
    struct RAB rab;
    int staged, text, replace, form;
    long ver;                             /* form VF_NUM: the version this stage is published as */
    char spec[SPECLEN];                   /* what the FAB opened (the temp name for a stage) */
    char temp[SPECLEN], target[SPECLEN];
    u32 end;                              /* raw: end of file in bytes */
};

static unsigned stage_counter;
static u32 wstatus = ST_INVALID;

u32
fsw_laststatus()
{
    return wstatus;
}

/* A VMS/RMS status or errno as the SMB status the client should see. */
static u32
rms_status(sts)
long sts;
{
    if (sts == SS$_DEVICEFULL || sts == SS$_EXDISKQUOTA || sts == RMS$_EXT || sts == RMS$_FUL) return ST_DISK_FULL;
    if (sts == RMS$_PRV || sts == SS$_NOPRIV) return ST_DENIED;
    if (sts == RMS$_FLK) return ST_SHARING;
    if (sts == RMS$_DNF) return ST_PATH_NOT_FOUND;
    if (sts == RMS$_FNF) return ST_NOT_FOUND;
    if (sts == RMS$_NAM || sts == RMS$_FNM || sts == RMS$_SYN || sts == RMS$_DIR || sts == RMS$_DEV) return ST_NAME_INVALID;
    if (io_sts(sts)) return ST_IO_DEVICE_ERROR;
    return ST_INVALID;
}

static u32
errno_status()
{
    if (errno == EACCES || errno == EPERM) return ST_DENIED;
    if (errno == ENOSPC || errno == EDQUOT) return ST_DISK_FULL;
    if (errno == ENOTEMPTY) return ST_DIR_NOT_EMPTY;
    if (errno == EEXIST) return ST_COLLISION;
    if (errno == ENOENT) return ST_NOT_FOUND;
    if (io_errno()) return ST_IO_DEVICE_ERROR;
    if (errno == EVMSERR) return rms_status((long)vaxc$errno);
    return ST_INVALID;
}

/* Parent directory spec and the (upper-case) final component of a path to create. */
static u32
parent_of(path, cs, parent)
const char *path;
struct comps *cs;
char *parent;
{
    if (split(path, cs) || cs->n == 0) return ST_NAME_INVALID;
    if (dirspec(cs, (int)cs->n - 1, parent)) return ST_NAME_INVALID;
    return ST_OK;
}

static void
file_spec(parent, leaf, out)
const char *parent, *leaf;
char *out;
{
    strcpy(out, parent); strcat(out, leaf);
    if (!strchr(leaf, '.')) strcat(out, ".");
}

u32
fsb_check_name(path)
const char *path;
{
    struct comps cs;
    char parent[SPECLEN], bpath[SPECLEN];
    long ver;
    int form = version_split(path, bpath, sizeof(bpath), &ver);
    u32 s;
    if (form == VF_OLDEST || form == VF_ALL) return ST_NAME_INVALID;      /* cannot be created */
    s = parent_of(bpath, &cs, parent);
    if (s != ST_OK) return s;
    if (!valid_comp(cs.c[cs.n - 1], 0) || !strncmp(cs.c[cs.n - 1], "SMBD$", 5)) return ST_NAME_INVALID;
    return ST_OK;
}

/* Fill in names for a FAB (it keeps the pointer, so the string must outlive the file). */
static void
fab_name(f, spec)
struct fsw *f;
const char *spec;
{
    strcpy(f->spec, spec);
    f->fab.fab$l_fna = f->spec;
    f->fab.fab$b_fns = (unsigned char)strlen(f->spec);
}

u32
fsw_create(path, format, ver, replace, out)
const char *path;
int format, replace;
long ver;
struct fsw **out;
{
    return fsw_create2(path, format, 0, ver, replace, out);
}

u32
fsw_create2(path, format, attrs, ver, replace, out)
const char *path;
int format, replace;
const struct fsb_attrs *attrs;
long ver;
struct fsw **out;
{
    struct comps cs;
    char parent[SPECLEN], tmp[SPECLEN];
    struct fsw *w;
    long sts;
    u32 s;
    if (ver < 0 || ver > MAXVERSION) return ST_NAME_INVALID;
    s = parent_of(path, &cs, parent);
    if (s != ST_OK) return s;
    if (!valid_comp(cs.c[cs.n - 1], 0) || !strncmp(cs.c[cs.n - 1], "SMBD$", 5)) return ST_NAME_INVALID;
    w = (struct fsw *)malloc(sizeof(*w));
    if (!w) return ST_NO_MEMORY;
    memset((char *)w, 0, sizeof(*w));
    file_spec(parent, cs.c[cs.n - 1], w->target);
    w->form = ver ? VF_NUM : VF_NONE; w->ver = ver; w->replace = replace;
    sprintf(w->temp, "%sSMBD$%lX_%X.TMP", parent, (unsigned long)getpid(), ++stage_counter);
    w->fab = cc$rms_fab; w->rab = cc$rms_rab;
    fab_name(w, w->temp);
    w->fab.fab$b_shr = FAB$M_NIL;
    w->fab.fab$l_fop = FAB$M_TEF;                          /* give back unused allocation at close */
    w->fab.fab$w_deq = 64;                                 /* extend in 64-block steps */
    if (format == FSW_TEXT) {                              /* VAR + CR records */
        w->fab.fab$b_rfm = FAB$C_VAR; w->fab.fab$b_rat = FAB$M_CR; w->fab.fab$w_mrs = 0;
        w->fab.fab$b_fac = FAB$M_PUT | FAB$M_GET | FAB$M_TRN;   /* GET and TRN: a client may cut the text it has written (fsw_cut_text) */
        w->text = 1;
    } else {                                               /* FIX/512 with a byte-exact end of file */
        w->fab.fab$b_rfm = FAB$C_FIX; w->fab.fab$b_rat = 0; w->fab.fab$w_mrs = 512;
        if (attrs) {                                       /* the client stated the format (the DEC-ODS-1 EA): the blocks are the client's, byte for byte; RMS only records how to read them */
            w->fab.fab$b_rfm = (unsigned char)attrs->rfm; w->fab.fab$b_rat = (unsigned char)attrs->rat;
            w->fab.fab$w_mrs = (unsigned short)attrs->mrs; w->fab.fab$b_fsz = (unsigned char)attrs->fsz;
            if (attrs->rfm == FAB$C_FIX && !attrs->mrs) w->fab.fab$w_mrs = 512;
            if (attrs->deq) w->fab.fab$w_deq = (unsigned short)attrs->deq;
        }
        w->fab.fab$b_fac = FAB$M_BIO | FAB$M_GET | FAB$M_PUT;
    }
    sts = sys$create(&w->fab);
    if (!(sts & 1)) { free(w); return rms_status(sts); }
    w->rab.rab$l_fab = &w->fab;
    sts = sys$connect(&w->rab);
    if (!(sts & 1)) { sys$close(&w->fab); remove(w->temp); free(w); return rms_status(sts); }
    w->staged = 1;
    *out = w;
    return ST_OK;
}

/* A staged file is renamed before it is closed (macOS closes late, and rsync renames its temporary file): only the name it is published as changes. */
u32
fsw_retarget(w, path, ver, replace)
struct fsw *w;
const char *path;
long ver;
int replace;
{
    struct comps cs;
    char parent[SPECLEN];
    u32 s;
    if (!w->staged) return ST_NOT_SUPPORTED;
    if (ver < 0 || ver > MAXVERSION) return ST_NAME_INVALID;
    s = parent_of(path, &cs, parent);
    if (s != ST_OK) return s;
    if (!valid_comp(cs.c[cs.n - 1], 0) || !strncmp(cs.c[cs.n - 1], "SMBD$", 5)) return ST_NAME_INVALID;
    file_spec(parent, cs.c[cs.n - 1], w->target);
    w->form = ver ? VF_NUM : VF_NONE; w->ver = ver; w->replace = replace;
    return ST_OK;
}

u32
fsw_edit(path, out)
const char *path;
struct fsw **out;
{
    char spec[SPECLEN];
    struct stat st;
    int is_dir;
    struct fsw *w;
    long sts;
    u32 s = lookup(path, spec, &st, &is_dir);
    if (s != ST_OK) return s;
    if (is_dir) return ST_IS_A_DIRECTORY;
    w = (struct fsw *)malloc(sizeof(*w));
    if (!w) return ST_NO_MEMORY;
    memset((char *)w, 0, sizeof(*w));
    w->fab = cc$rms_fab; w->rab = cc$rms_rab;
    fab_name(w, spec);
    w->fab.fab$b_fac = FAB$M_BIO | FAB$M_GET | FAB$M_PUT;
    w->fab.fab$b_shr = deny_write ? (FAB$M_SHRGET | FAB$M_UPI) : (FAB$M_SHRGET | FAB$M_SHRPUT | FAB$M_SHRUPD | FAB$M_UPI);
    sts = sys$open(&w->fab);
    if (!(sts & 1)) { free(w); return rms_status(sts); }
    w->rab.rab$l_fab = &w->fab;
    sts = sys$connect(&w->rab);
    if (!(sts & 1)) { sys$close(&w->fab); free(w); return rms_status(sts); }
    w->end = (u32)st.st_size;
    *out = w;
    return ST_OK;
}

/* ---- the Files-11 attributes of an existing file, through the ACP (ACP-QIO, as DIRECTORY/FULL and SET FILE do) -------------------------------------------
 * The DEC-ODS-1 EA of an existing file is built from the file header on every query, and SET_INFO of the EA writes the header back:
 * ATR$C_RECATTR (the 32-byte FAT: record format and attributes, MRS, bucket, VFC size, default extension, global buffers, version limit), ATR$C_FPRO (the
 * protection word), ATR$C_UIC (read only here: changing an owner takes a privilege the mapped user does not have). The file is found with $PARSE/$SEARCH
 * (device, FID) and the attributes are read with IO$_ACCESS by FID, no open; a change is an ACCESS with write access, IO$_MODIFY, DEACCESS. */

struct qatr { unsigned short size, type; unsigned long addr; };

static unsigned
q_rd16(p)
const unsigned char *p;
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8);
}

static void
q_wr16(p, v)
unsigned char *p;
unsigned v;
{
    p[0] = (unsigned char)(v & 255U); p[1] = (unsigned char)((v >> 8) & 255U);
}

static u32
q_status(sts)
long sts;
{
    if (sts == SS$_NOPRIV) return ST_DENIED;
    if (sts == SS$_NOSUCHFILE) return ST_NOT_FOUND;
    if (sts == SS$_DEVFOREIGN || sts == SS$_ILLIOFUNC) return ST_NOT_SUPPORTED;
    if (io_sts(sts)) return ST_IO_DEVICE_ERROR;
    return ST_INVALID;
}

/* the device channel and the FIB (FID filled) of a file spec */
static u32
q_open(spec, chan, fib)
const char *spec;
unsigned short *chan;
unsigned char *fib;
{
    struct FAB fab;
    struct NAM nam;
    char es[255], rs[255], dev[64];
    struct { unsigned long len; char *addr; } devd;
    long sts;
    fab = cc$rms_fab; nam = cc$rms_nam;
    fab.fab$l_fna = (char *)spec; fab.fab$b_fns = (unsigned char)strlen(spec); fab.fab$l_nam = &nam;
    nam.nam$l_esa = es; nam.nam$b_ess = sizeof es; nam.nam$l_rsa = rs; nam.nam$b_rss = sizeof rs;
    sts = sys$parse(&fab);
    if (!(sts & 1)) return rms_status(sts);
    sts = sys$search(&fab);
    if (!(sts & 1)) return rms_status(sts);
    if (nam.nam$b_dev >= sizeof dev) return ST_NAME_INVALID;
    memcpy(dev, nam.nam$l_dev, nam.nam$b_dev); dev[nam.nam$b_dev] = 0;
    devd.len = nam.nam$b_dev; devd.addr = dev;
    sts = sys$assign(&devd, chan, 0, 0);
    if (!(sts & 1)) return q_status(sts);
    memset(fib, 0, 96);
    memcpy(fib + 4, &nam.nam$w_fid_num, 2); memcpy(fib + 6, &nam.nam$w_fid_seq, 2); fib[8] = nam.nam$b_fid_rvn;
    return ST_OK;
}

static long
q_qio(chan, func, fib, atr)
unsigned short chan;
unsigned long func;
unsigned char *fib;
struct qatr *atr;
{
    struct { unsigned long len; char *addr; } fibd;
    struct { unsigned short st, cnt; unsigned long x; } iosb;
    long sts;
    fibd.len = 96; fibd.addr = (char *)fib;
    memset((char *)&iosb, 0, sizeof iosb);
    sts = sys$qiow(0, chan, func, &iosb, 0, 0, &fibd, 0, 0, 0, atr, 0);
    if (!(sts & 1)) return sts;
    return iosb.st;
}

u32
fsb_get_fattr(path, fa)
const char *path;
struct fsb_fattr *fa;
{
    char spec[SPECLEN];
    struct stat st;
    int is_dir;
    unsigned short chan;
    unsigned char fib[96], fat[32], pro[2], uic[4];
    struct qatr atr[4];
    long sts;
    u32 s = lookup(path, spec, &st, &is_dir);
    if (s != ST_OK) return s;
    if (is_dir) return ST_IS_A_DIRECTORY;
    s = q_open(spec, &chan, fib);
    if (s != ST_OK) return s;
    memset(fat, 0, sizeof fat); memset(pro, 0, sizeof pro); memset(uic, 0, sizeof uic);
    atr[0].size = 32; atr[0].type = 4; atr[0].addr = (unsigned long)fat;       /* ATR$C_RECATTR */
    atr[1].size = 2; atr[1].type = 22; atr[1].addr = (unsigned long)pro;       /* ATR$C_FPRO */
    atr[2].size = 4; atr[2].type = 21; atr[2].addr = (unsigned long)uic;       /* ATR$C_UIC */
    atr[3].size = 0; atr[3].type = 0; atr[3].addr = 0;
    sts = q_qio(chan, IO$_ACCESS, fib, atr);
    sys$dassgn(chan);
    if (!(sts & 1)) return q_status(sts);
    memset((char *)fa, 0, sizeof(*fa));
    fa->rfm = fat[0] & 15U; fa->org = fat[0] & 0xf0U; fa->rat = fat[1];
    fa->mrs = q_rd16(fat + 16);                                                     /* FAT$W_MAXREC; the longest record (FAT$W_RSIZE) of a VAR file is not a limit */
    fa->rsize = q_rd16(fat + 2);
    if (!fa->mrs && fa->rfm == 1) fa->mrs = q_rd16(fat + 2);
    fa->bkt = fat[14]; fa->vfc = fat[15]; fa->defext = q_rd16(fat + 18); fa->gbc = q_rd16(fat + 20); fa->ver = q_rd16(fat + 30);
    fa->fpro = q_rd16(pro); fa->has_pro = 1;
    fa->uic = (unsigned long)q_rd16(uic) | ((unsigned long)q_rd16(uic + 2) << 16); fa->has_uic = 1;
    return ST_OK;
}

u32
fsb_set_fattr(path, fa, mask)
const char *path;
const struct fsb_fattr *fa;
unsigned mask;
{
    char spec[SPECLEN];
    struct stat st;
    int is_dir;
    unsigned short chan;
    unsigned char fib[96], fat[32], pro[2];
    struct qatr atr[4], mod[3];
    long sts;
    int n = 0;
    u32 s = lookup(path, spec, &st, &is_dir);
    if (s != ST_OK) return s;
    if (is_dir) return ST_IS_A_DIRECTORY;
    s = q_open(spec, &chan, fib);
    if (s != ST_OK) return s;
    memset(fat, 0, sizeof fat);
    atr[0].size = 32; atr[0].type = 4; atr[0].addr = (unsigned long)fat;
    atr[1].size = 0; atr[1].type = 0; atr[1].addr = 0;
    sts = q_qio(chan, IO$_ACCESS, fib, atr);                                          /* the FAT as it is: the end of file stays */
    if (!(sts & 1)) { sys$dassgn(chan); return q_status(sts); }
    if (mask & FA_REC) {
        fat[0] = (unsigned char)((fa->rfm & 15U) | (fa->org & 0xf0U)); fat[1] = (unsigned char)fa->rat;
        q_wr16(fat + 16, fa->mrs);
        q_wr16(fat + 2, fa->rfm == 1 ? fa->mrs : fa->rsize);
        fat[14] = (unsigned char)fa->bkt; fat[15] = (unsigned char)fa->vfc;
        q_wr16(fat + 18, fa->defext); q_wr16(fat + 20, fa->gbc);
        if (fa->ver) q_wr16(fat + 30, fa->ver);
        mod[n].size = 32; mod[n].type = 4; mod[n].addr = (unsigned long)fat; n++;
    }
    if (mask & FA_PRO) { q_wr16(pro, fa->fpro); mod[n].size = 2; mod[n].type = 22; mod[n].addr = (unsigned long)pro; n++; }
    mod[n].size = 0; mod[n].type = 0; mod[n].addr = 0;
    if (!n) { sys$dassgn(chan); return ST_OK; }
    q_wr16((unsigned char *)fib, 0x100U);                                              /* FIB$V_WRITE: access for the change (ACCTL is the first longword) */
    sts = q_qio(chan, IO$_ACCESS | IO$M_ACCESS, fib, 0);
    if (!(sts & 1)) { sys$dassgn(chan); return q_status(sts); }
    sts = q_qio(chan, IO$_MODIFY, fib, mod);
    q_qio(chan, IO$_DEACCESS, fib, 0);
    sys$dassgn(chan);
    return (sts & 1) ? ST_OK : q_status(sts);
}

/* An existing VAR file opened for $PUT at its end: what an appending client adds becomes records after the last one. Shared with readers (GET), no stage. */
u32
fsw_append(path, out)
const char *path;
struct fsw **out;
{
    char spec[SPECLEN];
    struct stat st;
    int is_dir;
    struct fsw *w;
    long sts;
    u32 s = lookup(path, spec, &st, &is_dir);
    if (s != ST_OK) return s;
    if (is_dir) return ST_IS_A_DIRECTORY;
    w = (struct fsw *)malloc(sizeof(*w));
    if (!w) return ST_NO_MEMORY;
    memset((char *)w, 0, sizeof(*w));
    w->fab = cc$rms_fab; w->rab = cc$rms_rab;
    fab_name(w, spec);
    w->fab.fab$b_fac = FAB$M_PUT;
    w->fab.fab$b_shr = FAB$M_SHRGET;
    sts = sys$open(&w->fab);
    if (!(sts & 1)) { free(w); return rms_status(sts); }
    if (w->fab.fab$b_rfm != FAB$C_VAR) { sys$close(&w->fab); free(w); return ST_NOT_SUPPORTED; }      /* only records of a VAR file */
    w->rab.rab$l_fab = &w->fab;
    w->rab.rab$l_rop = RAB$M_EOF;                           /* connect positioned at the end of file */
    sts = sys$connect(&w->rab);
    if (!(sts & 1)) { sys$close(&w->fab); free(w); return rms_status(sts); }
    w->text = 1;
    *out = w;
    return ST_OK;
}

/* Write len bytes (len <= one transfer) at a byte offset, read-modify-write around the
 * edges so the other bytes of a partial block survive, and leave the end of file at the
 * last byte that matters. Needs off <= w->end (callers zero-fill gaps first). */
static long
put_span(w, off, buf, len)
struct fsw *w;
u32 off;
const u8 *buf;
unsigned len;
{
    unsigned long vbn = off / 512UL + 1UL, skew = off % 512UL, nblocks = (skew + len + 511UL) / 512UL;
    u32 newend = off + len > w->end ? off + len : w->end, span_end, blk_start = (u32)((vbn - 1UL) * 512UL);
    long sts;
    int need_read;
    memset(iobuf, 0, (unsigned)(nblocks * 512UL));
    need_read = (skew != 0 || (off + len < blk_start + nblocks * 512UL && off + len < w->end)) && blk_start < w->end;
    if (need_read) {
        w->rab.rab$l_bkt = vbn;
        w->rab.rab$l_ubf = (char *)iobuf;
        w->rab.rab$w_usz = (unsigned short)(nblocks * 512UL);
        sts = sys$read(&w->rab);
        if (!(sts & 1) && sts != RMS$_EOF) { wstatus = rms_status(sts); return -1L; }
    }
    memcpy(iobuf + skew, buf, len);
    span_end = blk_start + (u32)(nblocks * 512UL);
    if (span_end > newend) span_end = newend;
    w->rab.rab$l_bkt = vbn;
    w->rab.rab$l_rbf = (char *)iobuf;
    w->rab.rab$w_rsz = (unsigned short)(span_end - blk_start);
    sts = sys$write(&w->rab);
    if (!(sts & 1)) { wstatus = rms_status(sts); return -1L; }
    if (newend > w->end && !w->staged && !w->text) {      /* an extension of a file in place: RMS block I/O moves the end of file in the header only when the file is closed, so a read handle */
        sys$disconnect(&w->rab);                          /* (the read view of this very open, another connection) would not see it: close and open the writer again (measured: sys$flush does nothing) */
        sys$close(&w->fab);
        sts = sys$open(&w->fab);
        if (sts & 1) sts = sys$connect(&w->rab);
        if (!(sts & 1)) { wstatus = rms_status(sts); return -1L; }
    }
    w->end = newend;
    return (long)len;
}

#define SPAN (63 * 512)

static long
zero_fill(w, to)
struct fsw *w;
u32 to;
{
    static u8 zeros[SPAN];
    unsigned n;
    while (w->end < to) {
        n = to - w->end > SPAN ? SPAN : (unsigned)(to - w->end);
        if (put_span(w, w->end, zeros, n) < 0) return -1L;
    }
    return 0;
}

long
fsw_write(w, off, buf, len)
struct fsw *w;
u32 off;
const u8 *buf;
unsigned len;
{
    unsigned done = 0, n;
    if (off > w->end && zero_fill(w, off) < 0) return -1L;       /* a gap reads as zeros, never as old disk contents */
    while (done < len) {
        n = len - done;
        if (n > SPAN - (unsigned)((off + done) % 512UL)) n = SPAN - (unsigned)((off + done) % 512UL);
        if (put_span(w, off + done, buf + done, n) < 0) return done ? (long)done : -1L;
        done += n;
    }
    return (long)done;
}

u32
fsw_cut_text(w, n, buf, plen, kept)
struct fsw *w;
u32 n;
u8 *buf;
unsigned *plen;
u32 *kept;
{
    u32 a = 0;
    long sts;
    unsigned len, keep;
    *plen = 0;
    sts = sys$rewind(&w->rab);
    if (!(sts & 1)) return rms_status(sts);
    w->rab.rab$l_ubf = (char *)buf;
    w->rab.rab$w_usz = 16384;
    for (;;) {
        sts = sys$get(&w->rab);
        if (sts == RMS$_EOF) break;
        if (!(sts & 1)) return rms_status(sts);
        len = w->rab.rab$w_rsz;
        if (a + len + 2UL > n) {                           /* this record holds byte n: it goes, its first bytes stay in buf */
            keep = (unsigned)(n - a);
            if (keep > len) keep = len;
            *plen = keep;
            sts = sys$truncate(&w->rab);
            if (!(sts & 1)) return rms_status(sts);
            break;
        }
        a += len + 2;
    }
    *kept = a;
    sys$disconnect(&w->rab);                               /* the next record goes at the end of the file */
    w->rab.rab$l_rop |= RAB$M_EOF;
    sts = sys$connect(&w->rab);
    return (sts & 1) ? ST_OK : rms_status(sts);
}

u32
fsw_extend(w, size)
struct fsw *w;
u32 size;
{
    if (size <= w->end) return ST_OK;
    return zero_fill(w, size) < 0 ? wstatus : ST_OK;
}

u32
fsw_put(w, buf, len)
struct fsw *w;
const u8 *buf;
unsigned len;
{
    long sts;
    w->rab.rab$l_rbf = (char *)buf;
    w->rab.rab$w_rsz = (unsigned short)len;
    sts = sys$put(&w->rab);
    return (sts & 1) ? ST_OK : rms_status(sts);
}

/* Move `from` onto the explicit version `exact` ("DEV:[DIR]NAME.TYP;n") without a moment in which the
 * old contents of that version exist nowhere. rename() onto an existing version fails, so the old one is
 * first renamed aside (a hidden SMBD$...BAK in the same directory: a rename never loses data), then `from`
 * takes its place, and only then is the old one deleted. If the second rename fails the old version is
 * renamed back and nothing has changed. A crash in between leaves the SMBD$...BAK, never a lost file. */
static u32
replace_version(from, exact)
const char *from, *exact;
{
    char bak[SPECLEN + 32], all[SPECLEN + 36];
    struct stat st;
    const char *brk = strrchr(exact, ']');
    unsigned dl = brk ? (unsigned)(brk - exact) + 1 : 0;
    u32 s;
    if (stat(exact, &st)) return rename(from, exact) ? errno_status() : ST_OK;      /* nothing to replace */
    memcpy(bak, exact, dl);
    sprintf(bak + dl, "SMBD$%lX_%X.BAK", (unsigned long)getpid(), ++stage_counter);
    if (rename(exact, bak)) return errno_status();                                  /* nothing changed */
    if (rename(from, exact)) {
        s = errno_status();
        rename(bak, exact);                                                         /* put the old one back */
        return s;
    }
    strcpy(all, bak); strcat(all, ";*");
    remove(all);                                                                    /* a failure leaves a hidden file, never a loss */
    return ST_OK;
}

/* Publish a stage: a plain name makes the next version (1 if new); "name;n" makes exactly n, over the
 * existing n only when the stage replaces it. */
static u32
publish(w)
struct fsw *w;
{
    char exact[SPECLEN + 16];
    struct stat st;
    if (w->form != VF_NUM) return rename(w->temp, w->target) ? errno_status() : ST_OK;
    sprintf(exact, "%s;%ld", w->target, w->ver);
    if (stat(exact, &st) == 0 && !w->replace) return ST_COLLISION;
    return replace_version(w->temp, exact);
}

/* What has been written goes to the disk, with the file header (SMB2 FLUSH). */
u32
fsw_flush(w)
struct fsw *w;
{
    long sts = sys$flush(&w->rab);
    return (sts & 1) ? ST_OK : rms_status(sts);
}

u32
fsw_close(w, publish_it)
struct fsw *w;
int publish_it;
{
    u32 s = ST_OK;
    long sts;
    sys$disconnect(&w->rab);
    sts = sys$close(&w->fab);
    if (!(sts & 1)) { s = rms_status(sts); publish_it = 0; }
    if (w->staged) {
        if (publish_it) s = publish(w);
        if (!publish_it || s != ST_OK) {
            char all[SPECLEN + 4];
            strcpy(all, w->temp); strcat(all, ";*");
            remove(all);
        }
    }
    free(w);
    return s;
}

/* ---- directories and names -------------------------------------------- */

/* mkdir() leaves a directory without the Delete right, so neither rename() nor remove() of its .DIR file works until
 * chmod(): chmod with the mode the file already has adds Delete where there is Write, and changes nothing else (it used
 * to be chmod(0775), which also gave the group write and the world read of every directory a client touched). */
static void
allow_delete(file)
const char *file;
{
    struct stat st;
    if (stat(file, &st) == 0) chmod(file, (int)(st.st_mode & 0777));
}

u32
fsb_mkdir(path)
const char *path;
{
    struct comps cs;
    char parent[SPECLEN], dir[SPECLEN], file[SPECLEN];
    u32 s = parent_of(path, &cs, parent);
    if (s != ST_OK) return s;
    if (!valid_comp(cs.c[cs.n - 1], 1) || !strncmp(cs.c[cs.n - 1], "SMBD$", 5)) return ST_NAME_INVALID;
    if (dirspec(&cs, (int)cs.n, dir)) return ST_NAME_INVALID;
    if (mkdir(dir, 0750)) return errno_status();           /* as a file made here: owner and system, group read, nothing for the world */
    strcpy(file, parent); strcat(file, cs.c[cs.n - 1]); strcat(file, ".DIR");
    {   /* mkdir() ignores its mode and gives a directory group write and world read; set what a file made here has
         * (the process default protection, as the umask), with Delete: without it neither rename nor remove works */
        int um = umask(0);
        umask(um);
        chmod(file, (int)(0777 & ~um));
    }
    return ST_OK;
}

u32
fsb_is_empty(path)
const char *path;
{
    char spec[SPECLEN];
    struct stat st;
    int is_dir;
    DIR *d;
    struct dirent *e;
    int any = 0;
    u32 s = lookup(path, spec, &st, &is_dir);
    if (s != ST_OK) return s;
    d = opendir(spec);
    if (!d) return ST_DENIED;
    while ((e = readdir(d)) != NULL)
        if (strncmp(e->d_name, "SMBD$", 5)) { any = 1; break; }
    closedir(d);
    return any ? ST_DIR_NOT_EMPTY : ST_OK;
}

/* The .DIR file that is directory `path` (a path with at least one component). */
static u32
dir_file(path, out, parent_out)
const char *path;
char *out, *parent_out;
{
    struct comps cs;
    char parent[SPECLEN];
    u32 s = parent_of(path, &cs, parent);
    if (s != ST_OK) return s;
    strcpy(out, parent); strcat(out, cs.c[cs.n - 1]); strcat(out, ".DIR");
    if (parent_out) strcpy(parent_out, parent);
    return ST_OK;
}

u32
fsb_delete(path)
const char *path;
{
    char spec[SPECLEN], all[SPECLEN + 8], dfile[SPECLEN];
    struct stat st;
    int is_dir, form;
    long ver;
    u32 s = lookup_ex(path, spec, &st, &is_dir, &ver, &form);
    if (s != ST_OK) return s;
    if (is_dir) {
        if (!path[0]) return ST_DENIED;                    /* the share root */
        s = fsb_is_empty(path);
        if (s != ST_OK) return s;
        s = dir_file(path, dfile, (char *)0);
        if (s != ST_OK) return s;
        allow_delete(dfile);
        strcpy(all, dfile); strcat(all, ";1");
        return remove(all) ? errno_status() : ST_OK;
    }
    if (form != VF_NONE)                                   /* a qualified name: that one version (spec carries it) */
        return remove(spec) ? errno_status() : ST_OK;
    strcpy(all, spec); strcat(all, ";*");                  /* a plain name: every version */
    return remove(all) ? errno_status() : ST_OK;
}

u32
fsb_rename(from, to, replace)
const char *from, *to;
int replace;
{
    char fspec[SPECLEN], fparent[SPECLEN], tparent[SPECLEN], tspec[SPECLEN], src[SPECLEN + 16], dst[SPECLEN + 8], tbase[SPECLEN];
    char dleaf[COMPLEN + 2], fleaf[COMPLEN + 2], lb[COMPLEN], explicit_dst[SPECLEN + 16];
    struct comps fc, tc;
    struct stat st, ts;
    int is_dir, to_dir, n, i, fform, tform, ntv, k;
    long svers[MAXV], tvers[MAXV], fver, tver;
    u32 s = lookup_ex(from, fspec, &st, &is_dir, &fver, &fform), s2;
    if (s != ST_OK) return s;
    if (!from[0]) return ST_DENIED;
    tform = version_split(to, tbase, sizeof(tbase), &tver);
    if (tform == VF_OLDEST || tform == VF_ALL) return ST_NAME_INVALID;
    if (split(from, &fc) || fc.n == 0) return ST_NAME_INVALID;
    s = parent_of(tbase, &tc, tparent);
    if (s != ST_OK) return s;
    if (!valid_comp(tc.c[tc.n - 1], is_dir) || !strncmp(tc.c[tc.n - 1], "SMBD$", 5)) return ST_NAME_INVALID;
    if (dirspec(&fc, (int)fc.n - 1, fparent)) return ST_NAME_INVALID;
    if (is_dir) {                                          /* a directory has no versions */
        if (tform != VF_NONE) return ST_NAME_INVALID;
        if (!strcmp(fparent, tparent) && !strcmp(fc.c[fc.n - 1], tc.c[tc.n - 1])) return ST_OK;     /* a case change */
        s2 = lookup(tbase, tspec, &ts, &to_dir);
        if (s2 == ST_OK) return replace ? ST_DENIED : ST_COLLISION;                                 /* only a file replaces a file */
        dir_file(from, src, (char *)0);
        allow_delete(src);
        strcpy(dst, tparent); strcat(dst, tc.c[tc.n - 1]); strcat(dst, ".DIR");
        return rename(src, dst) ? errno_status() : ST_OK;
    }
    version_split(fc.c[fc.n - 1], lb, sizeof(lb), &fver);
    dotted(lb, fleaf);
    dotted(tc.c[tc.n - 1], dleaf);
    file_spec(tparent, tc.c[tc.n - 1], dst);
    ntv = versions_of(tparent, dleaf, tvers, MAXV);
    if (fform == VF_NONE) {                                /* the file: every version moves, numbers kept */
        if (tform != VF_NONE) return ST_NAME_INVALID;
        if (!strcmp(fparent, tparent) && !strcmp(fleaf, dleaf)) return ST_OK;                       /* same name: a case change */
        if (ntv && !replace) return ST_COLLISION;
        n = versions_of(fparent, fleaf, svers, MAXV);
        if (n == 0) return ST_NOT_FOUND;
        for (i = 0; i < n; i++) {                          /* oldest first */
            sprintf(src, "%s%s;%ld", fparent, fleaf, svers[i]);
            if (ntv) strcpy(explicit_dst, dst);            /* onto an existing name: each lands as the next version */
            else sprintf(explicit_dst, "%s;%ld", dst, svers[i]);
            if (rename(src, explicit_dst)) return errno_status();
        }
        return ST_OK;
    }
    /* one version (fspec names it): ";n" enters exactly n, anything else the next version of the destination */
    if (tform == VF_NUM) {
        sprintf(explicit_dst, "%s;%ld", dst, tver);
        for (k = 0; k < ntv; k++) if (tvers[k] == tver) break;
        if (!strcmp(fspec, explicit_dst)) return ST_OK;
        if (k < ntv && !replace) return ST_COLLISION;
        return replace_version(fspec, explicit_dst);                 /* replaces that one version only, safely */
    }
    return rename(fspec, dst) ? errno_status() : ST_OK;
}


/* ---- acting as the mapped VMS user (docs/smbd.md section 10) -------------
 * $PERSONA_CREATE builds a persona (the user's UIC, rights and privileges) from the
 * authorization file; $PERSONA_ASSUME makes this process act as it, so every later RMS
 * and file system access is checked against that user's own protection. Both need the
 * IMPERSONATE privilege (measured: as an unprivileged account gets
 * SS$_NOIMPERSONATE even for its own name). To go back we keep a persona of the account
 * smbd was started under. A failure at any step is a failed logon: never carry on as the
 * service account when a user was asked for. */

#define MAXLOGIN 32                      /* sessions of one connection that can act as a VMS user at the same time */
static unsigned long persona_home;       /* the service account: what the process is when no session's user is in force */
static int home_ok;
static struct { int used; unsigned long id; } logins[MAXLOGIN];
static long entered;                     /* the login in force: its handle, 0 = the service account */

/* $PERSONA_CREATE of a user reads the authorization file, and says SS$_NOSYSPRV (0x000028E4) to a process
 * that has IMPERSONATE but not SYSPRV (measured on the installed service). Holding SYSPRV all the time
 * would give every connection that maps to "-" system-wide file access, so the service account has SYSPRV
 * AUTHORIZED but not DEFAULT, and it is switched on only around the create calls and off again. */
static int sysprv_was_on;

static int
sysprv_on()
{
    unsigned long want[2], prev[2];
    long sts;
    want[0] = PRV$M_SYSPRV; want[1] = 0; prev[0] = prev[1] = 0;
    sts = sys$setprv(1, want, 0, prev);
    sysprv_was_on = (prev[0] & PRV$M_SYSPRV) != 0;
    if (!(sts & 1) || sts == SS$_NOTALLPRIV) {         /* SS$_NOTALLPRIV (0x681) has success severity: it means "not authorized" */
        fprintf(stderr, "smbd: SYSPRV is not authorized for the service account ($SETPRV status %08lX)\n", (unsigned long)sts);
        log_flush(stderr);
        return 0;
    }
    return 1;
}

static void
sysprv_off()
{
    unsigned long want[2];
    want[0] = PRV$M_SYSPRV; want[1] = 0;
    if (!sysprv_was_on) sys$setprv(0, want, 0, 0);
}

static long
make_persona(name, flags, id)
const char *name;
unsigned long flags, *id;
{
    struct dsc$descriptor_s d;
    d.dsc$w_length = (unsigned short)strlen(name);
    d.dsc$b_dtype = DSC$K_DTYPE_T;
    d.dsc$b_class = DSC$K_CLASS_S;
    d.dsc$a_pointer = (char *)name;
    return sys$persona_create(id, &d, flags);
}

/* Make a login (the handle fsb_login gave) the identity of the process; 0: the service account. Cheap when it
 * already is. A failure leaves the process as it was: the caller must refuse the request, never serve it as another
 * identity. */
u32
fsb_enter(h)
long h;
{
    long sts;
    if (h == entered) return ST_OK;
    if (h > 0 && h <= MAXLOGIN && logins[h - 1].used) {
        sts = sys$persona_assume(&logins[h - 1].id, IMP$M_ASSUME_SECURITY | IMP$M_ASSUME_DEFPRIV);
        if (!(sts & 1)) {
            fprintf(stderr, "smbd: $PERSONA_ASSUME for a session failed, status %08lX\n", (unsigned long)sts);
            log_flush(stderr);
            return ST_DENIED;
        }
        entered = h;
        return ST_OK;
    }
    if (home_ok) {
        sts = sys$persona_assume(&persona_home, IMP$M_ASSUME_SECURITY);
        if (!(sts & 1)) {
            fprintf(stderr, "smbd: $PERSONA_ASSUME of the service account failed, status %08lX\n", (unsigned long)sts);
            log_flush(stderr);
            return ST_DENIED;
        }
    }
    entered = 0;
    return ST_OK;
}

/* A session is over: delete its persona. */
void
fsb_release(h)
long h;
{
    if (h <= 0 || h > MAXLOGIN || !logins[h - 1].used) return;
    fsb_enter(0L);
    sys$persona_delete(&logins[h - 1].id);
    logins[h - 1].used = 0;
}

/* The connection is over: every login and the service account's own persona go. */
void
fsb_logout()
{
    long i;
    fsb_enter(0L);
    for (i = 1; i <= MAXLOGIN; i++) fsb_release(i);
    if (home_ok) { sys$persona_delete(&persona_home); home_ok = 0; }
    entered = 0;
}

u32
fsb_login(vmsuser, handle)
const char *vmsuser;
long *handle;
{
    char user[40], home[16];
    struct { unsigned short length, code; void *buffer; void *retlen; } item[2];
    unsigned long iosb[2], id_user = 0, id_home = 0;
    unsigned short hl = 0;
    long sts, slot;
    unsigned i;
    *handle = 0;
    if (!vmsuser || !strcmp(vmsuser, "-")) return ST_OK;
    if (fsb_enter(0L) != ST_OK) return ST_DENIED;               /* $PERSONA_CREATE needs the service account's privileges */
    for (slot = 0; slot < MAXLOGIN && logins[slot].used; slot++) ;
    if (slot == MAXLOGIN) {
        fprintf(stderr, "smbd: logon refused: too many sessions on one connection\n"); log_flush(stderr);
        return ST_DENIED;
    }
    for (i = 0; vmsuser[i] && i < sizeof(user) - 1; i++) user[i] = (char)toupper((unsigned char)vmsuser[i]);
    user[i] = 0;
    if (!home_ok) {                                                /* the service account's own persona, to go back to */
        memset((char *)item, 0, sizeof(item));
        memset(home, ' ', sizeof(home));
        item[0].length = 12; item[0].code = JPI$_USERNAME; item[0].buffer = home; item[0].retlen = &hl;
        sts = sys$getjpiw(0, 0, 0, item, iosb, 0, 0);
        if (!(sts & 1) || !(iosb[0] & 1)) {
            fprintf(stderr, "smbd: logon refused: $GETJPI of the service account failed, status %08lX\n", (unsigned long)(!(sts & 1) ? sts : iosb[0]));
            log_flush(stderr);
            return ST_DENIED;
        }
        for (i = 12; i > 0 && home[i - 1] == ' '; i--) ;
        home[i] = 0;
        sysprv_on();
        sts = make_persona(home, IMP$M_ASSUME_SECURITY, &id_home);
        sysprv_off();
        if (!(sts & 1)) {
            fprintf(stderr, "smbd: logon refused: $PERSONA_CREATE of the service account (%s) failed, status %08lX\n", home, (unsigned long)sts);
            log_flush(stderr);
            return ST_DENIED;
        }
        persona_home = id_home; home_ok = 1;
    }
    sysprv_on();
    sts = make_persona(user, IMP$M_ASSUME_SECURITY | IMP$M_ASSUME_DEFPRIV, &id_user);
    sysprv_off();
    if (!(sts & 1)) {
        fprintf(stderr, "smbd: logon refused: $PERSONA_CREATE(%s) failed, status %08lX%s\n", user, (unsigned long)sts,
            sts == SS$_NOIMPERSONATE ? " (the service account lacks IMPERSONATE)" :
            sts == SS$_NOSYSPRV ? " (the service account needs SYSPRV authorized; it is enabled only for this call)" : "");
        log_flush(stderr);
        return ST_DENIED;
    }
    logins[slot].used = 1; logins[slot].id = id_user;
    if (fsb_enter(slot + 1) != ST_OK) {                            /* the login must work now, or it is a failed logon */
        sys$persona_delete(&logins[slot].id); logins[slot].used = 0;
        return ST_DENIED;
    }
    *handle = slot + 1;
    return ST_OK;
}

/* A UTC unix time as a VMS 64-bit time (local, 100 ns since 17-NOV-1858): the zone rules of the date (localtime(), the machinery stat() uses for the
 * revision and creation dates: summer and winter dates both come out right), then SYS$BINTIM of the civil time, whole seconds. 0 if it cannot. */
static int
unix_to_vms(t, q)
long t;
unsigned long *q;
{
    static const char *mon[12] = { "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC" };
    time_t tt = (time_t)t;
    struct tm *tm = localtime(&tt);
    char buf[40];
    struct dsc$descriptor_s d;
    if (!tm || tm->tm_mon < 0 || tm->tm_mon > 11) return 0;
    sprintf(buf, "%02d-%s-%04d %02d:%02d:%02d.00", tm->tm_mday, mon[tm->tm_mon], tm->tm_year + 1900, tm->tm_hour, tm->tm_min, tm->tm_sec);
    d.dsc$w_length = (unsigned short)strlen(buf); d.dsc$b_dtype = DSC$K_DTYPE_T; d.dsc$b_class = DSC$K_CLASS_S; d.dsc$a_pointer = buf;
    return (sys$bintim(&d, q) & 1) != 0;
}

u32
fsb_set_times(path, ct, wt)
const char *path;
long ct, wt;
{
    char spec[SPECLEN];
    struct stat st;
    int is_dir;
    unsigned short chan;
    unsigned char fib[96];
    unsigned long cq[2], wq[2];
    struct qatr mod[3];
    long sts, s2;
    int n = 0;
    u32 s;
    if (ct <= 0 && wt <= 0) return ST_OK;
    if ((ct > 0 && !unix_to_vms(ct, cq)) || (wt > 0 && !unix_to_vms(wt, wq))) return ST_INVALID;
    s = lookup(path, spec, &st, &is_dir);
    if (s != ST_OK) return s;
    if (is_dir) {                                                       /* a directory is the file PARENT]NAME.DIR;1 */
        struct comps cs;
        char parent[SPECLEN];
        if (split(path, &cs) || cs.n == 0) return ST_OK;                /* the root: no file to stamp */
        if (dirspec(&cs, cs.n - 1, parent) || strlen(parent) + strlen(cs.c[cs.n - 1]) + 10 >= SPECLEN) return ST_NOT_FOUND;
        sprintf(spec, "%s%s.DIR;1", parent, cs.c[cs.n - 1]);
    }
    if (wt <= 0) wt = (long)st.st_mtime;                                 /* the ACP stamps the revision date at deaccess: keep the old one */
    unix_to_vms(wt, wq);
    s = q_open(spec, &chan, fib);
    if (s != ST_OK) return s;
    if (ct > 0) { mod[n].size = 8; mod[n].type = 17; mod[n].addr = (unsigned long)cq; n++; }      /* ATR$C_CREDATE */
    { mod[n].size = 8; mod[n].type = 18; mod[n].addr = (unsigned long)wq; n++; }      /* ATR$C_REVDATE */
    mod[n].size = 0; mod[n].type = 0; mod[n].addr = 0;
    q_wr16((unsigned char *)fib, 0x100U);                                              /* FIB$V_WRITE: access for the change */
    sts = q_qio(chan, IO$_ACCESS | IO$M_ACCESS, fib, 0);
    if (!(sts & 1)) { sys$dassgn(chan); return q_status(sts); }
    sts = q_qio(chan, IO$_MODIFY, fib, mod);
    s2 = q_qio(chan, IO$_DEACCESS, fib, mod);             /* the ACP stamps the revision date at deaccess; the final attributes win */
    sys$dassgn(chan);
    if (!(sts & 1)) return q_status(sts);
    return (s2 & 1) ? ST_OK : q_status(s2);
}

/* The byte-range lock backend (the lock manager) and the range arithmetic it needs are compiled with this file. */
#include "lockrange.c"
#include "fsb_lockvms.c"
