/* Random bytes for NTLM challenges, session ids and the server GUID.
 *
 * An HMAC-SHA256 DRBG (NIST SP 800-90A, HMAC_DRBG) seeded once per connection.
 * Seed material:
 *   host: /dev/urandom
 *   VMS : the file named by logical SMBD_ENTROPY_SOURCE (hex digits, at least 64,
 *         generated off-box from a good source and protected like a credential),
 *         mixed with a bounded SYS$GETJPIW process scan and SYS$GETTIM. The VMS
 *         values are supplemental only: the file supplies the unpredictability.
 * There is NO time-only fallback (docs/smbd.md section 11). A missing or short seed
 * file means smb_random_init() fails and the connection is refused.
 *
 * The seed file is used up as it is read (VMS): smb_seed_ratchet() draws a new seed from
 * the DRBG, which holds the old one mixed with the system state, and overwrites the file
 * in place, so the initial seed does not survive the first connection. The file is a
 * fixed 129-byte Stream_LF file (128 hex digits and a line feed) so that the overwrite
 * needs no new version and leaves no copy of the old text. smb_seed_install() makes the
 * file in that form from any input.
 */
#include "smbcore.h"

#ifdef SMB_VMS
#include <jpidef.h>
#include <ssdef.h>
#include <stat.h>
extern int SYS$GETJPIW();
extern int SYS$GETTIM();
#endif

static u8 drbg_k[32], drbg_v[32];
static int ready;

static void
hmac256(key, a, an, b, bn, c, cn, out)
const u8 *key, *a, *b, *c;
unsigned an, bn, cn;
u8 *out;
{
    struct hmacctx m;
    hmac_init(&m, 256, key, 32);
    hmac_update(&m, a, an);
    if (bn) hmac_update(&m, b, bn);
    if (cn) hmac_update(&m, c, cn);
    hmac_final(&m, out);
}

/* HMAC_DRBG_Update(provided_data) */
static void
drbg_update(data, n)
const u8 *data;
unsigned n;
{
    u8 zero = 0, one = 1;
    hmac256(drbg_k, drbg_v, 32, &zero, 1, data, n, drbg_k);
    hmac256(drbg_k, drbg_v, 32, (u8 *)0, 0, (u8 *)0, 0, drbg_v);
    if (n) {
        hmac256(drbg_k, drbg_v, 32, &one, 1, data, n, drbg_k);
        hmac256(drbg_k, drbg_v, 32, (u8 *)0, 0, (u8 *)0, 0, drbg_v);
    }
}

static void
instantiate(seed, n)
const u8 *seed;
unsigned n;
{
    memset(drbg_k, 0, 32);
    memset(drbg_v, 1, 32);
    drbg_update(seed, n);
    ready = 1;
}

#ifdef SMB_VMS
#define SEED_BYTES 64                         /* the stored seed: 64 bytes = 128 hex digits */
#define SEED_FILE_SIZE (2 * SEED_BYTES + 1)   /* and a line feed */
#define SEED_SHARE "shr=get,put,upd"          /* the server, SMBCTL and the ACP read it while another process rewrites it */
static char seed_name[256];

static int
unhex(c)
int c;
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Supplemental VMS input . */
static unsigned
vms_mix(buf, cap)
u8 *buf;
unsigned cap;
{
    struct jpi_item { unsigned short length, code; void *buffer; void *retlen; } item[6];
    struct { unsigned long pid, bufio, dirio, cputim, pageflts; unsigned long login[2]; } sample;
    unsigned long pid, iosb[2], clock_value[2];
    unsigned n = 0, i;
    int status;
    memset((char *)&item, 0, sizeof(item));
    item[0].length = 4; item[0].code = JPI$_PID;      item[0].buffer = &sample.pid;
    item[1].length = 4; item[1].code = JPI$_BUFIO;    item[1].buffer = &sample.bufio;
    item[2].length = 4; item[2].code = JPI$_DIRIO;    item[2].buffer = &sample.dirio;
    item[3].length = 4; item[3].code = JPI$_CPUTIM;   item[3].buffer = &sample.cputim;
    item[4].length = 4; item[4].code = JPI$_PAGEFLTS; item[4].buffer = &sample.pageflts;
    pid = (unsigned long)-1;
    for (i = 0; i < 128 && n + sizeof(sample) <= cap; i++) {
        memset((char *)&sample, 0, sizeof(sample));
        status = SYS$GETJPIW(0, &pid, 0, item, iosb, 0, 0);
        if (status == SS$_NOMOREPROC) break;
        if (status == SS$_NORMAL) { memcpy(buf + n, (char *)&sample, sizeof(sample)); n += sizeof(sample); }
        else if (status != SS$_NOPRIV && status != SS$_SUSPENDED) break;
    }
    if (n + 8 <= cap && (SYS$GETTIM(clock_value) & 1)) { memcpy(buf + n, (char *)clock_value, 8); n += 8; }
    return n;
}
#endif

#ifdef SMB_VMS
/* The hex digits of a file, any record format, as bytes (at most cap). Returns the byte count, 0 if unreadable. */
static unsigned
read_hex(name, out, cap)
const char *name;
u8 *out;
unsigned cap;
{
    FILE *f;
    char line[256];
    int hi = -1, d;
    unsigned i, n = 0;
    f = fopen(name, "r", SEED_SHARE);
    if (!f) return 0;
    while (fgets(line, sizeof(line), f) && n < cap) {
        for (i = 0; line[i]; i++) {
            d = unhex((u8)line[i]);
            if (d < 0) continue;
            if (hi < 0) hi = d;
            else { if (n < cap) out[n++] = (u8)((hi << 4) | d); hi = -1; }
        }
    }
    fclose(f);
    return n;
}

/* SEED_BYTES bytes from the DRBG as the text of the seed file. */
static int
seed_text(text)
char *text;
{
    u8 raw[SEED_BYTES];
    unsigned i;
    static const char hexd[] = "0123456789abcdef";
    if (!smb_random(raw, sizeof(raw))) return 0;
    for (i = 0; i < SEED_BYTES; i++) { text[2 * i] = hexd[raw[i] >> 4]; text[2 * i + 1] = hexd[raw[i] & 15]; }
    text[2 * SEED_BYTES] = '\n';
    memset(raw, 0, sizeof(raw));
    return 1;
}

/* Overwrite the seed file in place: one block, no new version, so no copy of the old seed is left behind.
 * Returns 1 done, 0 cannot write, -1 the file is not in the 129-byte form (SMBD -I makes it). */
static int
seed_store(text)
const char *text;
{
    struct stat st;
    FILE *f;
    int ok;
    if (stat(seed_name, &st)) return 0;
    if ((long)st.st_size != SEED_FILE_SIZE) return -1;
    f = fopen(seed_name, "r+", SEED_SHARE);
    if (!f) return 0;
    ok = fseek(f, 0L, 0) == 0 && fwrite(text, 1, SEED_FILE_SIZE, f) == SEED_FILE_SIZE && fflush(f) == 0;
    if (fclose(f)) ok = 0;
    return ok;
}
#endif

/* After smb_random_init(): replace the seed file with a seed drawn from the DRBG (see the top of this file).
 * Returns 1 done, 0 the file cannot be written, -1 it is not in the form that can be overwritten in place.
 * The host build has no seed file. */
int
smb_seed_ratchet()
{
#ifdef SMB_VMS
    char text[SEED_FILE_SIZE];
    int r;
    if (!ready || !seed_name[0]) return 0;
    if (!seed_text(text)) return 0;
    r = seed_store(text);
    memset(text, 0, sizeof(text));
    return r;
#else
    return 1;
#endif
}

/* SMBD -I <file>: make the seed file (the one SMBD_ENTROPY_SOURCE names) from the hex digits of <file> (at least 64,
 * any record format), mixed with the system state through the DRBG so that a long or short input gives the same form.
 * The result is overwritten in place if the file is already in the 129-byte form, otherwise written as a new version
 * (the caller purges the older ones with /ERASE). Returns 1 done, 0 failed. */
int
smb_seed_install(infile)
const char *infile;
{
#ifdef SMB_VMS
    u8 seed[2048];
    char text[SEED_FILE_SIZE];
    char *name = getenv("SMBD_ENTROPY_SOURCE");
    unsigned n;
    FILE *f;
    int r, ok;
    if (!name || !*name) { fprintf(stderr, "smbd: -I: SMBD_ENTROPY_SOURCE is not defined\n"); return 0; }
    n = read_hex(infile, seed, 256);
    if (n < 32) { fprintf(stderr, "smbd: -I: %s: %u hex digits readable, at least 64 are needed\n", infile, 2 * n); return 0; }
    n += vms_mix(seed + n, sizeof(seed) - n);
    instantiate(seed, n);
    memset(seed, 0, sizeof(seed));
    strncpy(seed_name, name, sizeof(seed_name) - 1);
    if (!seed_text(text)) return 0;
    r = seed_store(text);
    if (r <= 0) {                                  /* no file yet, not in the form, or not writable in place */
        f = fopen(seed_name, "w", "rfm=stmlf", "rat=cr", SEED_SHARE);
        if (!f) { fprintf(stderr, "smbd: -I: cannot create %s\n", seed_name); memset(text, 0, sizeof(text)); return 0; }
        ok = fwrite(text, 1, SEED_FILE_SIZE, f) == SEED_FILE_SIZE;
        if (fclose(f)) ok = 0;
        r = ok;
    }
    memset(text, 0, sizeof(text));
    return r > 0;
#else
    (void)infile;
    return 0;
#endif
}

int
smb_random_init()
{
    u8 seed[2048];
    unsigned n = 0;
#ifdef SMB_VMS
    {
        char *name = getenv("SMBD_ENTROPY_SOURCE");
        if (!name) return 0;
        n = read_hex(name, seed, 256);
        if (n < 32) return 0;                 /* need at least 64 hex digits */
        strncpy(seed_name, name, sizeof(seed_name) - 1);
        n += vms_mix(seed + n, sizeof(seed) - n);
    }
#else
    {
        FILE *f = fopen("/dev/urandom", "rb");
        if (!f) return 0;
        n = (unsigned)fread(seed, 1, 64, f);
        fclose(f);
        if (n != 64) return 0;
    }
#endif
    instantiate(seed, n);
    memset(seed, 0, sizeof(seed));
    return 1;
}

int
smb_random(out, n)
u8 *out;
unsigned n;
{
    unsigned k;
    if (!ready) return 0;
    while (n) {
        hmac256(drbg_k, drbg_v, 32, (u8 *)0, 0, (u8 *)0, 0, drbg_v);
        k = n < 32 ? n : 32;
        memcpy(out, drbg_v, k);
        out += k; n -= k;
    }
    drbg_update((u8 *)0, 0);
    return 1;
}
