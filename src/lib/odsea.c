/* odsea.c -- see odsea.h */
#include "odsea.h"

static int
name_is_ods(p, n)
const u8 *p;
unsigned n;
{
    static const char want[] = ODS_EA_NAME;
    unsigned i;
    if (n != sizeof(want) - 1) return 0;
    for (i = 0; i < n; i++) {
        u8 b = p[i];
        if (b >= 'a' && b <= 'z') b = (u8)(b - 32);
        if (b != (u8)want[i]) return 0;
    }
    return 1;
}

/* the value of the DEC-ODS-1 entry: 1 valid (*o filled) */
static int
ea_value(v, vl, o)
const u8 *v;
unsigned vl;
struct ods_ea *o;
{
    if (vl < 32 || get16(v) != 052122 || (v[2] != 1 && v[2] != 2)) return 0;      /* magic, layout 1 or 2, the 32-byte minimum */
    memset((char *)o, 0, sizeof(*o));
    o->layout = v[2]; o->rfm = v[3]; o->rat = v[4]; o->org = v[5];
    o->mrs = get16(v + 6); o->fop = get16(v + 8);
    o->alq = get32(v + 16); o->deq = get16(v + 20);
    if (vl >= 34) { o->pro = get16(v + 32); o->has_pro = 1; }
    if (vl >= 66) memcpy(o->uattr, v + 34, 32);
    if (vl >= 68) o->version = get16(v + 66);
    if (vl >= 82) { o->rev = get16(v + 68); o->has_rev = 1; }                   /* the 82-byte form only */
    if (vl >= 82) { o->exp_lo = get32(v + 74); o->exp_hi = get32(v + 78); o->has_exp = (o->exp_lo | o->exp_hi) != 0; }
    o->val = v; o->vlen = vl;
    ods_ext_parse(v, vl, &o->ext);
    o->valid = 1;
    return 1;
}

/* an EA name per MS-FSCC 2.4.16: under 255 bytes, none of 0x00-0x1F \ / : * ? " < > | , + = [ ] ; */
static int
ea_name_ok(p, n)
const u8 *p;
unsigned n;
{
    unsigned i;
    if (n == 0 || n > 254U) return 0;
    for (i = 0; i < n; i++) {
        u8 b = p[i];
        if (b < 0x20 || b >= 0x80 || strchr("\\/:*?\"<>|,+=[];", b)) return 0;
    }
    return 1;
}

int
ods_ea_scan(list, n, r)
const u8 *list;
unsigned n;
struct ods_ealist *r;
{
    unsigned off = 0, next, nl, vl;
    const u8 *e;
    memset((char *)r, 0, sizeof(*r));
    if (n > 65531U) return ODS_SCAN_LARGE;
    if (n == 0) return ODS_SCAN_OK;
    for (;;) {
        if (n - off < 8U) return ODS_SCAN_LIST;
        e = list + off;
        next = (unsigned)get32(e); nl = e[5]; vl = get16(e + 6);
        if (8U + nl + 1U + vl > n - off) return ODS_SCAN_LIST;       /* an entry that does not fit */
        if (e[4] != 0 && e[4] != 0x80) return ODS_SCAN_NAME;         /* Flags: 0 or FILE_NEED_EA */
        if (!ea_name_ok(e + 8, nl) || e[8 + nl] != 0) return ODS_SCAN_NAME;
        if (name_is_ods(e + 8, nl)) {
            if (vl) {
                if (r->ours) return ODS_SCAN_LIST;                    /* the same name twice */
                if (!ea_value(e + 8 + nl + 1, vl, &r->ea)) return ODS_SCAN_VALUE;
                r->ours = 1;
            }                                                         /* a zero length: a delete of ours: nothing to do */
        } else if (vl) r->foreign++;
        if (!next) break;
        if (next < 8U + nl + 1U + vl || next > n - off) return ODS_SCAN_LIST;
        off += next;
    }
    return ODS_SCAN_OK;
}

int
ods_ea_names_wanted(list, n)
const u8 *list;
unsigned n;
{
    unsigned off = 0, next, nl;
    const u8 *e;
    int ours = 0;
    if (n == 0) return 1;
    for (;;) {
        if (n - off < 5U) return -1;
        e = list + off;
        next = (unsigned)get32(e); nl = e[4];                        /* FILE_GET_EA_INFORMATION: NextEntryOffset, EaNameLength, EaName */
        if (5U + nl + 1U > n - off) return -1;
        if (name_is_ods(e + 5, nl)) ours = 1;
        if (!next) break;
        if (next < 5U + nl + 1U || next > n - off) return -1;
        off += next;
    }
    return ours;
}

int
ods_ea_find(list, n, o)
const u8 *list;
unsigned n;
struct ods_ea *o;
{
    unsigned off = 0, next, nl, vl;
    const u8 *e;
    memset((char *)o, 0, sizeof(*o));
    while (off + 8 <= n) {
        e = list + off;
        next = (unsigned)get32(e);
        nl = e[5]; vl = get16(e + 6);
        if (8 + nl + 1 + vl > n - off) return 0;                     /* a truncated entry */
        if (name_is_ods(e + 8, nl)) return ea_value(e + 8 + nl + 1, vl, o);
        if (!next) break;
        if (next < 8 || next > n - off) return 0;
        off += next;
    }
    return 0;
}

unsigned
ods_rfm_vms(r)
unsigned r;
{
    switch (r) {
    case 1: return 1;               /* R.FIX -> FIX */
    case 2: return 2;               /* R.VAR -> VAR */
    default: return 0;              /* R.SEQ and anything else: raw (UDF) */
    }
}

unsigned
ods_rat_vms(r)
unsigned r;
{
    return (r & 3) | ((r & 4) ? 8 : 0) | ((r & 8) ? 4 : 0);
}

unsigned
ods_rat_rsx(v)
unsigned v;
{
    return (v & 3) | ((v & 8) ? 4 : 0) | ((v & 4) ? 8 : 0);
}

/* ---- the ODS-2 extension ------------------------------------------------------------------------------------------------------------ */

int
ods_ext_parse(v, vl, x)
const u8 *v;
unsigned vl;
struct ods_ext *x;
{
    unsigned total, off, t, l;
    memset((char *)x, 0, sizeof(*x));
    if (vl < ODS_EXT_OFF + 8U || memcmp(v + ODS_EXT_OFF, ODS_EXT_MAGIC, 4) != 0 || v[ODS_EXT_OFF + 4] != 1) return 0;
    total = get16(v + ODS_EXT_OFF + 6);
    if (total < 8U || ODS_EXT_OFF + total > vl) return 0;
    for (off = ODS_EXT_OFF + 8U; off + 2U <= ODS_EXT_OFF + total; off += 2U + l) {
        t = v[off]; l = v[off + 1];
        if (off + 2U + l > ODS_EXT_OFF + total) return 0;                    /* a truncated item: the whole extension is not trusted */
        switch (t) {
        case 1: if (l == 1) { x->rfm = v[off + 2]; x->have |= ODX_RFM; } break;
        case 2: if (l == 1) { x->rat = v[off + 2]; x->have |= ODX_RAT; } break;
        case 3: if (l == 1) { x->org = v[off + 2]; x->have |= ODX_ORG; } break;
        case 4: if (l == 2) { x->mrs = get16(v + off + 2); x->have |= ODX_MRS; } break;
        case 5: if (l == 1) { x->vfc = v[off + 2]; x->have |= ODX_VFC; } break;
        case 6: if (l == 1) { x->bkt = v[off + 2]; x->have |= ODX_BKT; } break;
        case 7: if (l == 2) { x->defext = get16(v + off + 2); x->have |= ODX_DEFEXT; } break;
        case 8: if (l == 2) { x->gbc = get16(v + off + 2); x->have |= ODX_GBC; } break;
        case 9: if (l == 2) { x->fpro = get16(v + off + 2); x->have |= ODX_FPRO; } break;
        case 10: if (l == 4) { x->uic = get32(v + off + 2); x->have |= ODX_UIC; } break;
        case 11: if (l == 2) { x->rev = get16(v + off + 2); x->have |= ODX_REV; } break;
        case 12: if (l == 8) { x->exp_lo = get32(v + off + 2); x->exp_hi = get32(v + off + 6); x->have |= ODX_EXP; } break;
        case 13: if (l == 8) { x->bak_lo = get32(v + off + 2); x->bak_hi = get32(v + off + 6); x->have |= ODX_BAK; } break;
        case 14: x->acl = v + off + 2; x->acllen = l; x->have |= ODX_ACL; break;
        case 15: if (l == 2) { x->ver = get16(v + off + 2); x->have |= ODX_VER; } break;
        case 16: if (l == 2) { x->rsize = get16(v + off + 2); x->have |= ODX_RSIZE; } break;
        default: break;                                                      /* an item of a later version: skipped */
        }
    }
    x->valid = 1;
    return 1;
}

static unsigned
put_item(out, cap, n, t, p, l)
u8 *out;
unsigned cap, n, t;
const u8 *p;
unsigned l;
{
    if (n + 2U + l > cap) return 0;
    out[n] = (u8)t; out[n + 1] = (u8)l; memcpy(out + n + 2, p, l);
    return n + 2U + l;
}

unsigned
ods_ext_build(x, out, cap)
const struct ods_ext *x;
u8 *out;
unsigned cap;
{
    unsigned n = 8U;
    u8 b[8];
    if (cap < 8U) return 0;
    memcpy(out, ODS_EXT_MAGIC, 4); out[4] = 1; out[5] = 0;
#define ITEM1(flag, type, val) if (x->have & (flag)) { b[0] = (u8)(val); if (!(n = put_item(out, cap, n, type, b, 1))) return 0; }
#define ITEM2(flag, type, val) if (x->have & (flag)) { put16(b, (val)); if (!(n = put_item(out, cap, n, type, b, 2))) return 0; }
    ITEM1(ODX_RFM, 1, x->rfm) ITEM1(ODX_RAT, 2, x->rat) ITEM1(ODX_ORG, 3, x->org) ITEM2(ODX_MRS, 4, x->mrs) ITEM1(ODX_VFC, 5, x->vfc) ITEM1(ODX_BKT, 6, x->bkt)
    ITEM2(ODX_DEFEXT, 7, x->defext) ITEM2(ODX_GBC, 8, x->gbc) ITEM2(ODX_FPRO, 9, x->fpro)
    if (x->have & ODX_UIC) { put32(b, x->uic); if (!(n = put_item(out, cap, n, 10, b, 4))) return 0; }
    ITEM2(ODX_REV, 11, x->rev)
    if (x->have & ODX_EXP) { put32(b, x->exp_lo); put32(b + 4, x->exp_hi); if (!(n = put_item(out, cap, n, 12, b, 8))) return 0; }
    if (x->have & ODX_BAK) { put32(b, x->bak_lo); put32(b + 4, x->bak_hi); if (!(n = put_item(out, cap, n, 13, b, 8))) return 0; }
    if ((x->have & ODX_ACL) && x->acllen <= 255U) { if (!(n = put_item(out, cap, n, 14, x->acl, x->acllen))) return 0; }
    ITEM2(ODX_VER, 15, x->ver)
    ITEM2(ODX_RSIZE, 16, x->rsize)
    put16(out + 6, n);
    return n;
}

/* ---- the EA of a new file (R6) ------------------------------------------------------------------------------------------------------ */

int
ods_ea_wanted(v)
const struct ods_vms *v;
{
    return !(v->rfm == 2 && v->rat == 2 && !v->org);                 /* VAR + CR: the canonical text stream carries the format, no EA (smbd.md 54.4a) */
}

static unsigned
rsx_rfm(vf)
unsigned vf;                                                       /* (not "vms": the VAX C compiler defines that name) */
{
    return vf == 1 ? 1U : (vf == 2 ? 2U : 0U);                    /* FIX, VAR; everything else is raw (the exact format is in the extension) */
}

unsigned
ods_ea_build(v, out, cap)
const struct ods_vms *v;
u8 *out;
unsigned cap;
{
    unsigned nl = sizeof(ODS_EA_NAME) - 1U, vl = 74, el = 0, n;
    struct ods_ext x;
    u8 *val;
    memset((char *)&x, 0, sizeof(x));
    if (v->rfm > 2 || v->org || v->vfc || v->bkt || v->gbc || v->has_uic || v->rsize) {                     /* what the ODS-1 part cannot say */
        x.have = ODX_RFM | ODX_RAT | ODX_MRS | ODX_FPRO;
        x.rfm = v->rfm; x.rat = v->rat; x.mrs = v->mrs; x.fpro = v->fpro;
        if (v->org) { x.have |= ODX_ORG; x.org = v->org; }
        if (v->vfc) { x.have |= ODX_VFC; x.vfc = v->vfc; }
        if (v->bkt) { x.have |= ODX_BKT; x.bkt = v->bkt; }
        if (v->defext) { x.have |= ODX_DEFEXT; x.defext = v->defext; }
        if (v->gbc) { x.have |= ODX_GBC; x.gbc = v->gbc; }
        if (v->has_uic) { x.have |= ODX_UIC; x.uic = ((u32)v->uic_group << 16) | (v->uic_member & 0xffffU); }
        if (v->ver) { x.have |= ODX_VER; x.ver = v->ver; }
        x.have |= ODX_RSIZE; x.rsize = v->rsize;
    }
    if (cap < 8U + nl + 1U + ODS_EXT_OFF + 8U + 64U) return 0;
    memset(out, 0, cap);
    val = out + 8 + nl + 1;
    put16(val, 052122); val[2] = 2; val[3] = (u8)rsx_rfm(v->rfm); val[4] = (u8)ods_rat_rsx(v->rat); val[5] = 0;
    put16(val + 6, v->mrs); put16(val + 8, 0); put32(val + 16, v->alq); put16(val + 20, v->defext);
    if (v->has_pro) put16(val + 32, v->fpro);
    put16(val + 66, 1);                                            /* version */
    if (x.have) {
        el = ods_ext_build(&x, val + ODS_EXT_OFF, cap - (8U + nl + 1U + ODS_EXT_OFF));
        if (!el) return 0;
        vl = ODS_EXT_OFF + el;
    }
    put32(out, 0UL); out[4] = 0; out[5] = (u8)nl; put16(out + 6, vl);
    memcpy(out + 8, ODS_EA_NAME, nl);
    n = 8U + nl + 1U + vl;
    return n;
}
