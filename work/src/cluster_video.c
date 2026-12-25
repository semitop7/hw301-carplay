#include "cluster.h"
#include <stdint.h>

/* ---- H.264 sanity checks (the step-2 decrypt test; no dongle shell needed) --
 * A decrypted AVCC access unit tiles exactly into length-prefixed NALs; a wrong
 * key fails this on the first frame. nal_len comes from the avcC (byte 4 & 3)+1. */
CLUSTER_INTERNAL int au_ok(const uint8_t *p, uint32_t n, int nal_len, int *has_idr) {
    uint32_t off = 0;
    int nals = 0;
    *has_idr = 0;
    if (nal_len < 1 || nal_len > 4) nal_len = 4;
    while (off + (uint32_t)nal_len <= n) {
        uint32_t len = 0;
        int k;
        for (k = 0; k < nal_len; k++) len = (len << 8) | p[off + (uint32_t)k];
        off += (uint32_t)nal_len;
        if (len == 0 || len > n - off) return 0;
        if (p[off] & 0x80) return 0;                 /* forbidden_zero_bit must be 0 */
        if ((p[off] & 0x1f) == 5) *has_idr = 1;      /* IDR slice anywhere in the AU */
        off += len;
        nals++;
    }
    return off == n && nals > 0;
}

/* minimal MSB-first bit reader over an RBSP */
struct br {
    const uint8_t *p;
    uint32_t n, pos, bad;
};
static unsigned br_bit(struct br *b) {
    unsigned v;
    if (b->pos >= b->n * 8) {
        b->bad = 1;
        return 0;
    }
    v = (b->p[b->pos >> 3] >> (7 - (b->pos & 7))) & 1u;
    b->pos++;
    return v;
}
static unsigned br_bits(struct br *b, int k) {
    unsigned v = 0;
    while (k-- > 0) v = (v << 1) | br_bit(b);
    return v;
}
static unsigned br_ue(struct br *b) {
    int z = 0;
    while (!b->bad && br_bit(b) == 0)
        if (++z > 31) {
            b->bad = 1;
            return 0;
        }
    return ((1u << z) - 1u) + br_bits(b, z);
}

/* NAL-length field width + coded WxH from the first SPS in an avcC record.
 * Returns the nal_len (1..4); sets w/h to 0 if the SPS is not parsed. */
CLUSTER_INTERNAL int avcc_parse(const uint8_t *c, uint32_t n, int *w, int *h) {
    uint8_t rb[192];
    uint32_t sps_len, i, rn = 0;
    unsigned profile, cw, ch, fmo = 1, cl = 0, cr = 0, ct = 0, cb = 0, poc;
    int nal_len = 4;
    struct br b;
    *w = *h = 0;
    if (n >= 5 && c[0] == 1) nal_len = (c[4] & 3) + 1;
    if (n < 9 || c[0] != 1 || (c[5] & 0x1f) < 1) return nal_len;
    sps_len = ((uint32_t)c[6] << 8) | c[7];
    if (sps_len < 4 || 8 + sps_len > n) return nal_len;
    for (i = 1; i < sps_len && rn < sizeof rb; i++) {       /* strip header + emulation */
        if (i >= 3 && c[8 + i] == 3 && c[8 + i - 1] == 0 && c[8 + i - 2] == 0) continue;
        rb[rn++] = c[8 + i];
    }
    b.p = rb;
    b.n = rn;
    b.pos = 0;
    b.bad = 0;
    profile = br_bits(&b, 8);
    br_bits(&b, 16);                                        /* constraints + level */
    br_ue(&b);                                              /* sps id */
    if (profile == 100 || profile == 110 || profile == 122 || profile == 244 || profile == 44 || profile == 83 ||
        profile == 86 || profile == 118 || profile == 128) {
        if (br_ue(&b) == 3) br_bit(&b);                     /* chroma_format_idc */
        br_ue(&b);
        br_ue(&b);
        br_bit(&b);                   /* bit depths, qpprime */
        if (br_bit(&b)) return nal_len;                     /* scaling lists: give up */
    }
    br_ue(&b);                                              /* log2_max_frame_num */
    poc = br_ue(&b);
    if (poc == 0) {
        br_ue(&b);
    } else if (poc == 1) {
        unsigned nref, j;
        br_bit(&b);
        br_ue(&b);
        br_ue(&b);
        nref = br_ue(&b);
        if (nref > 128) return nal_len;
        for (j = 0; j < nref; j++) br_ue(&b);
    }
    br_ue(&b);
    br_bit(&b);                                  /* max_num_ref_frames, gaps */
    cw = br_ue(&b);
    ch = br_ue(&b);
    if (br_bit(&b))
        fmo = 1;
    else {
        fmo = 0;
        br_bit(&b);
    }  /* frame_mbs_only, field flag */
    br_bit(&b);                                             /* direct_8x8_inference */
    if (br_bit(&b)) {
        cl = br_ue(&b);
        cr = br_ue(&b);
        ct = br_ue(&b);
        cb = br_ue(&b);
    }
    if (b.bad) return nal_len;
    *w = (int)((cw + 1) * 16 - 2 * (cl + cr));
    *h = (int)((2 - fmo) * (ch + 1) * 16 - 2 * (2 - fmo) * (ct + cb));
    if (*w <= 0 || *h <= 0) { *w = *h = 0; }
    return nal_len;
}

