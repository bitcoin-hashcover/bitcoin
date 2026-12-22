/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP521R1_MODULE_HD_MAIN_H
#define SECP521R1_MODULE_HD_MAIN_H

#include "../../../include/secp521r1_hd.h"

/* Extended key binary layout (146 bytes, Roasbeef libp521/v4 packed66):
 *   [0..3]   magic   = "P521" (0x50 0x35 0x32 0x31)
 *   [4]      version = 0x04
 *   [5]      codec   = 0x01 (packed66)
 *   [6]      kind    = 0x00 (private) or 0x01 (public)
 *   [7]      depth   = 0..255
 *   [8..11]  parent fingerprint (first 4 bytes of hd/id(parent_pk), or 0 for master)
 *   [12..15] child index (big-endian u32, or 0 for master)
 *   [16..79] chaincode (64 bytes)
 *   [80..145] scalar66 (private) or packed66(pk) (public)
 */
static const unsigned char p521_hd_header_priv[7] = { 'P', '5', '2', '1', 0x04, 0x01, 0x00 };
static const unsigned char p521_hd_header_pub[7]  = { 'P', '5', '2', '1', 0x04, 0x01, 0x01 };

static void p521_hd_key_id_ge(unsigned char *out32, p521_ge *pk) {
    unsigned char pk_enc[66];
    p521_shake256 st;
    p521_eckey_pubkey_serialize_packed(pk, pk_enc);
    p521_shake256_v4_init(&st, "hd/id", 5, 32);
    p521_shake256_v4_write_frame(&st, pk_enc, 66);
    p521_shake256_v4_finish(&st, out32, 32);
    secp256k1_memclear_explicit(pk_enc, sizeof(pk_enc));
}

int secp521r1_hd_key_id(const secp521r1_context *ctx, unsigned char *out32, const secp521r1_pubkey *pubkey) {
    p521_ge pk;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out32 != NULL);
    ARG_CHECK(pubkey != NULL);
    if (!secp521r1_pubkey_load(ctx, &pk, pubkey)) {
        return 0;
    }
    p521_hd_key_id_ge(out32, &pk);
    return 1;
}

int secp521r1_hd_master(const secp521r1_context *ctx, secp521r1_hd_xpriv *xpriv, const unsigned char *seed, size_t seedlen) {
    p521_shake256 st;
    unsigned char stream[130];
    p521_scalar d;
    int ok;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(xpriv != NULL);
    if (seed == NULL || seedlen < 32 || seedlen > 64) {
        memset(xpriv, 0, sizeof(*xpriv));
    }
    ARG_CHECK(seed != NULL);
    if (seedlen < 32 || seedlen > 64) {
        return 0;
    }

    /* Absorb seed before clearing xpriv so accidental overlap cannot yield
     * the all-zero-seed master key with return 1. */
    p521_shake256_v4_init(&st, "hd/master", 9, 130);
    p521_shake256_v4_write_frame(&st, seed, seedlen);
    p521_shake256_v4_finish(&st, stream, 130);
    memset(xpriv, 0, sizeof(*xpriv));

    p521_scalar_set_b66_wide(&d, stream);
    ok = !p521_scalar_is_zero(&d);
    secp521r1_declassify(ctx, &ok, sizeof(ok));
    if (ok) {
        memcpy(xpriv->data, p521_hd_header_priv, 7);
        xpriv->data[7] = 0; /* depth = 0 */
        memset(xpriv->data + 8, 0, 8); /* parent fp = 0, index = 0 */
        memcpy(xpriv->data + 16, stream + 66, 64); /* chaincode */
        p521_scalar_get_b66(xpriv->data + 80, &d);
    }

    p521_scalar_clear(&d);
    secp256k1_memclear_explicit(stream, sizeof(stream));
    return ok;
}

static int p521_hd_validate_xpriv(const secp521r1_hd_xpriv *xpriv, p521_scalar *d) {
    /* Branchless: xpriv may hold secret-tainted bytes, so avoid memcmp and
     * early returns. Use uint32_t bit math (no reliance on 32-bit int),
     * volatile reload barriers against Clang branch/cmov synthesis, and
     * p521_scalar_zero (never p521_scalar_clear(&zero), which poisons under
     * -DVERIFY). */
    uint32_t bad = 0;
    uint32_t depth = (uint32_t)xpriv->data[7];
    uint32_t is_depth0_mask;
    uint32_t fp_idx_or = 0;
    int header_ok, key_ok, ok;
    size_t i;

    {
        volatile uint32_t vdepth0 = ((depth | ((uint32_t)0 - depth)) >> 31) ^ (uint32_t)1;
        volatile uint32_t vmask = (uint32_t)0 - vdepth0;
        is_depth0_mask = vmask;
    }
    for (i = 0; i < 7; i++) {
        bad |= (uint32_t)(xpriv->data[i] ^ p521_hd_header_priv[i]);
    }
    for (i = 8; i < 16; i++) {
        fp_idx_or |= (uint32_t)xpriv->data[i];
    }
    bad |= fp_idx_or & is_depth0_mask;
    {
        volatile uint32_t vhdr = ((bad | ((uint32_t)0 - bad)) >> 31) ^ (uint32_t)1;
        header_ok = (int)vhdr;
    }
    key_ok = p521_scalar_set_b66_seckey(d, xpriv->data + 80);
    ok = header_ok & key_ok;
    p521_scalar_cmov(d, &p521_scalar_zero, 1 ^ ok);
    return ok;
}

static int p521_hd_validate_xpub(const secp521r1_hd_xpub *xpub, p521_ge *pk) {
    if (memcmp(xpub->data, p521_hd_header_pub, 7) != 0) {
        return 0;
    }
    if (xpub->data[7] == 0) {
        static const unsigned char z8[8] = { 0 };
        if (memcmp(xpub->data + 8, z8, 8) != 0) {
            return 0;
        }
    }
    return p521_eckey_pubkey_parse_packed(pk, xpub->data + 80);
}

int secp521r1_hd_xpub_from_xpriv(const secp521r1_context *ctx, secp521r1_hd_xpub *xpub, const secp521r1_hd_xpriv *xpriv) {
    p521_scalar d;
    p521_gej pj;
    p521_ge p;
    int ok;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(p521_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(xpub != NULL);
    memset(xpub, 0, sizeof(*xpub));
    ARG_CHECK(xpriv != NULL);

    ok = p521_hd_validate_xpriv(xpriv, &d);
    secp521r1_declassify(ctx, &ok, sizeof(ok));
    if (!ok) {
        p521_scalar_clear(&d);
        return 0;
    }
    p521_ecmult_gen(&ctx->ecmult_gen_ctx, &pj, &d);
    p521_ge_set_gej(&p, &pj);
    secp521r1_declassify(ctx, &p, sizeof(p));
    memcpy(xpub->data, xpriv->data, 80);
    xpub->data[6] = 0x01; /* public */
    p521_eckey_pubkey_serialize_packed(&p, xpub->data + 80);

    p521_scalar_clear(&d);
    p521_gej_clear(&pj);
    p521_ge_clear(&p);
    return 1;
}

int secp521r1_hd_derive_priv(const secp521r1_context *ctx, secp521r1_hd_xpriv *child, const secp521r1_hd_xpriv *parent, uint32_t index) {
    p521_scalar d, t, child_d;
    p521_gej pj;
    p521_ge p;
    p521_shake256 st;
    unsigned char stream[130], idx_be[4], key_id[32], pk_enc[66];
    secp521r1_hd_xpriv out;
    int ok;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(p521_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(child != NULL);
    ARG_CHECK(parent != NULL);

    {
        uint32_t d_diff = (uint32_t)parent->data[7] ^ 255U;
        volatile uint32_t vdepth_ok = (d_diff | ((uint32_t)0 - d_diff)) >> 31;
        ok = p521_hd_validate_xpriv(parent, &d) & (int)vdepth_ok;
    }
    secp521r1_declassify(ctx, &ok, sizeof(ok));
    if (!ok) {
        memset(child, 0, sizeof(*child));
        p521_scalar_clear(&d);
        return 0;
    }

    p521_ecmult_gen(&ctx->ecmult_gen_ctx, &pj, &d);
    p521_ge_set_gej(&p, &pj);
    secp521r1_declassify(ctx, &p, sizeof(p));
    p521_eckey_pubkey_serialize_packed(&p, pk_enc);
    p521_hd_key_id_ge(key_id, &p);
    secp256k1_write_be32(idx_be, (uint32_t)index);

    if ((index & 0x80000000U) != 0) {
        p521_shake256_v4_init(&st, "hd/hardened", 11, 130);
        p521_shake256_v4_write_frame(&st, parent->data + 16, 64);
        p521_shake256_v4_write_frame(&st, parent->data + 80, 66);
        p521_shake256_v4_write_frame(&st, idx_be, 4);
    } else {
        p521_shake256_v4_init(&st, "hd/normal", 9, 130);
        p521_shake256_v4_write_frame(&st, parent->data + 16, 64);
        p521_shake256_v4_write_frame(&st, pk_enc, 66);
        p521_shake256_v4_write_frame(&st, idx_be, 4);
    }
    p521_shake256_v4_finish(&st, stream, 130);

    /* Per Roasbeef libp521/v4 HD spec, t == 0 is permitted (key unchanged while
     * chain code and child metadata advance); only a zero child key is invalid. */
    p521_scalar_set_b66_wide(&t, stream);
    p521_scalar_add(&child_d, &d, &t);
    ok = (int)(!p521_scalar_is_zero(&child_d));
    secp521r1_declassify(ctx, &ok, sizeof(ok));
    if (ok) {
        memcpy(out.data, p521_hd_header_priv, 7);
        out.data[7] = (unsigned char)(parent->data[7] + 1);
        memcpy(out.data + 8, key_id, 4);
        memcpy(out.data + 12, idx_be, 4);
        memcpy(out.data + 16, stream + 66, 64);
        p521_scalar_get_b66(out.data + 80, &child_d);
        *child = out;
    } else {
        memset(child, 0, sizeof(*child));
    }

    secp256k1_memclear_explicit(&out, sizeof(out));
    p521_scalar_clear(&d);
    p521_scalar_clear(&t);
    p521_scalar_clear(&child_d);
    p521_gej_clear(&pj);
    p521_ge_clear(&p);
    secp256k1_memclear_explicit(stream, sizeof(stream));
    secp256k1_memclear_explicit(pk_enc, sizeof(pk_enc));
    secp256k1_memclear_explicit(key_id, sizeof(key_id));
    return ok;
}

int secp521r1_hd_derive_pub(const secp521r1_context *ctx, secp521r1_hd_xpub *child, const secp521r1_hd_xpub *parent, uint32_t index) {
    p521_ge p, child_p;
    p521_scalar t;
    p521_shake256 st;
    unsigned char stream[130], idx_be[4], key_id[32];
    secp521r1_hd_xpub out;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(child != NULL);
    ARG_CHECK(parent != NULL);

    if ((index & 0x80000000U) != 0 || parent->data[7] == 255 || !p521_hd_validate_xpub(parent, &p)) {
        memset(child, 0, sizeof(*child));
        return 0;
    }

    p521_hd_key_id_ge(key_id, &p);
    secp256k1_write_be32(idx_be, (uint32_t)index);

    p521_shake256_v4_init(&st, "hd/normal", 9, 130);
    p521_shake256_v4_write_frame(&st, parent->data + 16, 64);
    p521_shake256_v4_write_frame(&st, parent->data + 80, 66);
    p521_shake256_v4_write_frame(&st, idx_be, 4);
    p521_shake256_v4_finish(&st, stream, 130);

    /* Per Roasbeef libp521/v4 HD spec, t == 0 is permitted; only an infinite child fails. */
    p521_scalar_set_b66_wide(&t, stream);
    child_p = p;
    if (!p521_eckey_pubkey_tweak_add(&child_p, &t)) {
        memset(child, 0, sizeof(*child));
        secp256k1_memclear_explicit(stream, sizeof(stream));
        return 0;
    }

    memcpy(out.data, p521_hd_header_pub, 7);
    out.data[7] = (unsigned char)(parent->data[7] + 1);
    memcpy(out.data + 8, key_id, 4);
    memcpy(out.data + 12, idx_be, 4);
    memcpy(out.data + 16, stream + 66, 64);
    p521_eckey_pubkey_serialize_packed(&child_p, out.data + 80);
    *child = out;

    secp256k1_memclear_explicit(stream, sizeof(stream));
    return 1;
}

int secp521r1_hd_xpriv_seckey(const secp521r1_context *ctx, unsigned char *seckey66, const secp521r1_hd_xpriv *xpriv) {
    p521_scalar d;
    int ok;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey66 != NULL);
    memset(seckey66, 0, 66);
    ARG_CHECK(xpriv != NULL);
    ok = p521_hd_validate_xpriv(xpriv, &d);
    secp521r1_declassify(ctx, &ok, sizeof(ok));
    if (!ok) {
        p521_scalar_clear(&d);
        return 0;
    }
    memcpy(seckey66, xpriv->data + 80, 66);
    p521_scalar_clear(&d);
    return 1;
}

int secp521r1_hd_xpub_pubkey(const secp521r1_context *ctx, secp521r1_pubkey *pubkey, const secp521r1_hd_xpub *xpub) {
    p521_ge p;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    memset(pubkey, 0, sizeof(*pubkey));
    ARG_CHECK(xpub != NULL);
    if (!p521_hd_validate_xpub(xpub, &p)) {
        return 0;
    }
    secp521r1_pubkey_save(pubkey, &p);
    return 1;
}

int secp521r1_hd_xpriv_serialize(const secp521r1_context *ctx, unsigned char *out146, const secp521r1_hd_xpriv *xpriv) {
    p521_scalar d;
    int ok;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out146 != NULL);
    ARG_CHECK(xpriv != NULL);
    ok = p521_hd_validate_xpriv(xpriv, &d);
    secp521r1_declassify(ctx, &ok, sizeof(ok));
    if (!ok) {
        memset(out146, 0, 146);
        p521_scalar_clear(&d);
        return 0;
    }
    memcpy(out146, xpriv->data, 146);
    p521_scalar_clear(&d);
    return 1;
}

int secp521r1_hd_xpriv_parse(const secp521r1_context *ctx, secp521r1_hd_xpriv *xpriv, const unsigned char *in146) {
    secp521r1_hd_xpriv tmp;
    p521_scalar d;
    int ok;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(xpriv != NULL);
    memset(xpriv, 0, sizeof(*xpriv));
    ARG_CHECK(in146 != NULL);
    memcpy(tmp.data, in146, 146);
    ok = p521_hd_validate_xpriv(&tmp, &d);
    secp521r1_declassify(ctx, &ok, sizeof(ok));
    if (!ok) {
        secp256k1_memclear_explicit(&tmp, sizeof(tmp));
        p521_scalar_clear(&d);
        return 0;
    }
    *xpriv = tmp;
    secp256k1_memclear_explicit(&tmp, sizeof(tmp));
    p521_scalar_clear(&d);
    return 1;
}

int secp521r1_hd_xpub_serialize(const secp521r1_context *ctx, unsigned char *out146, const secp521r1_hd_xpub *xpub) {
    p521_ge p;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out146 != NULL);
    ARG_CHECK(xpub != NULL);
    if (!p521_hd_validate_xpub(xpub, &p)) {
        memset(out146, 0, 146);
        return 0;
    }
    memcpy(out146, xpub->data, 146);
    return 1;
}

int secp521r1_hd_xpub_parse(const secp521r1_context *ctx, secp521r1_hd_xpub *xpub, const unsigned char *in146) {
    secp521r1_hd_xpub tmp;
    p521_ge p;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(xpub != NULL);
    memset(xpub, 0, sizeof(*xpub));
    ARG_CHECK(in146 != NULL);
    memcpy(tmp.data, in146, 146);
    if (!p521_hd_validate_xpub(&tmp, &p)) {
        return 0;
    }
    *xpub = tmp;
    return 1;
}

#endif /* SECP521R1_MODULE_HD_MAIN_H */
