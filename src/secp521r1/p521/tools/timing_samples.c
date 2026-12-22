/***********************************************************************
 * Copyright (c) 2026 libsecp521r1 contributors                        *
 * Statistical timing sample collector adapted from                    *
 * earonesty/libsecp521r1 (Copyright (c) 2026 Erik Aronesty, MIT       *
 * license; see p521/LICENSES/earonesty-libsecp521r1-MIT.txt).         *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <time.h>
#endif

#include "secp521r1.h"
#include "secp521r1_ecdh.h"
#include "secp521r1_extrakeys.h"
#include "secp521r1_schnorrsig.h"
#include "secp521r1_musig.h"
#include "secp521r1_ellsq.h"
#include "secp521r1_silentpayments.h"

#define WARMUP_SAMPLES 64
#define MIN_SAMPLES 64

typedef struct {
    unsigned long long ticks;
    unsigned int category;
} p521_timing_sample;

typedef struct {
    secp521r1_context *ctx;
    secp521r1_pubkey peer;
    secp521r1_pubkey pk_other;
    secp521r1_musig_keyagg_cache musig_cache;
    secp521r1_musig_aggnonce musig_aggn;
    secp521r1_musig_session musig_sess;
    secp521r1_silentpayments_prevouts_summary sp_ps;
    unsigned char ell_remote[132];
    unsigned char secret[66];
    unsigned char digest[64];
    unsigned char tweak[66];
    unsigned char aux32[32];
    unsigned char out[132];
} p521_timing_fixture;

typedef int (*p521_timed_fn)(p521_timing_fixture *f, unsigned int cat);

static volatile unsigned long long p521_timing_sink = 0;

static void die_msg(const char *msg) {
    fprintf(stderr, "timing_samples: %s\n", msg);
    exit(EXIT_FAILURE);
}

#ifdef _WIN32
static unsigned long long ticks_per_second(void) {
    LARGE_INTEGER v;
    if (!QueryPerformanceFrequency(&v) || v.QuadPart <= 0) {
        die_msg("QueryPerformanceFrequency unavailable");
    }
    return (unsigned long long)v.QuadPart;
}

static unsigned long long ticks_now(void) {
    LARGE_INTEGER v;
    if (!QueryPerformanceCounter(&v) || v.QuadPart < 0) {
        die_msg("QueryPerformanceCounter unavailable");
    }
    return (unsigned long long)v.QuadPart;
}

static const char *clock_label = "QueryPerformanceCounter";
#else
#ifdef CLOCK_MONOTONIC_RAW
#define P521_CLOCK CLOCK_MONOTONIC_RAW
static const char *clock_label = "CLOCK_MONOTONIC_RAW";
#else
#define P521_CLOCK CLOCK_MONOTONIC
static const char *clock_label = "CLOCK_MONOTONIC";
#endif

static unsigned long long ticks_per_second(void) {
    return 1000000000ULL;
}

static unsigned long long ticks_now(void) {
    struct timespec ts;
    if (clock_gettime(P521_CLOCK, &ts) != 0) {
        die_msg("clock_gettime failed");
    }
    return (unsigned long long)ts.tv_sec * 1000000000ULL + (unsigned long long)ts.tv_nsec;
}
#endif

static unsigned long long prng_next(unsigned long long *st) {
    *st ^= *st << 13;
    *st ^= *st >> 7;
    *st ^= *st << 17;
    return *st;
}

static void fill_scalar(unsigned char out[66], unsigned long long *st) {
    int i;
    for (i = 0; i < 66; i++) {
        out[i] = (unsigned char)(prng_next(st) & 0xffU);
    }
    out[0] &= 0x01;
    out[1] &= 0x7f; /* strictly < n */
    if (out[65] == 0) out[65] = 1;
}

static void fill_bytes(unsigned char *out, size_t len, unsigned long long *st) {
    size_t i;
    for (i = 0; i < len; i++) {
        out[i] = (unsigned char)(prng_next(st) & 0xffU);
    }
}

/* Positive calibration control: intentional measurable delay on class 1. */
static int op_calibration(p521_timing_fixture *f, unsigned int cat) {
    unsigned long long acc = f->secret[65];
    unsigned int i, limit = cat ? 4000U : 200U;
    for (i = 0; i < limit; i++) {
        acc = acc * 6364136223846793005ULL + 1442695040888963407ULL;
    }
    f->out[0] = (unsigned char)acc;
    return 1;
}

static int op_keygen(p521_timing_fixture *f, unsigned int cat) {
    secp521r1_pubkey pk;
    (void)cat;
    if (!secp521r1_ec_pubkey_create(f->ctx, &pk, f->secret)) return 0;
    f->out[0] = pk.data[0];
    return 1;
}

static int op_ecdsa_sign(p521_timing_fixture *f, unsigned int cat) {
    secp521r1_ecdsa_signature sig;
    (void)cat;
    if (!secp521r1_ecdsa_sign(f->ctx, &sig, f->digest, f->secret, NULL, NULL)) return 0;
    f->out[0] = sig.data[0];
    return 1;
}

static int op_ecdh(p521_timing_fixture *f, unsigned int cat) {
    (void)cat;
    return secp521r1_ecdh(f->ctx, f->out, &f->peer, f->secret, NULL, NULL);
}

static int op_keypair_tweak(p521_timing_fixture *f, unsigned int cat) {
    secp521r1_keypair kp;
    (void)cat;
    if (!secp521r1_keypair_create(f->ctx, &kp, f->secret)) return 0;
    if (!secp521r1_keypair_tweak_add(f->ctx, &kp, f->tweak)) return 0;
    f->out[0] = kp.data[0];
    return 1;
}

static int op_schnorrsig_sign(p521_timing_fixture *f, unsigned int cat) {
    secp521r1_keypair kp;
    (void)cat;
    if (!secp521r1_keypair_create(f->ctx, &kp, f->secret)) return 0;
    return secp521r1_schnorrsig_sign(f->ctx, f->out, f->digest, 32, &kp, f->aux32);
}

static int op_musig_partial_sign(p521_timing_fixture *f, unsigned int cat) {
    secp521r1_keypair kp;
    secp521r1_pubkey pk;
    secp521r1_musig_secnonce sn;
    secp521r1_musig_pubnonce pn;
    secp521r1_musig_partial_sig ps;
    unsigned char sr[32];
    (void)cat;
    memcpy(sr, f->aux32, 32);
    if (!secp521r1_keypair_create(f->ctx, &kp, f->secret)) return 0;
    if (!secp521r1_keypair_pub(f->ctx, &pk, &kp)) return 0;
    if (!secp521r1_musig_nonce_gen(f->ctx, &sn, &pn, sr, f->secret, &pk, NULL, 0, NULL)) return 0;
    if (!secp521r1_musig_partial_sign(f->ctx, &ps, &sn, &kp, &f->musig_cache, &f->musig_sess)) return 0;
    f->out[0] = ps.data[0];
    return 1;
}

static int op_ellsq_create(p521_timing_fixture *f, unsigned int cat) {
    (void)cat;
    return secp521r1_ellsq_create(f->ctx, f->out, f->secret, f->aux32);
}

static int op_ellsq_xdh(p521_timing_fixture *f, unsigned int cat) {
    (void)cat;
    return secp521r1_ellsq_xdh(f->ctx, f->out, f->ell_remote, f->ell_remote, f->secret, 0, NULL, NULL);
}

static int op_silentpayments_scan(p521_timing_fixture *f, unsigned int cat) {
    const secp521r1_pubkey *tx_outs[1];
    secp521r1_silentpayments_found_output fo;
    secp521r1_silentpayments_found_output *fos[1];
    uint32_t n_found = 0;
    (void)cat;
    tx_outs[0] = &f->peer;
    fos[0] = &fo;
    if (!secp521r1_silentpayments_recipient_scan_outputs(
            f->ctx, fos, &n_found, tx_outs, 1, f->secret, &f->sp_ps, &f->pk_other, NULL, NULL)) {
        return 0;
    }
    f->out[0] = (unsigned char)n_found;
    return 1;
}

typedef struct {
    const char *name;
    p521_timed_fn fn;
} op_entry;

static const op_entry OPS[] = {
    { "calibration", op_calibration },
    { "keygen", op_keygen },
    { "ecdsa_sign", op_ecdsa_sign },
    { "ecdh", op_ecdh },
    { "keypair_tweak", op_keypair_tweak },
    { "schnorrsig_sign", op_schnorrsig_sign },
    { "musig_partial_sign", op_musig_partial_sign },
    { "ellsq_create", op_ellsq_create },
    { "ellsq_xdh", op_ellsq_xdh },
    { "silentpayments_scan", op_silentpayments_scan }
};

static const op_entry *find_op(const char *name) {
    size_t i;
    for (i = 0; i < sizeof(OPS) / sizeof(OPS[0]); i++) {
        if (strcmp(OPS[i].name, name) == 0) {
            return &OPS[i];
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    const op_entry *op;
    const char *ctx_mode;
    long n_samples_l;
    unsigned long seed_ul;
    size_t n_samples, i;
    unsigned long long prng, rate;
    p521_timing_fixture fx_fixed, fx_rand;
    p521_timing_sample *samples;
    unsigned char peer_sk[66], other_sk[66], seed32[32], outpoint[36];
    const secp521r1_pubkey *pks[2];
    const secp521r1_pubkey *inp_pks[1];
    secp521r1_musig_secnonce sn1, sn2;
    secp521r1_musig_pubnonce pn1, pn2;
    const secp521r1_musig_pubnonce *pns[2];

    if (argc != 5) {
        fprintf(stderr, "Usage: %s <operation> <blinded|unblinded> <samples> <seed>\n", argv[0]);
        return EXIT_FAILURE;
    }
    op = find_op(argv[1]);
    if (op == NULL) {
        die_msg("unknown operation");
    }
    ctx_mode = argv[2];
    if (strcmp(ctx_mode, "blinded") != 0 && strcmp(ctx_mode, "unblinded") != 0) {
        die_msg("context mode must be blinded or unblinded");
    }
    n_samples_l = strtol(argv[3], NULL, 10);
    seed_ul = strtoul(argv[4], NULL, 10);
    if (n_samples_l < MIN_SAMPLES || seed_ul == 0UL) {
        die_msg("invalid samples or seed");
    }
    n_samples = (size_t)n_samples_l;
    prng = (unsigned long long)seed_ul * 0x9e3779b97f4a7c15ULL;
    if (prng == 0ULL) prng = 1ULL;

    memset(&fx_fixed, 0, sizeof(fx_fixed));
    fx_fixed.ctx = secp521r1_context_create(SECP521R1_CONTEXT_NONE);
    if (fx_fixed.ctx == NULL) die_msg("context_create failed");
    if (strcmp(ctx_mode, "blinded") == 0) {
        fill_bytes(seed32, 32, &prng);
        if (!secp521r1_context_randomize(fx_fixed.ctx, seed32)) die_msg("randomize failed");
    }

    fill_scalar(peer_sk, &prng);
    fill_scalar(other_sk, &prng);
    if (!secp521r1_ec_pubkey_create(fx_fixed.ctx, &fx_fixed.peer, peer_sk)) die_msg("peer pk failed");
    if (!secp521r1_ec_pubkey_create(fx_fixed.ctx, &fx_fixed.pk_other, other_sk)) die_msg("other pk failed");
    fill_bytes(fx_fixed.aux32, 32, &prng);
    if (!secp521r1_ellsq_create(fx_fixed.ctx, fx_fixed.ell_remote, peer_sk, fx_fixed.aux32)) die_msg("ellsq setup failed");

    pks[0] = &fx_fixed.peer;
    pks[1] = &fx_fixed.pk_other;
    if (!secp521r1_musig_pubkey_agg(fx_fixed.ctx, NULL, &fx_fixed.musig_cache, pks, 2)) die_msg("musig agg failed");
    {
        unsigned char sr1[32], sr2[32];
        fill_bytes(sr1, 32, &prng);
        fill_bytes(sr2, 32, &prng);
        if (!secp521r1_musig_nonce_gen(fx_fixed.ctx, &sn1, &pn1, sr1, peer_sk, &fx_fixed.peer, NULL, 0, NULL)) die_msg("musig ng1 failed");
        if (!secp521r1_musig_nonce_gen(fx_fixed.ctx, &sn2, &pn2, sr2, other_sk, &fx_fixed.pk_other, NULL, 0, NULL)) die_msg("musig ng2 failed");
    }
    pns[0] = &pn1; pns[1] = &pn2;
    if (!secp521r1_musig_nonce_agg(fx_fixed.ctx, &fx_fixed.musig_aggn, pns, 2)) die_msg("musig nagg failed");
    fill_bytes(fx_fixed.digest, 64, &prng);
    if (!secp521r1_musig_nonce_process(fx_fixed.ctx, &fx_fixed.musig_sess, &fx_fixed.musig_aggn, fx_fixed.digest, 32, &fx_fixed.musig_cache, NULL)) die_msg("musig nproc failed");

    fill_bytes(outpoint, 36, &prng);
    inp_pks[0] = &fx_fixed.peer;
    if (!secp521r1_silentpayments_recipient_prevouts_summary_create(fx_fixed.ctx, &fx_fixed.sp_ps, outpoint, inp_pks, 1)) die_msg("sp ps failed");

    /* Class 0 fixed secret: low Hamming-weight scalar (1) to maximize contrast with random secrets. */
    memset(fx_fixed.secret, 0, 66);
    fx_fixed.secret[65] = 1;
    memset(fx_fixed.tweak, 0, 66);
    fx_fixed.tweak[65] = 1;

    fx_rand = fx_fixed;

    samples = (p521_timing_sample *)calloc(n_samples, sizeof(*samples));
    if (samples == NULL) die_msg("calloc failed");

    /* Assign balanced classes and Fisher-Yates shuffle. */
    for (i = 0; i < n_samples; i++) {
        samples[i].category = (unsigned int)(i & 1U);
    }
    for (i = n_samples - 1; i > 0; i--) {
        size_t j = (size_t)(prng_next(&prng) % (unsigned long long)(i + 1));
        unsigned int tmp = samples[i].category;
        samples[i].category = samples[j].category;
        samples[j].category = tmp;
    }

    for (i = 0; i < WARMUP_SAMPLES; i++) {
        fill_scalar(fx_rand.secret, &prng);
        if (!op->fn((i & 1U) ? &fx_rand : &fx_fixed, (unsigned int)(i & 1U))) {
            die_msg("warmup op failed");
        }
    }

    for (i = 0; i < n_samples; i++) {
        unsigned int cat = samples[i].category;
        p521_timing_fixture *cur = cat ? &fx_rand : &fx_fixed;
        unsigned long long t0, t1;
        /* Fresh auxiliary randomness for BOTH classes so randomized rejection
         * sampling (e.g. ellsq_create) has identical retry distributions across
         * classes while secret/tweak remain fixed (class 0) vs random (class 1). */
        fill_bytes(cur->aux32, 32, &prng);
        if (cat) {
            fill_scalar(cur->secret, &prng);
            fill_scalar(cur->tweak, &prng);
        }
        t0 = ticks_now();
        if (!op->fn(cur, cat)) {
            die_msg("timed op failed");
        }
        t1 = ticks_now();
        samples[i].ticks = t1 - t0;
        p521_timing_sink ^= (unsigned long long)cur->out[0];
    }

    rate = ticks_per_second();
    printf("operation,%s\n", op->name);
    printf("context,%s\n", ctx_mode);
    printf("seed,%lu\n", seed_ul);
    printf("clock,%s\n", clock_label);
    printf("ticks_per_second,%llu\n", rate);
    printf("class,ticks\n");
    for (i = 0; i < n_samples; i++) {
        printf("%u,%llu\n", samples[i].category, samples[i].ticks);
    }

    free(samples);
    secp521r1_context_destroy(fx_fixed.ctx);
    return EXIT_SUCCESS;
}
