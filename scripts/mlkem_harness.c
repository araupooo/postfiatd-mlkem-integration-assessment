/* ML-KEM decapsulation-failure harness against liboqs.
 *
 * Deterministic verdict lines (counts) are byte-reproducible across runs;
 * lines prefixed TIMING and the tampered_secret_diff_bytes mean are
 * measurements and vary. Length-gate cases are rejected by this harness
 * before any library call (liboqs decaps/encaps take exact-length
 * buffers; passing short buffers would be undefined behaviour, so the
 * gate models what an integrating caller must do).
 *
 * Usage: mlkem_harness [tamper_trials_per_position_mask]  (default 100)
 */
#include <oqs/oqs.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* FIPS 203 Table 2/3 sizes: ek, dk, ct, ss */
static const struct { const char *name; size_t ek, dk, ct, ss; } SETS[3] = {
    {"ML-KEM-512", 800, 1632, 768, 32},
    {"ML-KEM-768", 1184, 2400, 1088, 32},
    {"ML-KEM-1024", 1568, 3168, 1568, 32},
};

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}
static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
static void print_timing(const char *set, const char *what, uint64_t *v, size_t n) {
    qsort(v, n, sizeof(uint64_t), cmp_u64);
    double mean = 0;
    for (size_t i = 0; i < n; i++) mean += (double)v[i];
    mean /= (double)n;
    printf("TIMING set=%s op=%s samples=%zu median_ns=%llu p95_ns=%llu "
           "min_ns=%llu max_ns=%llu mean_ns=%.0f\n",
           set, what, n, (unsigned long long)v[n / 2],
           (unsigned long long)v[(size_t)(n * 0.95)],
           (unsigned long long)v[0], (unsigned long long)v[n - 1], mean);
}
/* caller-side exact-length gate: 1 = accept, 0 = reject before library */
static int gate_accept(size_t expected, size_t actual) { return expected == actual; }

int main(int argc, char **argv) {
    int tamper_per = argc > 1 ? atoi(argv[1]) : 100;
    if (tamper_per < 1) tamper_per = 1;
    OQS_init();
    printf("liboqs_version: %s\n", OQS_version());
    printf("tamper_trials_per_position_mask: %d\n", tamper_per);
    int all_ok = 1;

    for (int s = 0; s < 3; s++) {
        const OQS_KEM *kem = OQS_KEM_new(SETS[s].name);
        if (!kem) { printf("set=%s UNAVAILABLE\n", SETS[s].name); all_ok = 0; continue; }
        size_t ek = kem->length_public_key, dk = kem->length_secret_key;
        size_t ct = kem->length_ciphertext, ss = kem->length_shared_secret;
        printf("parameter_set: %s\n", SETS[s].name);
        printf("sizes_bytes: public_key=%zu secret_key=%zu ciphertext=%zu shared_secret_bytes=%zu\n",
               ek, dk, ct, ss);
        int sizes_ok = ek == SETS[s].ek && dk == SETS[s].dk &&
                       ct == SETS[s].ct && ss == SETS[s].ss;
        printf("sizes_match_fips203: %s\n", sizes_ok ? "YES" : "NO");
        all_ok &= sizes_ok;

        uint8_t *pk = malloc(ek), *sk = malloc(dk), *c = malloc(ct);
        uint8_t *ss1 = malloc(ss), *ss2 = malloc(ss), *ss3 = malloc(ss);

        /* valid baseline */
        int ok = 0, agree = 0;
        for (int i = 0; i < 200; i++) {
            if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS) continue;
            if (OQS_KEM_encaps(kem, c, ss1, pk) != OQS_SUCCESS) continue;
            ok++;
            if (OQS_KEM_decaps(kem, ss2, c, sk) == OQS_SUCCESS &&
                memcmp(ss1, ss2, ss) == 0) agree++;
        }
        printf("valid_baseline: trials=200 status_success=%d agree=%d\n", ok, agree);
        all_ok &= (ok == 200 && agree == 200);

        /* tampered ciphertext: implicit rejection, deterministic repeat */
        size_t pos[6] = {0, 1, ct / 2 - 1, ct / 2, ct - 2, ct - 1};
        uint8_t masks[2] = {0x01, 0x80};
        long trials = 0, succ = 0, diverged = 0, repeat = 0;
        long diff_bytes_total = 0; int diff_min = 99, diff_max = 0;
        uint8_t *tc = malloc(ct);
        for (int p = 0; p < 6; p++) for (int m = 0; m < 2; m++)
            for (int i = 0; i < tamper_per; i++) {
                OQS_KEM_keypair(kem, pk, sk);
                OQS_KEM_encaps(kem, c, ss1, pk);
                memcpy(tc, c, ct); tc[pos[p]] ^= masks[m];
                trials++;
                if (OQS_KEM_decaps(kem, ss2, tc, sk) == OQS_SUCCESS) {
                    succ++;
                    if (memcmp(ss1, ss2, ss) != 0) {
                        diverged++;
                        int d = 0;
                        for (size_t b = 0; b < ss; b++) d += ss1[b] != ss2[b];
                        diff_bytes_total += d;
                        if (d < diff_min) diff_min = d;
                        if (d > diff_max) diff_max = d;
                    }
                    OQS_KEM_decaps(kem, ss3, tc, sk);
                    if (memcmp(ss2, ss3, ss) == 0) repeat++;
                }
            }
        printf("tampered_ciphertext: trials=%ld status_success=%ld diverged=%ld deterministic_repeat=%ld\n",
               trials, succ, diverged, repeat);
        printf("tampered_secret_diff_bytes: mean=%.3f min=%d max=%d of=%zu\n",
               trials ? (double)diff_bytes_total / (double)trials : 0,
               diff_min, diff_max, ss);
        all_ok &= (succ == trials && diverged == trials && repeat == trials);

        /* constant ciphertexts (all-zero, all-0xFF) */
        for (int fill = 0; fill < 2; fill++) {
            memset(tc, fill ? 0xFF : 0x00, ct);
            int cs = 0, cd = 0, cr = 0;
            for (int i = 0; i < 50; i++) {
                OQS_KEM_keypair(kem, pk, sk);
                OQS_KEM_encaps(kem, c, ss1, pk);
                if (OQS_KEM_decaps(kem, ss2, tc, sk) == OQS_SUCCESS) {
                    cs++;
                    if (memcmp(ss1, ss2, ss) != 0) cd++;
                    OQS_KEM_decaps(kem, ss3, tc, sk);
                    if (memcmp(ss2, ss3, ss) == 0) cr++;
                }
            }
            printf("constant_ciphertext_%s: trials=50 status_success=%d diverged=%d deterministic_repeat=%d\n",
                   fill ? "ff" : "zero", cs, cd, cr);
            all_ok &= (cs == 50 && cd == 50 && cr == 50);
        }

        /* wrong (fresh) secret key */
        {
            uint8_t *sk2 = malloc(dk);
            int ws = 0, wd = 0, wr = 0;
            for (int i = 0; i < 100; i++) {
                OQS_KEM_keypair(kem, pk, sk);
                OQS_KEM_encaps(kem, c, ss1, pk);
                OQS_KEM_keypair(kem, pk, sk2);
                if (OQS_KEM_decaps(kem, ss2, c, sk2) == OQS_SUCCESS) {
                    ws++;
                    if (memcmp(ss1, ss2, ss) != 0) wd++;
                    OQS_KEM_decaps(kem, ss3, c, sk2);
                    if (memcmp(ss2, ss3, ss) == 0) wr++;
                }
            }
            printf("wrong_key: trials=100 status_success=%d diverged=%d deterministic_repeat=%d\n", ws, wd, wr);
            all_ok &= (ws == 100 && wd == 100 && wr == 100);
            free(sk2);
        }

        /* malformed dk: bit flips in each dk region (dk = dk_pke || ek || H(ek) || z) */
        {
            size_t dk_pke = dk - ek - 64;
            struct { const char *label; size_t off; } regions[4] = {
                {"dk_pke", 0}, {"ek", dk_pke}, {"h_ek", dk - 64}, {"z", dk - 1}};
            uint8_t *msk = malloc(dk);
            for (int r = 0; r < 4; r++) {
                int ms = 0, md = 0;
                for (int i = 0; i < 50; i++) {
                    OQS_KEM_keypair(kem, pk, sk);
                    OQS_KEM_encaps(kem, c, ss1, pk);
                    memcpy(msk, sk, dk); msk[regions[r].off] ^= 0x01;
                    if (OQS_KEM_decaps(kem, ss2, c, msk) == OQS_SUCCESS) ms++;
                    if (memcmp(ss1, ss2, ss) != 0) md++;
                }
                printf("malformed_dk_%s: position_byte=%zu trials=50 status_success=%d diverged=%d\n",
                       regions[r].label, regions[r].off, ms, md);
            }
            /* all-zero dk */
            memset(msk, 0, dk);
            int zs = 0, zd = 0;
            for (int i = 0; i < 50; i++) {
                OQS_KEM_keypair(kem, pk, sk);
                OQS_KEM_encaps(kem, c, ss1, pk);
                if (OQS_KEM_decaps(kem, ss2, c, msk) == OQS_SUCCESS) zs++;
                if (memcmp(ss1, ss2, ss) != 0) zd++;
            }
            printf("malformed_dk_all_zero: trials=50 status_success=%d diverged=%d\n", zs, zd);
            free(msk);
        }

        /* malformed ek: bit-flipped and all-zero encapsulation keys */
        {
            uint8_t *mpk = malloc(ek);
            int es = 0, ed = 0;
            for (int i = 0; i < 100; i++) {
                OQS_KEM_keypair(kem, pk, sk);
                memcpy(mpk, pk, ek); mpk[i % (int)ek] ^= 0x01;
                if (OQS_KEM_encaps(kem, c, ss1, mpk) == OQS_SUCCESS) {
                    es++;
                    OQS_KEM_decaps(kem, ss2, c, sk);
                    if (memcmp(ss1, ss2, ss) != 0) ed++;
                }
            }
            printf("malformed_ek_bitflip: trials=100 encaps_success=%d decaps_diverged=%d\n", es, ed);
            memset(mpk, 0, ek);
            int zs = 0, zd = 0;
            for (int i = 0; i < 50; i++) {
                OQS_KEM_keypair(kem, pk, sk);
                if (OQS_KEM_encaps(kem, c, ss1, mpk) == OQS_SUCCESS) {
                    zs++;
                    OQS_KEM_decaps(kem, ss2, c, sk);
                    if (memcmp(ss1, ss2, ss) != 0) zd++;
                }
            }
            printf("malformed_ek_all_zero: trials=50 encaps_success=%d decaps_diverged=%d\n", zs, zd);
            free(mpk);
        }

        /* caller length gate: truncated/oversized/zero + cross-set lengths */
        {
            int cases = 0, rejected = 0;
            size_t expect[3] = {ek, dk, ct};
            for (int k = 0; k < 3; k++) {
                size_t bad[3] = {expect[k] - 1, expect[k] + 1, 0};
                for (int b = 0; b < 3; b++) {
                    cases++;
                    if (!gate_accept(expect[k], bad[b])) rejected++;
                }
            }
            for (int o = 0; o < 3; o++) if (o != s) {
                size_t other[3] = {SETS[o].ek, SETS[o].dk, SETS[o].ct};
                for (int k = 0; k < 3; k++) {
                    cases++;
                    if (!gate_accept(expect[k], other[k])) rejected++;
                }
            }
            int exact = gate_accept(ek, ek) && gate_accept(dk, dk) && gate_accept(ct, ct);
            printf("length_gate: cases=%d rejected_before_library=%d exact_length_accepted=%s\n",
                   cases, rejected, exact ? "YES" : "NO");
            all_ok &= (rejected == cases && exact);
        }

        /* derandomized repeatability (fixed seeds) */
        {
            uint8_t kp_seed[64], enc_seed[32];
            for (int i = 0; i < 64; i++) kp_seed[i] = (uint8_t)i;
            for (int i = 0; i < 32; i++) enc_seed[i] = (uint8_t)(0xA0 + i);
            uint8_t *pk2 = malloc(ek), *sk2 = malloc(dk), *c2 = malloc(ct);
            OQS_KEM_keypair_derand(kem, pk, sk, kp_seed);
            OQS_KEM_keypair_derand(kem, pk2, sk2, kp_seed);
            OQS_KEM_encaps_derand(kem, c, ss1, pk, enc_seed);
            OQS_KEM_encaps_derand(kem, c2, ss3, pk2, enc_seed);
            OQS_KEM_decaps(kem, ss2, c, sk);
            printf("derand_identical: pk=%s ct=%s ss=%s decaps_agrees=%s\n",
                   memcmp(pk, pk2, ek) == 0 ? "YES" : "NO",
                   memcmp(c, c2, ct) == 0 ? "YES" : "NO",
                   memcmp(ss1, ss3, ss) == 0 ? "YES" : "NO",
                   memcmp(ss1, ss2, ss) == 0 ? "YES" : "NO");
            free(pk2); free(sk2); free(c2);
        }

        /* timing: valid vs tampered decapsulation, interleaved samples */
        {
            const int N = 3000;
            uint64_t *tv = malloc(N * sizeof(uint64_t));
            uint64_t *tf = malloc(N * sizeof(uint64_t));
            OQS_KEM_keypair(kem, pk, sk);
            OQS_KEM_encaps(kem, c, ss1, pk);
            memcpy(tc, c, ct); tc[0] ^= 0x01;
            for (int i = 0; i < 200; i++) { /* warmup */
                OQS_KEM_decaps(kem, ss2, c, sk);
                OQS_KEM_decaps(kem, ss2, tc, sk);
            }
            for (int i = 0; i < N; i++) {
                uint64_t t0 = now_ns();
                OQS_KEM_decaps(kem, ss2, c, sk);
                tv[i] = now_ns() - t0;
                t0 = now_ns();
                OQS_KEM_decaps(kem, ss2, tc, sk);
                tf[i] = now_ns() - t0;
            }
            print_timing(SETS[s].name, "decaps_valid", tv, N);
            print_timing(SETS[s].name, "decaps_tampered", tf, N);
            /* ratio of medians (tv/tf already sorted by print_timing) */
            printf("TIMING set=%s op=decaps_median_ratio_tampered_over_valid ratio=%.3f\n",
                   SETS[s].name, (double)tf[N / 2] / (double)tv[N / 2]);
            free(tv); free(tf);
        }

        printf("set_verdict: %s\n", all_ok ? "OK" : "CHECK");
        free(pk); free(sk); free(c); free(tc); free(ss1); free(ss2); free(ss3);
        OQS_KEM_free((OQS_KEM *)kem);
    }
    printf("ALL_CHECKS: %s\n", all_ok ? "OK" : "FAIL");
    OQS_destroy();
    return all_ok ? 0 : 1;
}
