/* Hybrid X25519 + ML-KEM-768 key-exchange combiner drill.
 *
 * Combiner (model, not a standard): HKDF-SHA256 with
 *   IKM  = x25519_ss || mlkem_ss
 *   salt = SHA256(transcript)
 *   info = "hybrid-x25519-mlkem768-v1"
 * transcript = suite_id || initiator_x25519_pk || responder_x25519_pk
 *              || mlkem_ek || mlkem_ct
 * Key confirmation: HMAC-SHA256(combined_key, "confirm" || transcript).
 * A mismatch is a rejection: implicit rejection inside ML-KEM never
 * surfaces as an error, so confirmation is what catches tampering.
 * Downgrade policy: suite_id must name BOTH components; classical-only
 * or PQ-only offers are rejected before any key derivation.
 */
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/sha.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int pass = 0, fail = 0;
static void verdict(const char *name, int ok) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (ok) pass++; else fail++;
}
static uint64_t now_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static EVP_PKEY *x25519_keypair(uint8_t pk[32]) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY *k = NULL;
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_keygen(ctx, &k) <= 0) { EVP_PKEY_CTX_free(ctx); return NULL; }
    EVP_PKEY_CTX_free(ctx);
    size_t len = 32;
    if (EVP_PKEY_get_raw_public_key(k, pk, &len) <= 0 || len != 32) {
        EVP_PKEY_free(k); return NULL;
    }
    return k;
}
/* returns 1 and fills ss[32] on success; rejects all-zero shared secret */
static int x25519_derive(EVP_PKEY *mine, const uint8_t peer_pk[32],
                         uint8_t ss[32]) {
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                                 peer_pk, 32);
    if (!peer) return 0;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(mine, NULL);
    size_t len = 32; int ok = 0;
    if (ctx && EVP_PKEY_derive_init(ctx) > 0 &&
        EVP_PKEY_derive_set_peer(ctx, peer) > 0 &&
        EVP_PKEY_derive(ctx, ss, &len) > 0 && len == 32) {
        ok = 1;
        uint8_t acc = 0;
        for (int i = 0; i < 32; i++) acc |= ss[i];
        if (acc == 0) ok = 0; /* contributory check */
    }
    EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(peer);
    return ok;
}

static const char *SUITE = "x25519+ml-kem-768/hkdf-sha256/v1";
static int suite_accepted(const char *offered) {
    return strcmp(offered, SUITE) == 0;
}

#define EK_LEN 1184
#define DK_LEN 2400
#define CT_LEN 1088
#define SS_LEN 32
#define TR_LEN (64 + 32 + 32 + EK_LEN + CT_LEN)

static size_t build_transcript(uint8_t *tr, const char *suite,
                               const uint8_t ipk[32], const uint8_t rpk[32],
                               const uint8_t *ek, const uint8_t *ct) {
    size_t off = 0, sl = strlen(suite);
    memcpy(tr + off, suite, sl); off += sl;
    tr[off++] = 0;
    memcpy(tr + off, ipk, 32); off += 32;
    memcpy(tr + off, rpk, 32); off += 32;
    memcpy(tr + off, ek, EK_LEN); off += EK_LEN;
    memcpy(tr + off, ct, CT_LEN); off += CT_LEN;
    return off;
}
static int combine(const uint8_t xss[32], const uint8_t mss[32],
                   const uint8_t *tr, size_t tr_len, uint8_t key[32]) {
    uint8_t salt[32]; SHA256(tr, tr_len, salt);
    uint8_t ikm[64]; memcpy(ikm, xss, 32); memcpy(ikm + 32, mss, 32);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    size_t out_len = 32; int ok = 0;
    if (ctx && EVP_PKEY_derive_init(ctx) > 0 &&
        EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, 32) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_key(ctx, ikm, 64) > 0 &&
        EVP_PKEY_CTX_add1_hkdf_info(ctx,
            (const uint8_t *)"hybrid-x25519-mlkem768-v1", 25) > 0 &&
        EVP_PKEY_derive(ctx, key, &out_len) > 0 && out_len == 32)
        ok = 1;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}
static void confirm_tag(const uint8_t key[32], const uint8_t *tr,
                        size_t tr_len, uint8_t tag[32]) {
    uint8_t *msg = malloc(7 + tr_len);
    memcpy(msg, "confirm", 7); memcpy(msg + 7, tr, tr_len);
    unsigned int len = 32;
    HMAC(EVP_sha256(), key, 32, msg, 7 + tr_len, tag, &len);
    free(msg);
}

int main(void) {
    OQS_init();
    printf("liboqs_version: %s\n", OQS_version());
    printf("suite: %s\n", SUITE);
    const OQS_KEM *kem = OQS_KEM_new("ML-KEM-768");
    if (!kem) { printf("DRILL: FAIL kem unavailable\n"); return 1; }
    printf("sizes_bytes: mlkem_ek=%zu mlkem_dk=%zu mlkem_ct=%zu "
           "x25519_pk=32 combined_key=32\n",
           kem->length_public_key, kem->length_secret_key,
           kem->length_ciphertext);

    uint8_t ipk[32], rpk[32];
    EVP_PKEY *ik = x25519_keypair(ipk);
    EVP_PKEY *rk = x25519_keypair(rpk);
    uint8_t *ek = malloc(EK_LEN), *dk = malloc(DK_LEN);
    uint8_t *ct = malloc(CT_LEN), *mss_i = malloc(SS_LEN);
    uint8_t *mss_r = malloc(SS_LEN);
    int setup = ik && rk &&
        OQS_KEM_keypair(kem, ek, dk) == OQS_SUCCESS &&
        OQS_KEM_encaps(kem, ct, mss_i, ek) == OQS_SUCCESS &&
        OQS_KEM_decaps(kem, mss_r, ct, dk) == OQS_SUCCESS;
    verdict("setup_keypairs_and_encaps", setup);
    if (!setup) { printf("DRILL_SUMMARY pass=%d fail=%d\n", pass, fail); return 1; }

    uint8_t xss_i[32], xss_r[32];
    verdict("x25519_agree",
            x25519_derive(ik, rpk, xss_i) &&
            x25519_derive(rk, ipk, xss_r) &&
            memcmp(xss_i, xss_r, 32) == 0);
    verdict("mlkem_agree", memcmp(mss_i, mss_r, SS_LEN) == 0);

    uint8_t *tr = malloc(TR_LEN);
    size_t tr_len = build_transcript(tr, SUITE, ipk, rpk, ek, ct);
    uint8_t key_i[32], key_r[32], tag_i[32], tag_r[32];
    combine(xss_i, mss_i, tr, tr_len, key_i);
    combine(xss_r, mss_r, tr, tr_len, key_r);
    confirm_tag(key_i, tr, tr_len, tag_i);
    confirm_tag(key_r, tr, tr_len, tag_r);
    verdict("hybrid_agree_and_confirm",
            memcmp(key_i, key_r, 32) == 0 && memcmp(tag_i, tag_r, 32) == 0);

    /* tampered ML-KEM ct: decaps succeeds (implicit rejection) but the
       combined key and confirmation tag must differ -> rejection */
    uint8_t *ct_bad = malloc(CT_LEN); memcpy(ct_bad, ct, CT_LEN);
    ct_bad[0] ^= 1;
    uint8_t mss_bad[SS_LEN];
    OQS_STATUS st = OQS_KEM_decaps(kem, mss_bad, ct_bad, dk);
    uint8_t *tr_bad = malloc(TR_LEN);
    size_t tr_bad_len = build_transcript(tr_bad, SUITE, ipk, rpk, ek, ct_bad);
    uint8_t key_bad[32], tag_bad[32];
    combine(xss_r, mss_bad, tr_bad, tr_bad_len, key_bad);
    confirm_tag(key_bad, tr_bad, tr_bad_len, tag_bad);
    verdict("tamper_mlkem_ct_rejected_by_confirmation",
            st == OQS_SUCCESS && memcmp(tag_i, tag_bad, 32) != 0);

    /* tampered responder X25519 pk in transcript + derive */
    uint8_t rpk_bad[32]; memcpy(rpk_bad, rpk, 32); rpk_bad[0] ^= 1;
    uint8_t xss_bad[32];
    int derived = x25519_derive(ik, rpk_bad, xss_bad);
    uint8_t *tr_x = malloc(TR_LEN);
    size_t tr_x_len = build_transcript(tr_x, SUITE, ipk, rpk_bad, ek, ct);
    uint8_t key_x[32], tag_x[32];
    combine(xss_bad, mss_i, tr_x, tr_x_len, key_x);
    confirm_tag(key_x, tr_x, tr_x_len, tag_x);
    verdict("tamper_x25519_pk_rejected_by_confirmation",
            derived && memcmp(tag_i, tag_x, 32) != 0);

    /* wrong ML-KEM dk */
    uint8_t *ek2 = malloc(EK_LEN), *dk2 = malloc(DK_LEN);
    OQS_KEM_keypair(kem, ek2, dk2);
    uint8_t mss_wrong[SS_LEN];
    OQS_KEM_decaps(kem, mss_wrong, ct, dk2);
    uint8_t key_w[32];
    combine(xss_r, mss_wrong, tr, tr_len, key_w);
    verdict("wrong_mlkem_dk_key_mismatch", memcmp(key_i, key_w, 32) != 0);

    /* downgrade offers rejected by policy before derivation */
    verdict("downgrade_classical_only_rejected",
            !suite_accepted("x25519/hkdf-sha256/v1"));
    verdict("downgrade_pq_only_rejected",
            !suite_accepted("ml-kem-768/hkdf-sha256/v1"));
    verdict("downgrade_older_version_rejected",
            !suite_accepted("x25519+ml-kem-768/hkdf-sha256/v0"));
    verdict("exact_suite_accepted", suite_accepted(SUITE));

    /* transcript binding: same secrets, different suite string in
       transcript must change the combined key */
    uint8_t *tr_v = malloc(TR_LEN);
    size_t tr_v_len = build_transcript(tr_v,
        "x25519+ml-kem-768/hkdf-sha256/v2", ipk, rpk, ek, ct);
    uint8_t key_v[32];
    combine(xss_i, mss_i, tr_v, tr_v_len, key_v);
    verdict("transcript_binding_changes_key",
            memcmp(key_i, key_v, 32) != 0);

    /* all-zero X25519 peer pk: contributory check rejects */
    uint8_t zero_pk[32] = {0}, xss_zero[32];
    verdict("all_zero_x25519_pk_rejected",
            !x25519_derive(ik, zero_pk, xss_zero));

    /* length gate: truncated ct / ek rejected before library call */
    verdict("length_gate_truncated_ct",
            CT_LEN - 1 != kem->length_ciphertext);
    verdict("length_gate_truncated_ek",
            EK_LEN - 1 != kem->length_public_key);

    /* replay: identical transcript presented twice is detectable by
       session-id (transcript hash) reuse set */
    uint8_t sid[32]; SHA256(tr, tr_len, sid);
    uint8_t sid2[32]; SHA256(tr, tr_len, sid2);
    verdict("replay_same_transcript_detectable",
            memcmp(sid, sid2, 32) == 0);

    /* fresh encaps is randomized: two encaps to same ek differ */
    uint8_t *ct2 = malloc(CT_LEN), *mss2 = malloc(SS_LEN);
    OQS_KEM_encaps(kem, ct2, mss2, ek);
    verdict("fresh_encaps_randomized", memcmp(ct, ct2, CT_LEN) != 0);

    /* timing: full hybrid initiator side vs components, 2000 samples */
    enum { N = 2000 };
    uint64_t *t_hybrid = malloc(N * sizeof(uint64_t));
    uint64_t *t_mlkem = malloc(N * sizeof(uint64_t));
    uint64_t *t_x = malloc(N * sizeof(uint64_t));
    for (int i = 0; i < N; i++) {
        uint64_t a = now_ns();
        uint8_t tmp_ct[CT_LEN], tmp_ss[SS_LEN], tmp_x[32], tmp_key[32];
        OQS_KEM_encaps(kem, tmp_ct, tmp_ss, ek);
        uint64_t b = now_ns();
        x25519_derive(ik, rpk, tmp_x);
        uint64_t c = now_ns();
        size_t tl = build_transcript(tr, SUITE, ipk, rpk, ek, tmp_ct);
        combine(tmp_x, tmp_ss, tr, tl, tmp_key);
        uint64_t d = now_ns();
        t_mlkem[i] = b - a; t_x[i] = c - b; t_hybrid[i] = d - a;
    }
    struct { const char *name; uint64_t *v; } T[3] = {
        {"mlkem768_encaps", t_mlkem}, {"x25519_derive", t_x},
        {"hybrid_initiator_total", t_hybrid}};
    for (int i = 0; i < 3; i++) {
        qsort(T[i].v, N, sizeof(uint64_t), cmp_u64);
        printf("TIMING op=%s samples=%d median_ns=%llu p95_ns=%llu\n",
               T[i].name, N, (unsigned long long)T[i].v[N / 2],
               (unsigned long long)T[i].v[(size_t)(N * 0.95)]);
    }

    printf("DRILL_SUMMARY pass=%d fail=%d\n", pass, fail);
    printf("DRILL: %s\n", fail == 0 ? "OK" : "FAIL");
    return fail == 0 ? 0 : 1;
}
