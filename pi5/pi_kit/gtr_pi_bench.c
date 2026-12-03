/*
 * gtr_pi_bench.c - in-process crypto microbenchmarks for GT-R on Raspberry Pi 5
 *
 * Build against OpenSSL >= 3.5 (ML-KEM / ML-DSA), e.g. /opt/gtr-openssl-4.0.2:
 *   make OPENSSL_PREFIX=/opt/gtr-openssl-4.0.2
 *
 * Modes:
 *   ./gtr_pi_bench micro [iters] [warmup] [mldsa_name]   -> JSON on stdout
 *   ./gtr_pi_bench loop <op> <seconds> [mldsa_name]      -> JSON on stdout (for energy runs)
 *   ./gtr_pi_bench schedule <T> <outdir>                 -> JSON on stdout, writes key files
 *
 * ops: mlkem_keygen mlkem_encaps mlkem_decaps mldsa_sign mldsa_verify hkdf32 hmac_sha256 ff8 idle
 *
 * The ff8 tick uses the same compact JSON HKDF info as the GT-R Python reference.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <errno.h>
#include <sys/stat.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/err.h>
#include <openssl/crypto.h>
#include <openssl/opensslv.h>

#define MLKEM_NAME "ML-KEM-768"
#define DEFAULT_MLDSA "ML-DSA-65"

static const char *g_mldsa = DEFAULT_MLDSA;

static void die(const char *what)
{
    fprintf(stderr, "error: %s\n", what);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* ---------------- primitives ---------------- */

static EVP_PKEY *keygen_by_name(const char *name)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    if (ctx == NULL) die("EVP_PKEY_CTX_new_from_name (is OpenSSL >= 3.5 loaded?)");
    if (EVP_PKEY_keygen_init(ctx) <= 0) die("keygen_init");
    if (EVP_PKEY_generate(ctx, &pkey) <= 0) die("generate");
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static void mlkem_encaps(EVP_PKEY *pk, unsigned char *ct, size_t *ctlen,
                         unsigned char *ss, size_t *sslen)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL);
    if (ctx == NULL || EVP_PKEY_encapsulate_init(ctx, NULL) <= 0) die("encapsulate_init");
    if (EVP_PKEY_encapsulate(ctx, ct, ctlen, ss, sslen) <= 0) die("encapsulate");
    EVP_PKEY_CTX_free(ctx);
}

static void mlkem_decaps(EVP_PKEY *sk, const unsigned char *ct, size_t ctlen,
                         unsigned char *ss, size_t *sslen)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, sk, NULL);
    if (ctx == NULL || EVP_PKEY_decapsulate_init(ctx, NULL) <= 0) die("decapsulate_init");
    if (EVP_PKEY_decapsulate(ctx, ss, sslen, ct, ctlen) <= 0) die("decapsulate");
    EVP_PKEY_CTX_free(ctx);
}

static size_t mldsa_sign(EVP_PKEY *sk, const unsigned char *msg, size_t msglen,
                         unsigned char *sig, size_t sigcap)
{
    size_t siglen = sigcap;
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    if (m == NULL || EVP_DigestSignInit_ex(m, NULL, NULL, NULL, NULL, sk, NULL) <= 0)
        die("DigestSignInit (ML-DSA)");
    if (EVP_DigestSign(m, sig, &siglen, msg, msglen) <= 0) die("DigestSign (ML-DSA)");
    EVP_MD_CTX_free(m);
    return siglen;
}

static void mldsa_verify(EVP_PKEY *pk, const unsigned char *msg, size_t msglen,
                         const unsigned char *sig, size_t siglen)
{
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    if (m == NULL || EVP_DigestVerifyInit_ex(m, NULL, NULL, NULL, NULL, pk, NULL) <= 0)
        die("DigestVerifyInit (ML-DSA)");
    if (EVP_DigestVerify(m, sig, siglen, msg, msglen) != 1) die("DigestVerify failed");
    EVP_MD_CTX_free(m);
}

static EVP_KDF *g_hkdf = NULL;

static void hkdf32(const unsigned char *salt, size_t saltlen,
                   const unsigned char *ikm, size_t ikmlen,
                   const unsigned char *info, size_t infolen,
                   unsigned char out[32])
{
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(g_hkdf);
    OSSL_PARAM p[5], *q = p;
    if (kctx == NULL) die("KDF_CTX_new");
    *q++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0);
    *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikmlen);
    *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, saltlen);
    *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, infolen);
    *q = OSSL_PARAM_construct_end();
    if (EVP_KDF_derive(kctx, out, 32, p) <= 0) die("HKDF derive");
    EVP_KDF_CTX_free(kctx);
}

static void hmac_sha256(const unsigned char *key, size_t keylen,
                        const unsigned char *data, size_t datalen, unsigned char out[32])
{
    size_t outlen = 0;
    if (EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, key, keylen,
                  data, datalen, out, 32, &outlen) == NULL || outlen != 32)
        die("HMAC");
}

/* Matches _canon(("gt-r-tick", epoch)) in reauth_demo.py for integer epochs. */
static void tick_kdf(unsigned char ck[32], uint32_t next_epoch)
{
    static const unsigned char salt[] = "qartz-reauth";
    char info[40];
    unsigned char out[32];
    int len = snprintf(info, sizeof(info), "[\"gt-r-tick\",%lu]", (unsigned long)next_epoch);
    if (len < 0 || (size_t)len >= sizeof(info)) die("tick info encoding");
    hkdf32(salt, sizeof(salt) - 1, ck, 32, (const unsigned char *)info, (size_t)len, out);
    memcpy(ck, out, 32);
    OPENSSL_cleanse(out, sizeof(out));
}

/* ---------------- benchmark harness ---------------- */

typedef struct {
    EVP_PKEY *kem;            /* ML-KEM-768 keypair */
    unsigned char ct[2048];
    size_t ctlen;
    EVP_PKEY *dsa;            /* ML-DSA keypair */
    unsigned char sig[8192];
    size_t siglen;
    unsigned char msg[64];
    unsigned char key32[32];
    unsigned char ck[32];
    int have_dsa;
} fixture_t;

static void fixture_init(fixture_t *f, int need_dsa)
{
    unsigned char ss[64];
    size_t sslen = sizeof(ss);
    memset(f, 0, sizeof(*f));
    for (size_t i = 0; i < sizeof(f->msg); i++) f->msg[i] = (unsigned char)i;
    for (size_t i = 0; i < 32; i++) f->key32[i] = (unsigned char)(0xA0 + i);
    memcpy(f->ck, f->key32, 32);
    f->kem = keygen_by_name(MLKEM_NAME);
    f->ctlen = sizeof(f->ct);
    mlkem_encaps(f->kem, f->ct, &f->ctlen, ss, &sslen);
    if (need_dsa) {
        f->dsa = keygen_by_name(g_mldsa);
        f->siglen = mldsa_sign(f->dsa, f->msg, sizeof(f->msg), f->sig, sizeof(f->sig));
        f->have_dsa = 1;
    }
}

static int run_op(const char *op, fixture_t *f)
{
    unsigned char ss[64], out[32], ct[2048];
    size_t sslen = sizeof(ss), ctlen = sizeof(ct);

    if (strcmp(op, "mlkem_keygen") == 0) {
        EVP_PKEY *k = keygen_by_name(MLKEM_NAME);
        EVP_PKEY_free(k);
    } else if (strcmp(op, "mlkem_encaps") == 0) {
        mlkem_encaps(f->kem, ct, &ctlen, ss, &sslen);
    } else if (strcmp(op, "mlkem_decaps") == 0) {
        mlkem_decaps(f->kem, f->ct, f->ctlen, ss, &sslen);
    } else if (strcmp(op, "mldsa_sign") == 0) {
        unsigned char sig[8192];
        mldsa_sign(f->dsa, f->msg, sizeof(f->msg), sig, sizeof(sig));
    } else if (strcmp(op, "mldsa_verify") == 0) {
        mldsa_verify(f->dsa, f->msg, sizeof(f->msg), f->sig, f->siglen);
    } else if (strcmp(op, "hkdf32") == 0) {
        static const unsigned char salt[] = "qartz-reauth";
        hkdf32(salt, sizeof(salt) - 1, f->key32, 32, (const unsigned char *)"pre", 3, out);
    } else if (strcmp(op, "hmac_sha256") == 0) {
        hmac_sha256(f->key32, 32, f->msg, 32, out);
    } else if (strcmp(op, "ff8") == 0) {
        memcpy(out, f->ck, sizeof(out));
        for (uint32_t e = 0; e < 8; e++) tick_kdf(out, e + 1);
    } else if (strcmp(op, "idle") == 0) {
        struct timespec ts = {0, 1000000}; /* 1 ms sleep: used only as a control */
        nanosleep(&ts, NULL);
    } else {
        return -1;
    }
    OPENSSL_cleanse(ss, sizeof(ss));
    OPENSSL_cleanse(out, sizeof(out));
    return 0;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void print_stats(const char *op, uint64_t *t, int n, int last)
{
    double sum = 0;
    for (int i = 0; i < n; i++) sum += (double)t[i];
    qsort(t, (size_t)n, sizeof(uint64_t), cmp_u64);
    double median = (n % 2) ? (double)t[n / 2] : ((double)t[n / 2 - 1] + (double)t[n / 2]) / 2.0;
    int p95i = (int)((95 * (long)n + 99) / 100) - 1; /* nearest-rank */
    if (p95i < 0) p95i = 0;
    printf("    \"%s\": {\"n\": %d, \"median_us\": %.3f, \"p95_us\": %.3f, "
           "\"mean_us\": %.3f, \"min_us\": %.3f, \"max_us\": %.3f}%s\n",
           op, n, median / 1e3, (double)t[p95i] / 1e3, sum / n / 1e3,
           (double)t[0] / 1e3, (double)t[n - 1] / 1e3, last ? "" : ",");
}

static void mode_micro(int iters, int warmup)
{
    const char *ops[] = {"mlkem_keygen", "mlkem_encaps", "mlkem_decaps",
                         "mldsa_sign", "mldsa_verify", "hkdf32", "hmac_sha256", "ff8"};
    const int nops = (int)(sizeof(ops) / sizeof(ops[0]));
    fixture_t f;
    uint64_t *t = malloc(sizeof(uint64_t) * (size_t)iters);
    if (t == NULL) die("malloc");
    fixture_init(&f, 1);

    printf("{\n  \"tool\": \"gtr_pi_bench\",\n  \"openssl\": \"%s\",\n"
           "  \"mlkem\": \"%s\",\n  \"mldsa\": \"%s\",\n"
           "  \"iters\": %d,\n  \"warmup\": %d,\n"
           "  \"note\": \"times include EVP context creation and init per operation\",\n"
           "  \"results\": {\n",
           OpenSSL_version(OPENSSL_VERSION), MLKEM_NAME, g_mldsa, iters, warmup);
    for (int k = 0; k < nops; k++) {
        for (int i = 0; i < warmup; i++) run_op(ops[k], &f);
        for (int i = 0; i < iters; i++) {
            uint64_t a = now_ns();
            run_op(ops[k], &f);
            t[i] = now_ns() - a;
        }
        print_stats(ops[k], t, iters, k == nops - 1);
        fflush(stdout);
    }
    printf("  }\n}\n");
    free(t);
}

static void mode_loop(const char *op, double seconds)
{
    fixture_t f;
    int need_dsa = (strncmp(op, "mldsa", 5) == 0);
    fixture_init(&f, need_dsa);
    for (int i = 0; i < 50; i++) run_op(op, &f); /* warmup */
    uint64_t start = now_ns(), limit = (uint64_t)(seconds * 1e9), iters = 0, el = 0;
    do {
        if (run_op(op, &f) != 0) die("unknown op");
        iters++;
        el = now_ns() - start;
    } while (el < limit);
    printf("{\"mode\": \"loop\", \"op\": \"%s\", \"iters\": %llu, \"elapsed_s\": %.6f, "
           "\"per_op_us\": %.3f, \"start_monotonic_ns\": %llu}\n",
           op, (unsigned long long)iters, el / 1e9, (double)el / 1e3 / (double)iters,
           (unsigned long long)start);
}

static size_t get_octets(EVP_PKEY *k, const char *param, unsigned char *buf, size_t cap)
{
    size_t len = 0;
    if (EVP_PKEY_get_octet_string_param(k, param, buf, cap, &len) != 1) return 0;
    return len;
}

static void mode_schedule(int T, const char *outdir)
{
    char path[1024];
    unsigned char buf[8192];
    size_t sk_total = 0, pk_total = 0, seed_total = 0;
    uint64_t *t = malloc(sizeof(uint64_t) * (size_t)T);
    if (t == NULL) die("malloc");
    if (T < 1 || T > 65536) die("invalid schedule size");
    if (mkdir(outdir, 0700) != 0) die("create new private schedule directory");

    snprintf(path, sizeof(path), "%s/fskem_sk_expanded.bin", outdir);
    FILE *fsk = fopen(path, "wb");
    snprintf(path, sizeof(path), "%s/fskem_pk.bin", outdir);
    FILE *fpk = fopen(path, "wb");
    snprintf(path, sizeof(path), "%s/fskem_sk_seed.bin", outdir);
    FILE *fsd = fopen(path, "wb");
    if (!fsk || !fpk || !fsd) die("open output files");

    uint64_t start = now_ns();
    for (int e = 0; e < T; e++) {
        uint64_t a = now_ns();
        EVP_PKEY *k = keygen_by_name(MLKEM_NAME);
        t[e] = now_ns() - a;
        size_t n;
        n = get_octets(k, OSSL_PKEY_PARAM_PRIV_KEY, buf, sizeof(buf));
        if (n == 0) die("export private key");
        if (n != 2400 || fwrite(buf, 1, n, fsk) != n) die("write expanded key");
        sk_total += n;
        n = get_octets(k, OSSL_PKEY_PARAM_PUB_KEY, buf, sizeof(buf));
        if (n == 0) die("export public key");
        if (n != 1184 || fwrite(buf, 1, n, fpk) != n) die("write public key");
        pk_total += n;
        n = get_octets(k, "seed", buf, sizeof(buf)); /* ML-KEM (d,z) seed, may be unavailable */
        if (n > 0) {
            if (n != 64 || fwrite(buf, 1, n, fsd) != n) die("write seed");
            seed_total += n;
        }
        OPENSSL_cleanse(buf, sizeof(buf));
        EVP_PKEY_free(k);
    }
    if (fclose(fsk) != 0 || fclose(fpk) != 0 || fclose(fsd) != 0)
        die("close schedule files");
    uint64_t total = now_ns() - start;

    printf("{\n  \"mode\": \"schedule\",\n  \"T\": %d,\n  \"openssl\": \"%s\",\n"
           "  \"total_s_including_export_and_write\": %.6f,\n"
           "  \"sk_expanded_bytes\": %zu,\n  \"pk_bytes\": %zu,\n  \"sk_seed_bytes\": %zu,\n"
           "  \"keygen_only\": ",
           T, OpenSSL_version(OPENSSL_VERSION), total / 1e9, sk_total, pk_total, seed_total);
    {
        double sum = 0;
        for (int i = 0; i < T; i++) sum += (double)t[i];
        qsort(t, (size_t)T, sizeof(uint64_t), cmp_u64);
        double median = (T % 2) ? (double)t[T / 2] : ((double)t[T / 2 - 1] + (double)t[T / 2]) / 2.0;
        int p95i = (int)((95 * (long)T + 99) / 100) - 1;
        if (p95i < 0) p95i = 0;
        printf("{\"median_us\": %.3f, \"p95_us\": %.3f, \"sum_s\": %.6f}\n}\n",
               median / 1e3, (double)t[p95i] / 1e3, sum / 1e9);
    }
    fprintf(stderr, "NOTE: %s contains secret key material for benchmarking only; delete it after measuring sizes.\n", outdir);
    free(t);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr,
                "usage:\n  %s micro [iters=1000] [warmup=100] [mldsa=ML-DSA-65]\n"
                "  %s loop <op> <seconds> [mldsa=ML-DSA-65]\n"
                "  %s schedule <T> <outdir>\n", argv[0], argv[0], argv[0]);
        return 2;
    }
    g_hkdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (g_hkdf == NULL) die("fetch HKDF");

    if (strcmp(argv[1], "tick-vector") == 0) {
        unsigned char ck[32];
        for (unsigned i = 0; i < sizeof(ck); i++) ck[i] = (unsigned char)i;
        for (uint32_t e = 1; e <= 8; e++) tick_kdf(ck, e);
        for (unsigned i = 0; i < sizeof(ck); i++) printf("%02x", ck[i]);
        putchar('\n');
    } else if (strcmp(argv[1], "micro") == 0) {
        int iters = argc > 2 ? atoi(argv[2]) : 1000;
        int warmup = argc > 3 ? atoi(argv[3]) : 100;
        if (argc > 4) g_mldsa = argv[4];
        if (iters < 1) iters = 1;
        mode_micro(iters, warmup);
    } else if (strcmp(argv[1], "loop") == 0 && argc >= 4) {
        if (argc > 4) g_mldsa = argv[4];
        mode_loop(argv[2], atof(argv[3]));
    } else if (strcmp(argv[1], "schedule") == 0 && argc >= 4) {
        mode_schedule(atoi(argv[2]), argv[3]);
    } else {
        fprintf(stderr, "bad arguments\n");
        return 2;
    }
    EVP_KDF_free(g_hkdf);
    return 0;
}
