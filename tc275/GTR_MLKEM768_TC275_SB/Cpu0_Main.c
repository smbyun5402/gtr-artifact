/*\title Individual ML-KEM-768 costs on TC275
 * \name GTR_MLKEM768_TC275_SB
 * \version V0.1
 * \board hitex ShieldBuddy, KIT_AURIX_TC275_ARD_SB, TC27xTP_D-Step
 * \description On-chip single-core ML-KEM benchmark. Boot headers omitted.
 */
#include "gtr_platform.h"
#include "IfxScuWdt.h"
#include "IfxScuCcu.h"
#include "IfxScu_reg.h"
#include "IfxCpu_reg.h"
#include "Crypto/mlkem/mlkem_native.h"
#include "Crypto/mlkem/src/fips202/fips202.h"
#include "gtr_kat_vectors.h"
#include <string.h>
/* The internal FIPS202 header cleans up the public namespace helper macros.
   Bind to the public symbols declared by our pinned, fixed configuration. */
#define crypto_kem_keypair_derand gtr_tc275_mlkem_keypair_derand
#define crypto_kem_enc_derand gtr_tc275_mlkem_enc_derand
#define crypto_kem_dec gtr_tc275_mlkem_dec
#define GTR_STRINGIFY_INNER(x) #x
#define GTR_STRINGIFY(x) GTR_STRINGIFY_INNER(x)

IfxCpu_syncEvent g_cpuSyncEvent = 0;
static unsigned char public_key[1184], secret_key[2400], ciphertext[1088];
static unsigned char shared_enc[32], shared_dec[32], coins[64], digest[32];
static const char *const operations[] = {"keygen", "encaps", "decaps"};
static unsigned long test_rng = 0x47545223u;
static unsigned int successes, failures;

static void test_coins(void)
{
    unsigned int i;
    /* Deterministic test input generator only. Never operational randomness. */
    for (i = 0; i < sizeof(coins); ++i) {
        test_rng ^= test_rng << 13;
        test_rng ^= test_rng >> 17;
        test_rng ^= test_rng << 5;
        coins[i] = (unsigned char)test_rng;
    }
}

static int same_hash(const unsigned char *value, unsigned int bytes,
                     const unsigned char *expected)
{
    mlk_sha3_256(digest, value, bytes);
    return memcmp(digest, expected, 32) == 0;
}

static int known_answer_tests(void)
{
    int ok;
    ok = crypto_kem_keypair_derand(public_key, secret_key, kat_keygen_coins) == 0;
    ok = ok && same_hash(public_key, sizeof(public_key), kat_keygen_pk_hash);
    ok = ok && same_hash(secret_key, sizeof(secret_key), kat_keygen_sk_hash);
    gtr_log("KAT,keygen,%s", ok ? "PASS" : "FAIL");
    if (!ok) return 0;
    ok = crypto_kem_enc_derand(ciphertext, shared_enc, kat_enc_pk, kat_enc_coins) == 0;
    ok = ok && same_hash(ciphertext, sizeof(ciphertext), kat_enc_ct_hash);
    ok = ok && same_hash(shared_enc, 32, kat_enc_ss_hash);
    gtr_log("KAT,encaps,%s", ok ? "PASS" : "FAIL");
    if (!ok) return 0;
    ok = crypto_kem_dec(shared_dec, kat_dec_ct, kat_dec_sk_public_test_vector) == 0;
    ok = ok && same_hash(shared_dec, 32, kat_dec_ss_hash);
    gtr_log("KAT,decaps,%s", ok ? "PASS" : "FAIL");
    if (!ok) return 0;
    ok = crypto_kem_enc_derand(ciphertext, shared_enc, public_key, kat_enc_coins) == 0;
    ok = ok && crypto_kem_dec(shared_dec, ciphertext, secret_key) == 0;
    ok = ok && memcmp(shared_enc, shared_dec, 32) == 0;
    gtr_log("SHARED_SECRET_MATCH,%s", ok ? "PASS" : "FAIL");
    return ok;
}

static int prepare_input(unsigned int operation)
{
    test_coins();
    if (operation == 0) return 1;
    if (crypto_kem_keypair_derand(public_key, secret_key, coins) != 0) return 0;
    test_coins();
    if (operation == 2 && crypto_kem_enc_derand(ciphertext, shared_enc, public_key, coins) != 0)
        return 0;
    return 1;
}

static int perform_operation(unsigned int operation)
{
    if (operation == 0) return crypto_kem_keypair_derand(public_key, secret_key, coins);
    if (operation == 1) return crypto_kem_enc_derand(ciphertext, shared_enc, public_key, coins);
    return crypto_kem_dec(shared_dec, ciphertext, secret_key);
}

static int validate_answer(unsigned int operation)
{
    if (operation == 0 && crypto_kem_enc_derand(ciphertext, shared_enc, public_key, coins) != 0)
        return 0;
    if (operation != 2 && crypto_kem_dec(shared_dec, ciphertext, secret_key) != 0)
        return 0;
    return memcmp(shared_enc, shared_dec, 32) == 0;
}

static int measured_trial(unsigned int operation, unsigned int batch, unsigned int iteration)
{
    uint64 stm_start, stm_end;
    uint32 ccnt_start, ccnt_end, ccnt_delta, used, guard, icr;
    int rc, valid, painted;
    boolean interrupts;
    gtr_trial_context[0] = operation;
    gtr_trial_context[1] = batch;
    gtr_trial_context[2] = iteration;
    gtr_trial_context[3] = 1;
    gtr_log("BEGIN,%s,%u,%u", operations[operation], batch, iteration);
    if (!prepare_input(operation)) {
        ++failures;
        gtr_log("FAIL,%s,%u,%u,input_preparation", operations[operation], batch, iteration);
        return 0;
    }
    interrupts = IfxCpu_disableInterrupts();
    painted = gtr_stack_paint();
    if (!painted) {
        IfxCpu_restoreInterrupts(interrupts);
        ++failures;
        gtr_log("FAIL,%s,%u,%u,stack_bounds", operations[operation], batch, iteration);
        return 0;
    }
    IfxCpu_resetAndStartCounters(IfxCpu_CounterMode_normal);
    icr = __mfcr(CPU_ICR);
    __dsync(); __isync();
    stm_start = IfxStm_get(&MODULE_STM0);
    ccnt_start = __mfcr(CPU_CCNT);
    rc = perform_operation(operation);
    ccnt_end = __mfcr(CPU_CCNT);
    stm_end = IfxStm_get(&MODULE_STM0);
    IfxCpu_setPerformanceCountersEnableBit(0);
    used = gtr_stack_used();
    guard = gtr_stack_guard_ok();
    IfxCpu_restoreInterrupts(interrupts);
    ccnt_delta = ((ccnt_end & 0x7FFFFFFFu) - (ccnt_start & 0x7FFFFFFFu)) & 0x7FFFFFFFu;
    valid = rc == 0 && painted && guard && validate_answer(operation);
    if (valid) ++successes; else ++failures;
    gtr_trial_context[3] = 0;
    gtr_log("T,%s,%u,%u,%llu,%llu,%llu,%lu,%lu,%lu,%s,%lu,%lu,%lu",
        operations[operation], batch, iteration,
        (unsigned long long)stm_start, (unsigned long long)stm_end,
        (unsigned long long)(stm_end - stm_start), (unsigned long)ccnt_start,
        (unsigned long)ccnt_end, (unsigned long)ccnt_delta, valid ? "OK" : "FAIL",
        (unsigned long)used, (unsigned long)icr, (unsigned long)((ccnt_end >> 31) & 1u));
    return valid;
}

int core0_main(void)
{
    unsigned int operation, batch, iteration;
    unsigned int endian = 1;
    IfxCpu_enableInterrupts();
    IfxScuWdt_disableCpuWatchdog(IfxScuWdt_getCpuWatchdogPassword());
    IfxScuWdt_disableSafetyWatchdog(IfxScuWdt_getSafetyWatchdogPassword());
    IfxCpu_emitEvent(&g_cpuSyncEvent);
    IfxCpu_waitEvent(&g_cpuSyncEvent, 100);
    gtr_uart_init();
    gtr_log("READY,GTR_MLKEM768_TC275_SB_v01");
    gtr_wait_for_go();
    gtr_log("RUN_BEGIN,GTR_MLKEM768_TC275_SB_v01,100,3,1000");
    gtr_log("M,board,KIT_AURIX_TC275_ARD_SB");
    gtr_log("M,core_id,%u", (unsigned int)IfxCpu_getCoreId());
    gtr_log("M,core_type,TC1.6E");
    gtr_log("M,chipid_raw,%lu", (unsigned long)MODULE_SCU.CHIPID.U);
    gtr_log("M,cpu_hz,%lu", (unsigned long)gtr_cpu_hz);
    gtr_log("M,stm_hz,%lu", (unsigned long)gtr_stm_hz);
    gtr_log("M,pllcon0,%lu", (unsigned long)MODULE_SCU.PLLCON0.U);
    gtr_log("M,pllcon1,%lu", (unsigned long)MODULE_SCU.PLLCON1.U);
    gtr_log("M,ccucon0,%lu", (unsigned long)MODULE_SCU.CCUCON0.U);
    gtr_log("M,ccucon1,%lu", (unsigned long)MODULE_SCU.CCUCON1.U);
    gtr_log("M,pcon0,%lu", (unsigned long)__mfcr(CPU_PCON0));
    gtr_log("M,dcon0,%lu", (unsigned long)__mfcr(CPU_DCON0));
    gtr_log("M,cpu0_wdtcon1,%lu", (unsigned long)MODULE_SCU.WDTCPU[0].CON1.U);
    gtr_log("M,cpu1_wdtcon1,%lu", (unsigned long)MODULE_SCU.WDTCPU[1].CON1.U);
    gtr_log("M,cpu2_wdtcon1,%lu", (unsigned long)MODULE_SCU.WDTCPU[2].CON1.U);
    gtr_log("M,safety_wdtcon1,%lu", (unsigned long)MODULE_SCU.WDTS.CON1.U);
    gtr_log("M,other_cores,watchdogs_disabled_and_parked_WAIT");
    gtr_log("M,sync_mask,%lu", (unsigned long)g_cpuSyncEvent);
    gtr_log("M,working_data_address,%lu", (unsigned long)(uintptr_t)secret_key);
    gtr_log("M,stack_pointer,%lu", (unsigned long)(uintptr_t)__get_sp());
    gtr_log("M,compiler,TASKING_" GTR_STRINGIFY(__VERSION__) "_revision_" GTR_STRINGIFY(__REVISION__));
    gtr_log("M,optimization,ADS_Release_O2_tradeoff4");
    gtr_log("M,code_memory,PFlash1_cached_alias");
    gtr_log("M,data_memory,CPU0_DSPR");
    gtr_log("M,interrupts_during_timing,ICR_IE_masked_all_maskable_interrupts");
    gtr_log("M,enabled_interrupts_outside_timing,ASCLIN3_TX8_RX4_ERR12_CPU0");
    gtr_log("M,mlkem_commit,4d69d6b0358e678e3a694ea1bb8404a41770f68e");
    gtr_log("M,rng_cost,excluded_test_coins_prepared_outside_timing");
    gtr_log("M,stack_method,A5_user_stack_highwater_including_harness_CSA_separate");
    if (*(unsigned char *)&endian != 1 || IfxCpu_getCoreId() != 0 ||
        (g_cpuSyncEvent & 7u) != 7u || !gtr_stm_hz || !gtr_cpu_hz) {
        gtr_log("FATAL,platform_validation");
        while (1) __wait();
    }
    if (!known_answer_tests()) {
        gtr_log("FATAL,functional_validation_failed_no_performance_accepted");
        while (1) __wait();
    }
    for (operation = 0; operation < 3; ++operation) {
        for (iteration = 0; iteration < 100; ++iteration) {
            gtr_trial_context[0] = operation;
            gtr_trial_context[1] = 0;
            gtr_trial_context[2] = iteration + 1;
            gtr_trial_context[3] = 2;
            gtr_log("WB,%s,%u", operations[operation], iteration + 1);
            if (!prepare_input(operation) || perform_operation(operation) != 0 || !validate_answer(operation)) {
                gtr_log("WE,%s,%u,FAIL", operations[operation], iteration + 1);
                gtr_log("FATAL,warmup_%s_%u", operations[operation], iteration + 1);
                while (1) __wait();
            }
            gtr_trial_context[3] = 0;
            gtr_log("WE,%s,%u,PASS", operations[operation], iteration + 1);
        }
        gtr_log("WARMUP,%s,100,PASS", operations[operation]);
        for (batch = 1; batch <= 3; ++batch)
            for (iteration = 1; iteration <= 1000; ++iteration)
                if (!measured_trial(operation, batch, iteration)) {
                    gtr_log("FATAL,trial_failed_stop_performance");
                    while (1) __wait();
                }
    }
    gtr_log("RUN_END,%u,%u", successes, failures);
    gtr_wipe(secret_key, sizeof(secret_key));
    gtr_wipe(shared_enc, sizeof(shared_enc));
    gtr_wipe(shared_dec, sizeof(shared_dec));
    while (1) __wait();
}
