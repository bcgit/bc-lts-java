//
// The ARM hardware entropy bridge: RNDR and RNDRRS, the FEAT_RNG system
// registers. It is the counterpart of intel/jni/rand_jni.c and keeps the same
// contract, check for check and message for message, with the instruction names
// changed:
//
//   setting   Intel     ARM
//   SEED      RDSEED    RNDRRS   useSeed == true
//   RAND      RDRAND    RNDR     useSeed == false
//
// RNDR returns 64 bits from the CPU's DRBG. RNDRRS returns 64 bits from the same
// DRBG after it has been reseeded from the true random source for this read.
//

#include "org_bouncycastle_crypto_NativeEntropySource.h"
#include "stdint.h"
#include "../../jniutil/bytearrays.h"
#include "../../jniutil/exceptions.h"
#include "../util/util.h"
#include "rng_detect.h"
#include <string.h>


#define RAND_MOD 8

//
// The retry budget for the hardware entropy sources comes from the java layer.
// See NativeServices.getMaxRNGRetries() and the property
// org.bouncycastle.native.rand.max_retries. A max_retries of 0 means retry
// without limit. The default of 1500 is the Intel one.
//
// RNDR rarely declines. RNDRRS declines routinely, because each read waits on a
// reseed: on a Neoverse V2 it delivers a word about every 2.6 microseconds, a
// tight loop sees about 20 declined reads for each one that succeeds, and the
// longest run seen was 411 with one thread and 766 with four contending.
//
// An unbounded retry spins forever on a genuine hardware failure, which is what
// the bounded default prevents.
//

//
// Cached support for FEAT_RNG.
//
// seedBuffer takes useSeed from its caller, so the java-side service selection is
// not by itself a guarantee that the registers exist on this CPU. Reading RNDR or
// RNDRRS without FEAT_RNG raises an undefined instruction exception, which kills
// the JVM instead of throwing. Re-check here, from a one-time read of the
// operating system's answer.
//
// Any racing first call computes the same value and stores it, so the relaxed
// atomic accesses keep the fast path free without introducing a data race.
//
#define RAND_SUPPORT_UNKNOWN 0
#define RAND_SUPPORT_YES     1
#define RAND_SUPPORT_NO      2

static int rngSupport = RAND_SUPPORT_UNKNOWN;

static int hardwareSupports(void) {
    int cached = __atomic_load_n(&rngSupport, __ATOMIC_RELAXED);

    if (cached == RAND_SUPPORT_UNKNOWN) {
        cached = bc_arm_has_rng() ? RAND_SUPPORT_YES : RAND_SUPPORT_NO;
        __atomic_store_n(&rngSupport, cached, __ATOMIC_RELAXED);
    }

    return cached == RAND_SUPPORT_YES;
}

//
// One read of RNDR (S3_3_C2_C4_0) or RNDRRS (S3_3_C2_C4_1). Returns 1 with the
// value in *val, or 0 where the source declined, in which case the register
// reads as zero and the Z flag is set.
//
// The registers are named by encoding so that this file assembles at the
// variant-wide -march floor, and with toolchains that predate armv8.5-a. The
// read is safe only behind hardwareSupports().
//
static inline int rng_read_64(uint64_t *val, int use_seed) {
    uint64_t v;
    uint64_t ok;

    if (use_seed) {
        __asm__ volatile("mrs %0, s3_3_c2_c4_1\n\tcset %1, ne" : "=r"(v), "=r"(ok) : : "cc");
    } else {
        __asm__ volatile("mrs %0, s3_3_c2_c4_0\n\tcset %1, ne" : "=r"(v), "=r"(ok) : : "cc");
    }

    *val = v;

    return ok != 0;
}

//
// Fill one 64-bit word from the hardware RNG: one initial attempt, then up to
// max_retries more. Returns 1 on success, 0 if the source did not produce a
// value inside the budget.
//
static int rand_step_64(uint64_t *val, int use_seed, int32_t max_retries) {
    // The caller rejects a negative max_retries before this point, so the cast
    // cannot turn into a huge budget.
    const uint64_t budget = (uint64_t) max_retries;
    uint64_t retries = 0;

    for (;;) {
        if (rng_read_64(val, use_seed)) {
            return 1;
        }

        // max_retries of 0 means retry without limit.
        if (max_retries != 0 && ++retries > budget) {
            *val = 0;
            return 0;
        }

        // The spin-wait hint, in the place of the Intel pause instruction. isb
        // rather than yield, which is a no-op on the cores that have FEAT_RNG.
        __asm__ volatile("isb");
    }
}

/*
 * Class:     org_bouncycastle_crypto_NativeEntropySource
 * Method:    isPredictionResistant
 * Signature: ()Z
 */
JNIEXPORT jboolean JNICALL Java_org_bouncycastle_crypto_NativeEntropySource_isPredictionResistant
        (JNIEnv *env, jobject jo) {
    return JNI_TRUE;
}

/*
 * Class:     org_bouncycastle_crypto_NativeEntropySource
 * Method:    modulus
 * Signature: ()I
 */
JNIEXPORT jint JNICALL Java_org_bouncycastle_crypto_NativeEntropySource_modulus
        (JNIEnv *env, jobject jo) {
    return RAND_MOD;
}

/*
 * Class:     org_bouncycastle_crypto_NativeEntropySource
 * Method:    seedBuffer
 * Signature: ([BZI)V
 */
JNIEXPORT void JNICALL Java_org_bouncycastle_crypto_NativeEntropySource_seedBuffer
        (JNIEnv *env, jobject jo, jbyteArray buf_, jboolean useSeed, jint maxRetries) {

    java_bytearray_ctx buf;
    const int use_seed = (useSeed == JNI_TRUE);

    init_bytearray_ctx(&buf);

    if (!load_bytearray_ctx(&buf, env, buf_)) {
        throw_java_invalid_state(env, "unable to obtain ptr to valid array");
        return;
    }

    if (buf.bytearray == NULL) {
        throw_java_NPE(env, "array cannot be null");
        goto exit;
    }

    if (buf.size % RAND_MOD != 0) {
        throw_java_illegal_argument(env, "array must be multiple of modulus");
        goto exit;
    }

    //
    // The sign check sits before the cast to uint64_t in rand_step_64: a negative
    // jint cast to an unsigned type becomes huge-but-positive, and Integer.MIN_VALUE
    // would turn into a budget of about 1.8e19 rather than a rejection.
    //
    // It also sits before the hardwareSupports gate and before the memzero, so a
    // rejected call reports the same on every CPU and leaves the caller's buffer
    // untouched.
    //
    if (maxRetries < 0) {
        throw_java_illegal_argument(env, "maxRetries must be >= 0");
        goto exit;
    }

    //
    // Re-check the register this call is about to read. Reject before the
    // caller's buffer is touched, so a rejected call leaves it unchanged.
    //
    if (!hardwareSupports()) {
        throw_java_invalid_state(env, use_seed
                ? "RNDRRS is not supported by this CPU"
                : "RNDR is not supported by this CPU");
        goto exit;
    }

    // Clear on the way in. Use memzero (un-elidable) rather than memset.
    memzero(buf.bytearray, buf.size);

    size_t count = buf.size / RAND_MOD;

    uint64_t val = 0;

    for (size_t i = 0; i < count; i++) {
        if (!rand_step_64(&val, use_seed, maxRetries)) {
            // The hardware RNG exhausted its budget. Drop any partial entropy
            // already written so the caller does not observe a partly-filled
            // buffer alongside the exception. Use memzero (un-elidable) rather
            // than memset.
            memzero(buf.bytearray, buf.size);
            val = 0;
            throw_java_invalid_state(env, use_seed
                    ? "RNDRRS persistently failed to produce entropy"
                    : "RNDR persistently failed to produce entropy");
            goto exit;
        }
        memcpy(buf.bytearray + i * sizeof(val), &val, sizeof(val));
    }

    val = 0;

    exit:
    release_bytearray_ctx_secret_output(&buf);

}
