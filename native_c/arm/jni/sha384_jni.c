//
//

#include <assert.h>
#include "org_bouncycastle_crypto_digests_SHA384NativeDigest.h"
#include "../sha/sha384.h"
#include "../../jniutil/bytearrays.h"
#include "../../jniutil/bytearraycritical.h"
#include "../../jniutil/jni_asserts.h"
#include "../util/util.h"
#include "../../encoding/digest_state.h"

/*
 * Class:     org_bouncycastle_crypto_digests_SHA384NativeDigest
 * Method:    makeNative
 * Signature: ()J
 */
JNIEXPORT jlong JNICALL Java_org_bouncycastle_crypto_digests_SHA384NativeDigest_makeNative
        (JNIEnv *env, jclass cl) {
    sha384_ctx *sha = sha384_create_ctx();
    bc_assert(sha != NULL);
    return (jlong) sha;
}

/*
 * Class:     org_bouncycastle_crypto_digests_SHA384NativeDigest
 * Method:    destroy
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_org_bouncycastle_crypto_digests_SHA384NativeDigest_destroy
        (JNIEnv *env, jclass cl, jlong ref) {

    sha384_free_ctx((sha384_ctx *) ((void *) ref));

}

/*
 * Class:     org_bouncycastle_crypto_digests_SHA384NativeDigest
 * Method:    getDigestSize
 * Signature: (J)I
 */
JNIEXPORT jint JNICALL Java_org_bouncycastle_crypto_digests_SHA384NativeDigest_getDigestSize
        (JNIEnv *env, jclass cl, jlong ref) {
    sha384_ctx *sha = (sha384_ctx *) ((void *) ref);
    bc_assert(sha != NULL);
    return (jint) sha384_getSize(sha);
}

/*
 * Class:     org_bouncycastle_crypto_digests_SHA384NativeDigest
 * Method:    update
 * Signature: (JB)V
 */
JNIEXPORT void JNICALL Java_org_bouncycastle_crypto_digests_SHA384NativeDigest_update__JB
        (JNIEnv *env, jclass cl, jlong ref, jbyte b) {
    sha384_ctx *sha = (sha384_ctx *) ((void *) ref);
    bc_assert(sha != NULL);
    sha384_update_byte(sha, (uint8_t) b);
}

/*
 * Class:     org_bouncycastle_crypto_digests_SHA384NativeDigest
 * Method:    update
 * Signature: (J[BII)V
 */
JNIEXPORT void JNICALL Java_org_bouncycastle_crypto_digests_SHA384NativeDigest_update__J_3BII
        (JNIEnv *env, jclass jc, jlong ref, jbyteArray array, jint inOff, jint len) {

    sha384_ctx *sha = (sha384_ctx *) ((void *) ref);
    bc_assert(sha != NULL);

    critical_bytearray_ctx input;
    init_critical_ctx(&input, env, array);

    uint8_t *start;


    if (!critical_not_null(&input, "input was null", env)) {
        goto exit;
    }


    // Does length and negative inputs assertions
    if (!critical_offset_and_len_are_in_range(&input, inOff, len, env)) {
        goto exit;
    }

    if (!load_critical_ctx(&input)) {
        throw_java_invalid_state(env, "unable to obtain ptr to valid input array");
        goto exit;
    }


    start = input.critical + inOff;
    sha384_update(sha, start, (size_t) len);


    exit:
    release_critical_ctx(&input);

}

/*
 * Class:     org_bouncycastle_crypto_digests_SHA384NativeDigest
 * Method:    doFinal
 * Signature: (J[BI)I
 */
JNIEXPORT jint JNICALL Java_org_bouncycastle_crypto_digests_SHA384NativeDigest_doFinal
        (JNIEnv *env, jclass jc, jlong ref, jbyteArray array, jint offset) {

    sha384_ctx *sha = (sha384_ctx *) ((void *) ref);
    bc_assert(sha != NULL);

    java_bytearray_ctx out;
    init_bytearray_ctx(&out);
    jint outLen = 0;
    int64_t remaining;

    if (!load_bytearray_ctx(&out, env, array)) {
        throw_java_invalid_state(env, "unable to obtain ptr to valid output array");
        goto exit;
    }


    if (!bytearray_not_null(&out, "output was null", env)) {
        goto exit;
    }


    if (!bytearray_offset_is_in_range(&out, offset, env)) {
        goto exit;
    }

    remaining = (int64_t) out.size - (int64_t) offset;



    if (remaining < sha384_getSize(sha)) {
        throw_java_illegal_argument(env, "array + offset too short for digest output");
        goto exit;
    }

    sha384_digest(sha, out.bytearray + offset);
    outLen = SHA384_SIZE;

    exit:
    release_bytearray_ctx(&out);


    return (jint) outLen;
}

/*
 * Class:     org_bouncycastle_crypto_digests_SHA384NativeDigest
 * Method:    reset
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_org_bouncycastle_crypto_digests_SHA384NativeDigest_reset
        (JNIEnv *enc, jclass jc, jlong ref) {
    sha384_ctx *sha = (sha384_ctx *) ((void *) ref);
    bc_assert(sha != NULL);
    sha384_reset(sha);
}

/*
 * Class:     org_bouncycastle_crypto_digests_SHA384NativeDigest
 * Method:    getByteLength
 * Signature: (J)I
 */
JNIEXPORT jint JNICALL Java_org_bouncycastle_crypto_digests_SHA384NativeDigest_getByteLength
        (JNIEnv *env, jclass jc, jlong ref) {
    sha384_ctx *sha = (sha384_ctx *) ((void *) ref);
    bc_assert(sha != NULL);
    return (jint) sha384_getByteLen(sha);
}

/*
 * Class:     org_bouncycastle_crypto_digests_SHA384NativeDigest
 * Method:    sha384_encodeFullState
 * Signature: (J[BI)I
 */
JNIEXPORT jint JNICALL Java_org_bouncycastle_crypto_digests_SHA384NativeDigest_encodeFullState
        (JNIEnv *env, jclass jc, jlong ref, jbyteArray array, jint offset) {


    if (array == NULL) {
        // the length asked for ahead of the call that takes the state
        sha384_ctx *ctx = (sha384_ctx *) ((void *) ref);
        bc_assert(ctx != NULL);
        return (jint) sha384_encodedStateSize(ctx);
    }

    sha384_ctx *sha = (sha384_ctx *) ((void *) ref);
    bc_assert(sha != NULL);

    const size_t size = sha384_encodedStateSize(sha);

    java_bytearray_ctx out;
    init_bytearray_ctx(&out);


    if (!load_bytearray_ctx(&out, env, array)) {
        throw_java_invalid_state(env, "unable to obtain ptr to output array");
        goto exit;
    }


    if (!bytearray_not_null(&out, "output was null", env)) {
        goto exit;
    }


    if (!bytearray_offset_is_in_range(&out, offset, env)) {
        goto exit;
    }

    size_t remaining =  out.size - (size_t)offset;
    if (remaining < size) {
        throw_java_illegal_argument(env, "array at offset too short for encoded output");
        goto exit;
    }

    sha384_encodeFullState(sha, out.bytearray + offset);

    exit:
    release_bytearray_ctx(&out);

    return (jint) size;
}

/*
 * Class:     org_bouncycastle_crypto_digests_SHA384NativeDigest
 * Method:    sha384_restoreFullState
 * Signature: (J[BI)V
 */
JNIEXPORT void JNICALL Java_org_bouncycastle_crypto_digests_SHA384NativeDigest_restoreFullState
        (JNIEnv *env, jclass jc, jlong ref, jbyteArray in, jint offset) {

    sha384_ctx *sha = (sha384_ctx *) ((void *) ref);
    bc_assert(sha != NULL);
    java_bytearray_ctx input;
    init_bytearray_ctx(&input);


    if (!load_bytearray_ctx(&input, env, in)) {
        throw_java_invalid_state(env, "unable to obtain ptr to valid input array");
        goto exit;
    }

    size_t remaining;

    // the shortest encoding there is, the decoder checks the exact length
    size_t size = DS_SHA2_64_HEADER + 1;


    if (!bytearray_not_null(&input, "input was null", env)) {
        goto exit;
    }


    // Basic array and offset assertions
    if (!bytearray_offset_is_in_range(&input, offset, env)) {
        goto exit;
    }

    remaining =  input.size - (size_t) offset;
    if (remaining < size) {
        throw_java_illegal_argument(env, "array at offset too short for encoded input");
        goto exit;
    }


    if (!sha384_restoreFullState(sha, input.bytearray + offset, remaining)) {
        throw_java_illegal_argument(env, "invalid sha384 encoded state");
    }

    exit:
    release_bytearray_ctx(&input);
}
