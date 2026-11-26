//
//

#ifndef BC_LTS_C_SHA3_H
#define BC_LTS_C_SHA3_H

#include <stdint.h>
#include <stddef.h>
#include <arm_neon.h>
#include <stdbool.h>

#define BUF_SIZE_SHA3 144
#define SHA3_MAGIC 0x00030000
#define STATE_LEN 25

// This struct must not contain pointers is written out as
// it is used as a memo.
typedef struct {
    uint32_t ident;
    uint32_t bitLen;
    size_t rate_bytes;
    size_t buf_u8_index;
    uint64_t buf[BUF_SIZE_SHA3 / 8];
    uint64x2_t state[STATE_LEN];
    bool squeezing;
} sha3_ctx;


sha3_ctx *sha3_create_ctx(int bitLen);

void sha3_free_ctx(sha3_ctx *ctx);

void sha3_reset(sha3_ctx *ctx);

void sha3_update(sha3_ctx *ctx, uint8_t *input, size_t len);

void sha3_update_byte(sha3_ctx *ctx, uint8_t b);

void sha3_digest(sha3_ctx *ctx, uint8_t *output);

uint32_t sha3_getSize(sha3_ctx *ctx);

uint32_t sha3_getByteLen(sha3_ctx *ctx);

/**
 * Load a state written by sha3_encodeFullState, or by the java digest. The state is
 * checked in full first, and the context is left as it was if it is refused.
 *
 * @param len the length of the encoding, which must be exact.
 * @return true if the state was accepted.
 */
bool sha3_restoreFullState(sha3_ctx *ctx, const uint8_t *encoded, size_t len);

/**
 * The number of bytes sha3_encodeFullState will write.
 */
size_t sha3_encodedStateSize(const sha3_ctx *ctx);

/**
 * Write the state, in the encoding of the java digest. See encoding/digest_state.h.
 *
 * @return the number of bytes written, sha3_encodedStateSize(ctx).
 */
size_t sha3_encodeFullState(const sha3_ctx *ctx, uint8_t *output);

#endif //BC_LTS_C_SHA3_H
