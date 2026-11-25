//
//

#include "ctr.h"


#include <assert.h>
#include <memory.h>
#include <stdio.h>
#include "../common.h"
#include "../util/util.h"


ctr_ctx *ctr_create_ctx() {
    ctr_ctx *ctx = calloc(1, sizeof(ctr_ctx));
    bc_assert(ctx != NULL);
    return ctx;
}

void ctr_free_ctx(ctr_ctx *ctx) {
    if (ctx == NULL) {
        return;
    }
    memzero(ctx, sizeof(ctr_ctx));
    free(ctx);
}

// rebuild IV_le for the current carry state - only meaningful for a full 16 byte IV, where the
// low lane is zero in IV_le and the counter is xored into it when a block is generated
static void ctr_apply_high_lane(ctr_ctx *pCtr) {
    pCtr->IV_le = _mm_set_epi64x((int64_t) (pCtr->initialHi + (pCtr->hiCarried ? 1 : 0)), 0);
}

void ctr_reset(ctr_ctx *ctx) {
    ctx->partialBlock = _mm_setzero_si128();
    ctx->buf_pos = 0;
    ctx->ctr = ctx->initialCTR;
    ctx->ctrAtEnd = false;
    if (ctx->fullIV) {
        ctx->hiCarried = false;
        ctr_apply_high_lane(ctx);
    }
}


int64_t ctr_get_position(ctr_ctx *pCtr) {
    // at the one-past-the-last-block end position the masked difference below reads as 0, so report
    // the true end offset, or -1 where it exceeds the return type - a small wrapped value would let
    // seekTo(getPosition() + n) silently restart the keystream. buf_pos is 0 whenever ctrAtEnd is set.
    if (pCtr->ctrAtEnd) {
        return (pCtr->ctrMask == 0xFFFFFFFFFFFFFFFF) ? -1 : (int64_t) ((pCtr->ctrMask + 1) * 16);
    }
    // position is relative to initialCTR, masked to the counter region as in ctr_shift_counter
    return (int64_t) ((((pCtr->ctr - pCtr->initialCTR) & pCtr->ctrMask) * 16) + pCtr->buf_pos);
}

void ctr_init(ctr_ctx *pCtx, unsigned char *key, size_t keyLen, unsigned char *iv, size_t ivLen) {

    bc_assert(pCtx != NULL);

    if (keyLen != 0) {

        //
        // This mode supports key replacement, jni layer must check for previous initialisation.
        //

        bc_assert(key != NULL);

        memzero(pCtx->roundKeys, sizeof(__m128i) * 15);
        if (keyLen == 16) {
            init_128(pCtx->roundKeys, key, true);
            pCtx->num_rounds = ROUNDS_128;
        } else if (keyLen == 24) {
            init_192(pCtx->roundKeys, key, true);
            pCtx->num_rounds = ROUNDS_192;
        } else if (keyLen == 32) {
            init_256(pCtx->roundKeys, key, true);
            pCtx->num_rounds = ROUNDS_256;
        } else {
            // Fail hard if it gets here, invalid key len should have been detected by this point.
            bc_assert(0);
        }
    }


    switch (ivLen) {
        case 16:
        case 8:
            pCtx->ctrMask = 0xFFFFFFFFFFFFFFFF;
            break;
        case 15:
            pCtx->ctrMask = 0xFF;
            break;
        case 14:
            pCtx->ctrMask = 0xFFFF;
            break;
        case 13:
            pCtx->ctrMask = 0xFFFFFF;
            break;
        case 12:
            pCtx->ctrMask = 0xFFFFFFFF;
            break;
        case 11:
            pCtx->ctrMask = 0xFFFFFFFFFF;
            break;
        case 10:
            pCtx->ctrMask = 0xFFFFFFFFFFFF;
            break;
        case 9:
            pCtx->ctrMask = 0xFFFFFFFFFFFFFF;
            break;
        default:
            bc_assert(0);

    }


    if (ivLen < 16) {
        pCtx->IV_le = _mm_setzero_si128();
        for (int t = 0; t < ivLen; t++) {
            ((unsigned char *) &pCtx->IV_le)[15 - t] = iv[t]; // endian
        }

        pCtx->initialCTR = 0;
        pCtx->fullIV = false;
        pCtx->initialHi = 0;
    } else {
        //
        // Users know what they are getting into.
        //
        pCtx->IV_le = _mm_loadu_si128((__m128i *) iv);
        pCtx->IV_le = _mm_shuffle_epi8(pCtx->IV_le, *SWAP_ENDIAN_128);

        pCtx->ctr = (uint64_t) _mm_extract_epi64(pCtx->IV_le, 0);
        pCtx->initialCTR = pCtx->ctr;

        pCtx->IV_le = _mm_and_si128(pCtx->IV_le, _mm_set_epi64x(-1, 0));

        // the upper 8 bytes are counter too, so they have to move when the low lane wraps
        pCtx->fullIV = true;
        pCtx->initialHi = (uint64_t) _mm_extract_epi64(pCtx->IV_le, 1);
    }
    pCtx->hiCarried = false;
    ctr_reset(pCtx);

}


bool ctr_shift_counter(ctr_ctx *pCtr, uint64_t magnitude, bool positive) {
    if (magnitude == 0) {
        return true;
    }
    uint64_t blockIndex = (pCtr->ctr - pCtr->initialCTR) & pCtr->ctrMask;
    if (positive) {
        uint64_t lastBlockIndex = pCtr->ctrMask;
        if (pCtr->ctrAtEnd || magnitude - 1 > lastBlockIndex - blockIndex) {
            return false;
        }
        pCtr->ctrAtEnd = magnitude > lastBlockIndex - blockIndex;
        // a full 16 byte IV counts the whole block, so a low lane wrap carries into the high one.
        // the total advance is capped at 2^64 blocks above, so this can happen at most once
        if (pCtr->fullIV && pCtr->ctr + magnitude < pCtr->ctr) {
            pCtr->hiCarried = true;
            ctr_apply_high_lane(pCtr);
        }
        pCtr->ctr += magnitude;
    } else {
        if (pCtr->ctrAtEnd) {
            if (magnitude - 1 > pCtr->ctrMask) {
                return false;
            }
        } else {
            if (magnitude > blockIndex) {
                return false;
            }
        }

        if (pCtr->fullIV && magnitude > pCtr->ctr) {
            // borrowing out of the low lane gives the carry back
            pCtr->hiCarried = false;
            ctr_apply_high_lane(pCtr);
        }
        pCtr->ctr -= magnitude;
        pCtr->ctrAtEnd = false;
    }
    pCtr->ctr &= pCtr->ctrMask;

    return true;
}

/**
 * The wide keystream generators add each block's offset into the low 64 bit lane only, so a run of
 * blocks that straddles a low lane wrap would be generated with the pre-wrap high lane. Step over
 * the crossing one block at a time instead - ctr_shift_counter moves the high lane as it goes - and
 * let the caller resume its wide path afterwards. Only reachable for a full 16 byte IV, and at most
 * once in the 2^64 block life of one keystream, so the scalar cost does not matter.
 */
bool ctr_step_over_lane_wrap(ctr_ctx *pCtr, unsigned char **src, unsigned char **dest, size_t *len) {
    if (!pCtr->fullIV || pCtr->hiCarried || pCtr->ctr == 0) {
        return true;
    }

    uint64_t blocksToWrap = 0 - pCtr->ctr;      // == 2^64 - ctr

    if (blocksToWrap > CTR_MAX_WIDE_BLOCKS) {
        return true;
    }

    while (blocksToWrap > 0 && *len >= CTR_BLOCK_SIZE) {
        ctr_generate_partial_block(pCtr);

        const unsigned char *ks = (const unsigned char *) &pCtr->partialBlock;
        for (size_t i = 0; i < CTR_BLOCK_SIZE; i++) {
            (*dest)[i] = (unsigned char) ((*src)[i] ^ ks[i]);
        }

        *src += CTR_BLOCK_SIZE;
        *dest += CTR_BLOCK_SIZE;
        *len -= CTR_BLOCK_SIZE;
        blocksToWrap--;

        if (!ctr_incCtr(pCtr, 1)) {
            return false;
        }
    }

    return true;
}


void ctr_generate_partial_block(ctr_ctx *pCtr) {
    __m128i c = _mm_xor_si128(pCtr->IV_le, _mm_set_epi64x(0, (long long) pCtr->ctr));
    __m128i j = _mm_shuffle_epi8(c, *SWAP_ENDIAN_128);
    c = _mm_xor_si128(j, pCtr->roundKeys[0]);
    int r;
    for (r = 1; r < pCtr->num_rounds; r++) {
        c = _mm_aesenc_si128(c, pCtr->roundKeys[r]);
    }
    pCtr->partialBlock = _mm_aesenclast_si128(c, pCtr->roundKeys[r]);
}

static bool ctr_skip_on_copy(ctr_ctx *pCtr, int64_t numberOfBytes) {

    uint64_t delta = (numberOfBytes < 0)
                     ? -(uint64_t) numberOfBytes
                     : (uint64_t) numberOfBytes;
    uint64_t blocksDelta = delta / CTR_BLOCK_SIZE;
    int bytesDelta = (int) (delta % CTR_BLOCK_SIZE);


    if (numberOfBytes < 0) {

        // New buf_pos value
        int ptr = (int) pCtr->buf_pos - (int) bytesDelta;

        if (ptr < 0) {
            pCtr->buf_pos = (uint32_t) (CTR_BLOCK_SIZE + ptr); // ptr is negative here
            if (!ctr_shift_counter(pCtr, 1, false)) {
                return false;
            }

        } else {
            // No need for buffer or ctr adjustment.
            pCtr->buf_pos = (uint32_t) ptr;
        }
        if (blocksDelta != 0 && !ctr_shift_counter(pCtr, blocksDelta, false)) {
            return false;
        }


    } else {

        uint32_t bpos = pCtr->buf_pos + (uint32_t) bytesDelta;


        // If we overflow the buffer then we need to
        // add an extra block and reset the buf_pos down one unit of blocksize.
        if (bpos >= CTR_BLOCK_SIZE) {
            bpos -= CTR_BLOCK_SIZE;
            if (!ctr_shift_counter(pCtr, 1, true)) {
                return false;
            }
        }
        if (blocksDelta != 0 && !ctr_shift_counter(pCtr, blocksDelta, true)) {
            return false;
        }

        // arriving at the one-past-the-last-block end position is legal and CTRJavaAgreementTest
        // relies on it: skip(0) is valid there, only producing output or advancing further is not
        if (pCtr->ctrAtEnd && bpos != 0) {
            return false;
        }

        pCtr->buf_pos = bpos;
    }


    ctr_generate_partial_block(pCtr);

    return true;
}

bool ctr_skip(ctr_ctx *pCtrIn, int64_t numberOfBytes) {
    // the move is made on a copy, so a refused move leaves the context as it was. The copy holds the
    // round keys and a keystream block, so it is cleared on every way out.
    ctr_ctx work = *pCtrIn;
    const bool moved = ctr_skip_on_copy(&work, numberOfBytes);
    if (moved) {
        *pCtrIn = work;
    }
    memzero(&work, sizeof(ctr_ctx));
    return moved;
}


bool ctr_seekTo(ctr_ctx *pCtr, int64_t position) {
    if (position < 0) {
        return false;
    }

    if (pCtr->ctrMask != 0xFFFFFFFFFFFFFFFF && position > (pCtr->ctrMask + 1) * 16) {
        return false;
    }

    ctr_reset(pCtr);

    return ctr_skip(pCtr, position);
}

bool ctr_incCtr(ctr_ctx *pCtr, uint64_t delta) {
    return ctr_shift_counter(pCtr, delta, true);
}

bool ctr_process_byte(ctr_ctx *pCtx, unsigned char *io) {
    if (pCtx->buf_pos == 0) {
        if (!ctr_check(pCtx)) {
            return false;
        }
        ctr_generate_partial_block(pCtx);
        *io = ((unsigned char *) &pCtx->partialBlock)[pCtx->buf_pos++] ^ *io;
        return true;
    }

    *io = ((unsigned char *) &pCtx->partialBlock)[pCtx->buf_pos++] ^ *io;


    if (pCtx->buf_pos == CTR_BLOCK_SIZE) {
        pCtx->buf_pos = 0;
        return ctr_incCtr(pCtx, 1);
    }
    return true;
}

bool ctr_check(ctr_ctx *ctr) {
    return !ctr->ctrAtEnd;
}

/**
 * True when len more bytes fit before the end of the counter space. ctr_process_bytes asks first, so a
 * call that would cross the end is refused before any output is written and before the counter moves.
 */
bool ctr_can_process(const ctr_ctx *pCtr, size_t len) {
    if (len == 0) {
        return true;
    }
    if (pCtr->ctrAtEnd) {
        return false;
    }
    const uint64_t blockIndex = (pCtr->ctr - pCtr->initialCTR) & pCtr->ctrMask;
    const uint64_t blocksAfter = pCtr->ctrMask - blockIndex;
    if (blocksAfter >= ((uint64_t) 1 << 58)) {
        // more than a size_t of bytes is left, and the byte count below would not fit 64 bits
        return true;
    }
    const uint64_t bytesLeft = (blocksAfter + 1) * CTR_BLOCK_SIZE - pCtr->buf_pos;
    return (uint64_t) len <= bytesLeft;
}
