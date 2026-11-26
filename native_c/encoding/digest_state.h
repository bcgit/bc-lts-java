/*
 * The encoded state of the message digests.
 *
 * A native digest writes and reads the same encoding as its java counterpart
 * (org.bouncycastle.crypto.digests SHA224Digest / SHA256Digest, SHA384Digest /
 * SHA512Digest, SHA3Digest / SHAKEDigest), so that a state saved by one can be
 * loaded by the other, and by the native code of the other CPU family. Every
 * field is written and read a byte at a time: nothing here depends on the layout
 * of a context struct, on the width of size_t, or on the byte order of the host.
 *
 * The decoders take the bytes from the application. Each one checks every field
 * it reads before it reports success, and writes nothing through its output
 * pointers unless it does: a caller decodes into temporaries and assigns its
 * context only on success, so a refused state leaves the digest as it was.
 *
 * The one field the native code does not own is the CryptoServicePurpose code.
 * It belongs to the java object: the encoder leaves it zero for the java wrapper
 * to fill in, and the decoder leaves it for the java wrapper to check.
 *
 *
 * SHA-224 / SHA-256, 53 + 4 * xOff bytes (GeneralDigest and SHA256Digest):
 *
 *    0   4   xBuf        the bytes of the last, part filled, 32 bit word
 *    4   4   xBufOff     how many of them, 0 to 3
 *    8   8   byteCount   bytes absorbed
 *   16  32   H1..H8      the chaining value
 *   48   4   xOff        whole 32 bit words buffered, 0 to 15
 *   52   4n  X[0..xOff)  those words, which are the message bytes in order
 *  last  1   purpose
 *
 * SHA-384 / SHA-512, 97 + 8 * wOff bytes (LongDigest):
 *
 *    0   8   xBuf        the bytes of the last, part filled, 64 bit word
 *    8   4   xBufOff     how many of them, 0 to 7
 *   12   8   byteCount1  bytes absorbed, low part
 *   20   8   byteCount2  bytes absorbed, in units of 2^61
 *   28  64   H1..H8      the chaining value
 *   92   4   wOff        whole 64 bit words buffered, 0 to 15
 *   96   8n  W[0..wOff)  those words, which are the message bytes in order
 *  last  1   purpose
 *
 * SHA-3 / SHAKE, 406 bytes (KeccakDigest):
 *
 *    0   1   purpose
 *    1 200   state       25 lanes, each written big endian
 *  201 192   dataQueue   absorbing: the bytes waiting for a full block.
 *                        squeezing: the block being handed out.
 *  393   4   rate        in bits
 *  397   4   bitsInQueue absorbing: bits waiting. squeezing: bits of the block
 *                        not yet handed out, where 0 means the next output starts
 *                        with a permutation.
 *  401   4   fixedOutputLength   224, 256, 384, 512 for SHA-3; 128, 256 for SHAKE
 *  405   1   squeezing   0 or 1
 */
#ifndef BC_LTS_C_DIGEST_STATE_H
#define BC_LTS_C_DIGEST_STATE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

//
// Big endian field access, independent of the host.
//

static inline void ds_put_u32(uint8_t *out, uint32_t v) {
    out[0] = (uint8_t) (v >> 24);
    out[1] = (uint8_t) (v >> 16);
    out[2] = (uint8_t) (v >> 8);
    out[3] = (uint8_t) v;
}

static inline void ds_put_u64(uint8_t *out, uint64_t v) {
    ds_put_u32(out, (uint32_t) (v >> 32));
    ds_put_u32(out + 4, (uint32_t) v);
}

static inline uint32_t ds_get_u32(const uint8_t *in) {
    return ((uint32_t) in[0] << 24) | ((uint32_t) in[1] << 16) | ((uint32_t) in[2] << 8) | (uint32_t) in[3];
}

static inline uint64_t ds_get_u64(const uint8_t *in) {
    return ((uint64_t) ds_get_u32(in) << 32) | (uint64_t) ds_get_u32(in + 4);
}

// A Keccak lane as the eight bytes it contributes to a block, which is little endian.
static inline void ds_put_u64_le(uint8_t *out, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        out[i] = (uint8_t) (v >> (8 * i));
    }
}

//
// SHA-224 / SHA-256
//

#define DS_SHA2_32_BLOCK      64
#define DS_SHA2_32_WORD       4
#define DS_SHA2_32_HEADER     52
#define DS_SHA2_32_MAX_LEN    (DS_SHA2_32_HEADER + DS_SHA2_32_BLOCK + 1)

// The message length in bits is a 64 bit field of the final block.
#define DS_SHA2_32_MAX_BYTES  ((uint64_t) 1 << 61)

/**
 * The length of the encoding of a state with buf_index bytes buffered.
 */
static inline size_t ds_sha2_32_len(size_t buf_index) {
    return DS_SHA2_32_HEADER + (buf_index / DS_SHA2_32_WORD) * DS_SHA2_32_WORD + 1;
}

/**
 * Write the state. out must have room for ds_sha2_32_len(buf_index) bytes.
 *
 * @param buf        the block buffer, of which the first buf_index bytes are message.
 * @param buf_index  less than 64.
 * @param h          the chaining value, H1 first.
 * @return the number of bytes written.
 */
static inline size_t ds_sha2_32_encode(uint8_t *out, const uint8_t *buf, size_t buf_index, uint64_t byteCount,
                                       const uint32_t h[8]) {
    const size_t words = buf_index / DS_SHA2_32_WORD;
    const size_t part = buf_index % DS_SHA2_32_WORD;
    const size_t len = ds_sha2_32_len(buf_index);

    memset(out, 0, len);

    memcpy(out, buf + words * DS_SHA2_32_WORD, part);
    ds_put_u32(out + 4, (uint32_t) part);
    ds_put_u64(out + 8, byteCount);

    for (int i = 0; i < 8; i++) {
        ds_put_u32(out + 16 + 4 * i, h[i]);
    }

    ds_put_u32(out + 48, (uint32_t) words);
    memcpy(out + DS_SHA2_32_HEADER, buf, words * DS_SHA2_32_WORD);

    // out[len - 1] is the purpose code, left zero for the java wrapper.

    return len;
}

/**
 * Read and check a state of exactly len bytes.
 *
 * Refused: a length that is not the one the word count in the encoding calls for,
 * a count of buffered bytes or words out of range, bytes set beyond the part
 * filled word, a byte count that does not agree with what is buffered, and a byte
 * count whose length in bits does not fit the 64 bit length field.
 *
 * @param buf  receives the 64 byte block buffer, zero beyond the buffered bytes.
 * @return true if the state was accepted. Nothing is written otherwise.
 */
static inline bool ds_sha2_32_decode(const uint8_t *in, size_t len, uint8_t buf[DS_SHA2_32_BLOCK], size_t *buf_index,
                                     uint64_t *byteCount, uint32_t h[8]) {
    if (len < DS_SHA2_32_HEADER + 1 || len > DS_SHA2_32_MAX_LEN) {
        return false;
    }

    const uint32_t part = ds_get_u32(in + 4);
    const uint32_t words = ds_get_u32(in + 48);

    if (part >= DS_SHA2_32_WORD || words >= DS_SHA2_32_BLOCK / DS_SHA2_32_WORD) {
        return false;
    }

    if (len != DS_SHA2_32_HEADER + (size_t) words * DS_SHA2_32_WORD + 1) {
        return false;
    }

    for (size_t i = part; i < DS_SHA2_32_WORD; i++) {
        if (in[i] != 0) {
            return false;
        }
    }

    const size_t index = (size_t) words * DS_SHA2_32_WORD + part;
    const uint64_t count = ds_get_u64(in + 8);

    if (count >= DS_SHA2_32_MAX_BYTES || (count % DS_SHA2_32_BLOCK) != index) {
        return false;
    }

    memset(buf, 0, DS_SHA2_32_BLOCK);
    memcpy(buf, in + DS_SHA2_32_HEADER, (size_t) words * DS_SHA2_32_WORD);
    memcpy(buf + (size_t) words * DS_SHA2_32_WORD, in, part);

    for (int i = 0; i < 8; i++) {
        h[i] = ds_get_u32(in + 16 + 4 * i);
    }

    *buf_index = index;
    *byteCount = count;

    return true;
}

//
// SHA-384 / SHA-512
//

#define DS_SHA2_64_BLOCK      128
#define DS_SHA2_64_WORD       8
#define DS_SHA2_64_HEADER     96
#define DS_SHA2_64_MAX_LEN    (DS_SHA2_64_HEADER + DS_SHA2_64_BLOCK + 1)

// java keeps the byte count as a low part and a count of 2^61 bytes.
#define DS_SHA2_64_LOW_BITS   61
#define DS_SHA2_64_LOW_MASK   (((uint64_t) 1 << DS_SHA2_64_LOW_BITS) - 1)

static inline size_t ds_sha2_64_len(size_t buf_index) {
    return DS_SHA2_64_HEADER + (buf_index / DS_SHA2_64_WORD) * DS_SHA2_64_WORD + 1;
}

/**
 * Write the state. out must have room for ds_sha2_64_len(buf_index) bytes.
 *
 * @param count_lo  the low 64 bits of the number of bytes absorbed.
 * @param count_hi  the high 64 bits, which must be less than 2^61.
 * @return the number of bytes written.
 */
static inline size_t ds_sha2_64_encode(uint8_t *out, const uint8_t *buf, size_t buf_index, uint64_t count_lo,
                                       uint64_t count_hi, const uint64_t h[8]) {
    const size_t words = buf_index / DS_SHA2_64_WORD;
    const size_t part = buf_index % DS_SHA2_64_WORD;
    const size_t len = ds_sha2_64_len(buf_index);

    memset(out, 0, len);

    memcpy(out, buf + words * DS_SHA2_64_WORD, part);
    ds_put_u32(out + 8, (uint32_t) part);
    ds_put_u64(out + 12, count_lo & DS_SHA2_64_LOW_MASK);
    ds_put_u64(out + 20, (count_lo >> DS_SHA2_64_LOW_BITS) | (count_hi << (64 - DS_SHA2_64_LOW_BITS)));

    for (int i = 0; i < 8; i++) {
        ds_put_u64(out + 28 + 8 * i, h[i]);
    }

    ds_put_u32(out + 92, (uint32_t) words);
    memcpy(out + DS_SHA2_64_HEADER, buf, words * DS_SHA2_64_WORD);

    return len;
}

/**
 * Read and check a state of exactly len bytes.
 *
 * Refused: as for ds_sha2_32_decode, with the byte count limit being the 128 bit
 * length field. A low count with its top bit set is refused as well: java holds
 * it in a signed long, and no digest that has run can have reached it.
 *
 * @param buf       receives the 128 byte block buffer, zero beyond the buffered bytes.
 * @param count_lo  receives the low 64 bits of the number of bytes absorbed.
 * @param count_hi  receives the high 64 bits, less than 2^61.
 * @return true if the state was accepted. Nothing is written otherwise.
 */
static inline bool ds_sha2_64_decode(const uint8_t *in, size_t len, uint8_t buf[DS_SHA2_64_BLOCK], size_t *buf_index,
                                     uint64_t *count_lo, uint64_t *count_hi, uint64_t h[8]) {
    if (len < DS_SHA2_64_HEADER + 1 || len > DS_SHA2_64_MAX_LEN) {
        return false;
    }

    const uint32_t part = ds_get_u32(in + 8);
    const uint32_t words = ds_get_u32(in + 92);

    if (part >= DS_SHA2_64_WORD || words >= DS_SHA2_64_BLOCK / DS_SHA2_64_WORD) {
        return false;
    }

    if (len != DS_SHA2_64_HEADER + (size_t) words * DS_SHA2_64_WORD + 1) {
        return false;
    }

    for (size_t i = part; i < DS_SHA2_64_WORD; i++) {
        if (in[i] != 0) {
            return false;
        }
    }

    const size_t index = (size_t) words * DS_SHA2_64_WORD + part;
    const uint64_t c1 = ds_get_u64(in + 12);
    const uint64_t c2 = ds_get_u64(in + 20);

    if ((c1 >> 63) != 0 || (c1 % DS_SHA2_64_BLOCK) != index) {
        return false;
    }

    // bytes = c2 * 2^61 + c1, as a 128 bit number
    const uint64_t lo = c1 + (c2 << DS_SHA2_64_LOW_BITS);
    const uint64_t hi = (c2 >> (64 - DS_SHA2_64_LOW_BITS)) + (lo < c1 ? 1 : 0);

    // the length in bits is hi : lo shifted up by three, and has to fit 128 bits
    if ((hi >> DS_SHA2_64_LOW_BITS) != 0) {
        return false;
    }

    memset(buf, 0, DS_SHA2_64_BLOCK);
    memcpy(buf, in + DS_SHA2_64_HEADER, (size_t) words * DS_SHA2_64_WORD);
    memcpy(buf + (size_t) words * DS_SHA2_64_WORD, in, part);

    for (int i = 0; i < 8; i++) {
        h[i] = ds_get_u64(in + 28 + 8 * i);
    }

    *buf_index = index;
    *count_lo = lo;
    *count_hi = hi;

    return true;
}

//
// SHA-3 / SHAKE
//

#define DS_KECCAK_LANES       25
#define DS_KECCAK_QUEUE       192
#define DS_KECCAK_OFF_STATE   1
#define DS_KECCAK_OFF_QUEUE   (DS_KECCAK_OFF_STATE + DS_KECCAK_LANES * 8)
#define DS_KECCAK_OFF_RATE    (DS_KECCAK_OFF_QUEUE + DS_KECCAK_QUEUE)
#define DS_KECCAK_OFF_BITS    (DS_KECCAK_OFF_RATE + 4)
#define DS_KECCAK_OFF_FIXED   (DS_KECCAK_OFF_BITS + 4)
#define DS_KECCAK_OFF_SQUEEZE (DS_KECCAK_OFF_FIXED + 4)
#define DS_KECCAK_LEN         (DS_KECCAK_OFF_SQUEEZE + 1)

typedef struct {
    uint64_t lanes[DS_KECCAK_LANES];
    // absorbing: the bytes waiting for a full block, zero beyond them.
    uint8_t queue[DS_KECCAK_QUEUE];
    // 128, 224, 256, 384 or 512
    uint32_t bit_len;
    // (1600 - 2 * bit_len) / 8
    size_t rate_bytes;
    bool squeezing;
    // absorbing: bytes in queue, less than rate_bytes.
    size_t queued;
    // squeezing: bytes of the current block already handed out, 0 to rate_bytes,
    // where rate_bytes means the next output starts with a permutation.
    size_t squeezed;
} ds_keccak_state;

/**
 * Write the state. out must have room for DS_KECCAK_LEN bytes.
 *
 * Only what the fields above say is written: the queue beyond the bytes waiting,
 * which in the context still holds the previous block, is written as zero.
 *
 * @return the number of bytes written.
 */
static inline size_t ds_keccak_encode(uint8_t *out, const ds_keccak_state *st) {
    memset(out, 0, DS_KECCAK_LEN);

    for (int i = 0; i < DS_KECCAK_LANES; i++) {
        ds_put_u64(out + DS_KECCAK_OFF_STATE + 8 * i, st->lanes[i]);
    }

    uint32_t bits;

    if (st->squeezing) {
        bits = (uint32_t) ((st->rate_bytes - st->squeezed) * 8);
        if (bits != 0) {
            // the block being handed out is the head of the state
            for (size_t i = 0; i < st->rate_bytes / 8; i++) {
                ds_put_u64_le(out + DS_KECCAK_OFF_QUEUE + 8 * i, st->lanes[i]);
            }
        }
    } else {
        bits = (uint32_t) (st->queued * 8);
        memcpy(out + DS_KECCAK_OFF_QUEUE, st->queue, st->queued);
    }

    ds_put_u32(out + DS_KECCAK_OFF_RATE, (uint32_t) (st->rate_bytes * 8));
    ds_put_u32(out + DS_KECCAK_OFF_BITS, bits);
    ds_put_u32(out + DS_KECCAK_OFF_FIXED, st->bit_len);
    out[DS_KECCAK_OFF_SQUEEZE] = st->squeezing ? 1 : 0;

    return DS_KECCAK_LEN;
}

/**
 * Read and check a state of exactly len bytes.
 *
 * Refused: a length other than DS_KECCAK_LEN; an output length other than the
 * ones the caller's digest has (xof false: 224, 256, 384, 512. xof true: 128,
 * 256); a rate other than the one that output length gives; a squeezing flag
 * other than 0 or 1, or set at all where xof is false, since a fixed length
 * digest is never left squeezing; a queue that is not a whole number of bytes;
 * while absorbing, a queue holding a full block or more; while squeezing, more
 * bits left than a block holds, or a block in the queue that is not the head of
 * the state it is supposed to have been taken from.
 *
 * @return true if the state was accepted. *st is not written otherwise.
 */
static inline bool ds_keccak_decode(const uint8_t *in, size_t len, bool xof, ds_keccak_state *st) {
    if (len != DS_KECCAK_LEN) {
        return false;
    }

    const uint32_t rate = ds_get_u32(in + DS_KECCAK_OFF_RATE);
    const uint32_t bits = ds_get_u32(in + DS_KECCAK_OFF_BITS);
    const uint32_t fixed = ds_get_u32(in + DS_KECCAK_OFF_FIXED);
    const uint8_t squeezing = in[DS_KECCAK_OFF_SQUEEZE];

    if (xof) {
        if (fixed != 128 && fixed != 256) {
            return false;
        }
    } else {
        if (fixed != 224 && fixed != 256 && fixed != 384 && fixed != 512) {
            return false;
        }
    }

    if (rate != 1600 - (fixed << 1)) {
        return false;
    }

    if (squeezing > 1 || (squeezing == 1 && !xof)) {
        return false;
    }

    if ((bits & 7) != 0) {
        return false;
    }

    const size_t rate_bytes = rate / 8;
    const size_t bytes = bits / 8;
    const uint8_t *queue = in + DS_KECCAK_OFF_QUEUE;

    uint64_t lanes[DS_KECCAK_LANES];
    for (int i = 0; i < DS_KECCAK_LANES; i++) {
        lanes[i] = ds_get_u64(in + DS_KECCAK_OFF_STATE + 8 * i);
    }

    if (squeezing) {
        if (bytes > rate_bytes) {
            return false;
        }
        if (bytes != 0) {
            uint8_t lane[8];
            uint8_t diff = 0;
            for (size_t i = 0; i < rate_bytes / 8; i++) {
                ds_put_u64_le(lane, lanes[i]);
                for (int j = 0; j < 8; j++) {
                    diff |= (uint8_t) (lane[j] ^ queue[8 * i + (size_t) j]);
                }
            }
            if (diff != 0) {
                return false;
            }
        }
    } else {
        if (bytes >= rate_bytes) {
            return false;
        }
    }

    memset(st, 0, sizeof(*st));
    memcpy(st->lanes, lanes, sizeof(lanes));
    st->bit_len = fixed;
    st->rate_bytes = rate_bytes;
    st->squeezing = squeezing == 1;

    if (st->squeezing) {
        st->squeezed = rate_bytes - bytes;
    } else {
        st->queued = bytes;
        memcpy(st->queue, queue, bytes);
    }

    return true;
}

#endif //BC_LTS_C_DIGEST_STATE_H
