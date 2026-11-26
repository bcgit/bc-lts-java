package org.bouncycastle.crypto.digests;

import org.bouncycastle.crypto.CryptoServicePurpose;
import org.bouncycastle.util.Pack;

/**
 * The parts of a digest's encoded state that belong to the java object rather than to the native
 * context: the CryptoServicePurpose code, and for the Keccak digests the strength the state is for.
 * <p>
 * A native digest writes the same encoding as the java digest it stands in for, so that either can
 * load a state saved by the other. The native code writes and checks everything except the purpose
 * code, which it leaves as zero on the way out and does not look at on the way in: the wrapper
 * fills it in from its own purpose, and checks it here before the state is handed to native.
 * </p>
 * <p>
 * The layouts are those of GeneralDigest and LongDigest, where the purpose code is the last byte,
 * and of KeccakDigest, where it is the first. See native_c/encoding/digest_state.h.
 * </p>
 */
final class NativeDigestStates
{
    private static final int KECCAK_FIXED_OUTPUT_LENGTH = 401;

    private NativeDigestStates()
    {
    }

    /**
     * Set the purpose code of a SHA-2 state the native code has just written.
     */
    static byte[] withSha2Purpose(byte[] state, CryptoServicePurpose purpose)
    {
        state[state.length - 1] = (byte)purpose.getCode();

        return state;
    }

    /**
     * Return the purpose a SHA-2 state was saved with. As with the java digests the state runs to
     * the end of the array, and the code is its last byte.
     * <p>
     * A null array, or an offset outside it, is left for the native call to report, with the
     * messages it has always used: ANY is returned and nothing is thrown here.
     * </p>
     *
     * @throws IllegalArgumentException where the code is not that of a CryptoServicePurpose.
     */
    static CryptoServicePurpose sha2Purpose(byte[] encoded, int offset)
    {
        if (encoded == null || offset < 0 || offset >= encoded.length)
        {
            return CryptoServicePurpose.ANY;
        }

        return CryptoServicePurpose.forCode(encoded[encoded.length - 1]);
    }

    /**
     * Set the purpose code of a Keccak state the native code has just written.
     */
    static byte[] withKeccakPurpose(byte[] state, CryptoServicePurpose purpose)
    {
        state[0] = (byte)purpose.getCode();

        return state;
    }

    /**
     * Return the purpose a Keccak state was saved with, which is its first byte.
     * <p>
     * A null array, or an offset outside it, is left for the native call to report: ANY is returned
     * and nothing is thrown here.
     * </p>
     *
     * @throws IllegalArgumentException where the code is not that of a CryptoServicePurpose.
     */
    static CryptoServicePurpose keccakPurpose(byte[] encoded, int offset)
    {
        if (encoded == null || offset < 0 || offset >= encoded.length)
        {
            return CryptoServicePurpose.ANY;
        }

        return CryptoServicePurpose.forCode(encoded[offset]);
    }

    /**
     * Check that a Keccak state was saved for the purpose given, as KeccakDigest does.
     *
     * @throws IllegalStateException where it was saved for another.
     */
    static void checkKeccakPurpose(byte[] encoded, int offset, CryptoServicePurpose purpose)
    {
        if (encoded == null || offset < 0 || offset >= encoded.length)
        {
            return;
        }

        if (keccakPurpose(encoded, offset) != purpose)
        {
            throw new IllegalStateException("digest encoded for a different purpose");
        }
    }

    /**
     * Return the strength of a Keccak state that the native code has accepted: 224, 256, 384 or
     * 512 for SHA-3, 128 or 256 for SHAKE. A state carries its own strength, and loading one makes
     * the digest that strength, so the wrapper reads it back after every load.
     */
    static int keccakBitLength(byte[] encoded, int offset)
    {
        return Pack.bigEndianToInt(encoded, offset + KECCAK_FIXED_OUTPUT_LENGTH);
    }
}
