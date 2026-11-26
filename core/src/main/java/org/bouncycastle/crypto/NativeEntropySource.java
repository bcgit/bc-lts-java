package org.bouncycastle.crypto;

import java.util.Arrays;

import org.bouncycastle.util.Properties;
import org.bouncycastle.util.Strings;

/**
 * The hardware entropy source: RDSEED or RDRAND on Intel, RNDRRS or RNDR on ARM with FEAT_RNG.
 * See {@link NativeServices.RandSource} for how the settings map to the instructions.
 * <p>
 * It is an IncrementalEntropySource so that the hybrid entropy sources can gather a reseed from it
 * in 64 bit reads with a pause before each one, which is how the entropy gatherer treats every
 * other base source. The first seed of a hybrid source is taken in one read, with no pause.
 * </p>
 */
class NativeEntropySource
    implements IncrementalEntropySource
{
    private final int size;
    private final int effectiveSize;

    private final boolean useSeedSource;

    public NativeEntropySource(int sizeInBits)
    {
        if (sizeInBits < 1)
        {
            throw new IllegalStateException("bit size less than 1");
        }

        //
        // Round up conversion to bytes.
        //
        size = (sizeInBits + 7) / 8;

        useSeedSource = resolveUseSeedSource();

        int mod = modulus();
        effectiveSize = ((size + mod - 1) / mod) * mod;
    }

    /**
     * Return true where this JVM is on ARM, by the same reading of os.arch that NativeLoader uses
     * to choose the native library. It decides which instruction names the settings map to.
     */
    static boolean isARM()
    {
        return Strings.toLowerCase(Properties.getPropertyValue("os.arch", "")).contains("aarch64");
    }

    /**
     * Return the name of the hardware instruction behind the seedBuffer flag: RDSEED / RDRAND on
     * Intel, RNDRRS / RNDR on ARM.
     *
     * @param useSeedSource the seedBuffer flag, true for the seed instruction.
     * @param arm           true for the ARM names.
     * @return the instruction name.
     */
    static String instructionName(boolean useSeedSource, boolean arm)
    {
        if (arm)
        {
            return useSeedSource ? "RNDRRS" : "RNDR";
        }

        return useSeedSource ? "RDSEED" : "RDRAND";
    }

    /**
     * Return true where the native entropy source can serve the selected instruction on this
     * machine, reading the selection from the registrar and the features from NativeLoader.
     * <p>
     * This is where a bad setting fails. The two native entropy properties are checked once, when
     * DefaultNativeServices is initialised, and a bad value recorded there is thrown from here on
     * every call. The forced-instruction rule is applied on every call, from the cached CPU
     * features, because the native layer can be turned off and on after it has loaded.
     * </p>
     *
     * @throws IllegalArgumentException where either native entropy property holds a bad value.
     * @throws IllegalStateException    where a forced instruction is absent with the native layer on.
     */
    static boolean isAvailable()
    {
        return isAvailable(DefaultNativeServices.nativeRandSource(),
            NativeLoader.isNativeAvailable(),
            NativeLoader.hasNativeService(NativeServices.NRBG),
            NativeLoader.hasNativeService(NativeServices.DRBG),
            isARM());
    }

    /**
     * Return true where the native entropy source can serve source with the features given.
     * <p>
     * Where the native layer is off altogether, for example cpu_variant=java or an unsupported
     * platform, every selection returns false so that the caller can use the SecureRandom fallback.
     * Where the native layer is on but the CPU lacks the forced instruction this throws, whether or
     * not the CPU has the other instruction, rather than quietly using the other instruction or the
     * fallback.
     * </p>
     * <p>
     * SEED and RAND are the instruction of the machine. RDSEED and RDRAND are the Intel
     * instructions by name: the same selection as SEED and RAND on Intel, and on ARM an
     * instruction the CPU does not have, whatever hasSeed and hasRand say about RNDRRS and RNDR.
     * </p>
     *
     * @param source   the selected instruction.
     * @param nativeOn true where the native layer is loaded and enabled.
     * @param hasSeed  true where the CPU has the seed instruction, RDSEED or RNDRRS.
     * @param hasRand  true where the CPU has the random instruction, RDRAND or RNDR.
     * @param arm      true on ARM.
     * @return true where the native entropy source can be used.
     */
    static boolean isAvailable(NativeServices.RandSource source, boolean nativeOn, boolean hasSeed, boolean hasRand,
        boolean arm)
    {
        switch (source)
        {
        case NONE:
            return false;
        case RDSEED:
        case RDRAND:
            if (arm)
            {
                if (nativeOn || hasSeed || hasRand)
                {
                    throw new IllegalStateException(source + " selected but not supported by this CPU");
                }
                return false;
            }
            return isAvailable(source == NativeServices.RandSource.RDSEED
                ? NativeServices.RandSource.SEED : NativeServices.RandSource.RAND, nativeOn, hasSeed, hasRand, arm);
        case SEED:
            if (!hasSeed && (nativeOn || hasRand))
            {
                throw new IllegalStateException(instructionName(true, arm) + " selected but not supported by this CPU");
            }
            return hasSeed;
        case RAND:
            if (!hasRand && (nativeOn || hasSeed))
            {
                throw new IllegalStateException(instructionName(false, arm) + " selected but not supported by this CPU");
            }
            return hasRand;
        default:
            return hasSeed || hasRand;
        }
    }

    /**
     * Return the useSeedSource flag for seedBuffer, reading the selection from the registrar and
     * the features from NativeLoader.
     */
    static boolean resolveUseSeedSource()
    {
        return resolveUseSeedSource(DefaultNativeServices.nativeRandSource(),
            NativeLoader.hasNativeService(NativeServices.NRBG),
            NativeLoader.hasNativeService(NativeServices.DRBG),
            isARM());
    }

    /**
     * Return the useSeedSource flag for seedBuffer, true for the seed instruction (RDSEED, RNDRRS)
     * and false for the random instruction (RDRAND, RNDR).
     *
     * @param source  the selected instruction.
     * @param hasSeed true where the CPU has the seed instruction, RDSEED or RNDRRS.
     * @param hasRand true where the CPU has the random instruction, RDRAND or RNDR.
     * @param arm     true on ARM.
     * @return true to use the seed instruction, false to use the random instruction.
     * @throws IllegalStateException where the selection cannot be served on this machine.
     */
    static boolean resolveUseSeedSource(NativeServices.RandSource source, boolean hasSeed, boolean hasRand, boolean arm)
    {
        switch (source)
        {
        case NONE:
            throw new IllegalStateException("native entropy source disabled by org.bouncycastle.native.rand=NONE");
        case RDSEED:
        case RDRAND:
            if (arm)
            {
                throw new IllegalStateException(source + " selected but not supported by this CPU");
            }
            return resolveUseSeedSource(source == NativeServices.RandSource.RDSEED
                ? NativeServices.RandSource.SEED : NativeServices.RandSource.RAND, hasSeed, hasRand, arm);
        case SEED:
            if (!hasSeed)
            {
                throw new IllegalStateException(instructionName(true, arm) + " selected but not supported by this CPU");
            }
            return true;
        case RAND:
            if (!hasRand)
            {
                throw new IllegalStateException(instructionName(false, arm) + " selected but not supported by this CPU");
            }
            return false;
        default:
            if (!hasSeed && !hasRand)
            {
                throw new IllegalStateException("no hardware support for random");
            }
            return hasSeed;
        }
    }

    /**
     * Return the flag this instance passes to seedBuffer, true for the seed instruction (RDSEED,
     * RNDRRS) and false for the random instruction (RDRAND, RNDR).
     */
    boolean isUseSeedSource()
    {
        return useSeedSource;
    }

    @Override
    public native boolean isPredictionResistant();

    public native int modulus();

    @Override
    public byte[] getEntropy()
    {
        byte[] buf = new byte[effectiveSize];
        seedBuffer(buf, useSeedSource, DefaultNativeServices.maxRNGRetries());

        if (size != effectiveSize)
        {
            return Arrays.copyOfRange(buf, 0, size);
        }

        return buf;
    }

    /**
     * Build the seed in 64 bit reads, with a pause before each one, so that a reseed gathered in
     * the background does not draw on the hardware source in one burst. A pause of 0 is the one
     * read of getEntropy().
     *
     * @param pause time in milliseconds to pause before each 64 bit read.
     * @return the resulting seed.
     */
    public byte[] getEntropy(long pause)
        throws InterruptedException
    {
        if (pause <= 0)
        {
            return getEntropy();
        }

        int maxRetries = DefaultNativeServices.maxRNGRetries();
        int mod = modulus();
        byte[] seed = new byte[size];
        byte[] chunk = new byte[mod];

        try
        {
            for (int off = 0; off < size; off += mod)
            {
                // we need to be mindful that we may not be the only thread/process looking for entropy
                Thread.sleep(pause);

                seedBuffer(chunk, useSeedSource, maxRetries);

                System.arraycopy(chunk, 0, seed, off, Math.min(mod, size - off));
            }
        }
        finally
        {
            Arrays.fill(chunk, (byte)0);
        }

        return seed;
    }

    /**
     * @param maxRetries how many times the hardware instruction is retried per word before the
     *                   call fails, 0 for indefinite retry. See
     *                   {@link DefaultNativeServices#maxRNGRetries()}.
     */
    native void seedBuffer(byte[] buf, boolean useSeedSource, int maxRetries);

    @Override
    public int entropySize()
    {
        return size * 8;
    }



}
