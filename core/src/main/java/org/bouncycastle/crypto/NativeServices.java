package org.bouncycastle.crypto;

import java.util.Set;

public interface NativeServices
{
    String NRBG = "NRBG";
    String DRBG = "DRBG";

    String AES_ECB = "AES/ECB";
    String AES_GCM = "AES/GCM";
    String AES_GCMSIV = "AES/GCM-SIV";
    String AES_CBC = "AES/CBC";
    String AES_CFB = "AES/CFB";
    String AES_CTR = "AES/CTR";
    String AES_CCM = "AES/CCM";

    String AES_CBC_PC = "AES/CBC-PC";
    String AES_CCM_PC = "AES/CCM-PC";
    String AES_CFB_PC = "AES/CFB-PC";
    String AES_CTR_PC = "AES/CTR-PC";
    String AES_GCM_PC = "AES/GCM-PC";
    String AES_GCMSIV_PC = "AES/GCMSIV-PC";
    String SHA2 = "SHA2";

    String SHA256 = "SHA256";

    String SHA224 = "SHA224";

    String SHA512 = "SHA512";

    String SHA384 = "SHA384";

    String SHA3 = "SHA3";

    String SHAKE = "SHAKE";
    String MULACC = "MULACC";

    String SLHDSA_SHA256 = "SLHDSA_SHA256";

    String NONE = "NONE";

    /**
     * The hardware entropy instruction used by the native entropy source.
     * <p>
     * SEED and RAND name the two kinds of instruction without naming the CPU, and map to the
     * instruction of the machine the library is running on:
     * </p>
     * <table>
     * <caption>Mapping of the settings to the hardware instructions</caption>
     * <tr><th>Setting</th><th>Intel (x86_64)</th><th>ARM (aarch64, FEAT_RNG)</th><th>Feature</th></tr>
     * <tr><td>SEED</td><td>RDSEED</td><td>RNDRRS</td><td>{@link #NRBG}</td></tr>
     * <tr><td>RAND</td><td>RDRAND</td><td>RNDR</td><td>{@link #DRBG}</td></tr>
     * </table>
     * <p>
     * RAND returns the output of the CPU's DRBG. SEED returns the output of the CPU's entropy
     * source on Intel, and on ARM the output of the DRBG after it has been reseeded from the true
     * random source for that read.
     * </p>
     * <p>
     * RDSEED and RDRAND are the Intel instructions by name. On Intel they are the same selection
     * as SEED and RAND. On ARM there is no such instruction, so they are refused in the same way
     * as any other forced instruction the CPU does not have.
     * </p>
     */
    enum RandSource
    {
        /**
         * Use RDRAND, the Intel instruction, on a CPU with RDSEED as well. On Intel this is the
         * same selection as {@link #RAND}.
         */
        RDRAND,
        /**
         * Use RDSEED, the Intel instruction. On Intel this is the same selection as {@link #SEED}.
         */
        RDSEED,
        /**
         * Use SEED where the CPU has it, otherwise RAND, otherwise the SecureRandom fallback.
         */
        AUTO,
        /**
         * Do not use the native entropy source, use the SecureRandom fallback.
         */
        NONE,
        /**
         * Use the seed instruction of this machine: RDSEED on Intel, RNDRRS on ARM.
         */
        SEED,
        /**
         * Use the random instruction of this machine, on a CPU with the seed instruction as well:
         * RDRAND on Intel, RNDR on ARM.
         */
        RAND
    }

    /**
     * Return the hardware entropy instruction selected for the native entropy source.
     * <p>
     * The value comes from the system/security property org.bouncycastle.native.rand. Where that
     * property is not set at all the value is {@link RandSource#AUTO}, which uses SEED where the
     * CPU has it, otherwise RAND, otherwise the SecureRandom fallback. Where it is set it must
     * hold one of SEED, RAND, RDSEED, RDRAND, AUTO or NONE; any other value is rejected, here and
     * by the native entropy source, with an IllegalArgumentException naming the property.
     * </p>
     * <p>
     * SEED and RAND force the instruction, see {@link RandSource} for the instruction each one
     * maps to: on a CPU that does not have the forced one, and with the native layer otherwise on,
     * the entropy source throws rather than quietly using the other instruction. RDSEED and RDRAND
     * do the same by the Intel name. NONE turns the native entropy source off and selects the
     * SecureRandom fallback.
     * </p>
     * <p>
     * A default method, not an abstract one: the settings it reports are per-JVM rather than per
     * implementation, and an abstract addition would break anything downstream implementing this
     * interface.
     * </p>
     *
     * @return the selected source.
     */
    default RandSource getNativeRandSource()
    {
        return DefaultNativeServices.nativeRandSource();
    }

    /**
     * Return the name of the hardware instruction the native entropy source uses on this machine
     * for the selection reported by {@link #getNativeRandSource()}: RDSEED or RDRAND on Intel,
     * RNDRRS or RNDR on ARM. This is the instruction a setting of SEED, RAND or AUTO resolves to.
     * <p>
     * A default method, for the same reason as {@link #getNativeRandSource()}.
     * </p>
     *
     * @return the instruction name, or null where the native entropy source is not in use: the
     * selection is NONE, or the native layer is off, or the CPU has neither instruction.
     * @throws IllegalArgumentException where either native entropy property holds a bad value.
     * @throws IllegalStateException    where a forced instruction is absent with the native layer on.
     */
    default String getNativeRandInstruction()
    {
        return DefaultNativeServices.nativeRandInstruction();
    }

    /**
     * Return the maximum number of times a hardware RNG instruction is retried before a failure
     * is declared. A return of 0 means the instruction is retried indefinitely.
     * <p>
     * The value comes from the system/security property org.bouncycastle.native.rand.max_retries.
     * Where that property is not set at all the value is the shipped default. Where it is set it
     * must hold an integer of 0 or greater; any other value is rejected, here and by the native
     * entropy source, with an IllegalArgumentException naming the property.
     * </p>
     * <p>
     * A default method, for the same reason as {@link #getNativeRandSource()}.
     * </p>
     *
     * @return the current RNG retry limit.
     */
    default int getMaxRNGRetries()
    {
        return DefaultNativeServices.maxRNGRetries();
    }

    String getStatusMessage();

    Set<String> getFeatureSet();

    String getVariant();

    String[][] getVariantSelectionMatrix();

    boolean hasService(String feature);

    String getBuildDate();

    String getLibraryIdent();

    /**
     * Returns true if some native support is ready and enabled.
     * Consult feature set for details.
     *
     * @return true if some hardware support is enabled.
     */
    boolean isEnabled();

    /**
     * Returns true if some native support has been installed.
     *
     * @return true if some hardware support is installed.
     */
    boolean isInstalled();

    /**
     * Returns true if there are native libraries available for this
     * platform and architecture.
     *
     * @return true if available, false if not.
     */
    boolean isSupported();
}
