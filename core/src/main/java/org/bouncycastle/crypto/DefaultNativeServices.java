package org.bouncycastle.crypto;

import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;
import java.util.logging.Logger;

import org.bouncycastle.util.Properties;

/**
 * Native services maintains the relationship between implemented native features and
 * the feature definition strings.
 */
class DefaultNativeServices
        implements NativeServices
{
    private static final Logger LOG = Logger.getLogger(DefaultNativeServices.class.getName());

    /**
     * Default maximum number of retries for the hardware RNG instructions, RDSEED / RDRAND on
     * Intel and RNDRRS / RNDR on ARM.
     */
    static final int DEFAULT_MAX_RNG_RETRIES = 1500;

    // A bad property value is recorded rather than thrown here: thrown from class initialisation it
    // would surface as ExceptionInInitializerError, and NoClassDefFoundError after that, and it would
    // take CryptoServicesRegistrar, and so the whole library, with it. The two properties are read
    // once. The getters refuse to hand out a default in place of a bad value, so the error reaches
    // the caller that asks for the native entropy source, see NativeEntropySource.isAvailable().
    private static final IllegalArgumentException propertyError;
    private static final NativeServices.RandSource nativeRandSource;

    // Carries the default from the outset so that a re-entrant read during class initialisation
    // cannot see 0 - 0 is the "retry indefinitely" setting.
    private static volatile int maxRNGRetries = DEFAULT_MAX_RNG_RETRIES;

    static
    {
        IllegalArgumentException error = null;
        NativeServices.RandSource randSource = NativeServices.RandSource.AUTO;
        int retries = DEFAULT_MAX_RNG_RETRIES;

        try
        {
            randSource = readNativeRandSource();
            retries = readMaxRNGRetries();
        }
        catch (IllegalArgumentException e)
        {
            error = e;
            LOG.warning(e.getMessage() + ", the native entropy source will refuse to start");
        }

        propertyError = error;
        nativeRandSource = randSource;
        maxRNGRetries = retries;
    }

    /**
     * Throw the error recorded for a bad org.bouncycastle.native.rand or max_retries property
     * value, if any. The properties are checked once, when this class is initialised, and each
     * call throws a new exception that carries the recorded one as its cause.
     */
    static void checkProperties()
    {
        if (propertyError != null)
        {
            throw new IllegalArgumentException(propertyError.getMessage(), propertyError);
        }
    }

    private static Set<String> nativeFeatures = null;

    /**
     * Read the hardware entropy instruction from Properties.NATIVE_RAND_SOURCE. Where the
     * property is not set at all NativeServices.RandSource.AUTO is returned. Where it is set it
     * must hold one of SEED, RAND, RDSEED, RDRAND, AUTO or NONE, anything else is rejected rather than
     * silently replaced with the default. The match is exact, in the same way that the retry
     * property does not trim its value.
     */
    private static NativeServices.RandSource readNativeRandSource()
    {
        String value = Properties.getPropertyValue(Properties.NATIVE_RAND_SOURCE);

        if (value == null)
        {
            return NativeServices.RandSource.AUTO;
        }

        try
        {
            return NativeServices.RandSource.valueOf(value);
        }
        catch (IllegalArgumentException e)
        {
            throw new IllegalArgumentException(
                Properties.NATIVE_RAND_SOURCE + " must be one of SEED, RAND, RDSEED, RDRAND, AUTO or NONE: " + value);
        }
    }

    /**
     * Return the hardware entropy instruction selected for the native entropy source.
     * <p>
     * The value comes from the system/security property org.bouncycastle.native.rand. Where that
     * property is not set at all the value is {@link NativeServices.RandSource#AUTO}, which uses
     * SEED where the CPU has it, otherwise RAND, otherwise the SecureRandom fallback. Where it is
     * set it must hold one of SEED, RAND, RDSEED, RDRAND, AUTO or NONE.
     * </p>
     * <p>
     * SEED and RAND force the instruction, RDSEED / RDRAND on Intel and RNDRRS / RNDR on ARM: on
     * a CPU that does not have the forced one, and with the native layer otherwise on, the entropy
     * source throws rather than quietly using the other instruction. RDSEED and RDRAND do the same
     * by the Intel name, and so are always refused on ARM. NONE turns the native entropy source
     * off and selects the SecureRandom fallback.
     * </p>
     *
     * @return the selected source.
     * @throws IllegalArgumentException where either native entropy property holds a bad value.
     */
    static NativeServices.RandSource nativeRandSource()
    {
        checkProperties();

        return nativeRandSource;
    }

    /**
     * Return the name of the hardware instruction the native entropy source uses on this machine
     * for the current selection, or null where the native entropy source is not in use.
     *
     * @throws IllegalArgumentException where either native entropy property holds a bad value.
     * @throws IllegalStateException    where a forced instruction is absent with the native layer on.
     */
    static String nativeRandInstruction()
    {
        if (!NativeEntropySource.isAvailable())
        {
            return null;
        }

        return NativeEntropySource.instructionName(NativeEntropySource.resolveUseSeedSource(), NativeEntropySource.isARM());
    }

    /**
     * Read the RNG retry limit from Properties.NATIVE_RAND_MAX_RETRIES. Where the property is
     * not set at all DEFAULT_MAX_RNG_RETRIES is returned. Where it is set it must hold an
     * integer of 0 or greater, anything else is rejected rather than silently replaced with the
     * default.
     */
    private static int readMaxRNGRetries()
    {
        int maxRetries;

        try
        {
            maxRetries = Properties.asInteger(Properties.NATIVE_RAND_MAX_RETRIES, DEFAULT_MAX_RNG_RETRIES);
        }
        catch (NumberFormatException e)
        {
            throw new IllegalArgumentException(
                Properties.NATIVE_RAND_MAX_RETRIES + " must be an integer of 0 or greater: " + e.getMessage(), e);
        }

        if (maxRetries < 0)
        {
            throw new IllegalArgumentException(
                Properties.NATIVE_RAND_MAX_RETRIES + " must be an integer of 0 or greater: " + maxRetries);
        }

        return maxRetries;
    }

    /**
     * Return the maximum number of times a hardware RNG instruction is retried before a failure
     * is declared. A return of 0 means the instruction is retried indefinitely.
     * <p>
     * The initial value comes from the system/security property
     * org.bouncycastle.native.rand.max_retries. Where that property is not set at all the value
     * is DEFAULT_MAX_RNG_RETRIES. Where it is set it must hold an integer of 0 or greater.
     * </p>
     * <p>
     * <b>Note</b>: the property is read in the static initialiser of this class. A value that is
     * not an integer of 0 or greater is recorded there, with a warning naming the property, rather
     * than failing class initialisation, which would leave the whole library unusable. It is
     * thrown from here instead.
     * </p>
     *
     * @return the current RNG retry limit.
     * @throws IllegalArgumentException where either native entropy property holds a bad value.
     */
    static int maxRNGRetries()
    {
        checkProperties();

        return maxRNGRetries;
    }

    /**
     * Set the retry limit for the current JVM. Internal, so that the bound can be driven from a
     * test without a fresh class loader; the shipped way to change it is the property.
     *
     * @param maxRetries the new limit, 0 or greater, where 0 selects retry without limit.
     */
    static void setMaxRNGRetries(int maxRetries)
    {
        if (maxRetries < 0)
        {
            throw new IllegalArgumentException("maxRetries cannot be negative: " + maxRetries);
        }

        maxRNGRetries = maxRetries;
    }

    @Override
    public String getStatusMessage()
    {
        if (NativeLoader.isNativeLibsAvailableForSystem() && NativeLoader.isNativeInstalled())
        {
            return "READY";
        }

        // The platform is supported but the load failed: say why.
        if (NativeLoader.isLoadFailure())
        {
            return NativeLoader.getNativeStatusMessage();
        }

        // No support for platform / architecture
        return "UNSUPPORTED";
    }

    @Override
    public Set<String> getFeatureSet()
    {
        return getNativeFeatureSet();
    }

    @Override
    public String getVariant()
    {
        return NativeLoader.getSelectedVariant();
    }

    @Override
    public String[][] getVariantSelectionMatrix()
    {
        return VariantSelector.getFeatureMatrix();
    }

    @Override
    public boolean hasService(String feature)
    {
        if (nativeFeatures == null)
        {
            if (NativeLoader.isJavaSupportOnly())
            {
                nativeFeatures = Collections.singleton(NONE);
            }
            else
            {
                nativeFeatures = getNativeFeatureSet();
            }
        }

        return nativeFeatures.contains(feature);
    }

    @Override
    public String getBuildDate()
    {
        return NativeLibIdentity.getNativeBuiltTimeStamp();
    }

    public String getLibraryIdent()
    {
        return NativeLibIdentity.getLibraryIdent();
    }

    public boolean isEnabled()
    {
        return NativeLoader.isNativeAvailable();
    }

    public boolean isInstalled()
    {
        return NativeLoader.isNativeInstalled();
    }

    public boolean isSupported()
    {
        return NativeLoader.isNativeLibsAvailableForSystem();
    }

    static Set<String> getNativeFeatureSet()
    {
        TreeSet<String> set = new TreeSet<String>();

        if (!NativeLoader.isJavaSupportOnly())
        {
            if (NativeFeatures.hasHardwareSeed())
            {
                set.add(NRBG);
            }
            if (NativeFeatures.hasHardwareRand())
            {
                set.add(DRBG);
            }

            if (NativeFeatures.hasAESHardwareSupport())
            {
                set.add(AES_ECB);
            }

            if (NativeFeatures.hasGCMHardwareSupport())
            {
                set.add(AES_GCM);
            }

            if (NativeFeatures.hasGCMSIVHardwareSupport())
            {
                set.add(AES_GCMSIV);
            }

            if (NativeFeatures.hasCBCHardwareSupport())
            {
                set.add(AES_CBC);
            }

            if (NativeFeatures.hasCFBHardwareSupport())
            {
                set.add(AES_CFB);
            }

            if (NativeFeatures.hasCTRHardwareSupport())
            {
                set.add(AES_CTR); // Only AES is needed for CTR mode.
            }

            if (NativeFeatures.hasHardwareSHA256())
            {
                set.add(SHA2);
                set.add(SHA256);
            }

            if (NativeFeatures.hasHardwareSHA224())
            {
                set.add(SHA224);
            }

            if (NativeFeatures.hasHardwareSHA384())
            {
                set.add(SHA384);
            }

            if (NativeFeatures.hasHardwareSHA512())
            {
                set.add(SHA512);
            }

            if (NativeFeatures.hasHardwareSHA512())
            {
                set.add(SHA512);
            }

            if (NativeFeatures.hasCCMHardwareSupport())
            {
                set.add(AES_CCM);
            }

            if (NativeFeatures.hasCBCPCHardwareSupport())
            {
                set.add(AES_CBC_PC);
            }

            if (NativeFeatures.hasCCMPCHardwareSupport())
            {
                set.add(AES_CCM_PC);
            }

            if (NativeFeatures.hasCFBPCHardwareSupport())
            {
                set.add(AES_CFB_PC);
            }

            if (NativeFeatures.hasCTRPCHardwareSupport())
            {
                set.add(AES_CTR_PC);
            }

            if (NativeFeatures.hasGCMPCHardwareSupport())
            {
                set.add(AES_GCM_PC);
            }

            if (NativeFeatures.hasGCMSIVPCHardwareSupport())
            {
                set.add(AES_GCMSIV_PC);
            }

            if (NativeFeatures.hasMultiplyAcc())
            {
                set.add(MULACC);
            }

            if (NativeFeatures.hasSHA3())
            {
                set.add(SHA3);
            }

            if (NativeFeatures.hasSHAKE())
            {
                set.add(SHAKE);
            }

            if (NativeFeatures.hasSlhDSASha256())
            {
                set.add(SLHDSA_SHA256);
            }
        }

        if (set.isEmpty())
        {
            set.add(NONE);
        }

        return Collections.unmodifiableSet(set);
    }
}