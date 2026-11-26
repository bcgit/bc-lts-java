package org.bouncycastle.crypto;

import junit.framework.TestCase;
import org.bouncycastle.crypto.prng.EntropySource;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Properties;
import org.junit.Test;

/**
 * The org.bouncycastle.native.rand selection: the RandSource enum, and the two pure resolution
 * helpers on the package-private NativeEntropySource that turn a selection plus the CPU's two
 * features into "can the native entropy source serve this" and "which instruction does it issue".
 * <p>
 * SEED and RAND are the settings, and each maps to the instruction of the machine: RDSEED and
 * RDRAND on Intel, RNDRRS and RNDR on ARM. RDSEED and RDRAND are also settings, the Intel
 * instructions by name, and are refused on ARM.
 * </p>
 * <p>
 * None of these tests touch the hardware. The helpers take the selection, the features and the
 * architecture as parameters, so every row of the table can be driven on any machine, for both
 * architectures, hosts without the seed instruction and the java control slot included.
 * </p>
 * <p>
 * Not tested here: a value of org.bouncycastle.native.rand that is not one of SEED, RAND, RDSEED,
 * RDRAND, AUTO or NONE. The property is read once per JVM, so the case needs a fresh JVM, and it is in
 * NativeLoaderFailureTest, with the retry property.
 * </p>
 */
public class NativeRandSourceTest
        extends TestCase
{
    /**
     * With the property unset - which is how the test JVMs run - the selection is AUTO.
     */
    @Test
    public void testDefaultSelectionIsAuto()
            throws Exception
    {
        if (Properties.getPropertyValue(Properties.NATIVE_RAND_SOURCE) != null)
        {
            // the property is under test elsewhere; do not assert the default over the top of it
            return;
        }

        TestCase.assertEquals(NativeServices.RandSource.AUTO, DefaultNativeServices.nativeRandSource());
    }

    /**
     * The NativeServices default method is the only way out of this package, so it must report
     * what the internals hold. A downstream implementation that does not override it gets the
     * same answer, which is the point of the method being a default rather than abstract.
     */
    @Test
    public void testInterfaceDefaultReportsTheSelection()
            throws Exception
    {
        NativeServices services = CryptoServicesRegistrar.getNativeServices();

        TestCase.assertEquals(DefaultNativeServices.nativeRandSource(), services.getNativeRandSource());

        NativeServices bare = new NativeServicesStub();

        TestCase.assertEquals(DefaultNativeServices.nativeRandSource(), bare.getNativeRandSource());
        TestCase.assertEquals(DefaultNativeServices.maxRNGRetries(), bare.getMaxRNGRetries());
        TestCase.assertEquals(DefaultNativeServices.nativeRandInstruction(), bare.getNativeRandInstruction());
    }

    /**
     * The four instruction names, and which setting and architecture each belongs to. A swap of
     * the two flags, or of the two architectures, shows here.
     */
    @Test
    public void testInstructionNames()
            throws Exception
    {
        TestCase.assertEquals("RDSEED", NativeEntropySource.instructionName(true, false));
        TestCase.assertEquals("RDRAND", NativeEntropySource.instructionName(false, false));
        TestCase.assertEquals("RNDRRS", NativeEntropySource.instructionName(true, true));
        TestCase.assertEquals("RNDR", NativeEntropySource.instructionName(false, true));
    }

    /**
     * The instruction reported for this machine is the one the entropy source issues: the ARM
     * names on ARM and the Intel names elsewhere, the seed one where the source passes the seed
     * flag, and nothing where the native entropy source is not in use.
     */
    @Test
    public void testLiveInstructionMatchesTheSource()
            throws Exception
    {
        NativeLoader.loadDriver();

        if (Properties.getPropertyValue(Properties.NATIVE_RAND_SOURCE) != null)
        {
            // a forced selection may throw here, which is under test elsewhere
            return;
        }

        String instruction = CryptoServicesRegistrar.getNativeServices().getNativeRandInstruction();

        if (!NativeEntropySource.isAvailable())
        {
            TestCase.assertNull(instruction);
            return;
        }

        boolean arm = System.getProperty("os.arch", "").toLowerCase().contains("aarch64");
        boolean useSeed = new NativeEntropySource(64).isUseSeedSource();

        TestCase.assertEquals(arm, NativeEntropySource.isARM());
        TestCase.assertEquals(arm ? (useSeed ? "RNDRRS" : "RNDR") : (useSeed ? "RDSEED" : "RDRAND"), instruction);
    }

    /**
     * An implementation that takes both settings from the defaults, as a downstream one would.
     */
    private static class NativeServicesStub
            implements NativeServices
    {
        public String getStatusMessage()
        {
            return "UNSUPPORTED";
        }

        public java.util.Set<String> getFeatureSet()
        {
            return java.util.Collections.singleton(NativeServices.NONE);
        }

        public String getVariant()
        {
            return NativeServices.NONE;
        }

        public String[][] getVariantSelectionMatrix()
        {
            return new String[0][];
        }

        public boolean hasService(String feature)
        {
            return false;
        }

        public String getBuildDate()
        {
            return "";
        }

        public String getLibraryIdent()
        {
            return "";
        }

        public boolean isEnabled()
        {
            return false;
        }

        public boolean isInstalled()
        {
            return false;
        }

        public boolean isSupported()
        {
            return false;
        }
    }

    /**
     * The live helpers must agree with the table for the selection and features this machine
     * actually has, so a wiring mistake between the no-argument and the parameterised forms is
     * caught rather than only the pure table being exercised.
     */
    @Test
    public void testLiveAgreesWithTable()
            throws Exception
    {
        NativeLoader.loadDriver();

        NativeServices.RandSource source = DefaultNativeServices.nativeRandSource();
        boolean nativeOn = NativeLoader.isNativeAvailable();
        boolean hasSeed = NativeLoader.hasNativeService(NativeServices.NRBG);
        boolean hasRand = NativeLoader.hasNativeService(NativeServices.DRBG);

        // a forced selection the CPU cannot serve throws from both forms, so compare the
        // outcome rather than the return value - otherwise the comparison itself would fail
        // on the throwing rows.
        TestCase.assertEquals(describe("isAvailable", source, hasSeed, hasRand),
                outcome(available(source, nativeOn, hasSeed, hasRand, NativeEntropySource.isARM())), outcome(available()));

        TestCase.assertEquals(describe("resolveUseSeedSource", source, hasSeed, hasRand),
                outcome(useSeedSource(source, hasSeed, hasRand, NativeEntropySource.isARM())), outcome(useSeedSource()));
    }

    private interface Call
    {
        boolean run();
    }

    private Call available(final NativeServices.RandSource source, final boolean nativeOn, final boolean hasSeed,
        final boolean hasRand, final boolean arm)
    {
        return new Call()
        {
            public boolean run()
            {
                return NativeEntropySource.isAvailable(source, nativeOn, hasSeed, hasRand, arm);
            }
        };
    }

    private Call available()
    {
        return new Call()
        {
            public boolean run()
            {
                return NativeEntropySource.isAvailable();
            }
        };
    }

    private Call useSeedSource(final NativeServices.RandSource source, final boolean hasSeed, final boolean hasRand,
        final boolean arm)
    {
        return new Call()
        {
            public boolean run()
            {
                return NativeEntropySource.resolveUseSeedSource(source, hasSeed, hasRand, arm);
            }
        };
    }

    private Call useSeedSource()
    {
        return new Call()
        {
            public boolean run()
            {
                return NativeEntropySource.resolveUseSeedSource();
            }
        };
    }

    /**
     * Run a call and describe what came back, the thrown message included, so two calls that are
     * meant to agree can be compared on the throwing rows as well as the returning ones.
     */
    private String outcome(Call call)
    {
        try
        {
            return String.valueOf(call.run());
        }
        catch (IllegalStateException ex)
        {
            return "IllegalStateException: " + ex.getMessage();
        }
    }

    /**
     * The provider the rest of the library actually uses has to hand back a working entropy
     * source, on this machine, with whatever org.bouncycastle.native.rand selects.
     * <p>
     * This is the end-to-end check the table tests above do not make. getDefaultEntropySourceProvider
     * wraps its base provider in OneShotHybridEntropySource (or HybridEntropySource), and that
     * wrapper used to cast the base source to the package-private IncrementalEntropySource - which
     * the native source does not implement. Every call threw ClassCastException on any machine with
     * native DRBG/NRBG, and nothing in the suite noticed, because nothing else calls get() on the
     * default provider. DumpInfo is what surfaced it.
     * </p>
     */
    @Test
    public void testDefaultProviderYieldsUsableEntropy()
            throws Exception
    {
        NativeLoader.loadDriver();

        EntropySource es = CryptoServicesRegistrar.getDefaultEntropySourceProvider().get(256);

        TestCase.assertEquals(256, es.entropySize());

        byte[] first = es.getEntropy();

        TestCase.assertEquals(32, first.length);
        TestCase.assertFalse("entropy source returned all zeroes", allZero(first));

        // a second draw must not repeat the first - a source that cached or returned a constant
        // would pass the length and non-zero checks above
        byte[] second = es.getEntropy();

        TestCase.assertEquals(32, second.length);
        TestCase.assertFalse("entropy source returned all zeroes", allZero(second));
        TestCase.assertFalse("entropy source repeated its output", Arrays.areEqual(first, second));
    }

    private static boolean allZero(byte[] buf)
    {
        int bits = 0;
        for (int i = 0; i != buf.length; i++)
        {
            bits |= buf[i];
        }
        return bits == 0;
    }

    /**
     * The hybrid sources ask their base source for the effective entropy size, not for a bare
     * 256 bits: 282 bits by default, rounded up to a whole byte, and never rounded down.
     */
    @Test
    public void testEffectiveEntropySize()
            throws Exception
    {
        final String name = Properties.DRBG_EFFECTIVE_256BITS_ENTROPY;
        String original = System.getProperty(name);

        try
        {
            System.clearProperty(name);
            TestCase.assertEquals(288, CryptoServicesRegistrar.get256BitsEffectiveEntropySize());

            int[][] cases = new int[][]{{255, 256}, {256, 256}, {257, 264}, {282, 288}, {288, 288}, {289, 296}, {512, 512}};
            for (int i = 0; i != cases.length; i++)
            {
                System.setProperty(name, Integer.toString(cases[i][0]));
                TestCase.assertEquals("for " + cases[i][0], cases[i][1],
                        CryptoServicesRegistrar.get256BitsEffectiveEntropySize());
            }

            // the hybrid source hands back what was asked for, whatever its own seed size is
            System.setProperty(name, "512");
            EntropySource es = CryptoServicesRegistrar.getDefaultEntropySourceProvider().get(128);
            TestCase.assertEquals(128, es.entropySize());
            TestCase.assertEquals(16, es.getEntropy().length);
        }
        finally
        {
            if (original == null)
            {
                System.clearProperty(name);
            }
            else
            {
                System.setProperty(name, original);
            }
        }
    }

    /**
     * Walks every row of the selection table without touching the hardware, once for each
     * architecture. The pure helpers take the selection, the two CPU features and the
     * architecture as parameters, so every combination can be driven on any machine.
     */
    @Test
    public void testResolveTable()
            throws Exception
    {
        // Intel: SEED is RDSEED and RAND is RDRAND, and the Intel names select the same.
        walkTable(false, NativeServices.RandSource.SEED, NativeServices.RandSource.RAND, "RDSEED", "RDRAND");
        walkTable(false, NativeServices.RandSource.RDSEED, NativeServices.RandSource.RDRAND, "RDSEED", "RDRAND");

        // ARM: SEED is RNDRRS and RAND is RNDR.
        walkTable(true, NativeServices.RandSource.SEED, NativeServices.RandSource.RAND, "RNDRRS", "RNDR");
    }

    /**
     * The Intel names on ARM. There is no RDSEED or RDRAND there, so they are refused as a forced
     * instruction the CPU does not have, by their own name and not translated to RNDRRS or RNDR -
     * whatever the CPU has of those. With the native layer off altogether the fallback is used,
     * as it is for every other selection.
     */
    @Test
    public void testIntelNamesRefusedOnArm()
            throws Exception
    {
        NativeServices.RandSource[] sources = {NativeServices.RandSource.RDSEED, NativeServices.RandSource.RDRAND};
        boolean[] flags = {false, true};

        for (int i = 0; i != sources.length; i++)
        {
            String message = sources[i] + " selected but not supported by this CPU";

            for (int seed = 0; seed != 2; seed++)
            {
                for (int rand = 0; rand != 2; rand++)
                {
                    assertUseSeedSourceRejected(sources[i], flags[seed], flags[rand], true, message);

                    if (flags[seed] || flags[rand])
                    {
                        assertAvailableRejected(sources[i], true, flags[seed], flags[rand], true, message);
                    }
                }
            }

            // native layer on, the CPU without FEAT_RNG
            assertAvailableRejected(sources[i], true, false, false, true, message);
            // native layer off altogether, the fallback is used
            assertAvailable(sources[i], false, false, false, true, false);

            // the same two names are served on Intel
            assertAvailable(sources[i], true, true, true, false, true);
        }

        // and the message must not carry the ARM name, which would say the wrong thing was missing
        try
        {
            NativeEntropySource.isAvailable(NativeServices.RandSource.RDSEED, true, true, true, true);
            fail("RDSEED accepted on ARM");
        }
        catch (IllegalStateException ex)
        {
            TestCase.assertFalse(ex.getMessage(), ex.getMessage().contains("RNDR"));
        }
    }

    private void walkTable(boolean arm, NativeServices.RandSource seed, NativeServices.RandSource rand,
        String seedName, String randName)
    {
        String noSeed = seedName + " selected but not supported by this CPU";
        String noRand = randName + " selected but not supported by this CPU";

        //
        // AUTO: the seed instruction where the CPU has it, otherwise the random one, otherwise no
        // native source.
        //
        assertAvailable(NativeServices.RandSource.AUTO, true, true, arm, true);
        assertAvailable(NativeServices.RandSource.AUTO, true, false, arm, true);
        assertAvailable(NativeServices.RandSource.AUTO, false, true, arm, true);
        assertAvailable(NativeServices.RandSource.AUTO, false, false, arm, false);
        // native layer on with neither instruction: AUTO forces nothing, so the fallback is used
        assertAvailable(NativeServices.RandSource.AUTO, true, false, false, arm, false);

        assertUseSeedSource(NativeServices.RandSource.AUTO, true, true, arm, true);
        assertUseSeedSource(NativeServices.RandSource.AUTO, true, false, arm, true);
        assertUseSeedSource(NativeServices.RandSource.AUTO, false, true, arm, false);
        assertUseSeedSourceRejected(NativeServices.RandSource.AUTO, false, false, arm,
                "no hardware support for random");

        //
        // The seed instruction: forced. Absent with the native layer on is an error, not a fallback.
        //
        assertAvailable(seed, true, true, arm, true);
        assertAvailable(seed, true, false, arm, true);
        assertAvailableRejected(seed, false, true, arm, noSeed);
        // native layer off altogether, the fallback is used
        assertAvailable(seed, false, false, arm, false);
        // native layer on, but the CPU has neither instruction (as with both CPUID bits masked,
        // and as on an ARM host without FEAT_RNG)
        assertAvailableRejected(seed, true, false, false, arm, noSeed);

        assertUseSeedSource(seed, true, true, arm, true);
        assertUseSeedSource(seed, true, false, arm, true);
        assertUseSeedSourceRejected(seed, false, true, arm, noSeed);
        assertUseSeedSourceRejected(seed, false, false, arm, noSeed);

        //
        // The random instruction: forced, also on a CPU that has the seed instruction.
        //
        assertAvailable(rand, true, true, arm, true);
        assertAvailable(rand, false, true, arm, true);
        assertAvailableRejected(rand, true, false, arm, noRand);
        // native layer off altogether, the fallback is used
        assertAvailable(rand, false, false, arm, false);
        // native layer on, but the CPU has neither instruction
        assertAvailableRejected(rand, true, false, false, arm, noRand);

        assertUseSeedSource(rand, true, true, arm, false);
        assertUseSeedSource(rand, false, true, arm, false);
        assertUseSeedSourceRejected(rand, true, false, arm, noRand);
        assertUseSeedSourceRejected(rand, false, false, arm, noRand);

        //
        // NONE: the fallback, whatever the CPU has.
        //
        assertAvailable(NativeServices.RandSource.NONE, true, true, arm, false);
        assertAvailable(NativeServices.RandSource.NONE, true, false, arm, false);
        assertAvailable(NativeServices.RandSource.NONE, false, true, arm, false);
        assertAvailable(NativeServices.RandSource.NONE, false, false, arm, false);
        assertAvailable(NativeServices.RandSource.NONE, true, false, false, arm, false);

        assertUseSeedSourceRejected(NativeServices.RandSource.NONE, true, true, arm,
                "org.bouncycastle.native.rand=NONE");
        assertUseSeedSourceRejected(NativeServices.RandSource.NONE, true, false, arm,
                "org.bouncycastle.native.rand=NONE");
        assertUseSeedSourceRejected(NativeServices.RandSource.NONE, false, true, arm,
                "org.bouncycastle.native.rand=NONE");
        assertUseSeedSourceRejected(NativeServices.RandSource.NONE, false, false, arm,
                "org.bouncycastle.native.rand=NONE");
    }

    /**
     * The six names are the contract the property parses against, and the order they are
     * declared in is not. A rename or a reorder that went unnoticed would silently change which
     * values org.bouncycastle.native.rand accepts. RDRAND and RDSEED shipped before SEED and RAND
     * and have to stay.
     */
    @Test
    public void testEnumNames()
            throws Exception
    {
        TestCase.assertEquals(6, NativeServices.RandSource.values().length);

        TestCase.assertEquals(NativeServices.RandSource.SEED, NativeServices.RandSource.valueOf("SEED"));
        TestCase.assertEquals(NativeServices.RandSource.RAND, NativeServices.RandSource.valueOf("RAND"));
        TestCase.assertEquals(NativeServices.RandSource.RDRAND, NativeServices.RandSource.valueOf("RDRAND"));
        TestCase.assertEquals(NativeServices.RandSource.RDSEED, NativeServices.RandSource.valueOf("RDSEED"));
        TestCase.assertEquals(NativeServices.RandSource.AUTO, NativeServices.RandSource.valueOf("AUTO"));
        TestCase.assertEquals(NativeServices.RandSource.NONE, NativeServices.RandSource.valueOf("NONE"));

        // the match is exact - no trimming, no case folding
        assertNotAName("rdseed");
        assertNotAName(" RDSEED");
        assertNotAName("RDSEED ");
        assertNotAName("seed");
        assertNotAName(" SEED");
        assertNotAName("SEED ");
        assertNotAName("");

        // the ARM instruction names are not settings: SEED and RAND select them
        assertNotAName("RNDR");
        assertNotAName("RNDRRS");
    }

    private void assertNotAName(String value)
    {
        try
        {
            NativeServices.RandSource.valueOf(value);
            fail("\"" + value + "\" should not be a RandSource name");
        }
        catch (IllegalArgumentException ex)
        {
            // expected
        }
    }

    // with either feature present the native layer is necessarily on
    private void assertAvailable(NativeServices.RandSource source, boolean hasSeed, boolean hasRand, boolean arm,
        boolean expected)
    {
        assertAvailable(source, hasSeed || hasRand, hasSeed, hasRand, arm, expected);
    }

    private void assertAvailable(NativeServices.RandSource source, boolean nativeOn, boolean hasSeed, boolean hasRand,
        boolean arm, boolean expected)
    {
        TestCase.assertEquals(describe("isAvailable", source, hasSeed, hasRand) + " nativeOn=" + nativeOn + " arm=" + arm,
                expected, NativeEntropySource.isAvailable(source, nativeOn, hasSeed, hasRand, arm));
    }

    private void assertAvailableRejected(NativeServices.RandSource source, boolean hasSeed, boolean hasRand, boolean arm,
        String message)
    {
        assertAvailableRejected(source, hasSeed || hasRand, hasSeed, hasRand, arm, message);
    }

    private void assertAvailableRejected(NativeServices.RandSource source, boolean nativeOn, boolean hasSeed,
        boolean hasRand, boolean arm, String message)
    {
        try
        {
            NativeEntropySource.isAvailable(source, nativeOn, hasSeed, hasRand, arm);
            fail(describe("isAvailable", source, hasSeed, hasRand) + " arm=" + arm + " should have been rejected");
        }
        catch (IllegalStateException ex)
        {
            TestCase.assertEquals(describe("isAvailable", source, hasSeed, hasRand) + " arm=" + arm, message, ex.getMessage());
        }
    }

    private void assertUseSeedSource(NativeServices.RandSource source, boolean hasSeed, boolean hasRand, boolean arm,
        boolean expected)
    {
        TestCase.assertEquals(describe("resolveUseSeedSource", source, hasSeed, hasRand) + " arm=" + arm,
                expected, NativeEntropySource.resolveUseSeedSource(source, hasSeed, hasRand, arm));
    }

    private void assertUseSeedSourceRejected(NativeServices.RandSource source, boolean hasSeed, boolean hasRand,
        boolean arm, String message)
    {
        try
        {
            NativeEntropySource.resolveUseSeedSource(source, hasSeed, hasRand, arm);
            fail(describe("resolveUseSeedSource", source, hasSeed, hasRand) + " arm=" + arm + " should have been rejected");
        }
        catch (IllegalStateException ex)
        {
            TestCase.assertTrue(describe("resolveUseSeedSource", source, hasSeed, hasRand) + " arm=" + arm
                    + " message was: " + ex.getMessage(), ex.getMessage().contains(message));
        }
    }

    private String describe(String method, NativeServices.RandSource source, boolean hasSeed, boolean hasRand)
    {
        return method + "(" + source + ", NRBG=" + hasSeed + ", DRBG=" + hasRand + ")";
    }
}
