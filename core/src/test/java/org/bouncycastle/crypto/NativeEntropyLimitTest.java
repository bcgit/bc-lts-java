package org.bouncycastle.crypto;

import junit.framework.TestCase;
import org.bouncycastle.util.Arrays;
import org.junit.Test;

/**
 * Boundary / limit test for the hardware-RNG native bridge (native_c/intel/jni/rand_jni.c for
 * RDSEED / RDRAND and native_c/arm/jni/rand_jni.c for RNDRRS / RNDR, surfaced through the
 * package-private NativeEntropySource). The two bridges keep one contract, so every test here
 * runs against whichever one the host loads. The bridge is stateless: there is
 * no native ref to make or dispose as the symmetric ciphers have.
 * <p>
 * The bridge validates its input in this order, and the order is what decides which exception a
 * call with two bad arguments reports:
 * </p>
 * <ol>
 * <li>buf == null -&gt; NullPointerException("array cannot be null")</li>
 * <li>buf.length % 8 != 0 -&gt; IllegalArgumentException("array must be multiple of modulus")</li>
 * <li>maxRetries &lt; 0 -&gt; IllegalArgumentException("maxRetries must be &gt;= 0")</li>
 * <li>the CPU lacks the instruction -&gt; IllegalStateException("... is not supported by this CPU")</li>
 * </ol>
 * <p>
 * maxRetries bounds the hardware instruction: one attempt then up to maxRetries more, per 64-bit
 * word, with 0 meaning retry without limit. It arrives from
 * DefaultNativeServices.maxRNGRetries().
 * </p>
 * <p>
 * UNTESTABLE from a java test, recorded here so a reader does not read the absent coverage as an
 * oversight:
 * </p>
 * <ul>
 * <li>IllegalStateException("unable to obtain ptr to valid array"): the JVM does not let a test
 * hand a bad array across the JNI boundary.</li>
 * <li>IllegalStateException("RDSEED / RDRAND / RNDRRS / RNDR is not supported by this CPU"): the service is only
 * wired where the probe reports the instruction, so a host that registers DRBG or NRBG cannot
 * reach it, and a host that does not registers no service and skips these tests.</li>
 * <li>IllegalStateException("... persistently failed to produce entropy"): this needs a real
 * hardware failure to provoke. The retry budget that leads to it is covered on the reject side
 * instead, by the negative-maxRetries tests below.</li>
 * </ul>
 */
public class NativeEntropyLimitTest
        extends TestCase
{

    /**
     * To properly validate an entropy source you need
     * to perform a statistical analysis of the output.
     * <p>
     * This test does not do that, it is here to check that it returns something.
     */
    @Test
    public void testESBasic()
            throws Exception
    {

        NativeLoader.loadDriver();

        if (!CryptoServicesRegistrar.hasEnabledService(NativeServices.DRBG)
            && !CryptoServicesRegistrar.hasEnabledService(NativeServices.NRBG))
        {

            if (System.getProperty("test.bclts.ignore.native","").contains("es")) {
                System.out.println("Skipping testESBasic, no native random: " + NativeLoader.getNativeStatusMessage());
                return;
            }

            TestCase.fail("Skipping testESBasic, no native random: " + NativeLoader.getNativeStatusMessage());

        }

        NativeEntropySource nes = new NativeEntropySource(1024);
        byte[] entropy1 = nes.getEntropy();
        byte[] entropy2 = nes.getEntropy();

        // Must not be same.
        TestCase.assertFalse(Arrays.areEqual(entropy1, entropy2));

    }

    @Test
    public void testESLimits()
            throws Exception
    {
        NativeLoader.loadDriver();
        if (!CryptoServicesRegistrar.hasEnabledService(NativeServices.DRBG)
                && !CryptoServicesRegistrar.hasEnabledService(NativeServices.NRBG))
        {

            if (System.getProperty("test.bclts.ignore.native","").contains("es")) {
                System.out.println("Skipping testESBasic, no native random: " + NativeLoader.getNativeStatusMessage());
                return;
            }

            TestCase.fail("Skipping testESBasic, no native random: " + NativeLoader.getNativeStatusMessage());
        }


        if (!CryptoServicesRegistrar.hasEnabledService(NativeServices.DRBG)
            && !CryptoServicesRegistrar.hasEnabledService(NativeServices.NRBG))
        {
            System.out.println("Skipping testESBasic, no native random: " + NativeLoader.getNativeStatusMessage());
            return;
        }

        try
        {
            NativeEntropySource nes = new NativeEntropySource(0);
            fail("size un bits less than zero");
        } catch (Exception ex)
        {
            assertTrue(ex.getMessage().contains("bit size less than 1"));
        }
    }

    @Test
    public void testLimitsEnforcedFromNative() throws Exception {

        if (!CryptoServicesRegistrar.hasEnabledService(NativeServices.DRBG)
                && !CryptoServicesRegistrar.hasEnabledService(NativeServices.NRBG))
        {

            if (System.getProperty("test.bclts.ignore.native","").contains("es")) {
                System.out.println("Skipping testESBasic, no native random: " + NativeLoader.getNativeStatusMessage());
                return;
            }

            TestCase.fail("Skipping testLimitsEnforcedFromNative, no native random: " + NativeLoader.getNativeStatusMessage());

        }

        NativeLoader.loadDriver();

        NativeEntropySource es = new NativeEntropySource(128);
        try
        {
            es.seedBuffer(null, true, DefaultNativeServices.DEFAULT_MAX_RNG_RETRIES);
            fail("not accept null");
        } catch (Exception ex) {
            TestCase.assertTrue(ex.getMessage().contains("array cannot be null"));
        }

        try
        {
            es.seedBuffer(new byte[1], true, DefaultNativeServices.DEFAULT_MAX_RNG_RETRIES);
            fail("not accept null");
        } catch (Exception ex) {
            TestCase.assertTrue(ex.getMessage().contains("array must be multiple of modulus"));
        }
    }


    /**
     * Return true where this machine has no native random, in which case the caller must not
     * run the native part of its test. Matches the guard the tests above use: a missing native
     * random is a failure unless the "es" token is in test.bclts.ignore.native.
     */
    private boolean skipGuard(String testName)
    {
        if (!CryptoServicesRegistrar.hasEnabledService(NativeServices.DRBG)
                && !CryptoServicesRegistrar.hasEnabledService(NativeServices.NRBG))
        {

            if (System.getProperty("test.bclts.ignore.native", "").contains("es")) {
                System.out.println("Skipping " + testName + ", no native random: " + NativeLoader.getNativeStatusMessage());
                return true;
            }

            TestCase.fail("Skipping " + testName + ", no native random: " + NativeLoader.getNativeStatusMessage());

        }

        return false;
    }

    /**
     * Return the seed source flag that matches this machine and the org.bouncycastle.native.rand
     * selection, which is the same flag the entropy source itself passes to seedBuffer. The
     * resolution table it delegates to is covered exhaustively by NativeRandSourceTest.
     */
    private boolean useSeedSource()
    {
        return NativeEntropySource.resolveUseSeedSource();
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
     * BOUNDARY RULE: maxRetries must be 0 or greater, where 0 selects retry without limit.
     * -1 is the smallest rejected value, which is what proves the comparison sits at 0 and not
     * at some other constant. -2 is probed as well, and Integer.MIN_VALUE because it survives
     * negation and Math.abs, and because it is the value that becomes huge-but-positive if the
     * sign check is ever moved after the cast to uint64_t on the native side.
     * <p>
     * The useSeed flag must not change the outcome. The native sign check sits before the
     * RDSEED / RDRAND capability gate, so a CPU without RDSEED must still report
     * IllegalArgumentException here rather than IllegalStateException. That assertion is what
     * pins the order of the two checks.
     * </p>
     */
    @Test
    public void testNegativeMaxRetriesRejectedFromNative()
            throws Exception
    {
        NativeLoader.loadDriver();

        if (skipGuard("testNegativeMaxRetriesRejectedFromNative"))
        {
            return;
        }

        NativeEntropySource es = new NativeEntropySource(128);

        int[] badRetries = new int[]{-1, -2, Integer.MIN_VALUE};
        boolean[] useSeedValues = new boolean[]{false, true};

        for (int i = 0; i != badRetries.length; i++)
        {
            for (int j = 0; j != useSeedValues.length; j++)
            {
                try
                {
                    es.seedBuffer(new byte[8], useSeedValues[j], badRetries[i]);
                    fail("accepted negative maxRetries " + badRetries[i]
                            + " (useSeed=" + useSeedValues[j] + ")");
                }
                catch (IllegalArgumentException ex)
                {
                    TestCase.assertTrue("unexpected message: " + ex.getMessage(),
                            ex.getMessage().contains("maxRetries must be >= 0"));
                }
            }
        }
    }

    /**
     * A negative maxRetries must be rejected before the buffer is touched. The bridge writes the
     * zero-fill only after validation, so a sentinel-filled buffer must come back untouched
     * rather than cleared. This is the same "no partial output alongside the exception" rule the
     * symmetric bridges follow.
     */
    @Test
    public void testNegativeMaxRetriesLeavesBufferAlone()
            throws Exception
    {
        NativeLoader.loadDriver();

        if (skipGuard("testNegativeMaxRetriesLeavesBufferAlone"))
        {
            return;
        }

        NativeEntropySource es = new NativeEntropySource(128);

        byte[] buf = new byte[16];
        java.util.Arrays.fill(buf, (byte)0xA5);

        try
        {
            es.seedBuffer(buf, false, -1);
            fail("accepted negative maxRetries");
        }
        catch (IllegalArgumentException ex)
        {
            TestCase.assertTrue(ex.getMessage().contains("maxRetries must be >= 0"));
        }

        for (int i = 0; i != buf.length; i++)
        {
            TestCase.assertEquals("buffer was modified at index " + i + " despite the rejection",
                    (byte)0xA5, buf[i]);
        }
    }

    /**
     * ACCEPT side of the same bound: a budget of 0 (retry without limit) and the shipped default
     * are both in range and must fill the buffer. 64 bytes drives the fill loop over 8 words, so
     * a budget that is consumed once and never reset shows up here.
     */
    @Test
    public void testMaxRetriesAcceptSide()
            throws Exception
    {
        NativeLoader.loadDriver();

        if (skipGuard("testMaxRetriesAcceptSide"))
        {
            return;
        }

        NativeEntropySource es = new NativeEntropySource(512);

        int[] goodRetries = new int[]{0, DefaultNativeServices.DEFAULT_MAX_RNG_RETRIES};

        for (int i = 0; i != goodRetries.length; i++)
        {
            byte[] buf = new byte[64];
            es.seedBuffer(buf, useSeedSource(), goodRetries[i]);
            TestCase.assertFalse("buffer not filled with maxRetries=" + goodRetries[i], allZero(buf));
        }
    }

    /**
     * A budget of 1 is the smallest bounded one, and it must be ACCEPTED - the check the native
     * side makes is maxRetries &lt; 0, so 1 has to travel the fill loop rather than be rejected
     * out of range.
     * <p>
     * It must not be asserted to SUCCEED. One retry over a 64-byte buffer is 8 words at two
     * attempts each, and RDSEED declines far more often than that: Intel's DRNG guide recommends
     * a baseline of 100 retries for RDSEED against 10 for RDRAND, which is why the shipped
     * default is 1500. A run that exhausts the budget is the source behaving as specified, so
     * both outcomes are correct here and only a third one - a rejection, or any other exception -
     * is a defect. The success path of the fill loop is covered by the two in-range budgets above
     * and by testZeroMaxRetriesSpinsUntilSuccess.
     * </p>
     */
    @Test
    public void testMinimumBoundedBudgetIsAccepted()
            throws Exception
    {
        NativeLoader.loadDriver();

        if (skipGuard("testMinimumBoundedBudgetIsAccepted"))
        {
            return;
        }

        NativeEntropySource es = new NativeEntropySource(512);

        byte[] buf = new byte[64];

        try
        {
            es.seedBuffer(buf, useSeedSource(), 1);

            TestCase.assertFalse("buffer not filled although seedBuffer returned", allZero(buf));
        }
        catch (IllegalStateException ex)
        {
            TestCase.assertTrue("unexpected message: " + ex.getMessage(),
                    ex.getMessage().contains("persistently failed to produce entropy"));

            // the budget was exhausted, and the contract is that nothing partial is handed back
            TestCase.assertTrue("buffer left partly filled after the budget was exhausted", allZero(buf));
        }
    }

    /**
     * A maxRetries of zero means retry without limit. The buffer must still be filled.
     */
    @Test
    public void testZeroMaxRetriesSpinsUntilSuccess()
            throws Exception
    {
        NativeLoader.loadDriver();

        if (skipGuard("testZeroMaxRetriesSpinsUntilSuccess"))
        {
            return;
        }

        NativeEntropySource es = new NativeEntropySource(512);

        byte[] buf = new byte[64];
        es.seedBuffer(buf, useSeedSource(), 0);

        TestCase.assertFalse("buffer must not be all zeroes", allZero(buf));
    }

    /**
     * The RDRAND / RNDR loop in the native code is not otherwise exercised on a CPU that has
     * RDSEED / RNDRRS, because AUTO prefers the seed instruction there.
     */
    @Test
    public void testRdrandPathFillsBuffer()
            throws Exception
    {
        NativeLoader.loadDriver();

        if (!CryptoServicesRegistrar.hasEnabledService(NativeServices.DRBG))
        {
            System.out.println("Skipping testRdrandPathFillsBuffer, no native RDRAND: "
                + NativeLoader.getNativeStatusMessage());
            return;
        }

        NativeEntropySource es = new NativeEntropySource(512);

        byte[] buf = new byte[64];
        es.seedBuffer(buf, false, DefaultNativeServices.DEFAULT_MAX_RNG_RETRIES);

        TestCase.assertFalse("RDRAND / RNDR buffer must not be all zeroes", allZero(buf));
        assertEveryWordLandsAndDiffers(es, buf, false);
    }

    @Test
    public void testRdseedPathFillsBuffer()
            throws Exception
    {
        NativeLoader.loadDriver();

        if (!CryptoServicesRegistrar.hasEnabledService(NativeServices.NRBG))
        {
            System.out.println("Skipping testRdseedPathFillsBuffer, no native RDSEED: "
                + NativeLoader.getNativeStatusMessage());
            return;
        }

        NativeEntropySource es = new NativeEntropySource(512);

        byte[] buf = new byte[64];
        es.seedBuffer(buf, true, DefaultNativeServices.DEFAULT_MAX_RNG_RETRIES);

        TestCase.assertFalse("RDSEED / RNDRRS buffer must not be all zeroes", allZero(buf));
        assertEveryWordLandsAndDiffers(es, buf, true);
    }

    /**
     * A filled buffer is not enough: a bridge that wrote one word and stopped, wrote the same
     * word to every position, or handed back the same buffer on every call fills it too. Every
     * 64 bit word must be there, no two alike, and a second read must not repeat the first.
     */
    private void assertEveryWordLandsAndDiffers(NativeEntropySource es, byte[] first, boolean useSeed)
    {
        for (int off = 0; off != first.length; off += 8)
        {
            byte[] word = Arrays.copyOfRange(first, off, off + 8);

            TestCase.assertFalse("word at " + off + " missing", allZero(word));

            for (int other = off + 8; other != first.length; other += 8)
            {
                TestCase.assertFalse("words at " + off + " and " + other + " are the same",
                    Arrays.areEqual(word, Arrays.copyOfRange(first, other, other + 8)));
            }
        }

        byte[] second = new byte[first.length];
        es.seedBuffer(second, useSeed, DefaultNativeServices.DEFAULT_MAX_RNG_RETRIES);

        TestCase.assertFalse("the second read repeated the first", Arrays.areEqual(first, second));
    }

    /**
     * The seed instruction declines routinely, and more often the more threads are asking: it is
     * one hardware source for the whole machine. The shipped retry budget has to cover that with
     * every core drawing on it at once, which is the worst the host itself can do to it. Each
     * thread takes far more than a seed's worth, so a budget that is only just enough fails here.
     */
    @Test
    public void testSeedPathHoldsUnderContention()
            throws Exception
    {
        NativeLoader.loadDriver();

        if (!CryptoServicesRegistrar.hasEnabledService(NativeServices.NRBG))
        {
            System.out.println("Skipping testSeedPathHoldsUnderContention, no native seed instruction: "
                + NativeLoader.getNativeStatusMessage());
            return;
        }

        final NativeEntropySource es = new NativeEntropySource(512);
        final int threads = Math.max(2, Runtime.getRuntime().availableProcessors());
        final Throwable[] failures = new Throwable[threads];
        Thread[] workers = new Thread[threads];

        for (int t = 0; t != threads; t++)
        {
            final int index = t;
            workers[t] = new Thread(new Runnable()
            {
                public void run()
                {
                    try
                    {
                        byte[] buf = new byte[64];
                        for (int i = 0; i != 500; i++)
                        {
                            es.seedBuffer(buf, true, DefaultNativeServices.DEFAULT_MAX_RNG_RETRIES);
                            if (allZero(buf))
                            {
                                throw new IllegalStateException("buffer not filled on read " + i);
                            }
                        }
                    }
                    catch (Throwable e)
                    {
                        failures[index] = e;
                    }
                }
            });
        }

        for (int t = 0; t != threads; t++)
        {
            workers[t].start();
        }
        for (int t = 0; t != threads; t++)
        {
            workers[t].join();
        }
        for (int t = 0; t != threads; t++)
        {
            TestCase.assertNull("thread " + t + " of " + threads + " failed: " + failures[t], failures[t]);
        }
    }

    /**
     * With no selection property set the services report AUTO, and a source built on this
     * machine follows the CPU: the seed instruction (RDSEED, RNDRRS) where NRBG is present, the
     * random instruction (RDRAND, RNDR) otherwise.
     */
    @Test
    public void testConstructorHonoursAuto()
            throws Exception
    {
        NativeLoader.loadDriver();

        if (skipGuard("testConstructorHonoursAuto"))
        {
            return;
        }

        if (DefaultNativeServices.nativeRandSource() != NativeServices.RandSource.AUTO)
        {
            System.out.println("Skipping testConstructorHonoursAuto, org.bouncycastle.native.rand is set");
            return;
        }

        NativeEntropySource es = new NativeEntropySource(256);

        TestCase.assertEquals(CryptoServicesRegistrar.hasEnabledService(NativeServices.NRBG), es.isUseSeedSource());
    }

    /**
     * The paused gather used for a background reseed: 64 bit reads with a pause before each one.
     * The sizes cover a single read, whole reads, the 288 bit hybrid seed, and sizes that end
     * part way through a read, where only the bytes asked for may come back.
     */
    @Test
    public void testPausedGatherFillsSeed()
            throws Exception
    {
        NativeLoader.loadDriver();

        if (skipGuard("testPausedGatherFillsSeed"))
        {
            return;
        }

        int[] bits = new int[]{1, 63, 64, 65, 256, 282, 288, 520};

        for (int i = 0; i != bits.length; i++)
        {
            NativeEntropySource es = new NativeEntropySource(bits[i]);
            int bytes = (bits[i] + 7) / 8;

            byte[] first = es.getEntropy(1);
            byte[] second = es.getEntropy(1);

            TestCase.assertEquals("length for " + bits[i] + " bits", bytes, first.length);
            TestCase.assertEquals("length for " + bits[i] + " bits", bytes, second.length);

            if (bytes >= 8)
            {
                TestCase.assertFalse("seed all zero for " + bits[i] + " bits", allZero(first));
                TestCase.assertFalse("seed repeated for " + bits[i] + " bits", Arrays.areEqual(first, second));

                // every 64 bit read must land: a loop that stopped early, or wrote each read to
                // the same offset, leaves a run of zeroes at the end.
                for (int off = 0; off + 8 <= bytes; off += 8)
                {
                    TestCase.assertFalse("read at " + off + " missing for " + bits[i] + " bits",
                        allZero(Arrays.copyOfRange(first, off, off + 8)));
                }
            }

            // a pause of 0, or less, is the single read
            TestCase.assertEquals(bytes, es.getEntropy(0).length);
            TestCase.assertEquals(bytes, es.getEntropy(-1).length);
            TestCase.assertEquals(bytes, es.getEntropy(Long.MIN_VALUE).length);
        }
    }

    /**
     * The pause is real: a 256 bit seed is four reads, so it cannot come back in less than four
     * pauses. A gather that skipped the pause would return at once.
     */
    @Test
    public void testPausedGatherPauses()
            throws Exception
    {
        NativeLoader.loadDriver();

        if (skipGuard("testPausedGatherPauses"))
        {
            return;
        }

        NativeEntropySource es = new NativeEntropySource(256);

        long start = System.nanoTime();
        es.getEntropy(50);
        long ms = (System.nanoTime() - start) / 1000000L;

        TestCase.assertTrue("four pauses of 50ms took " + ms + "ms", ms >= 200);

        start = System.nanoTime();
        es.getEntropy(0);
        ms = (System.nanoTime() - start) / 1000000L;

        TestCase.assertTrue("the single read took " + ms + "ms", ms < 200);
    }

    /**
     * An interrupt stops the paused gather with InterruptedException, which is what lets the
     * entropy gatherer leave. The single read does not pause, so it is not interrupted.
     */
    @Test
    public void testPausedGatherIsInterruptible()
            throws Exception
    {
        NativeLoader.loadDriver();

        if (skipGuard("testPausedGatherIsInterruptible"))
        {
            return;
        }

        NativeEntropySource es = new NativeEntropySource(256);

        Thread.currentThread().interrupt();
        try
        {
            TestCase.assertEquals(32, es.getEntropy(0).length);

            try
            {
                es.getEntropy(1000);
                fail("paused gather ignored the interrupt");
            }
            catch (InterruptedException ex)
            {
                // expected
            }
        }
        finally
        {
            // clear the flag whichever way the test went
            Thread.interrupted();
        }
    }

    /**
     * Exercises getEntropy() either side of a retry limit change.
     * <p>
     * Both legs of this test lean on the hardware to deliver entropy, so it can be unreliable on
     * a machine whose hardware RNG is marginal: heavily loaded, under a hypervisor that traps the
     * instruction, or an errata-affected part.
     * </p>
     * <ul>
     * <li>the 1000 leg throws IllegalStateException if the instruction fails 1000 times in a row
     * for one 64-bit word;</li>
     * <li>the 0 leg means retry without limit, so on hardware that never succeeds it does not
     * fail, it hangs. Expect a timeout rather than a red test.</li>
     * </ul>
     * <p>
     * If this test is intermittent, suspect the host before the code. The retry plumbing on the
     * java side is covered without the hardware by CryptoServicesRegistrarRNGRetriesTest.
     * </p>
     */
    @Test
    public void testEntropyWithChangedMaxRNGRetries()
            throws Exception
    {
        NativeLoader.loadDriver();

        if (skipGuard("testEntropyWithChangedMaxRNGRetries"))
        {
            return;
        }

        NativeEntropySource es = new NativeEntropySource(256);

        try
        {
            DefaultNativeServices.setMaxRNGRetries(1000);

            byte[] entropy = es.getEntropy();
            TestCase.assertFalse(allZero(entropy));

            // retry without limit must still produce entropy
            DefaultNativeServices.setMaxRNGRetries(0);

            entropy = es.getEntropy();
            TestCase.assertFalse(allZero(entropy));
        }
        finally
        {
            DefaultNativeServices.setMaxRNGRetries(DefaultNativeServices.DEFAULT_MAX_RNG_RETRIES);
        }
    }

}
