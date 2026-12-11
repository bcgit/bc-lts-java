package org.bouncycastle.crypto.test;

import java.util.Set;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.prng.EntropySource;
import org.bouncycastle.crypto.prng.EntropySourceProvider;
import org.bouncycastle.util.test.SimpleTest;

/**
 * CryptoServicesRegistrar EntropyDaemon Test
 * <p>
 * Tests to verify that {@code EntropyDaemon} thread will not start when
 * {@code org.bouncycastle.drbg.entropy_thread} property is unset. When set and
 * being used, only one {@code EntropyDaemon} lazily starts, which can be stopped
 * using {@link CryptoServicesRegistrar#stopEntropyDaemon}.
 */
public class CryptoServicesRegistrarEntropyDaemonTest
        extends SimpleTest
{
    private static final String ENTROPY_THREAD_PROPERTY = "org.bouncycastle.drbg.entropy_thread";
    private static final String ENTROPY_THREAD_NAME = "BC Entropy Daemon";

    @Override
    public String getName()
    {
        return "CryptoServicesRegistrarEntropyDaemon";
    }

    @Override
    public void performTest()
            throws Exception
    {
        final boolean prevNative = CryptoServicesRegistrar.isNativeEnabled();
        final String prevProp = System.getProperty(ENTROPY_THREAD_PROPERTY);

        CryptoServicesRegistrar.setNativeEnabled(false);
        
        try
        {
            daemonNotStartedWhenPropertyUnset();
            daemonStartsLazilyAndStopsCleanly();
        }
        finally
        {
            CryptoServicesRegistrar.stopEntropyDaemon();
            restoreProperty(ENTROPY_THREAD_PROPERTY, prevProp);
            CryptoServicesRegistrar.setNativeEnabled(prevNative);
        }
    }

    private void daemonNotStartedWhenPropertyUnset()
            throws Exception
    {
        CryptoServicesRegistrar.stopEntropyDaemon();
        waitForDaemonThreadShutdown(1000);
        isEquals("daemon thread running before test", 0, countEntropyDaemonThreads());

        System.clearProperty(ENTROPY_THREAD_PROPERTY);

        final EntropySourceProvider provider = CryptoServicesRegistrar.getDefaultEntropySourceProvider();
        final EntropySource source = provider.get(256);
        final byte[] entropy = source.getEntropy();

        isEquals("unexpected entropy length", 32, entropy.length);
        isEquals("daemon thread started when property unset", 0, countEntropyDaemonThreads());
    }

    private void daemonStartsLazilyAndStopsCleanly()
            throws Exception
    {
        CryptoServicesRegistrar.stopEntropyDaemon();
        waitForDaemonThreadShutdown(1000);
        isEquals("daemon thread running before test", 0, countEntropyDaemonThreads());

        System.setProperty(ENTROPY_THREAD_PROPERTY, "true");

        final EntropySourceProvider provider = CryptoServicesRegistrar.getDefaultEntropySourceProvider();
        final EntropySource source = provider.get(256);
        final byte[] entropy = source.getEntropy();

        isEquals("unexpected entropy length", 32, entropy.length);
        isEquals("expected single daemon thread", 1, countEntropyDaemonThreads());

        CryptoServicesRegistrar.stopEntropyDaemon();
        waitForDaemonThreadShutdown(1000);
        isEquals("daemon thread didn't stop", 0, countEntropyDaemonThreads());
    }

    private static int countEntropyDaemonThreads()
    {
        int count = 0;
        final Set<Thread> threads = Thread.getAllStackTraces().keySet();

        for (final Thread thread : threads)
        {
            if (ENTROPY_THREAD_NAME.equals(thread.getName()) && thread.isAlive())
            {
                count++;
            }
        }

        return count;
    }

    private static void waitForDaemonThreadShutdown(final long timeoutMs)
            throws InterruptedException
    {
        final long deadline = System.currentTimeMillis() + timeoutMs;
        while (countEntropyDaemonThreads() > 0 && System.currentTimeMillis() < deadline)
        {
            Thread.sleep(10);
        }
    }

    private static void restoreProperty(final String property, final String value)
    {
        if (value == null)
        {
            System.clearProperty(property);
        }
        else
        {
            System.setProperty(property, value);
        }
    }

    public static void main(String[] args)
    {
        runTest(new CryptoServicesRegistrarEntropyDaemonTest());
    }
}
