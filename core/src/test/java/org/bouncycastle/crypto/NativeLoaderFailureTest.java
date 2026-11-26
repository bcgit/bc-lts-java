package org.bouncycastle.crypto;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import junit.framework.TestCase;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;
import org.bouncycastle.util.encoders.Hex;

/**
 * Failures in loading the native layer, and bad values of the properties read while it loads,
 * must leave the library usable in java, with a status that says what went wrong.
 * <p>
 * The loader runs once for each JVM, from class initialisation, so each case runs in a child JVM
 * started with the setting under test. The child reports the native status and then checks that
 * AES and the default SecureRandom still work; see {@link Child}.
 * </p>
 */
public class NativeLoaderFailureTest
    extends TestCase
{
    private static final String OK = "CHILD-OK";

    private static final String BAD_RAND = "java.lang.IllegalArgumentException: "
        + "org.bouncycastle.native.rand must be one of SEED, RAND, RDSEED, RDRAND, AUTO or NONE: ";
    private static final String BAD_RETRIES = "java.lang.IllegalArgumentException: "
        + "org.bouncycastle.native.rand.max_retries must be an integer of 0 or greater: ";

    /**
     * A malformed org.bouncycastle.native.rand used to fail class initialisation, which left
     * CryptoServicesRegistrar unusable for the life of the JVM. It must leave the library
     * usable, and it must not be replaced with a default: the settings getters and the request
     * for the native entropy source refuse it, naming the property, on every call.
     */
    public void testBadRandSourceRefused()
        throws Exception
    {
        // RNDR and RNDRRS are the ARM instructions, not settings: SEED and RAND select them
        String[] values = {"BOGUS", "rdseed", " RDSEED", "RDSEED ", "seed", " SEED", "SEED ", "RNDR", "RNDRRS", ""};
        for (int i = 0; i != values.length; i++)
        {
            assertSettingRefused("-Dorg.bouncycastle.native.rand=" + values[i], BAD_RAND + values[i]);
        }
    }

    public void testBadRandRetriesRefused()
        throws Exception
    {
        assertSettingRefused("-Dorg.bouncycastle.native.rand.max_retries=many", BAD_RETRIES);
        assertSettingRefused("-Dorg.bouncycastle.native.rand.max_retries=-1", BAD_RETRIES + "-1");
        assertSettingRefused("-Dorg.bouncycastle.native.rand.max_retries=" + Integer.MIN_VALUE,
            BAD_RETRIES + Integer.MIN_VALUE);
        assertSettingRefused("-Dorg.bouncycastle.native.rand.max_retries=2147483648", BAD_RETRIES);
        assertSettingRefused("-Dorg.bouncycastle.native.rand.max_retries= 5", BAD_RETRIES);
    }

    /**
     * The values either side of the reject cases above are accepted, and reported as given.
     */
    public void testGoodRandSettingsAccepted()
        throws Exception
    {
        String[] sources = {"AUTO", "NONE"};
        for (int i = 0; i != sources.length; i++)
        {
            Result r = runChild(null, "-Dorg.bouncycastle.native.rand=" + sources[i]);
            r.assertOk();
            r.assertOutputContains("RAND=" + sources[i]);
            r.assertOutputContains("ENTROPY1=OK");
            r.assertOutputContains("ENTROPY2=OK");
        }

        String[] retries = {"0", "1500", "2147483647"};
        for (int i = 0; i != retries.length; i++)
        {
            Result r = runChild(null, "-Dorg.bouncycastle.native.rand.max_retries=" + retries[i]);
            r.assertOk();
            r.assertOutputContains("RETRIES=" + retries[i]);
            r.assertOutputContains("ENTROPY1=OK");
        }

        Result r = runChild(null);
        r.assertOk();
        r.assertOutputContains("RAND=AUTO");
        r.assertOutputContains("RETRIES=1500");
        r.assertOutputContains("ENTROPY1=OK");
    }

    /**
     * SEED and RAND select the instruction of the machine, and the instruction reported alongside
     * is the one for this architecture: RDSEED / RDRAND on Intel, RNDRRS / RNDR on ARM. The Intel
     * names select the same on Intel, and on ARM are refused by name when the entropy source is
     * asked for, rather than quietly mapped to the ARM instruction.
     */
    public void testPlatformRandSettings()
        throws Exception
    {
        NativeLoader.loadDriver();

        boolean arm = NativeEntropySource.isARM();
        boolean hasSeed = CryptoServicesRegistrar.hasEnabledService(NativeServices.NRBG);
        boolean hasRand = CryptoServicesRegistrar.hasEnabledService(NativeServices.DRBG);

        if (hasSeed)
        {
            assertInstruction("SEED", arm ? "RNDRRS" : "RDSEED");
        }
        if (hasRand)
        {
            assertInstruction("RAND", arm ? "RNDR" : "RDRAND");
        }

        if (!arm)
        {
            if (hasSeed)
            {
                assertInstruction("RDSEED", "RDSEED");
            }
            if (hasRand)
            {
                assertInstruction("RDRAND", "RDRAND");
            }
        }
        else if (NativeLoader.isNativeAvailable())
        {
            String[] names = {"RDSEED", "RDRAND"};
            for (int i = 0; i != names.length; i++)
            {
                String message = "java.lang.IllegalStateException: " + names[i] + " selected but not supported by this CPU";

                Result r = runChild(null, "-Dorg.bouncycastle.native.rand=" + names[i]);
                r.assertOk();
                // the setting itself is a good one, and is reported as given
                r.assertOutputContains("RAND=" + names[i]);
                r.assertOutputContains("INSTRUCTION=FAIL " + message);
                r.assertOutputContains("ENTROPY1=FAIL " + message);
                r.assertOutputContains("ENTROPY2=FAIL " + message);
            }
        }

        // NONE has no instruction, on any machine
        Result r = runChild(null, "-Dorg.bouncycastle.native.rand=NONE");
        r.assertOk();
        r.assertOutputContains("INSTRUCTION=null");
    }

    private void assertInstruction(String setting, String instruction)
        throws Exception
    {
        Result r = runChild(null, "-Dorg.bouncycastle.native.rand=" + setting);
        r.assertOk();
        r.assertOutputContains("RAND=" + setting);
        r.assertOutputContains("INSTRUCTION=" + instruction);
        r.assertOutputContains("ENTROPY1=OK");
        r.assertOutputContains("ENTROPY2=OK");
    }

    /**
     * A bad value is refused on the host's own variant and with the native layer forced off: a
     * mistyped value must not pass on one machine and fail on another.
     */
    private void assertSettingRefused(String setting, String message)
        throws Exception
    {
        String[] variants = {null, "-Dorg.bouncycastle.native.cpu_variant=java"};
        for (int i = 0; i != variants.length; i++)
        {
            Result r = (variants[i] == null) ? runChild(null, setting) : runChild(null, setting, variants[i]);

            // the library loads, and AES and the default SecureRandom still work
            r.assertOk();
            // the warning logged when the value was read
            r.assertOutputContains("the native entropy source will refuse to start");
            r.assertOutputContains("RAND=FAIL " + message);
            r.assertOutputContains("RETRIES=FAIL " + message);
            // refused on the first request and on the second: the recorded error is not used up
            r.assertOutputContains("ENTROPY1=FAIL " + message);
            r.assertOutputContains("ENTROPY2=FAIL " + message);
        }
    }

    /**
     * A malformed cleanup delay used to fail the initialisation of DisposalDaemon, after which no
     * native object could be created.
     */
    public void testBadCleanupDelayFallsBack()
        throws Exception
    {
        String[] values = {"abc", "10s", "ms", "9223372036854775807"};
        for (int i = 0; i != values.length; i++)
        {
            Result r = runChild(null, "-Dorg.bouncycastle.native.cleanup_delay=" + values[i]);
            r.assertOk();
            if (r.nativeReady())
            {
                r.assertOutputContains("org.bouncycastle.native.cleanup_delay");
            }
        }
    }

    /**
     * An unknown forced variant is refused with a message saying so, not reported as
     * UNSUPPORTED.
     */
    public void testUnknownForcedVariantRefused()
        throws Exception
    {
        Result r = runChild(null, "-Dorg.bouncycastle.native.cpu_variant=bogus");
        r.assertOk();
        if (!r.status().equals("UNSUPPORTED"))
        {
            r.assertStatusContains("unknown native variant 'bogus'");
        }
    }

    /**
     * A forced variant needing CPU features the host lacks is refused. Loading it ended the JVM
     * with SIGILL at the first AES call.
     */
    public void testForcedVariantAboveHostRefused()
        throws Exception
    {
        Result best = runChild(null);
        best.assertOk();
        if (!best.nativeReady())
        {
            System.out.println("Skipping forced variant test: native not available: " + best.status());
            return;
        }

        String[] variants = {"avx", "vaes", "vaesf"};
        String bestVariant = best.value("VARIANT");
        int rank = java.util.Arrays.asList(variants).indexOf(bestVariant);
        if (rank < 0 || rank == variants.length - 1)
        {
            System.out.println("Skipping forced variant test: no variant above " + bestVariant);
            return;
        }

        for (int i = rank + 1; i < variants.length; i++)
        {
            Result r = runChild(null, "-Dorg.bouncycastle.native.cpu_variant=" + variants[i]);
            r.assertOk();
            r.assertStatusContains("forces native variant '" + variants[i] + "'");
            r.assertStatusContains("best variant it supports is '" + bestVariant + "'");
        }

        // a variant at or below the best one is still honoured.
        for (int i = 0; i <= rank; i++)
        {
            Result r = runChild(null, "-Dorg.bouncycastle.native.cpu_variant=" + variants[i]);
            r.assertOk();
            assertEquals("READY", r.status());
            assertEquals(variants[i], r.value("VARIANT"));
        }
    }

    /**
     * A probe library that will not load, here one that is not a shared object at all, reports
     * why and leaves java in use.
     */
    public void testUnloadableLibraryFallsBack()
        throws Exception
    {
        String probePath = probeResourcePath();
        if (probePath == null || NativeLoaderFailureTest.class.getResource(probePath) == null)
        {
            System.out.println("Skipping unloadable library test: no probe library for this platform");
            return;
        }

        File shadow = Files.createTempDirectory("bc-lts-shadow").toFile();
        try
        {
            File corrupt = new File(shadow, probePath.substring(1));
            corrupt.getParentFile().mkdirs();
            FileOutputStream out = new FileOutputStream(corrupt);
            out.write(Strings.toByteArray("this is not a shared object"));
            out.close();

            Result r = runChild(shadow.getAbsolutePath());
            r.assertOk();
            r.assertStatusContains("failed to load");
            assertFalse(r.nativeReady());
        }
        finally
        {
            deleteTree(shadow);
        }
    }

    /**
     * The directory the native libraries are installed in is private to its owner, whatever the
     * umask, so nobody else can replace a library between its installation and its loading.
     */
    public void testInstallDirectoryIsPrivate()
        throws Exception
    {
        File tmp = Files.createTempDirectory("bc-lts-tmp").toFile();
        try
        {
            Result r = runChild(null, "-Djava.io.tmpdir=" + tmp.getAbsolutePath(), "-D" + Child.LIST_TMP + "=true");
            r.assertOk();
            if (!r.nativeReady())
            {
                System.out.println("Skipping install directory test: native not available: " + r.status());
                return;
            }
            String perms = r.value("INSTALL_DIR_PERMS");
            if (!"n/a".equals(perms))
            {
                assertEquals("rwx------", perms);
            }
        }
        finally
        {
            deleteTree(tmp);
        }
    }

    /**
     * The child JVM: prints the native status, then shows that AES and the default SecureRandom
     * still work.
     */
    public static class Child
    {
        static final String LIST_TMP = "test.bclts.list_tmp";

        public static void main(String[] args)
            throws Exception
        {
            NativeServices services = CryptoServicesRegistrar.getNativeServices();
            System.out.println("STATUS=" + services.getStatusMessage());
            System.out.println("VARIANT=" + services.getVariant());
            try
            {
                System.out.println("RAND=" + services.getNativeRandSource());
            }
            catch (RuntimeException e)
            {
                System.out.println("RAND=FAIL " + e);
            }
            try
            {
                System.out.println("INSTRUCTION=" + services.getNativeRandInstruction());
            }
            catch (RuntimeException e)
            {
                System.out.println("INSTRUCTION=FAIL " + e);
            }
            try
            {
                System.out.println("RETRIES=" + services.getMaxRNGRetries());
            }
            catch (RuntimeException e)
            {
                System.out.println("RETRIES=FAIL " + e);
            }
            for (int round = 1; round <= 2; round++)
            {
                try
                {
                    byte[] seed = CryptoServicesRegistrar.getDefaultEntropySourceProvider().get(256).getEntropy();
                    System.out.println("ENTROPY" + round + "=OK " + seed.length);
                }
                catch (RuntimeException e)
                {
                    System.out.println("ENTROPY" + round + "=FAIL " + e);
                }
            }

            if (Boolean.getBoolean(LIST_TMP))
            {
                String perms = "n/a";
                File[] dirs = new File(System.getProperty("java.io.tmpdir")).listFiles();
                for (int i = 0; dirs != null && i != dirs.length; i++)
                {
                    if (dirs[i].getName().startsWith("bc-lts-jni"))
                    {
                        try
                        {
                            perms = PosixFilePermissions.toString(Files.getPosixFilePermissions(dirs[i].toPath()));
                        }
                        catch (UnsupportedOperationException e)
                        {
                            // not a POSIX file system.
                        }
                    }
                }
                System.out.println("INSTALL_DIR_PERMS=" + perms);
            }

            // FIPS-197 appendix C.1
            BlockCipher aes = AESEngine.newInstance();
            aes.init(true, new KeyParameter(Hex.decode("000102030405060708090a0b0c0d0e0f")));
            byte[] out = new byte[16];
            aes.processBlock(Hex.decode("00112233445566778899aabbccddeeff"), 0, out, 0);
            if (!Arrays.areEqual(Hex.decode("69c4e0d86a7b0430d8cdb78070b4c55a"), out))
            {
                throw new IllegalStateException("AES gave the wrong answer: " + Hex.toHexString(out));
            }

            byte[] random = new byte[32];
            CryptoServicesRegistrar.getSecureRandom().nextBytes(random);

            System.out.println(OK);
        }
    }

    private static String probeResourcePath()
    {
        String os = Strings.toLowerCase(System.getProperty("os.name", ""));
        String arch = Strings.toLowerCase(System.getProperty("os.arch", ""));
        String platform = os.contains("linux") ? "linux" : (os.contains("mac") || os.contains("darwin")) ? "darwin" : null;
        if (platform == null)
        {
            return null;
        }
        if (arch.contains("aarch64"))
        {
            return "/native/" + platform + "/arm64/probe/" + System.mapLibraryName("bc-probe-le");
        }
        if (arch.contains("amd64") || arch.contains("x86_64"))
        {
            return "/native/" + platform + "/x86_64/probe/" + System.mapLibraryName("bc-probe");
        }
        return null;
    }

    private static Result runChild(String classPathPrefix, String... jvmArgs)
        throws Exception
    {
        String classPath = System.getProperty("java.class.path");
        if (classPathPrefix != null)
        {
            classPath = classPathPrefix + File.pathSeparator + classPath;
        }

        List<String> cmd = new ArrayList<String>();
        cmd.add(System.getProperty("java.home") + File.separator + "bin" + File.separator + "java");
        cmd.add("-cp");
        cmd.add(classPath);
        for (int i = 0; i != jvmArgs.length; i++)
        {
            cmd.add(jvmArgs[i]);
        }
        cmd.add(Child.class.getName());

        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String output = readAll(p.getInputStream());
        if (!p.waitFor(120, TimeUnit.SECONDS))
        {
            p.destroyForcibly();
            fail("child JVM did not finish: " + cmd + "\n" + output);
        }
        return new Result(cmd, p.exitValue(), output);
    }

    private static String readAll(InputStream in)
        throws IOException
    {
        ByteArrayOutputStream bOut = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) >= 0)
        {
            bOut.write(buf, 0, n);
        }
        return Strings.fromByteArray(bOut.toByteArray());
    }

    private static void deleteTree(File f)
    {
        File[] children = f.listFiles();
        for (int i = 0; children != null && i != children.length; i++)
        {
            deleteTree(children[i]);
        }
        f.delete();
    }

    private static class Result
    {
        private final List<String> cmd;
        private final int exit;
        private final String output;

        Result(List<String> cmd, int exit, String output)
        {
            this.cmd = cmd;
            this.exit = exit;
            this.output = output;
        }

        void assertOk()
        {
            assertTrue("child failed, exit " + exit + ": " + cmd + "\n" + output, exit == 0 && output.contains(OK));
        }

        void assertOutputContains(String s)
        {
            assertTrue("expected \"" + s + "\" in child output: " + cmd + "\n" + output, output.contains(s));
        }

        void assertStatusContains(String s)
        {
            assertTrue("expected \"" + s + "\" in status: " + cmd + "\n" + output, status().contains(s));
        }

        boolean nativeReady()
        {
            return "READY".equals(status());
        }

        String status()
        {
            return value("STATUS");
        }

        String value(String key)
        {
            String[] lines = output.split("\\r?\\n");
            for (int i = 0; i != lines.length; i++)
            {
                if (lines[i].startsWith(key + "="))
                {
                    return lines[i].substring(key.length() + 1);
                }
            }
            fail("no " + key + " in child output: " + cmd + "\n" + output);
            return null;
        }
    }
}
