package org.bouncycastle.crypto.digests;

import java.security.SecureRandom;
import java.util.Random;

import junit.framework.TestCase;
import org.bouncycastle.crypto.CryptoServicePurpose;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.ExtendedDigest;
import org.bouncycastle.crypto.Xof;
import org.bouncycastle.crypto.engines.TestUtil;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Memoable;
import org.bouncycastle.util.Pack;

/**
 * The encoded state of the native SHA-2, SHA-3 and SHAKE digests.
 * <p>
 * A native digest writes the encoding of the java digest it stands in for (see
 * native_c/encoding/digest_state.h), so a state saved by either loads in the other. These tests
 * hold both halves of that: the two implementations agree on the bytes and on what a loaded state
 * goes on to produce, and the native decoder refuses every field value a digest that has run
 * cannot have written, leaving the digest it was asked to load into as it was.
 * </p>
 * <p>
 * The inputs are random, from a seed that is in every failure message.
 * </p>
 */
public class NativeDigestStateEncodingTest
    extends TestCase
{
    // SHA-224 / SHA-256, GeneralDigest
    private static final int S32_XBUF_OFF = 4;
    private static final int S32_COUNT = 8;
    private static final int S32_XOFF = 48;
    private static final int S32_HEADER = 52;

    // SHA-384 / SHA-512, LongDigest
    private static final int S64_XBUF_OFF = 8;
    private static final int S64_COUNT1 = 12;
    private static final int S64_COUNT2 = 20;
    private static final int S64_WOFF = 92;
    private static final int S64_HEADER = 96;

    // SHA-3 / SHAKE, KeccakDigest
    private static final int K_STATE = 1;
    private static final int K_QUEUE = 201;
    private static final int K_RATE = 393;
    private static final int K_BITS = 397;
    private static final int K_FIXED = 401;
    private static final int K_SQUEEZING = 405;
    private static final int K_LEN = 406;

    private long seed;
    private Random random;

    protected void setUp()
    {
        CryptoServicesRegistrar.setNativeEnabled(true);
        seed = new SecureRandom().nextLong();
        random = new Random(seed);
    }

    protected void tearDown()
    {
        CryptoServicesRegistrar.setNativeEnabled(true);
    }

    private String at(String what)
    {
        return what + " (seed " + seed + ")";
    }

    /**
     * One digest: its java and native forms, and how each is made from a state.
     */
    private abstract static class Kind
    {
        final String name;
        final String service;
        final String ignoreToken;
        final String invalidMessage;

        Kind(String name, String service, String ignoreToken, String invalidMessage)
        {
            this.name = name;
            this.service = service;
            this.ignoreToken = ignoreToken;
            this.invalidMessage = invalidMessage;
        }

        abstract ExtendedDigest newJava(CryptoServicePurpose purpose);

        abstract ExtendedDigest newNative(CryptoServicePurpose purpose);

        abstract ExtendedDigest javaFrom(byte[] state);

        // the public route: the factory that takes the purpose from the state
        abstract ExtendedDigest nativeFrom(byte[] state);

        // the static bridge, onto an existing digest
        abstract void restore(ExtendedDigest nativeDigest, byte[] state, int offset);

        // the static bridge on a context of the test's own, which it must destroy
        abstract long rawMake();

        abstract void rawUpdate(long ref, byte[] in);

        abstract int rawEncode(long ref, byte[] out, int offset);

        abstract void rawDestroy(long ref);

        boolean isKeccak()
        {
            return false;
        }

        boolean is64()
        {
            return false;
        }

        boolean isXof()
        {
            return false;
        }
    }

    private static final Kind SHA224 = new Kind("SHA-224", "SHA224", "sha224", "invalid sha224 encoded state")
    {
        ExtendedDigest newJava(CryptoServicePurpose purpose)
        {
            return new SHA224Digest(purpose);
        }

        ExtendedDigest newNative(CryptoServicePurpose purpose)
        {
            return new SHA224NativeDigest(purpose);
        }

        ExtendedDigest javaFrom(byte[] state)
        {
            return new SHA224Digest(state);
        }

        ExtendedDigest nativeFrom(byte[] state)
        {
            return SHA224Digest.newInstance(state, 0);
        }

        void restore(ExtendedDigest d, byte[] state, int offset)
        {
            ((SHA224NativeDigest)d).restoreState(state, offset);
        }

        long rawMake()
        {
            return SHA224NativeDigest.makeNative();
        }

        void rawUpdate(long ref, byte[] in)
        {
            SHA224NativeDigest.update(ref, in, 0, in.length);
        }

        int rawEncode(long ref, byte[] out, int offset)
        {
            return SHA224NativeDigest.encodeFullState(ref, out, offset);
        }

        void rawDestroy(long ref)
        {
            SHA224NativeDigest.destroy(ref);
        }
    };

    private static final Kind SHA256 = new Kind("SHA-256", "SHA2", "sha256", "invalid sha256 encoded state")
    {
        ExtendedDigest newJava(CryptoServicePurpose purpose)
        {
            return new SHA256Digest(purpose);
        }

        ExtendedDigest newNative(CryptoServicePurpose purpose)
        {
            return new SHA256NativeDigest(purpose);
        }

        ExtendedDigest javaFrom(byte[] state)
        {
            return new SHA256Digest(state);
        }

        ExtendedDigest nativeFrom(byte[] state)
        {
            return SHA256Digest.newInstance(state, 0);
        }

        void restore(ExtendedDigest d, byte[] state, int offset)
        {
            ((SHA256NativeDigest)d).restoreState(state, offset);
        }

        long rawMake()
        {
            return SHA256NativeDigest.makeNative();
        }

        void rawUpdate(long ref, byte[] in)
        {
            SHA256NativeDigest.update(ref, in, 0, in.length);
        }

        int rawEncode(long ref, byte[] out, int offset)
        {
            return SHA256NativeDigest.encodeFullState(ref, out, offset);
        }

        void rawDestroy(long ref)
        {
            SHA256NativeDigest.destroy(ref);
        }
    };

    private static final Kind SHA384 = new Kind("SHA-384", "SHA384", "sha384", "invalid sha384 encoded state")
    {
        ExtendedDigest newJava(CryptoServicePurpose purpose)
        {
            return new SHA384Digest(purpose);
        }

        ExtendedDigest newNative(CryptoServicePurpose purpose)
        {
            return new SHA384NativeDigest(purpose);
        }

        ExtendedDigest javaFrom(byte[] state)
        {
            return new SHA384Digest(state);
        }

        ExtendedDigest nativeFrom(byte[] state)
        {
            return SHA384Digest.newInstance(state, 0);
        }

        void restore(ExtendedDigest d, byte[] state, int offset)
        {
            ((SHA384NativeDigest)d).restoreState(state, offset);
        }

        long rawMake()
        {
            return SHA384NativeDigest.makeNative();
        }

        void rawUpdate(long ref, byte[] in)
        {
            SHA384NativeDigest.update(ref, in, 0, in.length);
        }

        int rawEncode(long ref, byte[] out, int offset)
        {
            return SHA384NativeDigest.encodeFullState(ref, out, offset);
        }

        void rawDestroy(long ref)
        {
            SHA384NativeDigest.destroy(ref);
        }

        boolean is64()
        {
            return true;
        }
    };

    private static final Kind SHA512 = new Kind("SHA-512", "SHA512", "sha512", "invalid sha512 encoded state")
    {
        ExtendedDigest newJava(CryptoServicePurpose purpose)
        {
            return new SHA512Digest(purpose);
        }

        ExtendedDigest newNative(CryptoServicePurpose purpose)
        {
            return new SHA512NativeDigest(purpose);
        }

        ExtendedDigest javaFrom(byte[] state)
        {
            return new SHA512Digest(state);
        }

        ExtendedDigest nativeFrom(byte[] state)
        {
            return SHA512Digest.newInstance(state, 0);
        }

        void restore(ExtendedDigest d, byte[] state, int offset)
        {
            ((SHA512NativeDigest)d).restoreState(state, offset);
        }

        long rawMake()
        {
            return SHA512NativeDigest.makeNative();
        }

        void rawUpdate(long ref, byte[] in)
        {
            SHA512NativeDigest.update(ref, in, 0, in.length);
        }

        int rawEncode(long ref, byte[] out, int offset)
        {
            return SHA512NativeDigest.encodeFullState(ref, out, offset);
        }

        void rawDestroy(long ref)
        {
            SHA512NativeDigest.destroy(ref);
        }

        boolean is64()
        {
            return true;
        }
    };

    private static Kind sha3(final int bits)
    {
        return new Kind("SHA3-" + bits, "SHA3", "sha3", "invalid sha3 encoded state")
        {
            ExtendedDigest newJava(CryptoServicePurpose purpose)
            {
                return new SHA3Digest(bits, purpose);
            }

            ExtendedDigest newNative(CryptoServicePurpose purpose)
            {
                return new SHA3NativeDigest(bits, purpose);
            }

            ExtendedDigest javaFrom(byte[] state)
            {
                return new SHA3Digest(state);
            }

            ExtendedDigest nativeFrom(byte[] state)
            {
                return new SHA3NativeDigest(state);
            }

            void restore(ExtendedDigest d, byte[] state, int offset)
            {
                ((SHA3NativeDigest)d).restoreState(state, offset);
            }

            long rawMake()
            {
                return SHA3NativeDigest.makeNative(bits);
            }

            void rawUpdate(long ref, byte[] in)
            {
                SHA3NativeDigest.update(ref, in, 0, in.length);
            }

            int rawEncode(long ref, byte[] out, int offset)
            {
                return SHA3NativeDigest.encodeFullState(ref, out, offset);
            }

            void rawDestroy(long ref)
            {
                SHA3NativeDigest.destroy(ref);
            }

            boolean isKeccak()
            {
                return true;
            }
        };
    }

    private static Kind shake(final int bits)
    {
        return new Kind("SHAKE" + bits, "SHAKE", "shake", "invalid shake encoded state")
        {
            ExtendedDigest newJava(CryptoServicePurpose purpose)
            {
                return new SHAKEDigest(bits, purpose);
            }

            ExtendedDigest newNative(CryptoServicePurpose purpose)
            {
                return new SHAKENativeDigest(bits, purpose);
            }

            ExtendedDigest javaFrom(byte[] state)
            {
                return new SHAKEDigest(state);
            }

            ExtendedDigest nativeFrom(byte[] state)
            {
                return new SHAKENativeDigest(state);
            }

            void restore(ExtendedDigest d, byte[] state, int offset)
            {
                ((SHAKENativeDigest)d).restoreState(state, offset);
            }

            long rawMake()
            {
                return SHAKENativeDigest.makeNative(bits);
            }

            void rawUpdate(long ref, byte[] in)
            {
                SHAKENativeDigest.update(ref, in, 0, in.length);
            }

            int rawEncode(long ref, byte[] out, int offset)
            {
                return SHAKENativeDigest.encodeFullState(ref, out, offset);
            }

            void rawDestroy(long ref)
            {
                SHAKENativeDigest.destroy(ref);
            }

            boolean isKeccak()
            {
                return true;
            }

            boolean isXof()
            {
                return true;
            }
        };
    }

    private static final Kind[] ALL = {
        SHA224, SHA256, SHA384, SHA512, sha3(224), sha3(256), sha3(384), sha3(512), shake(128), shake(256)
    };

    /**
     * Return true where the native digest is there to test. Its absence is a failure unless the
     * digest is in test.bclts.ignore.native, as for the other native digest tests.
     */
    private boolean available(Kind kind)
    {
        if (TestUtil.hasNativeService(kind.service))
        {
            return true;
        }

        String ignore = System.getProperty("test.bclts.ignore.native", "");
        if (!ignore.contains(kind.ignoreToken) && !ignore.contains("sha"))
        {
            fail("no native " + kind.name + ": " + TestUtil.errorMsg());
        }

        return false;
    }

    private static byte[] state(ExtendedDigest d)
    {
        return ((EncodableDigest)d).getEncodedState();
    }

    private static byte[] finish(ExtendedDigest d)
    {
        if (d instanceof Xof)
        {
            byte[] out = new byte[96];
            ((Xof)d).doFinal(out, 0, out.length);
            return out;
        }

        byte[] out = new byte[d.getDigestSize()];
        d.doFinal(out, 0);
        return out;
    }

    /**
     * Feed msg in one of the ways a caller might: at once, a byte at a time, in chunks one
     * either side of the block length and of it, or split at random.
     */
    private void feed(ExtendedDigest d, byte[] msg, int mode)
    {
        int block = d.getByteLength();

        switch (mode)
        {
        case 0:
            d.update(msg, 0, msg.length);
            break;
        case 1:
            for (int i = 0; i != msg.length; i++)
            {
                d.update(msg[i]);
            }
            break;
        case 2:
        case 3:
        case 4:
        {
            int chunk = block + (mode - 3);
            for (int off = 0; off < msg.length; off += chunk)
            {
                d.update(msg, off, Math.min(chunk, msg.length - off));
            }
            break;
        }
        default:
            for (int off = 0; off < msg.length; )
            {
                int len = Math.min(msg.length - off, random.nextInt(2 * block + 1));
                d.update(msg, off, len);
                off += len;
            }
        }
    }

    private byte[] randomBytes(int len)
    {
        byte[] b = new byte[len];
        random.nextBytes(b);
        return b;
    }

    /**
     * Both ways across the java / native line, at every buffer fill from empty to past two
     * blocks and at random lengths beyond, with the input chunked each way. A state loaded
     * either side has to go on to the digest the message has, and a native state loaded and
     * saved again has to come back as the same bytes.
     */
    public void testInterchangeWithJava()
        throws Exception
    {
        for (int k = 0; k != ALL.length; k++)
        {
            Kind kind = ALL[k];
            if (!available(kind))
            {
                continue;
            }

            int block = kind.newJava(CryptoServicePurpose.ANY).getByteLength();

            for (int it = 0; it != 2 * block + 80; it++)
            {
                int n1 = it <= 2 * block + 2 ? it : random.nextInt(20 * block);
                int mode = it % 6;
                byte[] m1 = randomBytes(n1);
                byte[] m2 = randomBytes(random.nextInt(3 * block));
                String what = at(kind.name + " n1=" + n1 + " n2=" + m2.length + " mode=" + mode);

                ExtendedDigest ref = kind.newJava(CryptoServicePurpose.ANY);
                ref.update(m1, 0, m1.length);
                ref.update(m2, 0, m2.length);
                byte[] expected = finish(ref);

                ExtendedDigest j = kind.newJava(CryptoServicePurpose.ANY);
                ExtendedDigest n = kind.newNative(CryptoServicePurpose.ANY);
                feed(j, m1, mode);
                feed(n, m1, mode);

                byte[] js = state(j);
                byte[] ns = state(n);

                assertEquals(what + " state length", js.length, ns.length);
                if (!kind.isKeccak())
                {
                    // the java Keccak digests leave the last block absorbed in the queue, which
                    // the native encoder does not write, so only SHA-2 is the same byte for byte
                    assertTrue(what + " state bytes", Arrays.areEqual(js, ns));
                }

                ExtendedDigest a = kind.nativeFrom(js);
                a.update(m2, 0, m2.length);
                assertTrue(what + " java state in native", Arrays.areEqual(expected, finish(a)));

                a = kind.javaFrom(ns);
                a.update(m2, 0, m2.length);
                assertTrue(what + " native state in java", Arrays.areEqual(expected, finish(a)));

                a = kind.nativeFrom(ns);
                a.update(m2, 0, m2.length);
                assertTrue(what + " native state in native", Arrays.areEqual(expected, finish(a)));

                assertTrue(what + " native state saved again", Arrays.areEqual(ns, state(kind.nativeFrom(ns))));
                assertTrue(what + " java state saved by native", Arrays.areEqual(ns, state(kind.nativeFrom(js))));

                // a different message must not reach the same digest by way of the state
                if (m2.length != 0)
                {
                    byte[] other = Arrays.clone(m2);
                    other[random.nextInt(other.length)] ^= 0x01;
                    a = kind.nativeFrom(ns);
                    a.update(other, 0, other.length);
                    assertFalse(what + " state ignored the input after it", Arrays.areEqual(expected, finish(a)));
                }
            }
        }
    }

    /**
     * A SHAKE state saved part way through its output: the position in the block being handed
     * out is part of the state, and both implementations have to carry on from it.
     */
    public void testShakeInterchangeWhileSqueezing()
        throws Exception
    {
        for (int bits = 128; bits <= 256; bits += 128)
        {
            Kind kind = shake(bits);
            if (!available(kind))
            {
                return;
            }

            int rate = (1600 - 2 * bits) / 8;

            for (int it = 0; it != 500; it++)
            {
                byte[] m = randomBytes(random.nextInt(3 * rate));
                // the edges of the block, and anywhere
                int[] edges = {0, 1, 7, 8, 9, rate - 1, rate, rate + 1, 2 * rate, random.nextInt(4 * rate)};
                int o1 = edges[it % edges.length];
                int o2 = 1 + random.nextInt(3 * rate);
                String what = at(kind.name + " in=" + m.length + " out1=" + o1 + " out2=" + o2);

                byte[] expected = new byte[o1 + o2];
                SHAKEDigest ref = new SHAKEDigest(bits);
                ref.update(m, 0, m.length);
                ref.doOutput(expected, 0, expected.length);
                byte[] rest = Arrays.copyOfRange(expected, o1, o1 + o2);

                SHAKEDigest j = new SHAKEDigest(bits);
                SHAKENativeDigest n = new SHAKENativeDigest(bits);
                j.update(m, 0, m.length);
                n.update(m, 0, m.length);
                // o1 == 0 still switches both to squeezing, with nothing handed out
                j.doOutput(new byte[o1], 0, o1);
                n.doOutput(new byte[o1], 0, o1);

                byte[] js = j.getEncodedState();
                byte[] ns = n.getEncodedState();

                assertEquals(what + " squeezing flag", 1, ns[K_SQUEEZING]);
                assertEquals(what + " bits left", Pack.bigEndianToInt(js, K_BITS), Pack.bigEndianToInt(ns, K_BITS));

                byte[] out = new byte[o2];
                new SHAKENativeDigest(js).doOutput(out, 0, o2);
                assertTrue(what + " java state in native", Arrays.areEqual(rest, out));

                new SHAKEDigest(ns).doOutput(out, 0, o2);
                assertTrue(what + " native state in java", Arrays.areEqual(rest, out));

                new SHAKENativeDigest(ns).doOutput(out, 0, o2);
                assertTrue(what + " native state in native", Arrays.areEqual(rest, out));

                assertTrue(what + " saved again", Arrays.areEqual(ns, new SHAKENativeDigest(ns).getEncodedState()));

                // reset after loading a squeezing state gives a fresh digest of that strength
                SHAKENativeDigest r = new SHAKENativeDigest(ns);
                r.reset();
                r.update(m, 0, m.length);
                byte[] again = new byte[o1 + o2];
                r.doOutput(again, 0, again.length);
                assertTrue(what + " reset after load", Arrays.areEqual(expected, again));
            }
        }
    }

    /**
     * A state carries its strength, and loading it makes the digest that strength: the name, the
     * sizes and the output all have to say so, as they do for the java digests, whichever way
     * the state arrives.
     */
    public void testKeccakStrengthFollowsTheState()
        throws Exception
    {
        int[] sha3Bits = {224, 256, 384, 512};
        for (int i = 0; i != sha3Bits.length; i++)
        {
            int bits = sha3Bits[i];
            if (!available(sha3(bits)))
            {
                return;
            }

            byte[] m = randomBytes(1 + random.nextInt(300));
            SHA3Digest ref = new SHA3Digest(bits);
            ref.update(m, 0, m.length);
            byte[] expected = finish(ref);

            SHA3NativeDigest n = new SHA3NativeDigest(bits);
            n.update(m, 0, m.length);
            byte[] st = n.getEncodedState();

            SHA3NativeDigest[] loaded = {
                (SHA3NativeDigest)n.copy(),
                new SHA3NativeDigest(st),
                new SHA3NativeDigest(st, CryptoServicePurpose.ANY),
                (SHA3NativeDigest)SHA3Digest.newInstance(st, CryptoServicePurpose.ANY),
                (SHA3NativeDigest)SHA3Digest.newInstance(n),
                new SHA3NativeDigest(sha3Bits[(i + 1) % 4]).restoreState(st, 0),
                resetFrom(new SHA3NativeDigest(sha3Bits[(i + 2) % 4]), n)
            };

            for (int l = 0; l != loaded.length; l++)
            {
                String what = at("SHA3-" + bits + " loaded by route " + l);
                assertEquals(what, "SHA3-" + bits, loaded[l].getAlgorithmName());
                assertEquals(what, bits / 8, loaded[l].getDigestSize());
                assertEquals(what, (1600 - 2 * bits) / 8, loaded[l].getByteLength());
                assertTrue(what, Arrays.areEqual(expected, finish(loaded[l])));
                // doFinal reset it, and it is still that strength
                loaded[l].update(m, 0, m.length);
                assertEquals(what + " after reset", "SHA3-" + bits, loaded[l].getAlgorithmName());
                assertTrue(what + " after reset", Arrays.areEqual(expected, finish(loaded[l])));
            }
        }

        for (int bits = 128; bits <= 256; bits += 128)
        {
            if (!available(shake(bits)))
            {
                return;
            }

            SHAKENativeDigest n = new SHAKENativeDigest(bits);
            n.update((byte)7);
            byte[] st = n.getEncodedState();

            SHAKENativeDigest[] loaded = {
                (SHAKENativeDigest)n.copy(),
                new SHAKENativeDigest(st),
                (SHAKENativeDigest)SHAKEDigest.newInstance(st, CryptoServicePurpose.ANY),
                new SHAKENativeDigest(384 - bits).restoreState(st, 0)
            };

            for (int l = 0; l != loaded.length; l++)
            {
                String what = at("SHAKE" + bits + " loaded by route " + l);
                assertEquals(what, "SHAKE" + bits, loaded[l].getAlgorithmName());
                assertEquals(what, bits / 4, loaded[l].getDigestSize());
                assertEquals(what, (1600 - 2 * bits) / 8, loaded[l].getByteLength());
            }
        }
    }

    private static SHA3NativeDigest resetFrom(SHA3NativeDigest target, Memoable source)
    {
        target.reset(source);
        return target;
    }

    /**
     * The purpose is part of the state. The native code does not write or read it, the wrapper
     * does: every purpose has to come back from a state as the one that went in, in both
     * implementations, and a code that is no purpose has to be refused.
     */
    public void testPurposeTravelsWithTheState()
        throws Exception
    {
        CryptoServicePurpose[] purposes = CryptoServicePurpose.values();

        for (int k = 0; k != ALL.length; k++)
        {
            Kind kind = ALL[k];
            if (!available(kind))
            {
                continue;
            }

            for (int p = 0; p != purposes.length; p++)
            {
                String what = at(kind.name + " " + purposes[p]);
                ExtendedDigest n = kind.newNative(purposes[p]);
                n.update((byte)1);
                byte[] ns = state(n);

                ExtendedDigest j = kind.newJava(purposes[p]);
                j.update((byte)1);
                byte[] js = state(j);

                int pos = kind.isKeccak() ? 0 : ns.length - 1;
                assertEquals(what + " native code", purposes[p].getCode(), ns[pos]);
                assertEquals(what + " java code", purposes[p].getCode(), js[pos]);

                // and out the other side, by every route
                assertEquals(what + " java state via native", purposes[p].getCode(), state(kind.nativeFrom(js))[pos]);
                assertEquals(what + " native state via java", purposes[p].getCode(), state(kind.javaFrom(ns))[pos]);
                assertEquals(what + " copy", purposes[p].getCode(), state((ExtendedDigest)((Memoable)n).copy())[pos]);
            }

            ExtendedDigest n = kind.newNative(CryptoServicePurpose.ANY);
            n.update((byte)1);
            byte[] good = state(n);
            int pos = kind.isKeccak() ? 0 : good.length - 1;

            int[] badCodes = {purposes.length, purposes.length + 1, 127, -1, -128};
            for (int b = 0; b != badCodes.length; b++)
            {
                byte[] bad = Arrays.clone(good);
                bad[pos] = (byte)badCodes[b];

                try
                {
                    kind.nativeFrom(bad);
                    fail(kind.name + " accepted purpose code " + badCodes[b]);
                }
                catch (IllegalArgumentException e)
                {
                    assertTrue(e.getMessage(), e.getMessage().contains("unknown CryptoServicePurpose code"));
                }

                assertUnchangedByRefusedLoad(kind, bad, "unknown CryptoServicePurpose code");
            }
        }
    }

    /**
     * A state loaded with a purpose named. The two java digests differ here and the native ones
     * follow them: SHAKEDigest, by way of KeccakDigest, refuses a state saved for another
     * purpose, and SHA3Digest takes the purpose it is given in place of the one in the state.
     * Copying one digest into another of a different purpose is refused by both.
     */
    public void testKeccakStateLoadedForAPurpose()
        throws Exception
    {
        if (!available(sha3(256)) || !available(shake(128)))
        {
            return;
        }

        SHA3NativeDigest sha3 = new SHA3NativeDigest(256, CryptoServicePurpose.SIGNING);
        sha3.update((byte)1);
        byte[] st = sha3.getEncodedState();

        assertEquals(CryptoServicePurpose.SIGNING.getCode(),
            new SHA3NativeDigest(st, CryptoServicePurpose.SIGNING).getEncodedState()[0]);
        assertEquals(CryptoServicePurpose.VERIFYING.getCode(),
            new SHA3NativeDigest(st, CryptoServicePurpose.VERIFYING).getEncodedState()[0]);
        assertEquals(CryptoServicePurpose.VERIFYING.getCode(),
            new SHA3Digest(st, CryptoServicePurpose.VERIFYING).getEncodedState()[0]);

        SHAKENativeDigest shake = new SHAKENativeDigest(128, CryptoServicePurpose.PRF);
        byte[] ks = shake.getEncodedState();
        assertEquals("SHAKE128", new SHAKENativeDigest(ks, CryptoServicePurpose.PRF).getAlgorithmName());

        try
        {
            new SHAKENativeDigest(ks, CryptoServicePurpose.ANY);
            fail("loaded a PRF state for ANY");
        }
        catch (IllegalStateException e)
        {
            assertEquals("digest encoded for a different purpose", e.getMessage());
        }

        // the java digest says the same of the same bytes
        try
        {
            new SHAKEDigest(ks, CryptoServicePurpose.ANY);
            fail("java loaded a PRF state for ANY");
        }
        catch (IllegalStateException e)
        {
            assertEquals("digest encoded for a different purpose", e.getMessage());
        }

        try
        {
            new SHA3NativeDigest(256, CryptoServicePurpose.VERIFYING).reset(sha3);
            fail("copied a SIGNING digest into a VERIFYING one");
        }
        catch (IllegalArgumentException e)
        {
            assertEquals("attempt to copy digest of different purpose", e.getMessage());
        }

        try
        {
            new SHA3Digest(256, CryptoServicePurpose.VERIFYING).reset(new SHA3Digest(256, CryptoServicePurpose.SIGNING));
            fail("java copied a SIGNING digest into a VERIFYING one");
        }
        catch (IllegalArgumentException e)
        {
            assertEquals("attempt to copy digest of different purpose", e.getMessage());
        }

        try
        {
            new SHAKENativeDigest(128, CryptoServicePurpose.ANY).reset(shake);
            fail("copied a PRF digest into an ANY one");
        }
        catch (IllegalArgumentException e)
        {
            assertEquals("attempt to copy digest of different purpose", e.getMessage());
        }
    }

    /**
     * Once a block has been absorbed nothing of it is left to save: a state must not carry
     * message bytes the digest no longer needs. Fed a byte at a time, which is the path that
     * takes every byte through the block buffer.
     */
    public void testStateHoldsNoAbsorbedInput()
        throws Exception
    {
        for (int k = 0; k != ALL.length; k++)
        {
            Kind kind = ALL[k];
            if (!available(kind))
            {
                continue;
            }

            ExtendedDigest n = kind.newNative(CryptoServicePurpose.ANY);
            int block = n.getByteLength();
            byte[] m = randomBytes(block);

            for (int tail = 0; tail != 3; tail++)
            {
                n.reset();
                for (int i = 0; i != block; i++)
                {
                    n.update(m[i]);
                }
                for (int i = 0; i != tail; i++)
                {
                    n.update((byte)0);
                }

                byte[] st = state(n);

                // any eight bytes of the absorbed block, anywhere in the state
                for (int off = 0; off + 8 <= block; off++)
                {
                    assertTrue(at(kind.name + " state holds absorbed input from " + off + ", tail " + tail),
                        indexOf(st, m, off, 8) < 0);
                }
            }
        }
    }

    private static int indexOf(byte[] hay, byte[] needle, int nOff, int nLen)
    {
        outer:
        for (int i = 0; i + nLen <= hay.length; i++)
        {
            for (int j = 0; j != nLen; j++)
            {
                if (hay[i + j] != needle[nOff + j])
                {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    /**
     * Load bad into a digest that is part way through a message, expect the refusal, and then
     * require the digest to finish the message it was on: a refused state changes nothing.
     */
    private void assertUnchangedByRefusedLoad(Kind kind, byte[] bad, String message)
    {
        byte[] m1 = randomBytes(1 + random.nextInt(300));
        byte[] m2 = randomBytes(random.nextInt(300));

        ExtendedDigest ref = kind.newJava(CryptoServicePurpose.ANY);
        ref.update(m1, 0, m1.length);
        ref.update(m2, 0, m2.length);
        byte[] expected = finish(ref);

        ExtendedDigest n = kind.newNative(CryptoServicePurpose.ANY);
        n.update(m1, 0, m1.length);
        byte[] before = state(n);

        try
        {
            kind.restore(n, bad, 0);
            fail(at(kind.name + " loaded a state that should be refused: " + message));
        }
        catch (IllegalArgumentException e)
        {
            assertTrue(at(kind.name + " refused with: " + e.getMessage()), e.getMessage().contains(message));
        }

        assertTrue(at(kind.name + " state changed by a refused load"), Arrays.areEqual(before, state(n)));
        assertEquals(at(kind.name + " name changed by a refused load"),
            kind.newJava(CryptoServicePurpose.ANY).getAlgorithmName(), n.getAlgorithmName());

        n.update(m2, 0, m2.length);
        assertTrue(at(kind.name + " digest changed by a refused load"), Arrays.areEqual(expected, finish(n)));
    }

    private void assertRefused(Kind kind, byte[] bad, String why)
    {
        try
        {
            kind.nativeFrom(bad);
            fail(at(kind.name + " accepted " + why));
        }
        catch (IllegalArgumentException e)
        {
            assertTrue(at(kind.name + " " + why + " refused with: " + e.getMessage()),
                e.getMessage().contains(kind.invalidMessage));
        }

        assertUnchangedByRefusedLoad(kind, bad, kind.invalidMessage);
    }

    private void assertAccepted(Kind kind, byte[] good, String why)
    {
        try
        {
            kind.nativeFrom(good);
        }
        catch (RuntimeException e)
        {
            fail(at(kind.name + " refused " + why + ": " + e));
        }
    }

    private static byte[] withInt(byte[] state, int off, int value)
    {
        byte[] s = Arrays.clone(state);
        Pack.intToBigEndian(value, s, off);
        return s;
    }

    private static byte[] withLong(byte[] state, int off, long value)
    {
        byte[] s = Arrays.clone(state);
        Pack.longToBigEndian(value, s, off);
        return s;
    }

    private static final int[] NEGATIVES = {-1, -2, Integer.MIN_VALUE, Integer.MIN_VALUE + 1};

    /**
     * SHA-2: every field of the encoding, at its limits and either side of them. The state is
     * taken at each fill of the last word and at an empty, a part full and a nearly full block.
     */
    public void testSha2FieldLimits()
        throws Exception
    {
        Kind[] kinds = {SHA224, SHA256, SHA384, SHA512};

        for (int k = 0; k != kinds.length; k++)
        {
            Kind kind = kinds[k];
            if (!available(kind))
            {
                continue;
            }

            boolean wide = kind.is64();
            int word = wide ? 8 : 4;
            int block = wide ? 128 : 64;
            int header = wide ? S64_HEADER : S32_HEADER;
            int partOff = wide ? S64_XBUF_OFF : S32_XBUF_OFF;
            int wordsOff = wide ? S64_WOFF : S32_XOFF;
            int countOff = wide ? S64_COUNT1 : S32_COUNT;

            int[] fills = {0, 1, word - 1, word, word + 1, block / 2, block - word - 1, block - word, block - 1,
                block, block + 1, 3 * block + word + 1};

            for (int f = 0; f != fills.length; f++)
            {
                int fill = fills[f];
                int index = fill % block;
                int part = index % word;
                int words = index / word;

                ExtendedDigest n = kind.newNative(CryptoServicePurpose.ANY);
                byte[] m = randomBytes(fill);
                n.update(m, 0, m.length);
                byte[] good = state(n);
                String where = " at fill " + fill;

                assertEquals(kind.name + where + " length", header + words * word + 1, good.length);
                assertEquals(kind.name + where + " part", part, Pack.bigEndianToInt(good, partOff));
                assertEquals(kind.name + where + " words", words, Pack.bigEndianToInt(good, wordsOff));
                assertEquals(kind.name + where + " count", fill, Pack.bigEndianToLong(good, countOff));
                assertAccepted(kind, good, "its own state" + where);

                //
                // length: the word count says how long the state is, and it has to be exactly that
                //
                assertRefused(kind, Arrays.copyOf(good, good.length + 1), "a byte too many" + where);
                assertRefused(kind, Arrays.copyOf(good, good.length + word), "a word too many" + where);
                if (words > 0)
                {
                    // one word short: still as long as the shortest state there is
                    byte[] shorter = Arrays.copyOf(good, good.length - word);
                    shorter[shorter.length - 1] = good[good.length - 1];
                    assertRefused(kind, shorter, "a word too few" + where);
                }

                //
                // bytes in the part filled word: 0 to word - 1
                //
                assertRefused(kind, withInt(good, partOff, word), "a full part word" + where);
                assertRefused(kind, withInt(good, partOff, word + 1), "an over full part word" + where);
                assertRefused(kind, withInt(good, partOff, part + 1), "one more byte than is there" + where);
                if (part > 0)
                {
                    assertRefused(kind, withInt(good, partOff, part - 1), "one byte fewer than is there" + where);
                }
                for (int i = 0; i != NEGATIVES.length; i++)
                {
                    assertRefused(kind, withInt(good, partOff, NEGATIVES[i]), "part word count " + NEGATIVES[i] + where);
                }

                // nothing may be set in the part word beyond the bytes it holds
                for (int i = part; i != word; i++)
                {
                    byte[] bad = Arrays.clone(good);
                    bad[i] = (byte)(1 + random.nextInt(255));
                    assertRefused(kind, bad, "a byte set beyond the part word at " + i + where);
                }

                //
                // whole words buffered: 0 to 15, and the length has to agree
                //
                assertRefused(kind, withInt(good, wordsOff, 16), "sixteen buffered words" + where);
                assertRefused(kind, withInt(good, wordsOff, 17), "seventeen buffered words" + where);
                assertRefused(kind, withInt(good, wordsOff, words + 1), "one more word than is there" + where);
                if (words > 0)
                {
                    assertRefused(kind, withInt(good, wordsOff, words - 1), "one word fewer than is there" + where);
                }
                for (int i = 0; i != NEGATIVES.length; i++)
                {
                    assertRefused(kind, withInt(good, wordsOff, NEGATIVES[i]), "word count " + NEGATIVES[i] + where);
                }

                //
                // the byte count has to agree with what is buffered
                //
                assertRefused(kind, withLong(good, countOff, fill + 1), "a byte count one over" + where);
                assertRefused(kind, withLong(good, countOff, fill + block - 1), "a byte count one under a block on" + where);
                if (fill > 0)
                {
                    assertRefused(kind, withLong(good, countOff, fill - 1), "a byte count one under" + where);
                }
                // a block more is another message with the same buffer, and is a state
                assertAccepted(kind, withLong(good, countOff, fill + block), "a byte count a block on" + where);

                if (!wide)
                {
                    // the length in bits is a 64 bit field: 2^61 bytes is one too many
                    long limit = 1L << 61;
                    assertAccepted(kind, withLong(good, countOff, limit - block + index), "the largest byte count" + where);
                    assertRefused(kind, withLong(good, countOff, limit + index), "a byte count of 2^61" + where);
                    assertRefused(kind, withLong(good, countOff, Long.MIN_VALUE + index), "a byte count of 2^63" + where);
                    assertRefused(kind, withLong(good, countOff, -block + index), "a negative byte count" + where);
                }
                else
                {
                    // java holds the low count in a signed long
                    assertAccepted(kind, withLong(good, countOff, Long.MAX_VALUE - (block - 1) + index),
                        "the largest low byte count" + where);
                    assertRefused(kind, withLong(good, countOff, Long.MIN_VALUE + index), "a low byte count of 2^63" + where);
                    assertRefused(kind, withLong(good, countOff, -block + index), "a negative low byte count" + where);

                    // the high count is in units of 2^61 bytes, and the length in bits is 128 bits
                    assertAccepted(kind, withLong(good, S64_COUNT2, 1), "a high byte count of 1" + where);
                    assertAccepted(kind, withLong(good, S64_COUNT2, -1L), "the largest high byte count" + where);
                    // 2^64 - 1 units and three more in the low count is 2^125 bytes
                    byte[] over = withLong(good, S64_COUNT2, -1L);
                    over = withLong(over, countOff, (1L << 61) + index);
                    assertRefused(kind, over, "a byte count of 2^125" + where);
                }
            }

            // the high count is used: two states that differ only in it finish differently
            if (wide)
            {
                ExtendedDigest n = kind.newNative(CryptoServicePurpose.ANY);
                byte[] good = state(n);
                byte[] high = withLong(good, S64_COUNT2, 1);
                assertFalse(kind.name + " ignored the high byte count",
                    Arrays.areEqual(finish(kind.nativeFrom(good)), finish(kind.nativeFrom(high))));
                // and to the same digest as java gives the same state
                assertTrue(kind.name + " high byte count",
                    Arrays.areEqual(finish(kind.javaFrom(high)), finish(kind.nativeFrom(high))));
            }
        }
    }

    /**
     * SHA-3 and SHAKE: every field of the encoding, at its limits and either side of them.
     */
    public void testKeccakFieldLimits()
        throws Exception
    {
        Kind[] kinds = {sha3(224), sha3(256), sha3(384), sha3(512), shake(128), shake(256)};
        int[] bitLens = {224, 256, 384, 512, 128, 256};

        for (int k = 0; k != kinds.length; k++)
        {
            Kind kind = kinds[k];
            if (!available(kind))
            {
                continue;
            }

            int bits = bitLens[k];
            int rate = 1600 - 2 * bits;
            int rateBytes = rate / 8;

            int[] fills = {0, 1, 8, rateBytes - 1, rateBytes, rateBytes + 1, 3 * rateBytes + 9};

            for (int f = 0; f != fills.length; f++)
            {
                int fill = fills[f];
                ExtendedDigest n = kind.newNative(CryptoServicePurpose.ANY);
                byte[] m = randomBytes(fill);
                n.update(m, 0, m.length);
                byte[] good = state(n);
                String where = " at fill " + fill;

                assertEquals(kind.name + where, K_LEN, good.length);
                assertEquals(kind.name + where + " rate", rate, Pack.bigEndianToInt(good, K_RATE));
                assertEquals(kind.name + where + " bits", (fill % rateBytes) * 8, Pack.bigEndianToInt(good, K_BITS));
                assertEquals(kind.name + where + " strength", bits, Pack.bigEndianToInt(good, K_FIXED));
                assertEquals(kind.name + where + " squeezing", 0, good[K_SQUEEZING]);
                assertAccepted(kind, good, "its own state" + where);

                // the length is fixed
                assertRefused(kind, Arrays.copyOf(good, K_LEN + 1), "a byte too many" + where);
                assertRefused(kind, Arrays.copyOf(good, K_LEN + 8), "eight bytes too many" + where);

                //
                // strength: only the ones this kind of digest has
                //
                int[] strengths = {0, 1, 127, 128, 129, 223, 224, 225, 255, 256, 257, 288, 383, 384, 385, 511, 512, 513,
                    800, 1600, -1, Integer.MIN_VALUE, 256 + (1 << 16), 256 + (1 << 31)};
                for (int i = 0; i != strengths.length; i++)
                {
                    int s = strengths[i];
                    boolean valid = kind.isXof() ? (s == 128 || s == 256) : (s == 224 || s == 256 || s == 384 || s == 512);
                    // with the rate that strength would have, so that only the strength is in question
                    byte[] st = withInt(withInt(good, K_FIXED, s), K_RATE, 1600 - 2 * s);
                    // keep the queue inside the block of the smallest rate
                    Pack.intToBigEndian(0, st, K_BITS);

                    if (valid)
                    {
                        assertAccepted(kind, st, "strength " + s + where);
                    }
                    else
                    {
                        assertRefused(kind, st, "strength " + s + where);
                    }
                }

                //
                // rate: the one the strength gives, and no other
                //
                int[] rates = {0, 8, 64, rate - 64, rate - 8, rate - 1, rate + 1, rate + 8, rate + 64, 1536, 1600, -rate,
                    -1, Integer.MIN_VALUE, rate + (1 << 16)};
                for (int i = 0; i != rates.length; i++)
                {
                    assertRefused(kind, withInt(good, K_RATE, rates[i]), "rate " + rates[i] + where);
                }

                //
                // the queue while absorbing: whole bytes, and less than a block
                //
                int queued = (fill % rateBytes) * 8;
                int[] partBits = {1, 4, 7, queued + 1, queued + 7, rate - 1, rate + 1};
                for (int i = 0; i != partBits.length; i++)
                {
                    assertRefused(kind, withInt(good, K_BITS, partBits[i]), "a queue of " + partBits[i] + " bits" + where);
                }
                assertAccepted(kind, withInt(good, K_BITS, rate - 8), "a queue one byte short of a block" + where);
                assertRefused(kind, withInt(good, K_BITS, rate), "a queue of a whole block" + where);
                assertRefused(kind, withInt(good, K_BITS, rate + 8), "a queue of a block and a byte" + where);
                assertRefused(kind, withInt(good, K_BITS, 1536), "a queue the size of the buffer" + where);
                assertRefused(kind, withInt(good, K_BITS, 1536 + 8), "a queue past the buffer" + where);
                assertRefused(kind, withInt(good, K_BITS, 1600), "a queue the size of the state" + where);
                assertRefused(kind, withInt(good, K_BITS, -8), "a queue of -8 bits" + where);
                assertRefused(kind, withInt(good, K_BITS, Integer.MIN_VALUE), "a queue of -2^31 bits" + where);
                assertRefused(kind, withInt(good, K_BITS, 8 + (1 << 16)), "a queue with a high byte set" + where);

                //
                // the squeezing flag: 0 or 1, and never 1 for a fixed length digest
                //
                int[] flags = {2, 3, 0x7f, 0x80, 0xff};
                for (int i = 0; i != flags.length; i++)
                {
                    byte[] bad = Arrays.clone(good);
                    bad[K_SQUEEZING] = (byte)flags[i];
                    assertRefused(kind, bad, "squeezing flag " + flags[i] + where);
                }

                byte[] squeezing = withInt(good, K_BITS, 0);
                squeezing[K_SQUEEZING] = 1;
                if (kind.isXof())
                {
                    assertAccepted(kind, squeezing, "a squeezing state with nothing handed out" + where);
                }
                else
                {
                    assertRefused(kind, squeezing, "a fixed length digest left squeezing" + where);
                }
            }

            if (kind.isXof())
            {
                assertShakeSqueezingLimits(kind, bits);
            }
        }
    }

    /**
     * SHAKE while squeezing: the queue holds the block being handed out, which is the head of
     * the state, and bitsInQueue is how much of it is left.
     */
    private void assertShakeSqueezingLimits(Kind kind, int bits)
    {
        int rate = 1600 - 2 * bits;
        int rateBytes = rate / 8;

        int[] outs = {1, 8, rateBytes - 1, rateBytes, rateBytes + 1};
        for (int o = 0; o != outs.length; o++)
        {
            SHAKENativeDigest n = new SHAKENativeDigest(bits);
            byte[] m = randomBytes(random.nextInt(400));
            n.update(m, 0, m.length);
            n.doOutput(new byte[outs[o]], 0, outs[o]);
            byte[] good = n.getEncodedState();
            String where = " after " + outs[o] + " bytes of output";

            int left = Pack.bigEndianToInt(good, K_BITS);
            assertEquals(kind.name + where, (rateBytes - (outs[o] % rateBytes)) % rateBytes * 8, left % rate);
            assertEquals(kind.name + where, 1, good[K_SQUEEZING]);
            assertAccepted(kind, good, "its own squeezing state" + where);

            // more left than a block holds
            assertRefused(kind, withInt(good, K_BITS, rate + 8), "more bits left than a block" + where);
            assertRefused(kind, withInt(good, K_BITS, 1536), "a buffer of bits left" + where);
            assertRefused(kind, withInt(good, K_BITS, 1600), "a state of bits left" + where);
            assertRefused(kind, withInt(good, K_BITS, -8), "-8 bits left" + where);
            assertRefused(kind, withInt(good, K_BITS, Integer.MIN_VALUE), "-2^31 bits left" + where);
            // not whole bytes
            assertRefused(kind, withInt(good, K_BITS, left == 0 ? 4 : left - 4), "a part byte left" + where);
            assertRefused(kind, withInt(good, K_BITS, 1), "one bit left" + where);

            if (left != 0)
            {
                // the block in the queue is the head of the state: neither may be changed alone
                for (int i = 0; i != 16; i++)
                {
                    byte[] bad = Arrays.clone(good);
                    bad[K_QUEUE + random.nextInt(rateBytes)] ^= (byte)(1 << random.nextInt(8));
                    assertRefused(kind, bad, "a changed output block" + where);

                    bad = Arrays.clone(good);
                    bad[K_STATE + random.nextInt(rateBytes)] ^= (byte)(1 << random.nextInt(8));
                    assertRefused(kind, bad, "a changed state under the output block" + where);
                }

                // the same position, said another way, is still that position
                assertAccepted(kind, withInt(good, K_BITS, rate), "a whole block left" + where);
                assertAccepted(kind, withInt(good, K_BITS, 8), "a byte left" + where);

                // absorbing with a block that size in the queue is not a state
                byte[] absorbing = Arrays.clone(good);
                absorbing[K_SQUEEZING] = 0;
                if (left == rate)
                {
                    assertRefused(kind, absorbing, "a whole block queued while absorbing" + where);
                }
            }
            else
            {
                // nothing left: the queue is not looked at, the next output permutes first
                byte[] any = Arrays.clone(good);
                any[K_QUEUE + random.nextInt(rateBytes)] ^= 0x10;
                assertAccepted(kind, any, "nothing left and a queue of anything" + where);
            }

            // the part of the state past the block is not in the queue, and is state
            byte[] changed = Arrays.clone(good);
            changed[K_STATE + rateBytes + random.nextInt(200 - rateBytes)] ^= 0x01;
            assertAccepted(kind, changed, "a different capacity" + where);
            byte[] a = new byte[2 * rateBytes];
            byte[] b = new byte[2 * rateBytes];
            new SHAKENativeDigest(good).doOutput(a, 0, a.length);
            new SHAKENativeDigest(changed).doOutput(b, 0, b.length);
            assertFalse(at(kind.name + " ignored the capacity" + where), Arrays.areEqual(a, b));
            new SHAKEDigest(changed).doOutput(a, 0, a.length);
            assertTrue(at(kind.name + " capacity, against java" + where), Arrays.areEqual(a, b));
        }
    }

    /**
     * A change to any one bit of the chaining value or the Keccak state is a different state:
     * it loads, and it has to finish differently. A decoder that dropped part of the state
     * would pass every round trip above.
     */
    public void testEveryStateBitCounts()
        throws Exception
    {
        for (int k = 0; k != ALL.length; k++)
        {
            Kind kind = ALL[k];
            if (!available(kind))
            {
                continue;
            }

            ExtendedDigest n = kind.newNative(CryptoServicePurpose.ANY);
            byte[] m = randomBytes(1 + random.nextInt(60));
            n.update(m, 0, m.length);
            byte[] good = state(n);
            byte[] expected = finish(kind.nativeFrom(good));

            int from;
            int to;
            if (kind.isKeccak())
            {
                from = K_STATE;
                to = K_QUEUE;
            }
            else if (kind.is64())
            {
                from = 28;
                to = S64_WOFF;
            }
            else
            {
                from = 16;
                to = S32_XOFF;
            }

            for (int i = from; i != to; i++)
            {
                byte[] changed = Arrays.clone(good);
                changed[i] ^= (byte)(1 << random.nextInt(8));

                byte[] got = finish(kind.nativeFrom(changed));
                boolean truncated = kind == SHA224 && i >= 44 || kind == SHA384 && i >= 76;
                if (!truncated)
                {
                    assertFalse(at(kind.name + " ignored state byte " + i), Arrays.areEqual(expected, got));
                }
                assertTrue(at(kind.name + " state byte " + i + " against java"),
                    Arrays.areEqual(finish(kind.javaFrom(changed)), got));
            }

            // and the buffered message bytes
            int bufFrom = kind.isKeccak() ? K_QUEUE : (kind.is64() ? S64_HEADER : S32_HEADER);
            int word = kind.is64() ? 8 : 4;
            int buffered = kind.isKeccak() ? m.length : (m.length / word) * word;
            for (int i = 0; i != buffered; i++)
            {
                byte[] changed = Arrays.clone(good);
                changed[bufFrom + i] ^= 0x01;
                assertFalse(at(kind.name + " ignored buffered byte " + i),
                    Arrays.areEqual(expected, finish(kind.nativeFrom(changed))));
            }
            if (!kind.isKeccak())
            {
                for (int i = 0; i != m.length % word; i++)
                {
                    byte[] changed = Arrays.clone(good);
                    changed[i] ^= 0x01;
                    assertFalse(at(kind.name + " ignored part word byte " + i),
                        Arrays.areEqual(expected, finish(kind.nativeFrom(changed))));
                }
            }
        }
    }

    /**
     * The array and offset arguments of the two bridge calls: null, every length short of a
     * state, and offsets at and either side of each end of the array, the negative ones
     * included. Each has to come back as an exception, with the digest unchanged.
     */
    public void testArrayAndOffsetLimits()
        throws Exception
    {
        for (int k = 0; k != ALL.length; k++)
        {
            Kind kind = ALL[k];
            if (!available(kind))
            {
                continue;
            }

            byte[] m = randomBytes(1 + random.nextInt(100));
            ExtendedDigest ref = kind.newJava(CryptoServicePurpose.ANY);
            ref.update(m, 0, m.length);
            byte[] expected = finish(ref);

            ExtendedDigest n = kind.newNative(CryptoServicePurpose.ANY);
            n.update(m, 0, m.length);
            byte[] good = state(n);
            int shortest = kind.isKeccak() ? K_LEN : (kind.is64() ? S64_HEADER : S32_HEADER) + 1;

            //
            // load
            //
            try
            {
                kind.restore(n, null, 0);
                fail(kind.name + " loaded null");
            }
            catch (RuntimeException e)
            {
                assertTrue(e.getMessage(), e.getMessage().contains("input was null"));
            }

            int[] shortLens = {0, 1, shortest - 1};
            for (int i = 0; i != shortLens.length; i++)
            {
                try
                {
                    kind.restore(n, new byte[shortLens[i]], 0);
                    fail(kind.name + " loaded " + shortLens[i] + " bytes");
                }
                catch (IllegalArgumentException e)
                {
                    // an empty array has no offset 0 in range
                    assertTrue(e.getMessage(), e.getMessage().contains("array at offset too short for encoded input")
                        || shortLens[i] == 0);
                }
            }

            int[] badOffsets = {-1, -2, Integer.MIN_VALUE, good.length, good.length + 1, Integer.MAX_VALUE};
            for (int i = 0; i != badOffsets.length; i++)
            {
                try
                {
                    kind.restore(n, good, badOffsets[i]);
                    fail(kind.name + " loaded from offset " + badOffsets[i]);
                }
                catch (IllegalArgumentException e)
                {
                    // expected, by whichever check comes first
                }
            }

            // one byte in, the state is a byte short
            try
            {
                kind.restore(n, good, 1);
                fail(kind.name + " loaded a state from offset 1 of itself");
            }
            catch (IllegalArgumentException e)
            {
                // expected
            }

            // a state that ends the array loads from where it starts
            byte[] padded = new byte[7 + good.length];
            random.nextBytes(padded);
            System.arraycopy(good, 0, padded, 7, good.length);
            ExtendedDigest fromOffset = kind.newNative(CryptoServicePurpose.ANY);
            kind.restore(fromOffset, padded, 7);
            assertTrue(at(kind.name + " loaded from an offset"), Arrays.areEqual(expected, finish(fromOffset)));

            //
            // save, on a context of our own: the wrapper's is not ours to hand to the bridge
            //
            long ctx = kind.rawMake();
            try
            {
                kind.rawUpdate(ctx, m);

                int len = kind.rawEncode(ctx, null, 0);
                assertEquals(kind.name + " length asked for", good.length, len);

                // what the bridge writes is the wrapper's state, less the purpose code
                byte[] raw = new byte[len];
                assertEquals(len, kind.rawEncode(ctx, raw, 0));
                int pos = kind.isKeccak() ? 0 : len - 1;
                assertEquals(kind.name + " native wrote a purpose code", 0, raw[pos]);
                raw[pos] = good[pos];
                assertTrue(kind.name + " bridge and wrapper states differ", Arrays.areEqual(good, raw));

                int[] shortOut = {0, 1, len - 1};
                for (int i = 0; i != shortOut.length; i++)
                {
                    byte[] out = new byte[shortOut[i]];
                    try
                    {
                        kind.rawEncode(ctx, out, 0);
                        fail(kind.name + " saved into " + shortOut[i] + " bytes");
                    }
                    catch (IllegalArgumentException e)
                    {
                        // expected
                    }
                    assertTrue(kind.name + " wrote into a short array", Arrays.areAllZeroes(out, 0, out.length));
                }

                int[] badOut = {-1, Integer.MIN_VALUE, 1, len, len + 1, Integer.MAX_VALUE};
                for (int i = 0; i != badOut.length; i++)
                {
                    byte[] out = new byte[len];
                    try
                    {
                        kind.rawEncode(ctx, out, badOut[i]);
                        fail(kind.name + " saved at offset " + badOut[i]);
                    }
                    catch (IllegalArgumentException e)
                    {
                        // expected
                    }
                    assertTrue(kind.name + " wrote at a bad offset", Arrays.areAllZeroes(out, 0, out.length));
                }

                // saved at an offset, the bytes either side are left alone
                byte[] out = new byte[5 + len + 3];
                java.util.Arrays.fill(out, (byte)0x5a);
                assertEquals(len, kind.rawEncode(ctx, out, 5));
                for (int i = 0; i != 5; i++)
                {
                    assertEquals(kind.name + " wrote before the offset", 0x5a, out[i]);
                }
                for (int i = 5 + len; i != out.length; i++)
                {
                    assertEquals(kind.name + " wrote past the state", 0x5a, out[i]);
                }
            }
            finally
            {
                kind.rawDestroy(ctx);
            }

            // none of that moved the digest
            assertTrue(at(kind.name + " changed by refused calls"), Arrays.areEqual(expected, finish(n)));
        }
    }
}
