package org.bouncycastle.crypto.modes;

import java.security.SecureRandom;

import junit.framework.TestCase;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.engines.AESNativeCCMPacketCipher;
import org.bouncycastle.crypto.engines.TestUtil;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.encoders.Hex;
import org.junit.Test;

import javax.crypto.Cipher;


public class AESCCMPacketCipherTest
        extends TestCase
{
    private byte[] K1 = Hex.decode("404142434445464748494a4b4c4d4e4f");
    private byte[] N1 = Hex.decode("10111213141516");
    private byte[] A1 = Hex.decode("0001020304050607");
    private byte[] P1 = Hex.decode("20212223");
    private byte[] C1 = Hex.decode("7162015b4dac255d");
    private byte[] T1 = Hex.decode("6084341b");

    private byte[] K2 = Hex.decode("404142434445464748494a4b4c4d4e4f");
    private byte[] N2 = Hex.decode("1011121314151617");
    private byte[] A2 = Hex.decode("000102030405060708090a0b0c0d0e0f");
    private byte[] P2 = Hex.decode("202122232425262728292a2b2c2d2e2f");
    private byte[] C2 = Hex.decode("d2a1f0e051ea5f62081a7792073d593d1fc64fbfaccd");
    private byte[] T2 = Hex.decode("7f479ffca464");

    private byte[] K3 = Hex.decode("404142434445464748494a4b4c4d4e4f");
    private byte[] N3 = Hex.decode("101112131415161718191a1b");
    private byte[] A3 = Hex.decode("000102030405060708090a0b0c0d0e0f10111213");
    private byte[] P3 = Hex.decode("202122232425262728292a2b2c2d2e2f3031323334353637");
    private byte[] C3 = Hex.decode("e3b201a9f5b71a7a9b1ceaeccd97e70b6176aad9a4428aa5484392fbc1b09951");
    private byte[] T3 = Hex.decode("67c99240c7d51048");

    private byte[] K4 = Hex.decode("404142434445464748494a4b4c4d4e4f");
    private byte[] N4 = Hex.decode("101112131415161718191a1b1c");
    private byte[] P4 = Hex.decode("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");
    private byte[] C4 = Hex.decode(
            "69915dad1e84c6376a68c2967e4dab615ae0fd1faec44cc484828529463ccf72b4ac6bec93e8598e7f0dadbcea5b");
    private byte[] T4 = Hex.decode("f4dd5d0ee404617225ffe34fce91");

    //
    // long data vector
    //
    private byte[] C5 = Hex.decode(
            "49b17d8d3ea4e6174a48e2b65e6d8b417ac0dd3f8ee46ce4a4a2a509661cef52528c1cd9805333a5cfd482fa3f095a3c2fdd1cc47771c5e55fddd60b5c8d6d3fa5c8dd79d08b16242b6642106e7c0c28bd1064b31e6d7c9800c8397dbc3fa8071e6a38278b386c18d65d39c6ad1ef9501a5c8f68d38eb6474799f3cc898b4b9b97e87f9c95ce5c51bc9d758f17119586663a5684e0a0daf6520ec572b87473eb141d10471e4799ded9e607655402eca5176bbf792ef39dd135ac8d710da8e9e854fd3b95c681023f36b5ebe2fb213d0b62dd6e9e3cfe190b792ccb20c53423b2dca128f861a61d306910e1af418839467e466f0ec361d2539eedd99d4724f1b51c07beb40e875a87491ec8b27cd1");
    private byte[] T5 = Hex.decode("5c768856796b627b13ec8641581b");

    public AESCCMPacketCipherTest()
    {

    }


    @Test
    public void testVectors_old()
    throws Exception
    {

        if (TestUtil.skipPS())
        {
            System.out.println("Skipping packet cipher test.");
            return;
        }

        AESCCMModePacketCipher ccm = AESCCMPacketCipher.newInstance();

        isCorrectTypeForVariant(ccm);

        checkVectors(0, ccm, K1, 32, N1, A1, P1, T1, C1);
        checkVectors(1, ccm, K2, 48, N2, A2, P2, T2, C2);
        checkVectors(2, ccm, K3, 64, N3, A3, P3, T3, C3);

    }



    @Test
    public void testOutputErase() throws Exception
    {
        if (TestUtil.skipPS())
        {
            System.out.println("Skipping packet cipher test.");
            return;
        }

        SecureRandom rand = new SecureRandom();

        // Create message

        byte[] key = new byte[16];
        byte[] iv = new byte[12];

        byte[] msg = new byte[17];

        rand.nextBytes(key);
        rand.nextBytes(iv);
        rand.nextBytes(msg);

        CipherParameters cp = new ParametersWithIV(new KeyParameter(key),iv);
        CCMBlockCipher ccmNormal = new CCMBlockCipher(new AESEngine());
        ccmNormal.init(true,cp);

        byte[] correctPt = new byte[ccmNormal.getOutputSize(msg.length)];
        ccmNormal.processPacket(msg,0,msg.length,correctPt,0);

        // Vandalise cipher text which will lead to tag failure
        correctPt[0] ^=1;

        AESCCMModePacketCipher ccm = AESCCMPacketCipher.newInstance();
        isCorrectTypeForVariant(ccm);

        byte[] ctPk = new byte[ccm.getOutputSize(false,cp,correctPt.length)+5];
        Arrays.fill(ctPk, (byte) 0x01);

        // Should be a one followed by zero bytes followed by four 0x01.
        byte[] expected = Arrays.clone(ctPk);
        Arrays.fill(expected,1,1+msg.length, (byte) 0);

        try {
            ccm.processPacket(false,cp,correctPt,0,correctPt.length,ctPk,1);
            fail("mac failure expected");
        }
        catch (PacketCipherException e)
        {
            TestCase.assertTrue(Arrays.areEqual(expected,ctPk));
        }
    }

    @Test
    public void testExceptions()
    {
        if (TestUtil.skipPS())
        {
            System.out.println("Skipping packet cipher test.");
            return;
        }

        AESCCMModePacketCipher ccm = AESCCMPacketCipher.newInstance();
        try
        {
            ccm.getOutputSize(false, new KeyParameter(new byte[16]), 0);
            fail("negative value for getOutputSize");
        }
        catch (IllegalArgumentException e)
        {
            TestCase.assertTrue("wrong message", e.getMessage().contains("invalid parameters passed to CCM"));
        }

        try
        {
            ccm.getOutputSize(false, new AEADParameters(new KeyParameter(new byte[16]), 128, new byte[13]), -1);
            fail("negative value for getOutputSize");
        }
        catch (IllegalArgumentException e)
        {
            // expected
            TestCase.assertEquals("wrong message", ExceptionMessages.LEN_NEGATIVE, e.getMessage());
        }

        try
        {
            ccm.processPacket(true, new AEADParameters(new KeyParameter(new byte[18]), 128, new byte[12]),
                    new byte[16], 0, 16, new byte[32], 0);
            fail("invalid key size for processPacket");
        }
        catch (PacketCipherException e)
        {
            // expected
            TestCase.assertTrue("wrong message", e.getMessage().contains(ExceptionMessages.AES_KEY_LENGTH));
        }

        try
        {
            ccm.processPacket(true, new AEADParameters(new KeyParameter(new byte[16]), 128, new byte[14]),
                    new byte[16], 0, 16, new byte[32], 0);
            fail("invalid key size for processPacket");
        }
        catch (PacketCipherException e)
        {
            // expected
            TestCase.assertTrue("wrong message", e.getMessage().contains("nonce must have length from 7 to 13 octets"));
        }

        try
        {
            ccm.processPacket(true, new AEADParameters(new KeyParameter(new byte[16]), 127, new byte[16]),
                    new byte[16], 0, 16, new byte[32], 0);
            fail("invalid mac size for processPacket");
        }
        catch (PacketCipherException e)
        {
            // expected
            TestCase.assertTrue("wrong message", e.getMessage().contains("tag length in octets must be one of {4,6,8," +
                    "10,12,14,16}"));
        }

        // The MAC size must be validated on the DECRYPTION path too, not only when encrypting.
        // (getOutputSize routes through getCCMMacSize before any buffer handling.)
        for (int macBits : new int[]{0, 8, 15, 16, 24, 31, 33, 127, 129, 256})
        {
            try
            {
                ccm.getOutputSize(false, new AEADParameters(new KeyParameter(new byte[16]), macBits, new byte[13]), 64);
                fail("invalid mac size accepted on decryption: " + macBits);
            }
            catch (IllegalArgumentException e)
            {
                TestCase.assertTrue("wrong message for decrypt mac " + macBits, e.getMessage().contains(
                        "tag length in octets must be one of {4,6,8,10,12,14,16}"));
            }
        }

        try
        {
            ccm.processPacket(false, new AEADParameters(new KeyParameter(new byte[16]), 127, new byte[13]),
                    new byte[32], 0, 32, new byte[32], 0);
            fail("invalid mac size for processPacket (decryption)");
        }
        catch (PacketCipherException e)
        {
            // expected
            TestCase.assertTrue("wrong message", e.getMessage().contains("tag length in octets must be one of {4,6,8," +
                    "10,12,14,16}"));
        }

        // every legal mac size must still be accepted on decryption
        for (int macBits : new int[]{32, 48, 64, 80, 96, 112, 128})
        {
            ccm.getOutputSize(false, new AEADParameters(new KeyParameter(new byte[16]), macBits, new byte[13]), 64);
        }

        try
        {
            ccm.processPacket(false, new AEADParameters(new KeyParameter(new byte[16]), 128, new byte[12]), null, 0,
                    0, new byte[16], 0);
            fail("input was null for processPacket");
        }
        catch (PacketCipherException e)
        {
            TestCase.assertTrue("wrong message", e.getMessage().contains(ExceptionMessages.INPUT_NULL));
        }

        try
        {
            ccm.processPacket(true, new AEADParameters(new KeyParameter(new byte[16]), 128, new byte[12]),
                    new byte[16], 0, 16, new byte[17], 0);
            fail("output buffer too small for processPacket");
        }
        catch (PacketCipherException e)
        {
            TestCase.assertTrue("wrong message", e.getMessage().contains(ExceptionMessages.OUTPUT_LENGTH));
        }

        try
        {
            ccm.processPacket(true, new AEADParameters(new KeyParameter(new byte[16]), 128, new byte[12]),
                    new byte[16], -1, 16, new byte[32], 0);
            fail("offset is negative for processPacket");
        }
        catch (PacketCipherException e)
        {
            TestCase.assertTrue("wrong message", e.getMessage().contains(ExceptionMessages.INPUT_OFFSET_NEGATIVE));
        }

        try
        {
            ccm.processPacket(true, new AEADParameters(new KeyParameter(new byte[16]), 128, new byte[12]),
                    new byte[16], 0, -1, new byte[32], 0);
            fail("len is negative for processPacket");
        }
        catch (PacketCipherException e)
        {
            TestCase.assertTrue("wrong message", e.getMessage().contains(ExceptionMessages.LEN_NEGATIVE));
        }

        try
        {
            ccm.processPacket(true, new AEADParameters(new KeyParameter(new byte[16]), 128, new byte[12]),
                    new byte[16], 0, 16, new byte[32], -1);
            fail("output offset is negative for processPacket");
        }
        catch (PacketCipherException e)
        {
            TestCase.assertTrue("wrong message", e.getMessage().contains(ExceptionMessages.OUTPUT_OFFSET_NEGATIVE));
        }

        try
        {
            ccm.processPacket(false, new AEADParameters(new KeyParameter(new byte[16]), 128, new byte[12]),
                    new byte[15], 0, 15, new byte[0], 0);
            fail("input buffer too small for processPacket");
        }
        catch (PacketCipherException e)
        {
            TestCase.assertTrue("wrong message", e.getMessage().contains(ExceptionMessages.INPUT_SHORT));
        }

        try
        {
            ccm.processPacket(false, new AEADParameters(new KeyParameter(new byte[16]), 128, new byte[12]),
                    new byte[17], 0, 17, new byte[0], 0);
            fail("output buffer too small for processPacket");
        }
        catch (PacketCipherException e)
        {
            TestCase.assertTrue("wrong message", e.getMessage().contains(ExceptionMessages.OUTPUT_LENGTH));
        }
    }

    @Test
    public void testAgreementForMultipleMessages()
    throws Exception
    {
        if (TestUtil.skipPS())
        {
            System.out.println("Skipping packet cipher test.");
            return;
        }

        SecureRandom secureRandom = new SecureRandom();


        // Java implementation of CCM mode with the Java aes engine
        // Packet ciphers will be compared to this.
        CCMModeCipher ccmModeCipherEnc = new CCMBlockCipher(new AESEngine());

        //
        //  Implementation of packet cipher, may be native or java depending on variant used in testing
        //
        PacketCipher ccmPS = AESCCMPacketCipher.newInstance();


        //
        // Verify we are getting is what we expect.
        //
        isCorrectTypeForVariant(ccmPS);

        byte[] iv = new byte[7];
        secureRandom.nextBytes(iv);
        for (int ks : new int[]{16, 24, 32})
        {
            byte[] key = new byte[ks];
            secureRandom.nextBytes(key);
            CipherParameters cp = new ParametersWithIV(new KeyParameter(key), iv);
            ccmModeCipherEnc.init(true, cp);


            for (int t = 0; t < 8192; t += 1)
            {
                for (int jitter = 0; jitter < 2; jitter++)
                {

                    ccmModeCipherEnc = newReference(cp);
                    byte[] msg = new byte[t + jitter];
                    secureRandom.nextBytes(msg);

                    // Generate expected message off the
                    int outLen = ccmModeCipherEnc.getOutputSize(msg.length - jitter);
                    byte[] expected = new byte[ccmModeCipherEnc.getOutputSize(msg.length - jitter) + jitter];
                    ((CCMBlockCipher)ccmModeCipherEnc).processPacket(msg, jitter, msg.length - jitter, expected, jitter);


                    // Test encryption
                    int len = ccmPS.getOutputSize(true, cp, msg.length - jitter);
                    TestCase.assertEquals(outLen, len);
                    byte[] ctResult = new byte[len + jitter];

                    outLen = ccmPS.processPacket(true, cp, msg, jitter, msg.length - jitter, ctResult, jitter);
                    TestCase.assertEquals(ctResult.length - jitter, outLen);                    // Test encrypted
                    // output same
                    TestCase.assertTrue(Arrays.areEqual(expected, ctResult));


                    // Test decryption

                    len = ccmPS.getOutputSize(false, cp, ctResult.length - jitter);
                    TestCase.assertEquals(msg.length - jitter, len);
                    byte[] ptResult = new byte[len + jitter];

                    outLen = ccmPS.processPacket(false, cp, ctResult, jitter, ctResult.length - jitter, ptResult,
                            jitter);
                    TestCase.assertEquals(msg.length - jitter, outLen);


                    //
                    // If input and output offsets are being respected the expected plain text will
                    // have leading zeros.
                    //
                    byte[] expectedPt = msg;
                    if (jitter > 0)
                    {
                        expectedPt = new byte[msg.length];
                        System.arraycopy(msg, jitter, expectedPt, jitter, msg.length - jitter);
                    }

                    // Test encrypted output same
                    TestCase.assertTrue(Arrays.areEqual(expectedPt, ptResult));

                }
            }
        }
    }


    /**
     * A fresh Java CCM reference cipher for each expected value: CCMBlockCipher refuses a second
     * encryption under one key and nonce without a new init, and these tests deliberately re-use
     * the nonce across messages to compare against the packet cipher.
     */
    private static CCMModeCipher newReference(CipherParameters cp)
    {
        CCMModeCipher c = new CCMBlockCipher(new AESEngine());
        c.init(true, cp);
        return c;
    }

    /**
     * Tests operation of packet cipher where input and output arrays are the same
     *
     * @throws Exception
     */
    @Test
    public void testIntoSameArray()
    throws Exception
    {
        if (TestUtil.skipPS())
        {
            System.out.println("Skipping packet cipher test.");
            return;
        }

        SecureRandom secureRandom = new SecureRandom();

        // Java implementation of CCM mode with the Java aes engine
        // Packet ciphers will be compared to this.
        CCMModeCipher ccmModeCipherEnc = new CCMBlockCipher(new AESEngine());

        //
        //  Implementation of packet cipher, may be native or java depending on variant used in testing
        //
        PacketCipher ccmPS = AESCCMPacketCipher.newInstance();

        isCorrectTypeForVariant(ccmPS);

        byte[] iv;

        for (int ks : new int[]{16, 24, 32})
        {
            byte[] key = new byte[ks];
            secureRandom.nextBytes(key);
            for (int inLen : new int[]{7, 8, 9, 10, 11, 12, 13})
            {
                iv = new byte[inLen];
                secureRandom.nextBytes(iv);

                CipherParameters cp = new ParametersWithIV(new KeyParameter(key), iv);
                ccmModeCipherEnc.init(true, cp);

                for (int t = 0; t < 2048; t += 16)
                {
                    byte[] msg = new byte[t];
                    secureRandom.nextBytes(msg);

                    // We will slide around in the array also at odd addresses
                    byte[] workingArray = new byte[2 + msg.length + ccmModeCipherEnc.getOutputSize(msg.length)];


                    // Generate the expected cipher text from java CCM mode
                    byte[] expectedCText = new byte[ccmModeCipherEnc.getOutputSize(msg.length)];
                    ccmModeCipherEnc = newReference(cp);
                    ((CCMBlockCipher)ccmModeCipherEnc).processPacket(msg, 0, msg.length, expectedCText, 0);


                    for (int jitter : new int[]{0, 1})
                    {
                        // Encryption
                        System.arraycopy(msg, 0, workingArray, jitter, msg.length);
                        int len = ccmPS.processPacket(true, cp, workingArray, jitter, msg.length, workingArray,
                                msg.length + jitter);
                        TestCase.assertEquals(ccmPS.getOutputSize(true, cp, msg.length), len);

                        // Check cipher text
                        for (int j = 0; j < msg.length; j++)
                        {
                            if (expectedCText[j] != workingArray[j + msg.length + jitter])
                            {
                                System.out.println(Hex.toHexString(workingArray));
                                System.out.println(Hex.toHexString(expectedCText));
                                System.out.println(jitter);
                                fail("cipher text not same");
                            }
                        }


                        // Destroy plain text section
                        // as it should be written over with the correct plain text
                        Arrays.fill(workingArray, jitter, msg.length + jitter, (byte) 1);


                        // Decryption
                        len = ccmPS.processPacket(false, cp, workingArray, msg.length + jitter, len, workingArray,
                                jitter);
                        TestCase.assertEquals(msg.length, len);

                        // Check cipher text
                        for (int j = 0; j < msg.length; j++)
                        {
                            if (msg[j] != workingArray[j + jitter])
                            {
                                System.out.println(Hex.toHexString(workingArray));
                                System.out.println(Hex.toHexString(msg));
                                System.out.println(jitter);

                                fail("plain text not same");
                            }

                        }

                    }

                }
            }

        }
    }

    private void checkVectors(
            int count,
            AESCCMModePacketCipher ccm,
            byte[] k,
            int macSize,
            byte[] n,
            byte[] a,
            byte[] p,
            byte[] t,
            byte[] c)
    throws PacketCipherException
    {
        KeyParameter keyParam = (k == null) ? null : new KeyParameter(k);
        AEADParameters parameters = new AEADParameters(keyParam, macSize, n, a);
        int len = ccm.getOutputSize(true, parameters, p.length);
        byte[] enc = new byte[len];
        ccm.processPacket(true, parameters, p, 0, p.length, enc, 0);

        if (!Arrays.areEqual(c, enc))
        {
            for (int i = 0; i < c.length; ++i)
            {
                if (c[i] != enc[i])
                {
                    System.out.println(i + " " + c[i] + enc[i]);
                }
            }
            fail("encrypted stream fails to match in test " + count);
        }

        len = ccm.getOutputSize(false, parameters, enc.length);
        byte[] dec = new byte[len];
        ccm.processPacket(false, parameters, enc, 0, enc.length, dec, 0);

        TestCase.assertTrue("decrypted stream fails to match in test " + count, Arrays.areEqual(p, dec));
    }

    private boolean isNativeVariant()
    {
        String variant = CryptoServicesRegistrar.getNativeServices().getVariant();
        if (variant == null || "java".equals(variant))
        {
            return false;
        }
        // May not be ported to native platform, so exercise java version only.
        return CryptoServicesRegistrar.hasEnabledService(NativeServices.AES_CCM_PC);
    }

    private void isCorrectTypeForVariant(Object o)
    {
        //
        // Verify we are getting is what we expect.
        //
        if (isNativeVariant())
        {
            TestCase.assertTrue(o.toString().contains("CCM-PS[Native]"));
            TestCase.assertTrue(o instanceof AESNativeCCMPacketCipher);
        }
        else
        {
            TestCase.assertTrue(o.toString().contains("CCM-PS[Java]"));
            TestCase.assertTrue(o instanceof AESCCMPacketCipher);
        }
    }
}
