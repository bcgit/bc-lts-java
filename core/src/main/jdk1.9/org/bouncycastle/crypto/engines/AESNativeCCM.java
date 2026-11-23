package org.bouncycastle.crypto.engines;

import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.modes.CCMModeCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.dispose.NativeDisposer;
import org.bouncycastle.util.dispose.NativeReference;

import java.io.ByteArrayOutputStream;
import java.lang.ref.Reference;

class AESNativeCCM
        implements CCMModeCipher
{
    private CCMRefWrapper refWrapper;
    private boolean forEncryption = false;
    private boolean initialised = false;
    private byte[] lastNonce;
    private byte[] lastKey;
    // set once an encryption has used the current key and nonce, cleared only by init
    private boolean nonceUsed;
    private final ExposedByteArrayOutputStream associatedText = new ExposedByteArrayOutputStream();
    private final ExposedByteArrayOutputStream data = new ExposedByteArrayOutputStream();

    @Override
    public BlockCipher getUnderlyingCipher()
    {
        try
        {
            BlockCipher engine = AESEngine.newInstance();

            if (refWrapper != null && refWrapper.key != null)
            {
                engine.init(true, new KeyParameter(refWrapper.key));
            }

            return engine;
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }


    public void init(boolean forEncryption, CipherParameters params)
            throws IllegalArgumentException
    {
        try
        {
            this.forEncryption = forEncryption;
            CipherParameters cipherParameters;
            KeyParameter keyParam = null;

            byte[] nonce;
            byte[] initialAssociatedText;
            int macSize;
            if (params instanceof AEADParameters)
            {
                AEADParameters param = (AEADParameters) params;

                nonce = param.getNonce();
                initialAssociatedText = param.getAssociatedText();
                macSize = getMacSize(forEncryption, param.getMacSize());
                cipherParameters = param.getKey();
            }
            else if (params instanceof ParametersWithIV)
            {
                ParametersWithIV param = (ParametersWithIV) params;

                nonce = param.getIV();
                initialAssociatedText = null;
                macSize = getMacSize(forEncryption, 64);
                cipherParameters = param.getParameters();
            }
            else
            {
                throw new IllegalArgumentException("invalid parameters passed to CCM");
            }

            // Mirror CCMBlockCipher: reject nonce reuse for encryption under the same key (RFC 5116
            // sec. 2.1 / RFC 3610), so the native path enforces the same guard as the Java path.
            // A fresh nonce or key, or init for decryption, are unaffected.
            if (forEncryption && lastNonce != null && Arrays.areEqual(lastNonce, nonce))
            {
                if (cipherParameters == null
                    || (cipherParameters instanceof KeyParameter
                        && Arrays.areEqual(lastKey, ((KeyParameter)cipherParameters).getKey())))
                {
                    throw new IllegalArgumentException("cannot reuse nonce for CCM encryption");
                }
            }

            lastNonce = nonce;
            if (cipherParameters instanceof KeyParameter)
            {
                lastKey = ((KeyParameter)cipherParameters).getKey();
            }

            // NOTE: Very basic support for key re-use, but no performance gain from it
            if (cipherParameters != null)
            {
                keyParam = (KeyParameter) cipherParameters;
            }

            // a failed native init leaves the engine uninitialised.
            initialised = false;
            nonceUsed = false;

            if (keyParam != null)
            {
                byte[] key = keyParam.getKey();
                if (key == null)
                {
                    throw new IllegalArgumentException("key was null");
                }
                initRef(key);
            }

            assert refWrapper != null;

            int iatLen = initialAssociatedText != null ? initialAssociatedText.length : 0;
            initNative(
                    refWrapper.getReference(),
                    forEncryption, refWrapper.getKey(),
                    nonce, initialAssociatedText, iatLen, macSize * 8);
            reset();
            initialised = true;
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }


    private void initRef(byte[] key)
    {
        refWrapper = new CCMRefWrapper(makeInstance(), Arrays.clone(key));
    }


    @Override
    public String getAlgorithmName()
    {
        return "AES/CCM";
    }

    @Override
    public void processAADByte(byte in)
    {

        associatedText.write(in);
    }


    @Override
    public void processAADBytes(byte[] in, int inOff, int len)
    {

        if (inOff < 0)
        {
            throw new IllegalArgumentException("offset is negative");
        }
        if (len < 0)
        {
            throw new IllegalArgumentException("len is negative");
        }
        if (in.length < inOff + len)
        {
            throw new IllegalArgumentException("array too short for offset + len");
        }
        associatedText.write(in, inOff, len);

    }


    @Override
    public int processByte(byte in, byte[] out, int outOff)
            throws DataLengthException
    {
        if (outOff < 0)
        {
            throw new IllegalArgumentException("offset is negative");
        }

        if (out != null && out.length < outOff)
        {
            throw new DataLengthException("offset past end");
        }
        data.write(in);
        return 0;
    }


    @Override
    public int processBytes(byte[] in, int inOff, int len, byte[] out, int outOff)
            throws DataLengthException
    {
        if (inOff < 0 || outOff < 0)
        {
            throw new IllegalArgumentException("offset is negative");
        }
        if (len < 0)
        {
            throw new IllegalArgumentException("len is negative");
        }
        if (in == null)
        {
            throw new NullPointerException("input was null");
        }
        if (in.length < (inOff + len))
        {
            throw new DataLengthException("array too short for offset + len");
        }

        data.write(in, inOff, len);


        return 0;
    }


    @Override
    public int doFinal(byte[] out, int outOff)
            throws IllegalStateException, InvalidCipherTextException
    {
        try
        {
            int len;
            try
            {
                checkStatus();
                if (out == null)
                {
                    throw new NullPointerException("output was null");
                }
                if (outOff < 0)
                {
                    throw new IllegalArgumentException("offset is negative");
                }

                if (getOutputSize(0) > out.length - outOff)
                {
                    throw new OutputLengthException("output buffer too short");
                }
                if (forEncryption)
                {
                    nonceUsed = true;
                }
                len = processPacket(refWrapper.getReference(), data.getBuffer(), 0, data.size(), associatedText.getBuffer(), 0, associatedText.size(), out, outOff);
                resetKeepMac();
                //
                // BlockCipherTest, testing ShortTagException.
                //
            }
            catch (IllegalStateException e)
            {
                reset();
                throw e;
            }

            return len;
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }


    @Override
    public byte[] getMac()
    {
        try
        {
            return getMac(refWrapper.getReference());
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }


    @Override
    public int getUpdateOutputSize(int len)
    {
        return 0; // Not relevant in CCM.
    }


    @Override
    public int getOutputSize(int len)
    {
        try
        {
            return getOutputSize(refWrapper.getReference(), len + data.size());
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }


    @Override
    public void reset()
    {
        try
        {
            if (refWrapper == null)
            {
                // deal with reset being called before init.
                return;
            }
            associatedText.reset();
            data.reset();
            reset(refWrapper.getReference(), false);
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }

    @Override
    public int processPacket(byte[] inBuf, int inOff, int length, byte[] outBuf, int outOff)
            throws InvalidCipherTextException
    {
        try
        {
            checkStatus();
            if (forEncryption)
            {
                nonceUsed = true;
            }
            int result = processPacket(refWrapper.getReference(), inBuf, inOff, length, associatedText.getBuffer(), 0, associatedText.size(), outBuf, outOff);
            reset();
            return result;
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }

    @Override
    public byte[] processPacket(byte[] input, int inOff, int length)
            throws InvalidCipherTextException
    {
        try
        {
            byte[] out = new byte[getOutputSize(length)];
            processPacket(input, inOff, length, out, 0);
            reset();
            return out;
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }


    private void resetKeepMac()
    {
        try
        {
            if (refWrapper == null)
            {
                // deal with reset being called before init.
                return;
            }
            associatedText.reset();
            data.reset();
            reset(refWrapper.getReference(), true);
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }


    private void checkStatus()
    {
        if (forEncryption && nonceUsed)
        {
            throw new IllegalStateException("CCM cipher cannot be reused for encryption");
        }
        if (!initialised)
        {
            if (forEncryption)
            {
                throw new IllegalStateException("CCM cipher cannot be reused for encryption");
            }
            throw new IllegalStateException("CCM cipher needs to be initialised");
        }
    }


    private native void reset(long ref, boolean keepMac);

    static native void initNative(
            long reference,
            boolean forEncryption,
            byte[] keyParam,
            byte[] nonce,
            byte[] initialAssociatedText,
            int initialAssociatedTextLen,
            int macSizeBits);

    static native long makeInstance();

    static native void dispose(long nativeRef);


    static native int getOutputSize(long ref, int len);

    static native byte[] getMac(long ref);

    static native int processPacket(long ref, byte[] in, int inOff, int inLen, byte[] aad, int aadOff, int aadlen,
                                    byte[] out, int outOff);


    private static class CCMRefWrapper
            extends NativeReference
    {

        private final byte[] key;

        public CCMRefWrapper(long reference, byte[] key)
        {
            super(reference, "CCM", new Disposer(reference, key));
            this.key = key;
        }



        public byte[] getKey()
        {
            return key;
        }
    }


    private static class Disposer
            extends NativeDisposer
    {

        private final byte[] key;


        public Disposer(long reference, byte[] key)
        {
            super(reference);
            this.key = key;

        }


        @Override
        protected void dispose(long reference)
        {
            Arrays.clear(key);
            AESNativeCCM.dispose(reference);
        }
    }

    @Override
    public String toString()
    {
        if (refWrapper != null && refWrapper.key != null)
        {
            return "CCM[Native](AES[Native](" + (refWrapper.key.length * 8) + "))";
        }
        return "CCM[Native](AES[Native](not initialized))";
    }


    private int getMacSize(boolean forEncryption, int requestedMacBits)
    {
        if (requestedMacBits < 32 || requestedMacBits > 128 || 0 != (requestedMacBits & 15))
        {
            throw new IllegalArgumentException("invalid value for MAC size");
        }

        return requestedMacBits >>> 3;
    }

    private static class ExposedByteArrayOutputStream
            extends ByteArrayOutputStream
    {
        public ExposedByteArrayOutputStream()
        {
            super();
        }

        public byte[] getBuffer()
        {
            return this.buf;
        }
    }
}
