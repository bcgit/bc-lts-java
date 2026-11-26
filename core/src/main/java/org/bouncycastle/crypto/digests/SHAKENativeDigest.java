package org.bouncycastle.crypto.digests;

import org.bouncycastle.crypto.*;
import org.bouncycastle.util.Memoable;
import org.bouncycastle.util.dispose.NativeDisposer;
import org.bouncycastle.util.dispose.NativeReference;
import org.bouncycastle.util.encoders.Hex;

/**
 * SHAKE implementation.
 */
public class SHAKENativeDigest
        implements SavableDigestXof
{
    private final CryptoServicePurpose purpose;

    protected DigestRefWrapper nativeRef = null;
    private int bitLen;


  public SHAKENativeDigest(CryptoServicePurpose purpose)
    {
        this(128, purpose);
    }

   public SHAKENativeDigest(int bitLen, CryptoServicePurpose purpose)
    {
        if (!CryptoServicesRegistrar.hasEnabledService(NativeServices.SHA3))
        {
            throw new IllegalStateException("no native SHAKE support");
        }

        this.purpose = purpose;
        this.bitLen = bitLen;
        nativeRef = new DigestRefWrapper(makeNative(bitLen));
        reset();
        CryptoServicesRegistrar.checkConstraints(cryptoServiceProperties());
    }

    public SHAKENativeDigest(int bitLen)
    {
        this(bitLen, CryptoServicePurpose.ANY);
    }

    public SHAKENativeDigest()
    {
        this(CryptoServicePurpose.ANY);
    }

    public SHAKENativeDigest(SHAKENativeDigest src)
    {
        this(src.bitLen, src.purpose);
        byte[] state = src.getEncodedState();
        loadState(state, 0);
    }

    public SHAKENativeDigest(byte[] encoded, CryptoServicePurpose purpose)
    {
        this(purpose);
        // as KeccakDigest: a state saved for one purpose is not loaded for another
        NativeDigestStates.checkKeccakPurpose(encoded, 0, purpose);
        loadState(encoded, 0);
    }

    public SHAKENativeDigest(byte[] encoded)
    {
        // the purpose the state was saved with, as KeccakDigest takes it
        this(NativeDigestStates.keccakPurpose(encoded, 0));
        loadState(encoded, 0);
    }


    SHAKENativeDigest restoreState(byte[] state, int offset)
    {
        synchronized (this)
        {
            loadState(state, offset);
            return this;
        }
    }

    //
    // ----------------------- End Testing only methods.
    //

    /**
     * Load an encoded state. The purpose code is checked here, as the native code does not look at
     * it, and everything else is checked by the native decoder, which leaves the digest as it was
     * if it refuses the state.
     *
     * @throws IllegalArgumentException where the state is not a valid one for this digest.
     */
    private void loadState(byte[] encoded, int offset)
    {
        synchronized (this)
        {
            NativeDigestStates.keccakPurpose(encoded, offset);
            restoreFullState(nativeRef.getReference(), encoded, offset);
            // the state carries its strength, and the native context has taken it
            bitLen = NativeDigestStates.keccakBitLength(encoded, offset);
        }
    }

    @Override
    public String getAlgorithmName()
    {

        return "SHAKE" + bitLen;
    }

    @Override
    public int getDigestSize()
    {
        synchronized (this)
        {
            return getDigestSize(nativeRef.getReference());
        }
    }


    @Override
    public void update(byte in)
    {
        synchronized (this)
        {
            update(nativeRef.getReference(), in);
        }
    }


    @Override
    public void update(byte[] input, int inOff, int len)
    {
        synchronized (this)
        {
            update(nativeRef.getReference(), input, inOff, len);
        }
    }


    @Override
    public int doFinal(byte[] output, int outOff)
    {
        synchronized (this)
        {
            int i = doFinal(nativeRef.getReference(), output, outOff);
            return i;
        }
    }

    @Override
    public int doFinal(byte[] out, int outOff, int outLen)
    {
        synchronized (this)
        {
            int i = doFinal(nativeRef.getReference(), out, outOff, outLen);
            return i;
        }
    }

    @Override
    public int doOutput(byte[] out, int outOff, int outLen)
    {
        synchronized (this)
        {
            return doOutput(nativeRef.getReference(), out, outOff, outLen);
        }
    }


    @Override
    public void reset()
    {
        synchronized (this)
        {
            reset(nativeRef.getReference());
        }
    }


    @Override
    public int getByteLength()
    {
        synchronized (this)
        {
            return getByteLength(nativeRef.getReference());
        }
    }


    @Override
    public Memoable copy()
    {
        synchronized (this)
        {
            return new SHAKENativeDigest(this);
        }
    }

    @Override
    public void reset(Memoable other)
    {
        synchronized (this)
        {
            SHAKENativeDigest dig = (SHAKENativeDigest) other;
            if (this.purpose != dig.purpose)
            {
                throw new IllegalArgumentException("attempt to copy digest of different purpose");
            }
            loadState(dig.getEncodedState(), 0);
        }
    }


    public byte[] getEncodedState()
    {
        synchronized (this)
        {
            int l = encodeFullState(nativeRef.getReference(), null, 0);
            byte[] state = new byte[l];
            encodeFullState(nativeRef.getReference(), state, 0);
            return NativeDigestStates.withKeccakPurpose(state, purpose);
        }
    }


    void restoreFullState(byte[] encoded, int offset)
    {
        synchronized (this)
        {
            loadState(encoded, offset);
        }
    }


    @Override
    public String toString()
    {
        return "SHAKE[Native]()";
    }

    static native long makeNative(int bitLen);

    static native void destroy(long nativeRef);

    static native int getDigestSize(long nativeRef);

    static native void update(long nativeRef, byte in);

    static native void update(long nativeRef, byte[] in, int inOff, int len);

    static native int doFinal(long nativeRef, byte[] out, int outOff, int len);

    static native int doFinal(long nativeRef, byte[] out, int outOff);

    static native int doOutput(long nativeRef, byte[] out, int outOff, int len);

    static native void reset(long nativeRef);

    static native int getByteLength(long nativeRef);

    static native int encodeFullState(long nativeRef, byte[] buffer, int offset);

    static native void restoreFullState(long reference, byte[] encoded, int offset);

    protected CryptoServiceProperties cryptoServiceProperties()
    {
        return Utils.getDefaultProperties(this, bitLen, purpose);
    }




    private static class Disposer
            extends NativeDisposer
    {

        Disposer(long ref)
        {
            super(ref);
        }

        @Override
        protected void dispose(long reference)
        {
            destroy(reference);
        }
    }

    protected static class DigestRefWrapper
            extends NativeReference
    {

        public DigestRefWrapper(long reference)
        {
            super(reference, "SHAKE");
        }

        @Override
        public Runnable createAction()
        {
            return new Disposer(reference);
        }
    }
}






