package org.bouncycastle.crypto.engines;

import junit.extensions.TestSetup;
import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;
import org.bouncycastle.crypto.NativeFailsafeTest;
import org.bouncycastle.crypto.digests.*;
import org.bouncycastle.test.PrintTestResult;


public class AllIntegrationTests
        extends TestCase
{
    public static void main(String[] args)
    {
        PrintTestResult.printResult(junit.textui.TestRunner.run(suite()));
    }


    public static Test suite()
    {
        TestSuite suite = new TestSuite("Native concordance tests");
        suite.addTestSuite(CBCJavaAgreementTest.class);
        suite.addTestSuite(CFBJavaAgreementTest.class);
        suite.addTestSuite(CTRJavaAgreementTest.class);
        suite.addTestSuite(ECBJavaAgreementTest.class);
        suite.addTestSuite(GCMJavaAgreementTest.class);
        suite.addTestSuite(GCMSIVJavaAgreementTest.class);
        suite.addTestSuite(SHA256JavaAgreementTest.class);
        suite.addTestSuite(CCMJavaAgreementTest.class);
        suite.addTestSuite(SHA224JavaAgreementTest.class);
        suite.addTestSuite(SHA512JavaAgreementTest.class);
        suite.addTestSuite(SHA384JavaAgreementTest.class);
        suite.addTestSuite(SHA3JavaAgreementTest.class);
        suite.addTestSuite(SHAKEJavaAgreementTest.class);

        suite.addTestSuite(CBCNativeLimitTest.class);
        suite.addTestSuite(CFBNativeLimitTest.class);
        suite.addTestSuite(CTRNativeLimitTest.class);
        suite.addTestSuite(ECBNativeLimitTest.class);
        suite.addTestSuite(GCMNativeLimitTest.class);
        suite.addTestSuite(GCMSIVNativeLimitTest.class);
        suite.addTestSuite(CCMNativeLimitTest.class);
        suite.addTestSuite(NativeKeyDisposalTest.class);
        suite.addTestSuite(NativeInitFailureTest.class);
        suite.addTestSuite(NativeCBCPacketCipherLimitTest.class);
        suite.addTestSuite(NativeCCMPacketCipherLimitTest.class);
        suite.addTestSuite(NativeCFBPacketCipherLimitTest.class);
        suite.addTestSuite(NativeCTRPacketCipherLimitTest.class);
        suite.addTestSuite(NativeGCMPacketCipherLimitTest.class);
        suite.addTestSuite(NativeSIVPacketCipherLimitTest.class);
        suite.addTestSuite(SHA256NativeDigestTests.class);
        suite.addTestSuite(SHA224NativeDigestTests.class);
        suite.addTestSuite(SHA512NativeDigestTests.class);
        suite.addTestSuite(SHA384NativeDigestTests.class);
        suite.addTestSuite(SHA3NativeDigestTests.class);
        suite.addTestSuite(SHAKENativeDigestTests.class);
        suite.addTestSuite(NativeDigestStateEncodingTest.class);

        // NativeEntropyLimitTest is deliberately absent: it draws hard on RDSEED/RDRAND, which is
        // one shared hardware source for the whole machine, so it runs alone under the
        // :core:testEntropy task rather than alongside the rest of this suite.
        suite.addTestSuite(NativeFailsafeTest.class);
        suite.addTestSuite(GCMBlocksRemainingFailureTest.class);

       return new BCTestSetup(suite);
    }

    static class BCTestSetup
            extends TestSetup
    {
        public BCTestSetup(Test test)
        {
            super(test);
        }

        protected void setUp()
        {

        }

        protected void tearDown()
        {

        }
    }
}
