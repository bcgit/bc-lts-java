package org.bouncycastle.util;

import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.NativeServices;

public class DumpInfo
{

    private static final String newLine = "\n";

    public static void main(String[] args)
    {
        //-DM System.out.println
        //-DM System.out.println
        //-DM System.out.println
        //-DM System.out.println
        //-DM System.out.println
        //-DM System.out.println
        //-DM System.out.println
        //-DM System.out.println
        //-DM System.out.println
        //-DM System.out.println
        System.out.println(CryptoServicesRegistrar.getInfo());

        if (CryptoServicesRegistrar.isNativeEnabled())
        {
            NativeServices nativeServices = CryptoServicesRegistrar.getNativeServices();

            System.out.println("Native Build Date: " + nativeServices.getBuildDate());
            System.out.println("Native Status: " + nativeServices.getStatusMessage());
            System.out.println("Native Variant: " + nativeServices.getVariant());
            System.out.println("Native Features: " + String.join(" ", nativeServices.getFeatureSet()));

            // The rand lines only mean something where the loaded library has a hardware RNG at
            // all. On a library without one (for example neon-le) the selection cannot take effect,
            // so printing it would suggest a hardware source that is not there.
            if (nativeServices.hasService(NativeServices.NRBG) || nativeServices.hasService(NativeServices.DRBG))
            {
                // a bad value of either native entropy property is reported here rather than
                // stopping the dump: the getters throw it, as the native entropy source does.
                try
                {
                    System.out.println("Native Rand Source: " + nativeServices.getNativeRandSource());
                    System.out.println("Native Rand Max Retries: " + nativeServices.getMaxRNGRetries());
                }
                catch (IllegalArgumentException e)
                {
                    System.out.println("Native Rand Source: unavailable: " + e.getMessage());
                }
            }
            System.out.println("");


            String[][] result = nativeServices.getVariantSelectionMatrix();
            StringBuilder sBld = new StringBuilder();
            if (result.length > 0)
            {
                sBld.append(newLine);
                sBld.append("CPU Features and Variant availability.");
                sBld.append(newLine);
                sBld.append("------------------------------------------------------------------------------------------");
                sBld.append(newLine);
                sBld.append(pad("Variant", 10));
                sBld.append(pad("CPU features + or -:", 60));
                sBld.append(pad("Supported", 20));

                sBld.append(newLine);
                sBld.append("------------------------------------------------------------------------------------------");
                sBld.append(newLine);
                for (String[] parts : result)
                {

                    String title = pad(parts[0], 10);
                    String cpuFeatures = "";
                    for (int t = 1; t < parts.length - 1; t++)
                    {
                        cpuFeatures += parts[t];
                        cpuFeatures += " ";
                    }
                    cpuFeatures = pad(cpuFeatures.trim(), 60);

                    String status = parts[parts.length - 1];

                    sBld.append(title);
                    sBld.append(cpuFeatures);
                    sBld.append(status);
                    sBld.append(newLine);
                }

                sBld.append(newLine);
            }
            System.out.println(sBld);

        }
        else
        {
            //-DM System.out.println
            //-DM System.out.println
            System.out.println("Native Status: " + CryptoServicesRegistrar.getNativeServices().getStatusMessage());
            System.out.println("Native Features: None");
        }


    }

    private static String pad(String left, int len)
    {
        StringBuilder sb = new StringBuilder();
        sb.append(left);
        for (int t = 0; t < len - left.length(); t++)
        {
            sb.append(" ");
        }
        return sb.toString();
    }


}
