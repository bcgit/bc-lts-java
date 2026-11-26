#!/bin/bash
#
# Drive the selection tests for the native entropy source and the property
# org.bouncycastle.native.rand against a built bccore-lts8on jar, for both CPU families:
#
#   setting   Intel (x86_64)   ARM (aarch64 with FEAT_RNG)
#   SEED      RDSEED           RNDRRS
#   RAND      RDRAND           RNDR
#
# A real machine has one shape of CPU, so the other shapes come from qemu user-mode
# emulation (qemu 8.2 or later), which selects what the CPU reports. The jar is not
# modified: its native library runs as real code of that family through TCG, so the
# feature checks in the Java layer and in the C layer are both exercised.
#
# The script runs on an x86_64 or an aarch64 Linux host. The family of the host runs
# with the host JDK. The other family needs a JDK built for it (-K), a qemu for it, and
# on most hosts a directory holding its C library (-s). A family that lacks one of these
# is skipped with a note, and so is counted as skipped, not as passed.
#
# Intel groups:
#   A  qemu, RDRAND only (-cpu Broadwell,-rdseed): AUTO selects RDRAND, RDSEED is
#      refused at the Java layer and at the C gate, NONE falls back.
#   B  qemu, RDSEED only (-cpu Broadwell,-rdrand): the mirror of A.
#   C  qemu, neither (-cpu Broadwell,-rdseed,-rdrand): AUTO falls back, a forced
#      RDSEED or RDRAND is refused at the Java layer, as the native layer is on, and
#      at the C gate.
#   D  qemu, both (-cpu Broadwell): AUTO selects RDSEED, the emulated control.
#   R  qemu, both instructions, with strace fault injection on getrandom: under TCG
#      each RDSEED or RDRAND is one 8-byte getrandom call inside qemu, and a failed call
#      clears the carry flag, which is the instruction's own failure signal. The cases
#      set org.bouncycastle.native.rand.max_retries and count the attempts in the trace:
#      a limit of N gives up after N+1 attempts, a limit above the run of failures
#      succeeds, and 0 retries without limit. Skipped with a note when strace is absent
#      or too old for "when=FIRST..LAST" (strace 5.16 is known to work).
#   I  qemu, DumpInfo on the A, B and C shapes: the Native Features and Native Rand
#      Source lines a support case sees.
#
# ARM groups. Both registers come with the one feature, so there are two shapes only:
#   P  qemu, FEAT_RNG present (-cpu neoverse-v1): AUTO and SEED select RNDRRS, RAND
#      selects RNDR, NONE falls back, the Intel names RDSEED and RDRAND are refused, a bad
#      value is refused, the C gate accepts both registers, and DumpInfo prints the
#      register alongside the setting.
#   Q  qemu, FEAT_RNG absent (-cpu neoverse-n1): AUTO falls back, a forced SEED or RAND
#      is refused at the Java layer and at the C gate, and DumpInfo prints no rand lines.
#   T  qemu, FEAT_RNG present, with strace fault injection on getrandom, as group R:
#      under TCG each read of RNDR or RNDRRS is one 8-byte getrandom call inside qemu,
#      and a failed call sets the Z flag, which is the register's own failure signal.
#
# Host group:
#   H  the host CPU, with no emulation. On an Intel host with both instructions: AUTO
#      and SEED select RDSEED, RAND selects RDRAND, the Intel names are honoured, NONE
#      falls back, a bad value of either property leaves the library loaded and is
#      refused when the entropy source is requested, and the C gate accepts both
#      instructions. On an ARM host the cases are those of group P or of group Q,
#      by whether the host has FEAT_RNG.
#
# The probe (RandSelectProbe, embedded below) asks the library for its default entropy
# source, which is always a hybrid source, and reports the class of the base source the
# hybrid draws on and, for the native source, the instruction it will execute. Mode
# "gate" calls the JNI method seedBuffer directly, past the Java policy layer, to show
# the C-level feature check. The second probe (RetryProbe) reports the retry limit the
# library read and asks the native entropy source itself for 256 bits twice; it does not
# go through the hybrid source, so that every getrandom call in the trace is one request.
#
# Groups R and T inject from the fifth getrandom call of each traced thread. The qemu
# start-up thread makes its own calls, one of which is the guest's AT_RANDOM and aborts
# qemu when it fails; the Java main thread's first four calls are the first 32-byte
# request, so the second request meets the failing instruction. The trace counts are
# checked, so a JDK or qemu that calls getrandom differently shows up as a count mismatch.
#
# usage: run_native_rand_qemu_tests.sh [options]
#   -j JAR      jar to test (default: the first of
#                 core/build/libs/bccore-lts8on-<version>.jar
#                 ../bc-lts-java-jars/<version>/bccore-lts8on-<version>.jar
#                 ../bc-lts-java-jars/<version>/bcprov-lts8on-<version>.jar
#               where <version> is read from gradle.properties). The jar must hold the
#               native libraries: build it with "./gradlew withNative :core:jar".
#   -k JDK      JDK home for the host (default: $LTS_JDK17, then $JAVA_HOME). It compiles
#               the probes and runs the cases of the host's family.
#   -K JDK      JDK home built for the other family, aarch64 on an x86_64 host and x86_64
#               on an aarch64 host (default: $LTS_CROSS_JDK). Without it the groups of the
#               other family are skipped.
#   -s DIR      directory with the C library of the other family, given to qemu as -L
#               (default: /usr/aarch64-linux-gnu or /usr/x86_64-linux-gnu where it exists,
#               which the Debian and Ubuntu cross compiler packages install)
#   -q QEMU     qemu-x86_64 8.2 or later (default: $QEMU_X86_64, then PATH, then a cached
#               copy under ~/.cache/bc-lts-qemu or ~/.cache/bc-fips-qemu)
#   -Q QEMU     qemu-aarch64 8.2 or later (default: $QEMU_AARCH64, then as for -q)
#               On an x86_64 host a qemu that is not found is fetched into the cache from
#               the Ubuntu archive, as the static build of both.
#   -o DIR      output directory (default: build/native-rand-tests)
#   -p N        qemu cases to run at once (default: half of nproc, at least 1)
#   -t SECONDS  timeout for each qemu case (default: 900)
#   -g GROUPS   groups to run, any of H A B C D R I P Q T (default: all of them)
#   -h          this help
#
# Exit 0 when every case that ran passed, 1 otherwise. Each case leaves <id>.cmd,
# <id>.out, <id>.err and <id>.exit in the output directory; summary.txt holds the table.
#
# The JVM needs -Xint under qemu: HotSpot aborts with "[Too many errors, abort]"
# otherwise on x86_64. That is JIT code generation, not the library. -Xint changes
# bytecode execution only; the native library still runs as native code through TCG.
#
# The fallback cases under qemu override securerandom.strongAlgorithms with a
# non-blocking algorithm for that process only, because SecureRandom.getInstanceStrong()
# did not return under emulation with the JDK default list. The library reads
# securerandom.source first, so the override matters only where that is not set.
#

cd "$(dirname "$0")" || exit 1

QEMU_DEB_URL=http://archive.ubuntu.com/ubuntu/pool/universe/q/qemu/qemu-user-static_8.2.2+ds-0ubuntu1.18_amd64.deb
QEMU_DEB_SHA256=5bb397f66063efa349f6fd5cb3b68cd96f29edd0994e4ba5115cf0859a716bf0
QEMU_CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/bc-lts-qemu/8.2.2"
QEMU_FIPS_CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/bc-fips-qemu/8.2.2"

INTEL_QEMU_GROUPS=ABCDRI
ARM_QEMU_GROUPS=PQT

JAR=""
JDK="${LTS_JDK17:-${JAVA_HOME:-}}"
CROSS_JDK="${LTS_CROSS_JDK:-}"
CROSS_ROOT=""
OUT=build/native-rand-tests
PARALLEL=$(( $(nproc 2>/dev/null || echo 2) / 2 ))
[ "$PARALLEL" -lt 1 ] && PARALLEL=1
TIMEOUT=900
GROUPS_TO_RUN=H$INTEL_QEMU_GROUPS$ARM_QEMU_GROUPS

# per family: the qemu binary, the JDK, the -L directory and why the family cannot run
declare -A QEMU_OF=([intel]="${QEMU_X86_64:-}" [arm]="${QEMU_AARCH64:-}")
declare -A JDK_OF ROOT_OF FAM_NOTE STRONG_OF
declare -A QEMU_NAME=([intel]=qemu-x86_64 [arm]=qemu-aarch64)
declare -A JAR_DIR=([intel]=native/linux/x86_64/probe/ [arm]=native/linux/arm64/probe/)
declare -A FAM_GROUPS=([intel]=$INTEL_QEMU_GROUPS [arm]=$ARM_QEMU_GROUPS)

usage()
{
    sed -n '2,/^$/p' "$0" | sed -e 's/^# \{0,1\}//'
}

while getopts "j:k:K:s:q:Q:o:p:t:g:h" opt
do
    case "$opt" in
    j) JAR=$OPTARG ;;
    k) JDK=$OPTARG ;;
    K) CROSS_JDK=$OPTARG ;;
    s) CROSS_ROOT=$OPTARG ;;
    q) QEMU_OF[intel]=$OPTARG ;;
    Q) QEMU_OF[arm]=$OPTARG ;;
    o) OUT=$OPTARG ;;
    p) PARALLEL=$OPTARG ;;
    t) TIMEOUT=$OPTARG ;;
    g) GROUPS_TO_RUN=$OPTARG ;;
    h) usage; exit 0 ;;
    *) usage >&2; exit 1 ;;
    esac
done

fail()
{
    echo "run_native_rand_qemu_tests.sh: $*" >&2
    exit 1
}

case "$(uname -m)" in
x86_64|amd64)  HOST_FAM=intel; OTHER_FAM=arm;   DEFAULT_ROOT=/usr/aarch64-linux-gnu ;;
aarch64|arm64) HOST_FAM=arm;   OTHER_FAM=intel; DEFAULT_ROOT=/usr/x86_64-linux-gnu ;;
*) fail "host architecture $(uname -m) is neither x86_64 nor aarch64" ;;
esac

want_family()
{
    local g
    for ((g = 0; g < ${#FAM_GROUPS[$1]}; g++))
    do
        case "$GROUPS_TO_RUN" in *"${FAM_GROUPS[$1]:$g:1}"*) return 0 ;; esac
    done
    return 1
}

#
# Jar and JDKs.
#
version=$(sed -n -e 's/^version=//p' gradle.properties)

if [ -z "$JAR" ]
then
    for candidate in "core/build/libs/bccore-lts8on-$version.jar" \
                     "../bc-lts-java-jars/$version/bccore-lts8on-$version.jar" \
                     "../bc-lts-java-jars/$version/bcprov-lts8on-$version.jar"
    do
        if [ -f "$candidate" ]
        then
            JAR=$candidate
            break
        fi
    done
fi

[ -n "$JAR" ] && [ -f "$JAR" ] || fail "no jar to test: pass -j JAR, or build one with ./gradlew withNative :core:jar"
JAR=$(cd "$(dirname "$JAR")" && pwd)/$(basename "$JAR")

jar_has()
{
    unzip -l "$JAR" 2>/dev/null | grep -q "${JAR_DIR[$1]}"
}

[ -n "$JDK" ] && [ -x "$JDK/bin/java" ] && [ -x "$JDK/bin/javac" ] || fail "no JDK at '$JDK': pass -k JDK or set LTS_JDK17"

case "$GROUPS_TO_RUN" in
*H*) jar_has "$HOST_FAM" || fail "$JAR holds no native libraries for this host: build it with ./gradlew withNative :core:jar" ;;
esac

strong_alg()
{
    case "$(sed -n -e 's/^JAVA_VERSION="\([0-9]*\)\.\([0-9]*\).*/\1.\2/p' "$1/release" 2>/dev/null)" in
    1.8) echo SHA1PRNG:SUN ;;
    *)   echo DRBG:SUN ;;
    esac
}

JDK_OF[$HOST_FAM]=$JDK
ROOT_OF[$HOST_FAM]=""
STRONG_OF[$HOST_FAM]=$(strong_alg "$JDK")

if [ -z "$CROSS_ROOT" ] && [ -d "$DEFAULT_ROOT/lib" ]
then
    CROSS_ROOT=$DEFAULT_ROOT
fi
ROOT_OF[$OTHER_FAM]=$CROSS_ROOT

if want_family "$OTHER_FAM"
then
    if [ -z "$CROSS_JDK" ]
    then
        FAM_NOTE[$OTHER_FAM]="no JDK for $(echo "${QEMU_NAME[$OTHER_FAM]}" | sed -e 's/qemu-//'): pass -K JDK or set LTS_CROSS_JDK"
    elif [ ! -f "$CROSS_JDK/bin/java" ]
    then
        fail "no JDK at '$CROSS_JDK' (-K)"
    elif [ -n "$CROSS_ROOT" ] && [ ! -d "$CROSS_ROOT" ]
    then
        fail "no directory '$CROSS_ROOT' (-s)"
    else
        JDK_OF[$OTHER_FAM]=$CROSS_JDK
        STRONG_OF[$OTHER_FAM]=$(strong_alg "$CROSS_JDK")
    fi
fi

for fam in intel arm
do
    if want_family "$fam" && [ -z "${FAM_NOTE[$fam]:-}" ] && ! jar_has "$fam"
    then
        FAM_NOTE[$fam]="the jar holds no ${JAR_DIR[$fam]%probe/} libraries"
    fi
done

#
# qemu: the user's choice, then PATH, then the cache, then a fetch into the cache.
#
qemu_ok()
{
    local v
    [ -n "$1" ] && [ -x "$1" ] || return 1
    v=$("$1" --version 2>/dev/null | sed -n -e '1s/.*version \([0-9]*\)\..*/\1/p')
    [ -n "$v" ] && [ "$v" -ge 8 ]
}

fetch_qemu()
{
    local deb=$QEMU_CACHE/qemu-user-static.deb

    [ -x "$QEMU_CACHE/usr/bin/qemu-x86_64-static" ] && return 0

    echo "fetching qemu-user-static 8.2.2 into $QEMU_CACHE"
    mkdir -p "$QEMU_CACHE" || fail "cannot create $QEMU_CACHE"
    if [ ! -f "$deb" ]
    then
        if command -v curl >/dev/null 2>&1
        then
            curl -fL -o "$deb" "$QEMU_DEB_URL" || fail "fetch failed; pass -q or -Q with a qemu 8.2 or later"
        else
            wget -O "$deb" "$QEMU_DEB_URL" || fail "fetch failed; pass -q or -Q with a qemu 8.2 or later"
        fi
    fi
    echo "$QEMU_DEB_SHA256  $deb" | sha256sum -c - >/dev/null || fail "SHA-256 of $deb does not match the pinned value"
    if command -v dpkg-deb >/dev/null 2>&1
    then
        dpkg-deb -x "$deb" "$QEMU_CACHE" || fail "cannot extract $deb"
    else
        (cd "$QEMU_CACHE" && ar x "$deb" && tar -xf data.tar.*) || fail "cannot extract $deb"
    fi
}

find_qemu()
{
    local fam=$1 name=${QEMU_NAME[$1]} candidate

    if [ -n "${QEMU_OF[$fam]}" ]
    then
        qemu_ok "${QEMU_OF[$fam]}" || fail "'${QEMU_OF[$fam]}' is not a $name of version 8 or later"
        return 0
    fi

    for candidate in "$(command -v "$name-static" 2>/dev/null)" \
                     "$(command -v "$name" 2>/dev/null)" \
                     "$QEMU_CACHE/usr/bin/$name-static" \
                     "$QEMU_FIPS_CACHE/usr/bin/$name-static"
    do
        if qemu_ok "$candidate"
        then
            QEMU_OF[$fam]=$candidate
            return 0
        fi
    done

    # the pinned package is the amd64 build
    if [ "$HOST_FAM" = intel ]
    then
        fetch_qemu
        QEMU_OF[$fam]=$QEMU_CACHE/usr/bin/$name-static
        qemu_ok "${QEMU_OF[$fam]}" || fail "the fetched qemu at ${QEMU_OF[$fam]} does not run"
        return 0
    fi

    QEMU_OF[$fam]=""
    FAM_NOTE[$fam]="no $name of version 8 or later found: pass $([ "$fam" = intel ] && echo -q || echo -Q) QEMU"
}

for fam in intel arm
do
    if want_family "$fam" && [ -z "${FAM_NOTE[$fam]:-}" ]
    then
        find_qemu "$fam"
    fi
done

#
# strace with fault injection, for groups R and T only. Without it they are skipped.
#
STRACE_NOTE=""
case "$GROUPS_TO_RUN" in
*[RT]*)
    if ! command -v strace >/dev/null 2>&1
    then
        STRACE_NOTE="strace not found: groups R and T skipped"
    elif ! strace -o /dev/null -e trace=getrandom -e inject=getrandom:error=EIO:when=5..14 true >/dev/null 2>&1
    then
        STRACE_NOTE="$(strace -V 2>/dev/null | head -1) does not take inject ... when=5..14: groups R and T skipped"
    fi
    if [ -n "$STRACE_NOTE" ]
    then
        GROUPS_TO_RUN=${GROUPS_TO_RUN//[RT]/}
    fi
    ;;
esac

#
# Output directory, probes and the security override for the fallback cases.
# Each run writes into its own time-stamped directory under OUT.
#
RUN_DIR=$OUT/$(date +%Y%m%d-%H%M%S)
mkdir -p "$RUN_DIR/probe" || fail "cannot create $RUN_DIR"
RUN_DIR=$(cd "$RUN_DIR" && pwd)

for fam in intel arm
do
    [ -n "${STRONG_OF[$fam]:-}" ] && echo "securerandom.strongAlgorithms=${STRONG_OF[$fam]}" > "$RUN_DIR/nonblock-$fam.security"
done

cat > "$RUN_DIR/probe/RandSelectProbe.java" <<'EOF'
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Arrays;

import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.NativeServices;
import org.bouncycastle.crypto.prng.EntropySource;

/**
 * Report which entropy source the library selects for the current CPU and
 * org.bouncycastle.native.rand value. Mode "select" (default) asks the library for its
 * default entropy source, takes 256 bits from it, and prints the class of the base
 * source that hybrid source draws on and, for the native source, the instruction it
 * will execute. Mode "gate RDSEED|RDRAND|RNDRRS|RNDR" calls the JNI method seedBuffer
 * directly with that instruction, past the Java policy layer, to show the C-level check.
 * On a CPU with neither instruction the constructor of the native source refuses as well, so
 * the object for the call is then made without it.
 */
public class RandSelectProbe
{
    private static final String NATIVE = "org.bouncycastle.crypto.NativeEntropySource";

    public static void main(String[] args)
    {
        String mode = args.length > 0 ? args[0] : "select";

        System.out.println("PROP=" + System.getProperty("org.bouncycastle.native.rand", "<unset>"));

        NativeServices ns;
        try
        {
            ns = CryptoServicesRegistrar.getNativeServices();
        }
        catch (Throwable t)
        {
            System.out.println("LOAD=FAIL " + t.getClass().getName() + ": " + t.getMessage());
            System.out.println("RESULT=LOAD_FAIL");
            return;
        }

        System.out.println("NATIVE=" + ns.getStatusMessage() + " variant=" + ns.getVariant()
            + " features=" + String.join(" ", ns.getFeatureSet()));
        System.out.println("HAS_NRBG=" + ns.hasService(NativeServices.NRBG)
            + " HAS_DRBG=" + ns.hasService(NativeServices.DRBG));

        if (mode.equals("gate"))
        {
            gate(args[1]);
            return;
        }

        try
        {
            EntropySource es = CryptoServicesRegistrar.getDefaultEntropySourceProvider().get(256);

            // the default source is a hybrid: hybrid -> signalling source -> base source
            Object base = field(field(es, "entropySource"), "entropySource");
            String cls = base.getClass().getName();
            boolean isNative = cls.equals(NATIVE);
            String instr = "none";

            if (isNative)
            {
                Method m = base.getClass().getDeclaredMethod("isUseSeedSource");
                m.setAccessible(true);
                instr = instruction(((Boolean)m.invoke(base)).booleanValue());
            }

            byte[] b = es.getEntropy();
            boolean nonZero = false;
            for (byte x : b)
            {
                nonZero |= (x != 0);
            }

            System.out.println("SELECTED=" + (isNative ? "native" : "fallback") + " instruction=" + instr
                + " class=" + cls + " bytes=" + b.length + " nonzero=" + nonZero);
            System.out.println("HYBRID=" + es.getClass().getName());
            // the public report of the same thing, null where the native source is not in use
            System.out.println("API_INSTRUCTION=" + ns.getNativeRandInstruction());
            System.out.println("RESULT=OK");
        }
        catch (Throwable t)
        {
            report(t);
        }
    }

    private static Object field(Object o, String name)
        throws Exception
    {
        Field f = o.getClass().getDeclaredField(name);
        f.setAccessible(true);
        return f.get(o);
    }

    /**
     * The name of the instruction behind the seedBuffer flag on this machine: RDSEED or RDRAND
     * on Intel, RNDRRS or RNDR on ARM. The library is asked, as it holds the mapping.
     */
    private static String instruction(boolean useSeed)
        throws Exception
    {
        Class<?> c = Class.forName("org.bouncycastle.crypto.NativeEntropySource");
        Method arm = c.getDeclaredMethod("isARM");
        arm.setAccessible(true);
        Method name = c.getDeclaredMethod("instructionName", boolean.class, boolean.class);
        name.setAccessible(true);
        return (String)name.invoke(null, useSeed, arm.invoke(null));
    }

    private static void gate(String instr)
    {
        byte[] buf = new byte[32];
        Arrays.fill(buf, (byte)0xA5);

        try
        {
            Class<?> c = Class.forName(NATIVE);
            Object es;
            try
            {
                Constructor<?> ctor = c.getDeclaredConstructor(int.class);
                ctor.setAccessible(true);
                es = ctor.newInstance(256);
            }
            catch (InvocationTargetException e)
            {
                // On a CPU with neither instruction the constructor refuses, which is the Java
                // layer doing its work. The C check is the subject here, and seedBuffer reads
                // nothing from the object, so one made without the constructor will do.
                Field f = Class.forName("sun.misc.Unsafe").getDeclaredField("theUnsafe");
                f.setAccessible(true);
                Object unsafe = f.get(null);
                es = unsafe.getClass().getMethod("allocateInstance", Class.class).invoke(unsafe, c);
                System.out.println("GATE_OBJECT=made without the constructor, which said: " + e.getCause().getMessage());
            }

            Method m = c.getDeclaredMethod("seedBuffer", byte[].class, boolean.class, int.class);
            m.setAccessible(true);
            m.invoke(es, buf, instr.equals("RDSEED") || instr.equals("RNDRRS"), 1500);

            System.out.println("GATE=" + instr + " allA5=" + allA5(buf) + " first8=" + hex(buf, 8));
            System.out.println("RESULT=OK");
        }
        catch (InvocationTargetException e)
        {
            System.out.println("GATE=" + instr + " allA5=" + allA5(buf));
            report(e.getCause());
        }
        catch (Throwable t)
        {
            report(t);
        }
    }

    private static void report(Throwable t)
    {
        System.out.println("RESULT=FAIL " + t.getClass().getName() + ": " + t.getMessage());
        StackTraceElement[] st = t.getStackTrace();
        if (st.length > 0)
        {
            System.out.println("FRAME=" + st[0]);
        }
    }

    private static boolean allA5(byte[] buf)
    {
        for (byte x : buf)
        {
            if (x != (byte)0xA5)
            {
                return false;
            }
        }
        return true;
    }

    private static String hex(byte[] buf, int n)
    {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < n; i++)
        {
            sb.append(String.format("%02x", buf[i] & 0xff));
        }
        return sb.toString();
    }
}
EOF

cat > "$RUN_DIR/probe/RetryProbe.java" <<'EOF'
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.NativeServices;

/**
 * Report the retry limit the library reads from org.bouncycastle.native.rand.max_retries,
 * then ask the native entropy source for 256 bits twice and report each outcome. Under
 * fault injection the first request is left to succeed and the second meets the failing
 * instruction, so the retry limit is what decides it. The source is used directly, not
 * through the hybrid source the library wraps it in, so that the trace holds the two
 * requests and nothing else.
 */
public class RetryProbe
{
    public static void main(String[] args)
    {
        System.out.println("PROP_RAND=" + System.getProperty("org.bouncycastle.native.rand", "<unset>")
            + " PROP_RETRIES=" + System.getProperty("org.bouncycastle.native.rand.max_retries", "<unset>"));

        NativeServices ns = CryptoServicesRegistrar.getNativeServices();
        System.out.println("NATIVE=" + ns.getStatusMessage() + " variant=" + ns.getVariant());

        try
        {
            System.out.println("MAX_RETRIES=" + ns.getMaxRNGRetries());
        }
        catch (RuntimeException e)
        {
            System.out.println("MAX_RETRIES=FAIL " + e.getClass().getName() + ": " + e.getMessage());
        }

        System.out.println("HAS_NRBG=" + ns.hasService(NativeServices.NRBG)
            + " HAS_DRBG=" + ns.hasService(NativeServices.DRBG));

        try
        {
            Class<?> c = Class.forName("org.bouncycastle.crypto.NativeEntropySource");

            // this is where a bad setting, or a forced instruction the CPU lacks, is refused
            Method isAvailable = c.getDeclaredMethod("isAvailable");
            isAvailable.setAccessible(true);
            try
            {
                isAvailable.invoke(null);
            }
            catch (InvocationTargetException ite)
            {
                throw ite.getCause();
            }

            Constructor<?> ctor = c.getDeclaredConstructor(int.class);
            ctor.setAccessible(true);
            Object es = ctor.newInstance(256);

            Method useSeed = c.getDeclaredMethod("isUseSeedSource");
            useSeed.setAccessible(true);
            Method name = c.getDeclaredMethod("instructionName", boolean.class, boolean.class);
            name.setAccessible(true);
            Method arm = c.getDeclaredMethod("isARM");
            arm.setAccessible(true);
            System.out.println("INSTRUCTION=" + name.invoke(null, useSeed.invoke(es), arm.invoke(null)));

            Method getEntropy = c.getDeclaredMethod("getEntropy");
            getEntropy.setAccessible(true);

            for (int round = 1; round <= 2; round++)
            {
                long start = System.nanoTime();
                try
                {
                    byte[] b = (byte[])getEntropy.invoke(es);
                    long ms = (System.nanoTime() - start) / 1000000L;
                    boolean nonZero = false;
                    for (byte x : b)
                    {
                        nonZero |= (x != 0);
                    }
                    System.out.println("ENTROPY" + round + "=OK bytes=" + b.length + " nonzero=" + nonZero + " ms=" + ms);
                }
                catch (InvocationTargetException ite)
                {
                    Throwable t = ite.getCause();
                    long ms = (System.nanoTime() - start) / 1000000L;
                    System.out.println("ENTROPY" + round + "=FAIL " + t.getClass().getName() + ": " + t.getMessage() + " ms=" + ms);
                    StackTraceElement[] st = t.getStackTrace();
                    if (st.length > 0)
                    {
                        System.out.println("FRAME=" + st[0]);
                    }
                    System.out.println("RESULT=FAIL");
                    return;
                }
            }
            System.out.println("RESULT=OK");
        }
        catch (Throwable t)
        {
            System.out.println("RESULT=FAIL " + t.getClass().getName() + ": " + t.getMessage());
        }
    }
}
EOF

"$JDK/bin/javac" -nowarn -cp "$JAR" -d "$RUN_DIR/probe" "$RUN_DIR/probe/RandSelectProbe.java" "$RUN_DIR/probe/RetryProbe.java" || fail "probe compile failed"
PROBE_CP="$JAR:$RUN_DIR/probe"

#
# Case table. A case is: id, group, cpu (host or a qemu -cpu value), property value
# ("" for unset), mode (select | gate INSTRUCTION | dumpinfo | retry), security override
# (y/n), expected exit (0 | nonzero | 124 | any) and grep -E patterns that the combined
# output must match; a leading "!" means it must not match. A pattern of the form
# @ok8=N, @eio8=N or @eio8>N is a count of the 8-byte getrandom calls, successful or
# failed with EIO, in the traced thread that made the most of them.
#
# The family of a case, intel or arm, is the value of FAM when the case is added. It
# selects the qemu and the JDK the case runs with.
#
# A retry case also carries the max_retries value, the strace "when" expression for the
# injected failures and, where it differs from -t, its own timeout.
#
CASE_ID=(); CASE_GROUP=(); CASE_FAM=(); CASE_CPU=(); CASE_PROP=(); CASE_MODE=(); CASE_SEC=(); CASE_EXIT=(); CASE_WANT=()
CASE_RETRIES=(); CASE_INJECT=(); CASE_TO=()
R_RETRIES=""; R_INJECT=""; R_TO=""
FAM=intel

add_case()
{
    CASE_ID+=("$1"); CASE_GROUP+=("$2"); CASE_FAM+=("$FAM"); CASE_CPU+=("$3"); CASE_PROP+=("$4")
    CASE_MODE+=("$5"); CASE_SEC+=("$6"); CASE_EXIT+=("$7")
    CASE_RETRIES+=("$R_RETRIES"); CASE_INJECT+=("$R_INJECT"); CASE_TO+=("$R_TO")
    shift 7
    local want=""
    for pat in "$@"
    do
        want+="$pat"$'\n'
    done
    CASE_WANT+=("$want")
}

# add_retry_case id group cpu setting max_retries when timeout expected-exit patterns...
add_retry_case()
{
    R_RETRIES=$5; R_INJECT=$6; R_TO=$7
    local id=$1 group=$2 cpu=$3 setting=$4 code=$8
    shift 8
    add_case "$id" "$group" "$cpu" "$setting" retry n "$code" "$@"
    R_RETRIES=""; R_INJECT=""; R_TO=""
}

ISE='java\.lang\.IllegalStateException'
IAE='java\.lang\.IllegalArgumentException'
BOTH='^HAS_NRBG=true HAS_DRBG=true$'
RAND_ONLY='^HAS_NRBG=false HAS_DRBG=true$'
SEED_ONLY='^HAS_NRBG=true HAS_DRBG=false$'
NEITHER='^HAS_NRBG=false HAS_DRBG=false$'
FALLBACK='^SELECTED=fallback instruction=none class=org\.bouncycastle\.crypto\.(CryptoServicesRegistrar\$URLSeededEntropySourceProvider|IncrementalEntropySourceProvider)\$[0-9]+ bytes=32 nonzero=true$'
OK='^RESULT=OK$'
FRAME_JAVA='^FRAME=org\.bouncycastle\.crypto\.NativeEntropySource\.isAvailable\('
FRAME_C='^FRAME=org\.bouncycastle\.crypto\.NativeEntropySource\.seedBuffer\(Native Method\)$'
FRAME_CHECK='^FRAME=org\.bouncycastle\.crypto\.DefaultNativeServices\.checkProperties\('
LOADED='^NATIVE=READY variant='
BAD_RAND='org\.bouncycastle\.native\.rand must be one of SEED, RAND, RDSEED, RDRAND, AUTO or NONE: rdseed'
BAD_RETRIES='org\.bouncycastle\.native\.rand\.max_retries must be an integer of 0 or greater: -1'
BAD_RAND_REFUSED="^RESULT=FAIL $IAE: $BAD_RAND\$"
BAD_RAND_WARNED="^WARNING: $BAD_RAND, the native entropy source will refuse to start\$"
FIRST_OK='^ENTROPY1=OK bytes=32 nonzero=true'
SECOND_OK='^ENTROPY2=OK bytes=32 nonzero=true'
NO_CTOR='^GATE_OBJECT=made without the constructor, which said: no hardware support for random$'
NO_RAND_LINES='!^Native Rand Source'
HAS_DRBG='^Native Features:.*\bDRBG\b'
HAS_NRBG='^Native Features:.*\bNRBG\b'
NO_DRBG='!^Native Features:.*\bDRBG\b'
NO_NRBG='!^Native Features:.*\bNRBG\b'

# the patterns that carry an instruction name, for instruction $1
native_selected() { echo "^SELECTED=native instruction=$1 class=org\\.bouncycastle\\.crypto\\.NativeEntropySource bytes=32 nonzero=true\$"; }
api_says()        { echo "^API_INSTRUCTION=$1\$"; }
refused_java()    { echo "^RESULT=FAIL $ISE: $1 selected but not supported by this CPU\$"; }
refused_c()       { echo "^RESULT=FAIL $ISE: $1 is not supported by this CPU\$"; }
gate_open()       { echo "^GATE=$1 allA5=false first8="; }
gate_shut()       { echo "^GATE=$1 allA5=true\$"; }
gave_up()         { echo "^ENTROPY2=FAIL $ISE: $1 persistently failed to produce entropy ms="; }
dump_source()     { echo "^Native Rand Source: $1 \\($2\\)\$"; }
dump_refused()    { echo "^Native Rand Source: $1 \\(unavailable: $1 selected but not supported by this CPU\\)\$"; }

#
# Intel.
#
FAM=intel

# H: an Intel host, both instructions present
if [ "$HOST_FAM" = intel ]
then
    add_case H1 H host ""     select      n 0 "$BOTH" "$(native_selected RDSEED)" "$(api_says RDSEED)" "$OK"
    add_case H2 H host RDSEED select      n 0 "$BOTH" "$(native_selected RDSEED)" "$OK"
    add_case H3 H host RDRAND select      n 0 "$BOTH" "$(native_selected RDRAND)" "$OK"
    add_case H4 H host NONE   select      n 0 "$BOTH" "$FALLBACK" '^API_INSTRUCTION=null$' "$OK"
    add_case H5 H host rdseed select      n 0 "$LOADED" "$BAD_RAND_REFUSED" "$FRAME_CHECK" "$BAD_RAND_WARNED"
    add_case H6 H host ""     "gate RDSEED" n 0 "$(gate_open RDSEED)" "$OK"
    add_case H7 H host ""     "gate RDRAND" n 0 "$(gate_open RDRAND)" "$OK"
    add_case H8 H host ""     dumpinfo    n 0 "$(dump_source AUTO RDSEED)" '^Native Rand Max Retries: 1500$' "$HAS_DRBG" "$HAS_NRBG"
    add_case H9 H host NONE   dumpinfo    n 0 '^Native Rand Source: NONE$'
    add_case H10 H host rdseed dumpinfo   n 0 "^Native Rand Source: unavailable: $BAD_RAND\$" '!^Native Rand Max Retries'
    R_RETRIES=-1
    add_case H11 H host ""    retry       n 0 "$LOADED" "^MAX_RETRIES=FAIL $IAE: $BAD_RETRIES\$" "^RESULT=FAIL $IAE: $BAD_RETRIES\$" '!^ENTROPY1='
    R_RETRIES=""
    add_case H12 H host SEED  select      n 0 "$BOTH" "$(native_selected RDSEED)" "$(api_says RDSEED)" "$OK"
    add_case H13 H host RAND  select      n 0 "$BOTH" "$(native_selected RDRAND)" "$(api_says RDRAND)" "$OK"
    add_case H14 H host SEED  dumpinfo    n 0 "$(dump_source SEED RDSEED)"
    add_case H15 H host RAND  dumpinfo    n 0 "$(dump_source RAND RDRAND)"
fi

# A: RDRAND only
A_CPU=Broadwell,-rdseed
add_case A1 A $A_CPU ""     select      n 0 "$RAND_ONLY" "$(native_selected RDRAND)" "$(api_says RDRAND)" "$OK"
add_case A2 A $A_CPU RDSEED select      n 0 "$RAND_ONLY" "$(refused_java RDSEED)" "$FRAME_JAVA"
add_case A3 A $A_CPU RDRAND select      n 0 "$RAND_ONLY" "$(native_selected RDRAND)" "$OK"
add_case A4 A $A_CPU NONE   select      y 0 "$RAND_ONLY" "$FALLBACK" "$OK"
add_case A5 A $A_CPU ""     "gate RDSEED" n 0 "$RAND_ONLY" "$(gate_shut RDSEED)" "$(refused_c RDSEED)" "$FRAME_C"
add_case A6 A $A_CPU SEED   select      n 0 "$RAND_ONLY" "$(refused_java RDSEED)" "$FRAME_JAVA"
add_case A7 A $A_CPU RAND   select      n 0 "$RAND_ONLY" "$(native_selected RDRAND)" "$OK"

# B: RDSEED only
B_CPU=Broadwell,-rdrand
add_case B1 B $B_CPU ""     select      n 0 "$SEED_ONLY" "$(native_selected RDSEED)" "$(api_says RDSEED)" "$OK"
add_case B2 B $B_CPU RDRAND select      n 0 "$SEED_ONLY" "$(refused_java RDRAND)" "$FRAME_JAVA"
add_case B3 B $B_CPU RDSEED select      n 0 "$SEED_ONLY" "$(native_selected RDSEED)" "$OK"
add_case B4 B $B_CPU NONE   select      y 0 "$SEED_ONLY" "$FALLBACK" "$OK"
add_case B5 B $B_CPU ""     "gate RDRAND" n 0 "$SEED_ONLY" "$(gate_shut RDRAND)" "$(refused_c RDRAND)" "$FRAME_C"
add_case B6 B $B_CPU RAND   select      n 0 "$SEED_ONLY" "$(refused_java RDRAND)" "$FRAME_JAVA"
add_case B7 B $B_CPU SEED   select      n 0 "$SEED_ONLY" "$(native_selected RDSEED)" "$OK"

# C: neither instruction, native layer on
C_CPU=Broadwell,-rdseed,-rdrand
add_case C1 C $C_CPU ""     select      y 0 "$NEITHER" "$FALLBACK" "$OK"
add_case C2 C $C_CPU RDSEED select      n 0 "$NEITHER" "$(refused_java RDSEED)" "$FRAME_JAVA"
add_case C3 C $C_CPU RDRAND select      n 0 "$NEITHER" "$(refused_java RDRAND)" "$FRAME_JAVA"
add_case C4 C $C_CPU SEED   select      n 0 "$NEITHER" "$(refused_java RDSEED)" "$FRAME_JAVA"
add_case C5 C $C_CPU RAND   select      n 0 "$NEITHER" "$(refused_java RDRAND)" "$FRAME_JAVA"
add_case C6 C $C_CPU ""     "gate RDSEED" n 0 "$NEITHER" "$NO_CTOR" "$(gate_shut RDSEED)" "$(refused_c RDSEED)" "$FRAME_C"
add_case C7 C $C_CPU ""     "gate RDRAND" n 0 "$NEITHER" "$NO_CTOR" "$(gate_shut RDRAND)" "$(refused_c RDRAND)" "$FRAME_C"

# D: both instructions, emulated control
add_case D1 D Broadwell "" select      n 0 "$BOTH" "$(native_selected RDSEED)" "$OK"

# R: retry limit under injected instruction failure, both instructions present
add_retry_case R1 R Broadwell RDRAND 5  "5+"    "" 0   '^MAX_RETRIES=5$'  "$FIRST_OK" "$(gave_up RDRAND)" "$FRAME_C" '@ok8=4' '@eio8=6'
add_retry_case R2 R Broadwell RDSEED 3  "5+"    "" 0   '^MAX_RETRIES=3$'  "$FIRST_OK" "$(gave_up RDSEED)" "$FRAME_C" '@ok8=4' '@eio8=4'
add_retry_case R3 R Broadwell RDRAND 10 "5..14" "" 0   '^MAX_RETRIES=10$' "$FIRST_OK" "$SECOND_OK" "$OK" '@ok8=8' '@eio8=10'
add_retry_case R4 R Broadwell RDRAND 9  "5..14" "" 0   '^MAX_RETRIES=9$'  "$FIRST_OK" "$(gave_up RDRAND)" "$FRAME_C" '@ok8=4' '@eio8=10'
add_retry_case R5 R Broadwell RDRAND 0  "5..14" "" 0   '^MAX_RETRIES=0$'  "$FIRST_OK" "$SECOND_OK" "$OK" '@ok8=8' '@eio8=10'
add_retry_case R6 R Broadwell RDRAND 0  "5+"    300 124 '^MAX_RETRIES=0$' "$FIRST_OK" '!^ENTROPY2=' '!^RESULT=' '@ok8=4' '@eio8>10000'

# I: DumpInfo on the emulated shapes. The rand lines are printed only where the CPU has one
# of the instructions. A forced instruction the CPU lacks is printed as unavailable.
add_case I1 I $A_CPU ""     dumpinfo    n 0 "$(dump_source AUTO RDRAND)" "$HAS_DRBG" "$NO_NRBG"
add_case I2 I $A_CPU RDSEED dumpinfo    n 0 "$(dump_refused RDSEED)" "$NO_NRBG"
add_case I3 I $B_CPU ""     dumpinfo    n 0 "$(dump_source AUTO RDSEED)" "$HAS_NRBG" "$NO_DRBG"
add_case I4 I $B_CPU RDRAND dumpinfo    n 0 "$(dump_refused RDRAND)" "$NO_DRBG"
add_case I5 I $C_CPU ""     dumpinfo    n 0 "$NO_RAND_LINES" "$NO_DRBG" "$NO_NRBG" '^Native Features:.*AES/GCM'

#
# ARM. RNDRRS is the seed register and RNDR the random one. The Intel names are settings
# too, and on ARM they name an instruction the CPU does not have.
#
FAM=arm

# arm_rng_cases prefix group cpu sec: FEAT_RNG present
arm_rng_cases()
{
    local p=$1 g=$2 cpu=$3 sec=$4
    add_case ${p}1  $g $cpu ""     select      n 0 "$BOTH" "$(native_selected RNDRRS)" "$(api_says RNDRRS)" "$OK"
    add_case ${p}2  $g $cpu SEED   select      n 0 "$BOTH" "$(native_selected RNDRRS)" "$(api_says RNDRRS)" "$OK"
    add_case ${p}3  $g $cpu RAND   select      n 0 "$BOTH" "$(native_selected RNDR)" "$(api_says RNDR)" "$OK"
    add_case ${p}4  $g $cpu NONE   select      $sec 0 "$BOTH" "$FALLBACK" '^API_INSTRUCTION=null$' "$OK"
    add_case ${p}5  $g $cpu RDSEED select      n 0 "$BOTH" "$(refused_java RDSEED)" "$FRAME_JAVA"
    add_case ${p}6  $g $cpu RDRAND select      n 0 "$BOTH" "$(refused_java RDRAND)" "$FRAME_JAVA"
    add_case ${p}7  $g $cpu rdseed select      n 0 "$LOADED" "$BAD_RAND_REFUSED" "$FRAME_CHECK" "$BAD_RAND_WARNED"
    add_case ${p}8  $g $cpu ""     "gate RNDRRS" n 0 "$(gate_open RNDRRS)" "$OK"
    add_case ${p}9  $g $cpu ""     "gate RNDR" n 0 "$(gate_open RNDR)" "$OK"
    add_case ${p}10 $g $cpu ""     dumpinfo    n 0 "$(dump_source AUTO RNDRRS)" '^Native Rand Max Retries: 1500$' "$HAS_DRBG" "$HAS_NRBG" '^Native Variant: neon-le$'
    add_case ${p}11 $g $cpu SEED   dumpinfo    n 0 "$(dump_source SEED RNDRRS)"
    add_case ${p}12 $g $cpu RAND   dumpinfo    n 0 "$(dump_source RAND RNDR)"
    add_case ${p}13 $g $cpu RDSEED dumpinfo    n 0 "$(dump_refused RDSEED)"
    add_case ${p}14 $g $cpu NONE   dumpinfo    n 0 '^Native Rand Source: NONE$'
    R_RETRIES=-1
    add_case ${p}15 $g $cpu ""     retry       n 0 "$LOADED" "^MAX_RETRIES=FAIL $IAE: $BAD_RETRIES\$" "^RESULT=FAIL $IAE: $BAD_RETRIES\$" '!^ENTROPY1='
    R_RETRIES=""
}

# arm_no_rng_cases prefix group cpu sec: FEAT_RNG absent, native layer on
arm_no_rng_cases()
{
    local p=$1 g=$2 cpu=$3 sec=$4
    add_case ${p}1 $g $cpu ""     select      $sec 0 "$NEITHER" "$FALLBACK" '^API_INSTRUCTION=null$' "$OK"
    add_case ${p}2 $g $cpu SEED   select      n 0 "$NEITHER" "$(refused_java RNDRRS)" "$FRAME_JAVA"
    add_case ${p}3 $g $cpu RAND   select      n 0 "$NEITHER" "$(refused_java RNDR)" "$FRAME_JAVA"
    add_case ${p}4 $g $cpu RDSEED select      n 0 "$NEITHER" "$(refused_java RDSEED)" "$FRAME_JAVA"
    add_case ${p}5 $g $cpu NONE   select      $sec 0 "$NEITHER" "$FALLBACK" "$OK"
    add_case ${p}6 $g $cpu ""     "gate RNDRRS" n 0 "$NEITHER" "$NO_CTOR" "$(gate_shut RNDRRS)" "$(refused_c RNDRRS)" "$FRAME_C"
    add_case ${p}7 $g $cpu ""     "gate RNDR" n 0 "$NEITHER" "$NO_CTOR" "$(gate_shut RNDR)" "$(refused_c RNDR)" "$FRAME_C"
    add_case ${p}8 $g $cpu ""     dumpinfo    n 0 "$NO_RAND_LINES" "$NO_DRBG" "$NO_NRBG" '^Native Features:.*AES/GCM' '^Native Variant: neon-le$'
    add_case ${p}9 $g $cpu SEED   dumpinfo    n 0 "$NO_RAND_LINES" "$NO_DRBG" "$NO_NRBG"
}

host_has_arm_rng()
{
    grep -m1 '^Features' /proc/cpuinfo 2>/dev/null | grep -q -w rng
}

# H: an ARM host, as it is
if [ "$HOST_FAM" = arm ]
then
    if host_has_arm_rng
    then
        arm_rng_cases H H host n
    else
        arm_no_rng_cases H H host n
    fi
fi

# P: FEAT_RNG present. Q: FEAT_RNG absent.
P_CPU=neoverse-v1
Q_CPU=neoverse-n1
arm_rng_cases    P P $P_CPU y
arm_no_rng_cases Q Q $Q_CPU y

# T: retry limit under injected register failure
add_retry_case T1 T $P_CPU RAND 5  "5+"    "" 0   '^MAX_RETRIES=5$'  "$FIRST_OK" "$(gave_up RNDR)" "$FRAME_C" '@ok8=4' '@eio8=6'
add_retry_case T2 T $P_CPU SEED 3  "5+"    "" 0   '^MAX_RETRIES=3$'  "$FIRST_OK" "$(gave_up RNDRRS)" "$FRAME_C" '@ok8=4' '@eio8=4'
add_retry_case T3 T $P_CPU RAND 10 "5..14" "" 0   '^MAX_RETRIES=10$' "$FIRST_OK" "$SECOND_OK" "$OK" '@ok8=8' '@eio8=10'
add_retry_case T4 T $P_CPU RAND 9  "5..14" "" 0   '^MAX_RETRIES=9$'  "$FIRST_OK" "$(gave_up RNDR)" "$FRAME_C" '@ok8=4' '@eio8=10'
add_retry_case T5 T $P_CPU SEED 0  "5..14" "" 0   '^MAX_RETRIES=0$'  "$FIRST_OK" "$SECOND_OK" "$OK" '@ok8=8' '@eio8=10'
add_retry_case T6 T $P_CPU RAND 0  "5+"    300 124 '^MAX_RETRIES=0$' "$FIRST_OK" '!^ENTROPY2=' '!^RESULT=' '@ok8=4' '@eio8>10000'

#
# Run one case; the files it leaves are the record.
#
run_case()
{
    local i=$1
    local id=${CASE_ID[$i]} fam=${CASE_FAM[$i]} cpu=${CASE_CPU[$i]} prop=${CASE_PROP[$i]} mode=${CASE_MODE[$i]} sec=${CASE_SEC[$i]}
    local -a cmd=()

    if [ "$cpu" != host ]
    then
        cmd+=("${QEMU_OF[$fam]}")
        [ -n "${ROOT_OF[$fam]}" ] && cmd+=(-L "${ROOT_OF[$fam]}")
        cmd+=(-cpu "$cpu")
    fi
    cmd+=("${JDK_OF[$fam]}/bin/java")
    if [ "$cpu" != host ]
    then
        cmd+=(-Xint -Xshare:off)
    fi
    [ -n "$prop" ] && cmd+=("-Dorg.bouncycastle.native.rand=$prop")
    [ "$sec" = y ] && cmd+=("-Djava.security.properties=$RUN_DIR/nonblock-$fam.security")

    case "$mode" in
    dumpinfo) cmd+=(-cp "$JAR" org.bouncycastle.util.DumpInfo) ;;
    select)   cmd+=(-cp "$PROBE_CP" RandSelectProbe) ;;
    gate\ *)  cmd+=(-cp "$PROBE_CP" RandSelectProbe gate "${mode#gate }") ;;
    retry)    cmd+=("-Dorg.bouncycastle.native.rand.max_retries=${CASE_RETRIES[$i]}" -cp "$PROBE_CP" RetryProbe) ;;
    esac

    if [ -n "${CASE_INJECT[$i]}" ]
    then
        cmd=(strace -f --seccomp-bpf -o "$RUN_DIR/$id.strace" -e trace=getrandom \
             -e "inject=getrandom:error=EIO:when=${CASE_INJECT[$i]}" "${cmd[@]}")
    fi

    { printf '%q ' "${cmd[@]}"; echo; } > "$RUN_DIR/$id.cmd"

    local start=$SECONDS
    if [ "$cpu" = host ]
    then
        "${cmd[@]}" > "$RUN_DIR/$id.out" 2> "$RUN_DIR/$id.err"
    else
        timeout "${CASE_TO[$i]:-$TIMEOUT}" "${cmd[@]}" > "$RUN_DIR/$id.out" 2> "$RUN_DIR/$id.err"
    fi
    echo "$?" > "$RUN_DIR/$id.exit"
    echo "$(( SECONDS - start ))" > "$RUN_DIR/$id.secs"
}

#
# Judge one case against its expectations.
#
check_case()
{
    local i=$1
    local id=${CASE_ID[$i]} code why="" pat
    code=$(cat "$RUN_DIR/$id.exit")

    cat "$RUN_DIR/$id.out" "$RUN_DIR/$id.err" > "$RUN_DIR/$id.all"

    if [ "$code" = 124 ] && [ "${CASE_EXIT[$i]}" != 124 ]
    then
        why+="timed out after ${CASE_TO[$i]:-$TIMEOUT}s; "
    fi
    case "${CASE_EXIT[$i]}" in
    0)       [ "$code" = 0 ] || why+="exit $code, want 0; " ;;
    nonzero) [ "$code" != 0 ] || why+="exit 0, want non-zero; " ;;
    124)     [ "$code" = 124 ] || why+="exit $code, want 124 (still in the retry loop at the timeout); " ;;
    any)     ;;
    esac

    if [ -n "${CASE_INJECT[$i]}" ]
    then
        # 8-byte getrandom calls in the traced thread that made the most of them: that is
        # the Java main thread, and each call is one execution of the instruction
        read -r OK8 EIO8 <<< "$(awk '/getrandom\(/ && /, 8, / { pid=$1; n[pid]++; if ($0 ~ /EIO/) e[pid]++; else o[pid]++ }
            END { best=""; for (p in n) if (best=="" || n[p]>n[best]) best=p; print (o[best]+0), (e[best]+0) }' "$RUN_DIR/$id.strace")"
        echo "ok8=$OK8 eio8=$EIO8" > "$RUN_DIR/$id.counts"
    fi

    while IFS= read -r pat
    do
        [ -z "$pat" ] && continue
        if [ "${pat:0:1}" = "@" ]
        then
            case "$pat" in
            @ok8=*)  [ "$OK8" = "${pat#@ok8=}" ] || why+="ok8=$OK8, want ${pat#@ok8=}; " ;;
            @eio8=*) [ "$EIO8" = "${pat#@eio8=}" ] || why+="eio8=$EIO8, want ${pat#@eio8=}; " ;;
            @eio8\>*) [ "$EIO8" -gt "${pat#@eio8>}" ] || why+="eio8=$EIO8, want more than ${pat#@eio8>}; " ;;
            *) why+="unknown count pattern $pat; " ;;
            esac
        elif [ "${pat:0:1}" = "!" ]
        then
            grep -qE -- "${pat:1}" "$RUN_DIR/$id.all" && why+="matched forbidden /${pat:1}/; "
        else
            grep -qE -- "$pat" "$RUN_DIR/$id.all" || why+="missing /$pat/; "
        fi
    done <<< "${CASE_WANT[$i]}"

    CASE_WHY[$i]=$why
    [ -z "$why" ]
}

want_group()
{
    case "$GROUPS_TO_RUN" in *"$1"*) return 0 ;; esac
    return 1
}

host_has_both()
{
    grep -q -w rdseed /proc/cpuinfo 2>/dev/null && grep -q -w rdrand /proc/cpuinfo 2>/dev/null
}

yes_no()
{
    "$@" && echo yes || echo no
}

#
# Header.
#
{
    echo "jar:      $JAR"
    echo "jar sha:  $(sha256sum "$JAR" | cut -d' ' -f1)"
    echo "host jdk: $JDK ($(sed -n -e 's/^JAVA_VERSION=//p' "$JDK/release" 2>/dev/null))"
    if [ "$HOST_FAM" = intel ]
    then
        echo "host cpu: $(sed -n -e 's/^model name\s*: //p' /proc/cpuinfo | head -1) rdseed=$(yes_no grep -q -w rdseed /proc/cpuinfo) rdrand=$(yes_no grep -q -w rdrand /proc/cpuinfo)"
    else
        echo "host cpu: aarch64 $(sed -n -e 's/^CPU part\s*: //p' /proc/cpuinfo | head -1) rng=$(yes_no host_has_arm_rng)"
    fi
    for fam in intel arm
    do
        want_family "$fam" || continue
        if [ -n "${FAM_NOTE[$fam]:-}" ]
        then
            echo "$(printf '%-9s' "$fam:") groups ${FAM_GROUPS[$fam]} skipped: ${FAM_NOTE[$fam]}"
        else
            echo "$(printf '%-9s' "$fam:") ${QEMU_OF[$fam]} ($("${QEMU_OF[$fam]}" --version | head -1))"
            echo "          jdk ${JDK_OF[$fam]} ($(sed -n -e 's/^JAVA_VERSION=//p' "${JDK_OF[$fam]}/release" 2>/dev/null))${ROOT_OF[$fam]:+, -L ${ROOT_OF[$fam]}}, strong ${STRONG_OF[$fam]} (fallback cases under qemu only)"
        fi
    done
    case "$GROUPS_TO_RUN" in *[RT]*) echo "strace:   $(strace -V | head -1) (groups R and T)" ;; esac
    [ -n "$STRACE_NOTE" ] && echo "note:     $STRACE_NOTE"
    echo "groups:   $GROUPS_TO_RUN  parallel: $PARALLEL  timeout: ${TIMEOUT}s"
    echo "output:   $RUN_DIR"
    echo
} | tee "$RUN_DIR/summary.txt"

#
# Run. Host cases in turn, qemu cases $PARALLEL at a time.
#
declare -a CASE_WHY CASE_STATE
n=${#CASE_ID[@]}
skip_host=0
if want_group H && [ "$HOST_FAM" = intel ] && ! host_has_both
then
    echo "host CPU lacks RDSEED or RDRAND: group H skipped, group D is the both-present control"
    skip_host=1
fi

for ((i = 0; i < n; i++))
do
    CASE_STATE[$i]=SKIP
    want_group "${CASE_GROUP[$i]}" || continue
    if [ "${CASE_CPU[$i]}" = host ]
    then
        [ "$skip_host" = 1 ] && continue
    else
        [ -n "${FAM_NOTE[${CASE_FAM[$i]}]:-}" ] && continue
    fi
    CASE_STATE[$i]=RUN
done

for ((i = 0; i < n; i++))
do
    [ "${CASE_STATE[$i]}" = RUN ] && [ "${CASE_CPU[$i]}" = host ] || continue
    echo "running ${CASE_ID[$i]} (host, rand=${CASE_PROP[$i]:-unset}, ${CASE_MODE[$i]})"
    run_case "$i"
done

running=0
for ((i = 0; i < n; i++))
do
    [ "${CASE_STATE[$i]}" = RUN ] && [ "${CASE_CPU[$i]}" != host ] || continue
    if [ "$running" -ge "$PARALLEL" ]
    then
        wait -n
        running=$(( running - 1 ))
    fi
    echo "running ${CASE_ID[$i]} (${QEMU_NAME[${CASE_FAM[$i]}]} -cpu ${CASE_CPU[$i]}, rand=${CASE_PROP[$i]:-unset}, ${CASE_MODE[$i]})"
    run_case "$i" &
    running=$(( running + 1 ))
done
wait

#
# Report.
#
echo
passed=0; failed=0; skipped=0
{
    printf '%-4s %-5s %-5s %-28s %-7s %-12s %-5s %-5s %s\n' id group fam cpu rand mode secs state detail
    echo "retry cases (R Intel, T ARM): rand is the forced instruction; max_retries 1=5 2=3 3=10 4=9 5=0 6=0; failures injected 1,2,6 from attempt 5 on, 3-5 attempts 5 to 14"
    for ((i = 0; i < n; i++))
    do
        id=${CASE_ID[$i]}
        if [ "${CASE_STATE[$i]}" = SKIP ]
        then
            skipped=$(( skipped + 1 ))
            printf '%-4s %-5s %-5s %-28s %-7s %-12s %-5s %-5s\n' "$id" "${CASE_GROUP[$i]}" "${CASE_FAM[$i]}" "${CASE_CPU[$i]}" "${CASE_PROP[$i]:-unset}" "${CASE_MODE[$i]}" - SKIP
            continue
        fi
        if check_case "$i"
        then
            passed=$(( passed + 1 ))
            detail=$(grep -E -m1 '^(SELECTED=|RESULT=FAIL|RESULT=LOAD_FAIL|GATE=|ENTROPY2=|Native Rand Source:)' "$RUN_DIR/$id.all" | sed -e 's/ class=org\.bouncycastle\.[^ ]*//' -e 's/java\.lang\.Illegal[A-Za-z]*Exception: //')
            [ -f "$RUN_DIR/$id.counts" ] && detail="$(cat "$RUN_DIR/$id.counts") ${detail:-no second request}"
            printf '%-4s %-5s %-5s %-28s %-7s %-12s %-5s %-5s %s\n' "$id" "${CASE_GROUP[$i]}" "${CASE_FAM[$i]}" "${CASE_CPU[$i]}" "${CASE_PROP[$i]:-unset}" "${CASE_MODE[$i]}" "$(cat "$RUN_DIR/$id.secs")" PASS "$detail"
        else
            failed=$(( failed + 1 ))
            printf '%-4s %-5s %-5s %-28s %-7s %-12s %-5s %-5s %s\n' "$id" "${CASE_GROUP[$i]}" "${CASE_FAM[$i]}" "${CASE_CPU[$i]}" "${CASE_PROP[$i]:-unset}" "${CASE_MODE[$i]}" "$(cat "$RUN_DIR/$id.secs")" FAIL "${CASE_WHY[$i]}"
        fi
    done
    echo
    echo "passed $passed, failed $failed, skipped $skipped"
    for fam in intel arm
    do
        want_family "$fam" && [ -n "${FAM_NOTE[$fam]:-}" ] && echo "note: $fam groups ${FAM_GROUPS[$fam]} skipped: ${FAM_NOTE[$fam]}"
    done
    [ -n "$STRACE_NOTE" ] && echo "note: $STRACE_NOTE"
} | tee -a "$RUN_DIR/summary.txt"

[ "$failed" = 0 ]
