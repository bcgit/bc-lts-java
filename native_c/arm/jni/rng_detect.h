/*
 * Detection of FEAT_RNG, the ARMv8.5 feature that provides the RNDR and RNDRRS
 * system registers. It is the one place that decides whether those registers
 * may be read: the feature bridge (native_features.c) reports the DRBG / NRBG
 * services from it, and the entropy bridge (rand_jni.c) re-checks it before each
 * read.
 *
 * Both registers come with the one feature, there is no CPU with RNDR and not
 * RNDRRS. Reading either without the feature raises an undefined instruction
 * exception, which kills the JVM rather than throwing, so the answer must come
 * from the operating system and never from trying the read.
 *
 * Linux reports the feature as HWCAP2_RNG (kernel 5.6 on), and only where every
 * core has it and the kernel has enabled EL0 access. macOS reports it through
 * sysctl.
 */
#ifndef BC_LTS_C_ARM_RNG_DETECT_H
#define BC_LTS_C_ARM_RNG_DETECT_H

#ifdef __APPLE__

#include <sys/sysctl.h>
#include <stddef.h>

static inline int bc_arm_has_rng(void) {
    int value = 0;
    size_t len = sizeof(value);

    if (0 == sysctlbyname("hw.optional.arm.FEAT_RNG", &value, &len, NULL, 0)) {
        return value == 1;
    }

    return 0;
}

#else

#include <sys/auxv.h>

//
// Defined here where the toolchain headers predate the feature, the value is
// fixed kernel ABI (arch/arm64/include/uapi/asm/hwcap.h).
//
#ifndef AT_HWCAP2
#define AT_HWCAP2 26
#endif

#ifndef HWCAP2_RNG
#define HWCAP2_RNG (1UL << 16)
#endif

static inline int bc_arm_has_rng(void) {
    return (getauxval(AT_HWCAP2) & HWCAP2_RNG) != 0;
}

#endif

#endif //BC_LTS_C_ARM_RNG_DETECT_H
