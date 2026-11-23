# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this repo is

Bouncy Castle Crypto **LTS** edition for Java — the same crypto APIs as the public BC distribution, but with optional **native (JNI) acceleration** for AES modes, SHA-2/3, GCM-SIV, DRBG, etc. on x86_64 (AVX/VAES/VAESF) and ARM64 (NEON-LE). This is **not** the FIPS distribution.

Per the README, the build targets Java 8-compatible bytecode (the build script only pins `--release 8` for `compileTestJava`; main-source compatibility is asserted in the README rather than enforced in `build.gradle`). **JAVA_HOME must point to a JDK 21** — the build tooling requires it.

## Required environment

- `JAVA_HOME` → JDK 21 (build tools require it).
- **`LTS_JDK25` → a JDK 25 install dir. Required to BUILD, not just to test.** `tls`'s `java25` source set (`tls/src/main/jdk25`) compiles with a JDK 25 toolchain and is packaged as `META-INF/versions/25`; it carries the RFC 5705 `exportKeyingMaterial*` overrides, which are JDK 25 platform API. `JAVA_HOME` stays on 21 — only that one source set uses the 25 toolchain. Without it the build fails at `:tls:compileJava25Java` with `Cannot find a Java installation ... matching: {languageVersion=25...}`. It is deliberately **not** gated with `onlyIf`: gating would silently produce a jar missing `META-INF/versions/25` depending on the build host, which is exactly the defect that shipped when `src/main/jdk25` belonged to no source set at all.
- For multi-JDK test tasks (`test8`, `test11`, `test17`, `test21`), set `LTS_JDK8`, `LTS_JDK11`, `LTS_JDK17`, `LTS_JDK21` to JDK install dirs. These env vars are wired in `gradle.properties` (`org.gradle.java.installations.fromEnv`) and gate the per-JDK test tasks via `onlyIf { System.getenv(...) != null }`. Without them, `./gradlew test` only runs the default tests.

### Source dirs must belong to a source set

A directory under `<module>/src/` that no `build.gradle` names is compiled nowhere and ships
nowhere, and nothing reports it — not the build, not checkstyle, not the indexes. Three were found
orphaned this way: `tls/src/main/jdk25` (three JSSE classes, so the jar shipped no
`META-INF/versions/25`), `tls/src/test/jdk25` (fixed earlier), and `prov/src/test/jdk17` (whose
package was misspelled `org.bouncycastle.jcacje` — a typo that survived precisely because nothing
ever compiled it). The prov one mattered: the `javax.crypto.KEM` SPIs under `prov/src/main/jdk17`
had no coverage, and shipped an encapsulator that threw `ClassCastException` on every call.

Audit with:
```
for m in core prov util pkix pg mail jmail tls; do
  for d in $(find $m/src -maxdepth 2 -type d -name 'jdk*'); do
    grep -q "${d#$m/}" $m/build.gradle || echo "NOT WIRED: $d"
  done
done
```
`tls/src/test/jdk1.4` is a known, deliberate exception — dead JDK 1.4 overlays for a build that
targets 8+.

## Common commands

Java-only build (no native libs):
```
./gradlew clean cleanNative build copyJars
```

Build with native libs (you must build the native libs first — see below):
```
./gradlew clean cleanNative withNative build copyJars
```

Run native code build (Linux x86_64/ARM, OSX ARM only):
```
cd native_c && ./build_linux.sh   # or ./build_osx.sh
```
**Order matters**: `./gradlew clean compileJava -x test` before native builds — that step generates the JNI headers the C code includes.

Run a single test class (uses JUnit 4 filter):
```
./gradlew :pkix:test --tests org.bouncycastle.cms.test.NewSignedDataTest
```

The root-level `./gradlew test` fans out to `:core:test :prov:test :pkix:test :mail:test :pg:test :tls:test` (wired at the bottom of `build.gradle`) — you do **not** need to invoke each module's `test` task individually.

Reproduce a CI-style run against built jars (rather than the build classpath) with the shell harnesses:
```
./all_test.sh            # signed jars
./all_test_unsigned.sh   # unsigned jars
./mod_all_test_unsigned.sh
```
These scripts launch `java -cp <built jars + tests jar>` for each `AllTests` class and set `LD_LIBRARY_PATH=/tmp/bc-libs` (and `DYLIB_LIBRARY_PATH`) so the JVM can find the unpacked native libs outside Gradle. If a CI failure doesn't repro under `./gradlew test`, try these.

Run native-variant tests (skip pure-Java `test` task with `-x test`):
```
./gradlew clean cleanNative withNative build testAVX -x test
./gradlew clean cleanNative withNative build testVAES -x test
./gradlew clean cleanNative withNative build testVAESF -x test
./gradlew clean cleanNative withNative build testNEON_LE -x test
```
Variants assume the host CPU supports the required features — running e.g. `testVAESF` on a CPU without AVX-512 will segfault.

Verify a built jar's native status:
```
java -cp ../bc-lts-java-jars/<version>/bcprov-lts8on-<version>.jar \
     org.bouncycastle.util.DumpInfo -a
```

Force a specific native variant at runtime (debugging):
```
-Dorg.bouncycastle.native.cpu_variant=avx|vaes|vaesf|neon-le|java
```

## Architecture

### Module layout (`settings.gradle`)

| Module | Purpose |
|---|---|
| `core` | Lightweight crypto API + native bridge classes (`NativeLoader`, `NativeServices`, `Native*Provider`). All algorithm implementations live here. |
| `prov` | JCA/JCE provider (`BouncyCastleProvider`) wrapping `core`. |
| `util` | ASN.1 + shared utility classes used by `pkix`. |
| `pkix` | X.509, CMS, TSP, PKCS#12, OCSP, CRMF, CMP. |
| `tls` | TLS API + JSSE provider (`BouncyCastleJsseProvider`). |
| `mail` / `jmail` | S/MIME (legacy javax.mail and jakarta.mail variants). |
| `pg` | OpenPGP. |
| `test` | Cross-module integration tests (e.g. `NativeACVPTest`, EST tests). |
| `bctools` / `benchmark` | Internal tooling, not shipped. |
| `bom` | Maven BOM artifact. |

`core/test`, `prov/test`, `pkix/test`, etc. follow the standard Gradle layout. Test entry points are `AllTests.java` per package — the test tasks use `includeTestsMatching "AllTest*"`.

### Per-module source manifests (`indexes/`)

`indexes/bc-java.<module>.index` is a sha256 manifest of every `.java` file under `<module>/src/` — across all source roots, not just `src/main/java` and `src/test/java`. The multi-release roots (`src/main/jdk1.5`, `src/main/jdk1.9`, `src/main/jdk1.11`, `src/main/jdk1.15`, `src/test/jdk1.4`) are all in scope and the modular `module-info.java` lives under `src/main/jdk1.9` for every module. Format is the standard `sha256sum -- *` output, `<hex-sha256>␣␣<repo-relative-path>`. One index per module: `core`, `mail`, `pg`, `pkix`, `prov`, `tls`, `util`. Order is not significant — entries are appended, not sorted.

**The hashes are computed against a separate reference repository (the upstream public `bc-java` source tree), not against the LTS sources in this checkout.** The path is the LTS-relative path the file maps to, but the recorded sha256 is the upstream file's hash — the indexes exist to track which LTS files match upstream and which have diverged. Consequence: `sha256sum -c` against this checkout will *not* round-trip for files that the LTS edition has modified, and adding a new index entry by running `sha256sum` on the local file is incorrect — the hash must come from the corresponding file in the reference repo.

When you add, rename, or delete a `.java` file, update the matching `bc-java.<module>.index` in the same change using the hash from the reference repo (or omit it if the file has no upstream counterpart — confirm with the maintainer first). To audit which paths are present/absent without trusting the hashes:

```
mod=core; idx=indexes/bc-java.${mod}.index
find ${mod}/src -type f -name '*.java' | sort > /tmp/actual
awk '{print $2}' "$idx" | sort > /tmp/indexed
comm -23 /tmp/actual /tmp/indexed   # files on disk, missing from the index
comm -13 /tmp/actual /tmp/indexed   # entries in the index pointing at files that no longer exist
awk '{print $2}' "$idx" | sort | uniq -d   # duplicate path entries (different hashes for same file)
```

Duplicate-path entries (same path, two different hashes) are a real gotcha: `comm` over sorted path lists won't flag them as gone *or* missing, and a path-based prune that drops every matching line for a "gone" path will also drop both copies of a duplicate. Use `uniq -d` on `awk '{print $2}'` to find them; reconcile against the reference repo, never by re-`sha256sum`'ing the local file.

#### Reconciliation workflow (`check-indexes.sh` / `index-update.sh`)

Two committed scripts drive the reconciliation against a local checkout of the upstream `bc-java` (pass its path; default `../../bc-java`):

- `./check-indexes.sh <bc-java-dir>` — for each recorded entry, compares the **recorded index hash** against the **current upstream file's hash** and reports the ones that differ (i.e. files upstream changed since the recorded baseline). Run it per module and filter, e.g.:
  ```
  ./check-indexes.sh ../../bc-java 2>/dev/null | awk '/^checking core/{c=1;next}/^checking /{c=0}c' | grep '\.java'
  ```
- `sh index-update.sh <category> <path>` — sets the index entry for `<path>` to the **current upstream hash** (the reviewed-baseline marker). `<category>` is the module (`core`, `util`, …). Note: `index-update.sh` is **not** executable — invoke it with `sh`. It rewrites in place with `ed`; a `<hex>␣␣<path>` line must already exist (for a genuinely new file, append the entry by hand with the upstream hash).

Both scripts remap 13 asn1 OID subpackages from `core` to `util` (`cryptlib|edec|gnu|isara|iso|kisa|microsoft|misc|mozilla|nsri|ntt|oiw|rosstandart`) because those live under `util/src` in LTS but `core/src` upstream. `iana` is **not** in that list (upstream relocated it back to `core`).

**Baseline/review policy.** The recorded hash is a *baseline of the current upstream file*, and is only advanced (via `index-update.sh`) once that file has been **reviewed**: merged, adjusted-and-merged, or deliberately left diverged ("leave-diverged"). Leaving a file diverged is legitimate and common — the LTS edition ships a curated subset (fewer PQC algorithms, no lightweight-AEAD finalists, dropped legacy `X509Name`/`X509CertificateStructure`/`TBSCertificateStructure`, `BufferedBlockCipher` is an interface not a class, etc.), so its source stays different while the index is bumped to accept the divergence. Do not bump an index just to silence `check-indexes`; bump it because you reviewed the file.

#### The hidden stale-source residual (important)

`check-indexes.sh` compares the *recorded hash* against *upstream*, **not against the local source file**. So a file whose index already equals the current upstream hash but whose LTS source is a *stale older version* is **invisible** to `check-indexes` — it never appears in the mismatch list even though the code is behind. This class of drift was introduced by an accidental `git checkout` that reverted source while indexes stayed bumped.

**The direct detector — a residual scan.** `check-indexes` is blind here, but the residual has an exact signature you *can* query directly: **`recorded index hash == current upstream hash`, AND `local source hash != upstream`**. Scan the whole module index for it (this is how the 2026-07 sweep found ~500 candidates across all seven modules without compiling anything):
```
# for each "<hash>␣␣<path>" line in indexes/bc-java.<mod>.index:
#   up_path = path              (for core, remap the 13 asn1 OID subpackages core->util, per check-indexes.sh)
#   flag if  hash == sha256(<bc-java>/up_path)  AND  sha256(local path) != sha256(<bc-java>/up_path)
```
The candidate set = **hidden residuals + deliberate divergences** (leave-diverged curation is legitimate and shows the same signature), so it must be **triaged**, not blind-adopted. Rank by the "strictly-behind" signal — `diff -w <upstream> <local>`: few/no local-only lines (`<`) but many upstream-only lines (`>`) = local is an older upstream (residual); substantial local-only content = LTS curation / LTS-ahead (leave). Then classify each candidate **STALE** (adopt) / **INTENTIONAL** (curation, dropped class, native hook, or LTS-ahead — leave) / **COSMETIC** (javadoc/whitespace — leave). A candidate is INTENTIONAL/**blocked-by-curation** whenever the upstream version references a class/method absent from the LTS tree (dropped `X509Name`/`X509Extensions`/PQC/lightweight-AEAD, `BufferedBlockCipher`-as-interface, etc.).

**Compiling and tests are the behavioural complement.** A downstream module (or its tests) referencing a method/class the stale file is missing fails to compile:
```
./gradlew --continue :util:compileJava :prov:compileJava :pkix:compileJava :tls:compileJava :pg:compileJava :mail:compileJava
./gradlew --continue :util:compileTestJava :prov:compileTestJava ... :mail:compileTestJava
```
plus running the KAT/regression suites (see below) — a stale file that still compiles can still be behaviourally behind, which only tests catch. When a compile flushes out a `cannot find symbol` on an LTS `core`/`util` class, check whether that file is a hidden residual and adopt the upstream version.

**Adopting a residual — the workflow.** Adopt in **themed batches**, and after *each* batch: recompile the module (main + test, plus the MR source sets — `compileJava11Java`/`compileJava15Java`/`compileJava17Java`), run the affected KAT/regression + AllTests suites, and **run japi (see below)**. Prefer verbatim `cp` of the upstream file when it is a pure residual (local a strict subset); go surgical (extract only the security-relevant hunk) when the file also carries LTS curation or LTS-ahead hardening you must preserve. After a clean adoption the local file matches its recorded index again; a deliberate surgical divergence leaves the index at the upstream baseline (do **not** bump it to hide the divergence). Gotcha seen repeatedly: a verbatim `cp` re-introduces `new BufferedBlockCipher(...)` (an interface in LTS) — swap back to `new DefaultBufferedBlockCipher(...)`.

Running `SimpleTest` regression suites standalone is the fastest KAT check (bypasses the `test`→`testIntegration` native dependency):
```
java -cp core/build/classes/java/main:core/build/classes/java/test \
     -Dbc.test.data.home=core/src/test/data \
     org.bouncycastle.crypto.test.RegressionTest   # or asn1.test.RegressionTest
```
JUnit `AllTests` suites need `junit`/`hamcrest` on the classpath (find them under `~/.gradle/caches`) and run via `org.junit.runner.JUnitCore <suite>`.

#### API compatibility gate (`japi-compliance-checker`)

The LTS release is bound by an **API-stability gate**: `japi-compliance-checker` (`/usr/bin/japi-compliance-checker`, v2.4) must report **0 removed methods and 0 high-severity problems for every shipped lib** — `bccore`, `bcprov`, `bcutil`, `bcpkix`, `bcpg`, `bctls` (note `core` ships **both** as a standalone `bccore` jar **and** folded into `bcprov`, so both must pass). This is the enforcement arm of the "preserve existing public API, only add" rule.

```
./gradlew :<module>:jar                       # core->bccore, prov->bcprov, util->bcutil, pkix->bcpkix, pg->bcpg, tls->bctls
japi-compliance-checker -lib <bclib> \
    -old ../bc-lts-java-jars/<last-release>/<bclib>-lts8on-<last-release>.jar \
    -new <module>/build/libs/<bclib>-lts8on-<version>.jar \
    -report-path <out>.html
```
Baseline = the most recent released jar under `../bc-lts-java-jars/<ver>/` (e.g. `2.73.11`); current `version`/`maxVersion` are in `gradle.properties`. In the HTML report the failures live under the `Binary_Removed` / `Source_Removed` anchors and the "high severity" data-type problems.

**Run japi after every residual adoption — "verbatim-safe to compile" is NOT the same as binary-compatible.** Adopting an upstream file verbatim silently breaks the ABI when upstream has: removed/changed a public constructor (e.g. `IESKEMCipher` switched `ECDHCBasicAgreement`→`ECDHCRawAgreement`), changed a method's return type (`CertificateRepMessage.toASN1Structure()` `ASN1Encodable`→`CertRepMessage`) or a parameter type (`setHeaderList(ArrayList)`→`(List)`), made a public class **abstract** (`MLKEMSpi`), or **added a method to a public interface** (`JcaJceHelper.createDigest` — breaks downstream implementors). All of these compile and pass tests but fail the gate. The fix is to preserve the old API: keep the removed member / non-abstract class and apply only the additive or internal part (revert the file and graft the valuable hunk surgically).

#### Multi-release source sets and `javax.crypto.KEM`

Per-module multi-release source sets (`src/main/jdk17`, etc.) are wired in each module's `build.gradle`. `prov`'s `compileJava17Java` uses `sourceCompatibility`/`targetCompatibility = 17` **rather than `options.release = 17`**: the ML-KEM JCE SPIs (`jcajce/provider/asymmetric/mlkem/MLKEM*Spi.java`) reference `javax.crypto.KEM` (JEP 452, JDK 21, backported to Java 17 at runtime), and `--release 17` hides it behind the JDK 17 symbol set. Compiling against the full running-JDK (21) platform while targeting 17 bytecode is what makes those SPIs build; don't "fix" that back to `options.release`.

### The native-acceleration design (the LTS-specific part)

This is the part that requires reading multiple files to understand:

1. **`core/src/main/java/org/bouncycastle/crypto/NativeLoader.java`** — at static init unpacks the platform/variant `.so`/`.dylib` from inside the jar to a temp dir (`File.createTempFile` location) and `System.load`s it. The probe library detects CPU features and picks a variant; this can be overridden with `-Dorg.bouncycastle.native.cpu_variant=...`.
2. **`core/.../crypto/Native*Provider.java`** — for each algorithm there is a Java-only path and a `Native*Provider` (e.g. `NativeGCMSIVProvider`, `NativeBlockCipherProvider`). Algorithm classes (e.g. `GCMBlockCipher`, `CBCBlockCipher`) ask `NativeServices` whether a native implementation is available and either delegate or fall back to the pure-Java implementation. Both paths must produce identical outputs — when modifying an algorithm always update both.
3. **`native_c/intel/jni/*_jni.c`** — JNI entry points. The `*_pc_jni.c` variants are "packet ciphers" (one-shot encrypt/decrypt of a whole packet, gated by `-Dorg.bouncycastle.packet_cipher_enabled=true`). Native CPU dispatch happens in `native_c/intel/{aes,gcm,cbc,...}/` with one source tree per variant (avx, vaes, vaesf).
4. **JNI headers** are generated by `compileJava`. C code that `#include`s `org_bouncycastle_*.h` will not build until Java compilation has run.
5. **Cleanup**: native allocations are freed via `Cleaner`/reachability fences. The `org.bouncycastle.native.cleanup_delay` property delays free to work around aggressive GCs that can free objects mid-call on busy multicore machines.

### Shared prov/pkix cert-path logic goes in `asn1.x509` as a public pure-ASN.1 validator

The cert-path stacks — prov's `jce/provider` validator and pkix's `pkix/jcajce` revocation checker
and reviewer — cannot share package-private code: prov cannot see pkix, and
`org.bouncycastle.internal.*` is JPMS-concealed and OSGi-excluded, so it is invisible to the pkix
module/bundle (the same constraint behind the dual-located OID tables). When the same RFC 5280 rule
logic is needed in more than one stack, extract a **public, pure-ASN.1 engine class into core's
`org.bouncycastle.asn1.x509`** (visible everywhere via the core-into-prov bundling, and the package
is already exported so no `module-info` edit is needed) with a **public checked exception**, and
keep thin per-module wrappers that do the JCA extraction and rethrow as their local
`AnnotatedException` with the message text preserved verbatim (messages are test contract). Keep
the wrappers' extraction *lazy* where the original was — expose `requiresX(...)` predicates from
the engine rather than letting a wrapper eagerly compute a value whose failure path the original
only reached conditionally. Worked examples: `PKIXNameConstraintValidator` /
`NameConstraintValidatorException` (sec. 6.1.4) and `PKIXCRLValidator` / `CRLValidatorException`
(sec. 6.3.3 CRL scope rules). JCA-bound duplication (CertPathBuilder plumbing, `Signature`/CRL
verification, store selectors) does **not** fit this pattern — sharing it would mean minting new
public JCA API in prov, a different trade-off.

Note the LTS-specific limits on this pattern. The legacy `org.bouncycastle.x509` stack and the
attribute-certificate path (`RFC3281CertPathUtilities`, `PKIXAttrCertPath*Spi`) are curated out of
this distribution, so upstream changes touching those copies have nothing to land on here. And
moving an *existing* public type is not available to us: relocating a class such as
`org.bouncycastle.jce.provider.PKIXPolicyNode` to a shared package and leaving a compatibility
subclass behind still moves its `protected` fields and its `implements` clause off the original
class, which `japi-compliance-checker` reports as high-severity removals. A shared *new* class is
additive and safe; re-homing a shipped one is not.

### Behavioural difference vs. upstream BC

The native paths may **buffer** input differently than pure-Java implementations. `CipherInputStream.read(byte[])` and lightweight API `processBytes` calls can return short reads / write fewer bytes than callers might expect from the Java-only build. Always check returned lengths and use `Streams.readFully(...)` or `DataInputStream.readFully(...)` if you need a full read. This is documented at length in `README.md`.

### Test wiring

- All test tasks set `bc.test.data.home` to `core/src/test/data` (absolute path). New tests reading data files should use this property.
- `forkEvery = 1`, `maxParallelForks = 1`, plus `org.gradle.parallel=false` in `gradle.properties` — tests are intentionally serialized (native lib state is process-global). Don't try to parallelize.
- The default `test` task runs with `-Dorg.bouncycastle.native.cpu_variant=java` plus `-Dtest.bclts.ignore.native=...` (a comma-list of algorithms to skip native paths for) — i.e. it forces the pure-Java path. To exercise native code use `testAVX`/`testVAES`/`testVAESF`/`testNEON_LE`.
- `testFull` enables `test.full=true` which turns on slow/exhaustive vectors.

### Lint / static checks

- **Checkstyle 14.0.0** (matching bc-java) runs as part of `build` against `main` source sets only (not tests, and not the `src/main/jdk*` multi-release sets), config in `config/checkstyle/checkstyle.xml`, plus a custom `methodchecker.jar`. CI failures here are real — don't suppress. The multi-release sets have their own tasks (`:core:checkstyleJava9`, `:prov:checkstyleJava11`, ...) that `build` does not run; run them by hand after editing an overlay. Checkstyle 9.0 could not parse `module-info.java`, so the `checkstyleJava9` tasks only work from 10.x on.
- **`io.spring.nohttp`** plugin is applied at the root (`build.gradle:11,64`) and forbids non-HTTPS URLs in source/resources. Failures look superficially like checkstyle failures but come from a separate task — fix the URL, don't suppress.

### Versioning & jar names

`gradle.properties` carries `version=` and `maxVersion=`. Jars are named `bc{module}-lts8on-<version>.jar` (the `8on` = "Java 8 on", i.e. runs on JDK 8+). `copyJars` copies them to `../bc-lts-java-jars/<version>/`.

### Migrating from BC-FIPS

`MIGRATION.md` points at `fips_jni_to_lts.sh` — a shell script that rewrites FIPS-distribution package/import names to their LTS equivalents. Run it on a copy of the source tree, not in place.

## Things to be careful about

- **Don't `./gradlew build` after changing native code without `cleanNative withNative`** — the jar will silently ship stale `.so` files.
- **Don't change Java algorithm output without checking the matching native path** in `native_c/` (and vice versa). The same KAT vectors must pass on both.
- **Don't introduce `parallel = true`** in test config — the JNI state is global, not per-thread.
- **`./gradlew test` alone proves nothing about native code**; it forces the Java variant. Run the appropriate `testXXX` for the platform.

### Exception messages are part of the test contract

Many tests assert on exact exception message text (e.g. `isTrue(e.getMessage().equals("..."))` or `getCause().getMessage()` checks). Changing the wording of a thrown exception — even something as small as adding a colon, rewording for clarity, or wrapping with `Exceptions.illegalArgumentException(...)` — will silently break tests in another module. Before modifying any exception message, grep the whole tree for the existing string and update every matching assertion in lockstep.

### Tests must exercise the negative path

A roundtrip-only test (sign → verify, encrypt → decrypt, hash → compare, encode → decode) passes equally well against a broken implementation — a `verify()` stubbed to return `true`, a tag check that's been short-circuited, an encrypt that copies its input, a digest that returns a fixed-length zero buffer, or a parser that silently accepts any bytes will all sail through a happy-path test. Placeholder values left in during development (`return new byte[outLen];`, `System.arraycopy(in, 0, out, 0, len);`, hardcoded literals returned for the one input the author tested with) are exactly the kind of thing a positive-only test misses. For every positive test, add at least one negative case that breaks the precondition the implementation relies on:

- **Signatures / MACs** — after signing, flip a byte in the message and assert verification returns `false` (or throws). For algorithms with key consistency checks (RSA, EC, key-validating PQC schemes), also test that a corrupted public/private key is rejected at parse time or causes verification to fail.
- **AEAD** — damage the ciphertext, the tag, or the AAD independently and assert the decryptor throws `InvalidCipherTextException`. Don't rely on a single "bit-flip somewhere" test; bit-flipping AAD vs. ciphertext vs. tag exercises different code paths.
- **Block ciphers** — confirm `encrypt(p, k) != p` (the transform actually transforms), `decrypt(encrypt(p, k), k) == p`, and `decrypt(c, wrongKey) != p`. An identity stub or one that returns a constant buffer will round-trip cleanly through a test that only checks decrypt-after-encrypt with a single key.
- **Digests / XOFs** — confirm a single-bit change in the input changes the output, and that two different short inputs don't produce the same digest. A stub that returns zeros, or one that hashes only the first few bytes, will pass any test that compares only one input against one expected value.
- **KAT vectors** — pair every "input → expected output" with at least one "modified input → output differs", so an implementation that ignores some input bits can't pass. Use multiple vectors of different lengths where the spec offers them.

This matters more in this codebase than most: many algorithms have a Java path and a native path, and a pure-positive test will accept either path producing wrong-but-self-consistent output. Negative tests are often what surface a divergence between the two.

### Vary the chunking, and randomise the inputs

Streaming algorithms (block ciphers, AEAD, digests, MACs, signatures) all have a buffering layer that absorbs partial blocks. A test that only calls `processBytes(wholeMessage, 0, len)` won't exercise the partial-block path; a test that only feeds bytes one at a time won't exercise the bulk path. Implementations have shipped where one path was right and the other returned garbage — and the native paths in this codebase deliberately buffer differently from the pure-Java paths (see "Behavioural difference vs. upstream BC" above), so the same input chunked differently is exactly the case where Java and native diverge.

For every implementation with incremental input methods, run the same logical input through several chunkings and assert byte-identical output (and identical tag/MAC):

- **one shot** — single `doFinal(in, 0, len, out, 0)` (or one-shot `digest(in)` for hashes).
- **byte-by-byte** — `update(b)` repeatedly, then `doFinal`.
- **adversarial offsets** — chunks of `BLOCK_SIZE - 1`, `BLOCK_SIZE`, and `BLOCK_SIZE + 1` so partial-block boundaries land in different places, plus a chunk that spans the last block (catches finalisation bugs).
- **random splits** — partition the message at random offsets so chunk boundaries don't always coincide with algorithmic alignments.

The same matrix applies to digest `update` vs. one-shot, and to incremental signature/MAC `update` vs. building the message buffer up-front. For AEAD, AAD chunking is independent of plaintext chunking — vary them separately.

When the test isn't anchored to a published KAT (i.e. a roundtrip comparing `decrypt(encrypt(x)) == x` rather than against a fixed expected output), use fully random values for **everything** — key, IV / nonce, AAD, plaintext content, and plaintext length. Hardcoded inputs let bugs hide in alignment-, length-, or value-specific code paths: an off-by-one in CTR counter handling that only fires past a certain block count, a GCM length encoding bug that only triggers when AAD length mod 16 is zero, a digest finalisation bug that only fires when the input length is a multiple of the block size. Seed `SecureRandom` from a value the test logs on failure so a flaky run is reproducible.

### Boundary-test key, IV, and nonce lengths

Fixed-length validation is often condensed into a compact single-expression check — bit operations combining `& ~`, an `|` of differences, or arithmetic that folds three valid AES key lengths into one branch. These are easy to get subtly wrong (a check that accepts 17 alongside 16, or rejects 32 because of a mask typo) and the bug is invisible to any test that only ever exercises a valid length. Whenever you add a test for an input that has a length constraint, also test the values immediately on each side of the spec'd length and assert the implementation rejects with the expected exception:

- **Single fixed length** (e.g. GCM-SIV / GCM nonce = 12) — test 11, 12, 13. Also 0 and `null`.
- **Discrete valid set** (e.g. AES key ∈ {16, 24, 32}, or {16, 32} where 24 is rejected) — test every valid length, plus the boundaries: 15, 17, 23, 25, 31, 33. Also 0, 1, and a value well above the maximum (e.g. 64) so a check that only enforces an upper bound can't slip through.
- **Permitted range** (e.g. an HMAC key with a min and max) — test `min - 1`, `min`, `max`, `max + 1`.

Apply the matrix to keys, IVs, nonces, and salts **independently** — a missing IV-length check is easy to hide if a key-length check happens to fire first. And confirm the exception type matches the contract (`IllegalArgumentException` from `init`, `InvalidKeyException` from JCE entry points); a `bc_assert` abort on the C side looks identical to a clean failure from a poorly-written test, so verify the rejection reaches Java as a typed exception rather than a process abort.

### Feed negative values into every integer parameter

Java `int` is signed; nearly every API in this codebase that takes a length, offset, count, or size declares it as `int`. Range checks that look fine in passing — `if (len > buffer.length) throw ...` — silently accept negative values, and the negative then propagates into a `size_t` cast on the JNI side, an allocation expression like `new byte[len + 16]` (`len = -1` becomes a 15-byte buffer, no exception), or pointer arithmetic that reads before the start of the input. For every test you write that calls a method with an `int` parameter — `inOff`, `len`, `outOff`, `iterations`, `macSize`, `keySize`, `ivLen` — also test:

- **`-1`** — catches checks written `len > 0` instead of `len >= 0`, and conditionals comparing in the wrong direction.
- **`Integer.MIN_VALUE`** — special-cases anywhere the implementation does `Math.abs(len)` or `-len`, both of which are still negative for `MIN_VALUE` and overflow silently.
- **Combinations** — negative offset with valid length, valid offset with negative length, both negative. A bug that's masked when one parameter is sane is still there when the other is the one being checked first.

For methods that cross the JNI boundary this matters more — a negative `jint` cast straight to `size_t` becomes ~2³² (or ~2⁶⁴ on 64-bit hosts), which then drives either a runaway allocation or a `memcpy` that reads memory the caller never owned. Verify the rejection happens at the Java boundary or as an explicit C-side check **before** the cast, and surfaces as a typed exception rather than a segfault.

### Update `module-info.java` when you add a package

Each module has a JPMS descriptor at `<module>/src/main/jdk1.9/module-info.java` (e.g. `core/src/main/jdk1.9/module-info.java`) listing every exported package. The Java 8 sources under `<module>/src/main/java` and the descriptor are bundled into the same multi-release jar; the descriptor is the source of truth for what's visible when downstream code runs on JDK 9+ with `--module-path`. A package that exists in the source tree but isn't listed in `module-info.java` is invisible to modular consumers — class-path consumers still see it, which is why the omission is easy to miss locally.

When you add a class, ask which case applies:

- **Existing package** (e.g. dropping `ECBModeCipher` into `org.bouncycastle.crypto.modes`, already on line 40 of `core/.../module-info.java`) — no descriptor change needed. `module-info.java` exports packages, not classes.
- **New package** (a directory that doesn't yet exist under any `org.bouncycastle.*` tree) — add `exports org.bouncycastle.your.new.package;` to the corresponding module's `module-info.java`. The modules are `core`, `prov`, `util`, `pkix`, `tls`, `mail` / `jmail`, `pg` — pick the one whose `src/main/java` your new package physically lives under.

Symmetrically, if you delete or merge away an entire package, remove its `exports` entry. The compile-time signal that catches a missed entry — `module org.bouncycastle.lts.core does not export org.bouncycastle.crypto.foo` — only fires for modular downstream consumers, so a class-path-only test run won't surface it.

