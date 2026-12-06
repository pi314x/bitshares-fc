# Post-Quantum Cryptography in fc

The full migration plan lives in `bitshares-core/POST_QUANTUM_MIGRATION.md`.
This file covers the fc part: the crypto library layer.

Security target: no single broken algorithm or implementation bug may compromise
consensus. This applies whether the break comes from quantum computers or from
AI-accelerated cryptanalysis.

## Algorithms (NIST)

| Standard | Algorithm | Parameter sets | Use |
|---|---|---|---|
| FIPS 204 | ML-DSA | 65, 87 | Lattice half of dual signatures |
| FIPS 205 | SLH-DSA | SHA2-128s, SHA2-128f, SHA2-192s, SHAKE-256s | Hash-based half of dual signatures; recovery keys |
| FIPS 203 | ML-KEM | 1024 | KEM component |
| HQC (pending) | HQC | 128 | Non-lattice KEM component |
| SP 800-227 / 800-56C | Hybrid KEM combiner | ECDH + ML-KEM + HQC → HKDF-SHA-512 | Memos, P2P |
| FIPS 206 (draft) | FN-DSA | 512 | Optional, later |

Excluded: SP 800-208 stateful schemes (LMS / XMSS), because reusing their state
by accident breaks the key.

## Implementation status (Phase 1, fc crypto layer)

Status: **draft, needs review by two humans** (see `AGENTS.md`). Not used by any
consensus code yet.

Done:

- `include/fc/crypto/pq.hpp`, `src/crypto/pq.cpp`: the `fc::pq` API.
  - Schemes with stable ids: ML-DSA-65 (1), ML-DSA-87 (2), SLH-DSA-SHA2-128s (3),
    SHA2-128f (4), SHA2-192s (5), SHAKE-256s (6).
  - `private_key::generate / from_seed / sign` (hedged); the expanded key is wiped.
  - `public_key::verify` with dual verification; `commitment()`.
  - `derive_seed`, `recovery_commitment`, `canary_public_key`, `sha3_256`.
  - `ecdsa_canary_public_key`: secp256k1 canary by try-and-increment from a published
    seed (`SHA-256("BTS-PQ-CANARY/secp256k1/" || seed || "/" || counter)`, first x on the
    curve, even y).
  - `verifier_disagreement_count()`: number of dual-verification disagreements; node
    operators must alert on any non-zero value.
  - `ecdh_shared_secret`: constant-time secp256k1 ECDH via OpenSSL (Montgomery ladder),
    output SHA-512(x) as fc's ECDH has always returned. `fc::ecc::private_key::get_shared_secret`
    (legacy memos, P2P sockets, wallets) now uses it; its former implementation multiplied
    with the variable-time `secp256k1_ecmult` and leaked timing (measured). The old routine
    remains only as `detail::ecdh_shared_secret_vartime_reference`, for the compatibility
    test (500 random pairs and a fixed known answer) and as the timing test's positive control.
  - `light_profile_master_seed`: Argon2id (RFC 9106, OpenSSL) with minimums of 256 MiB and
    t = 3 and an 80-bit password entropy floor, salt `"BTS-PQ-LIGHT/v1/" || account`.
  - `fc::raw` and variant serialization with exact size checks before allocation. PQ wire
    types are parsed strictly: lengths and counts must be canonical varints, and hybrid
    components unique and ascending, so every value has exactly one encoding. (The first
    fuzzing run found that `fc::unsigned_int` accepts overlong varints; it is unchanged for
    historical data, but PQ types no longer use it for parsing.)
  - `kem::` ML-KEM-1024: keygen, encapsulation with the FIPS 203 key check, decapsulation.
  - `hybrid::` the KEM combiner of core plan section 4.2 for memos and P2P (keys derivable from
    the wallet master seed with `hybrid::private_key::derive`, wire format for hybrid public keys):
    secp256k1-ECDH (optional, dropped at the sunset) + ML-KEM-1024 (mandatory), with
    `K = HKDF-SHA-512(ss_ecdh || ss_mlkem, "BTS-KEM-v2" || (id || ct)... || pk commitment)`,
    and `seal` / `open` with AES-256-GCM (key and nonce from K, caller-supplied AAD).
    Component ids are stable; `hqc_128` (3) is reserved and rejected until NIST publishes
    the HQC standard. A sender must use exactly the recipient key's components, so a
    component cannot be stripped (no downgrade).
- Vendored, pinned primary implementations (git submodules, unmodified):
  - `vendor/mldsa-native` v2.1.0 (PQ Code Package, ML-DSA).
  - `vendor/mlkem-native` v2.1.0 (PQ Code Package, ML-KEM).
  - `vendor/slhdsa-c` commit `dbfe42e6` (PQ Code Package, SLH-DSA).
  - Built as the static library `fc_pq_vendor`: portable C only, all symbols namespaced
    (`fc_pq_*`), randomized APIs disabled so that all randomness comes from fc.
- Second, independent verifier: **OpenSSL >= 3.5** (its own ML-DSA / SLH-DSA / ML-KEM
  code). Consensus nodes must use the pinned release 3.5.10, linked statically and built
  with `scripts/build-openssl-pq.sh`. CMake fails below 3.5 and warns for any other
  version; `-DFC_PQ_REQUIRE_PINNED_OPENSSL=ON` turns the warning into an error.
- Tests: `tests/crypto/pq_tests.cpp` (target `pq_test`, also in `all_tests`):
  - NIST ACVP vectors (`tests/crypto/pq_vectors/`) for all six schemes and ML-KEM-1024.
  - OpenSSL cross-checks: same keys from the same seed; OpenSSL signs and fc verifies;
    ML-KEM encapsulation and decapsulation in both directions.
  - Round trips, tampering, wrong scheme, malformed sizes, serialization, derivation,
    canaries (the ECDSA canary is re-checked with OpenSSL BIGNUM arithmetic).
  - Hybrid KEM: K is recomputed from the formula with independent code (fc::ecc for ECDH,
    OpenSSL for ML-KEM decapsulation and HKDF) and pinned as a known answer; downgrade,
    malformed and tampered messages are rejected.

Assurance builds (none of them is for a node; all are refused together with
`FC_PQ_REQUIRE_PINNED_OPENSSL`) and the CI workflow `.github/workflows/pq-assurance.yml`:

| Build option | What it checks | Run |
|---|---|---|
| `FC_SANITIZE=address,undefined` | Memory errors and undefined behaviour in `pq_test` | `tests/pq_test` |
| `FC_BUILD_FUZZERS=ON` (Clang) | libFuzzer targets in `tests/fuzz/`: all deserializers, variant parsing, hybrid `open`, and **differential** targets that abort if the vendored code and OpenSSL disagree on a signature verification or an ML-KEM decapsulation. `FC_FUZZING_ENGINE` links another engine (OSS-Fuzz: `$LIB_FUZZING_ENGINE`, see `oss-fuzz/`) | `tests/fuzz_<name> -max_total_time=300 <corpus dir>` |
| `FC_PQ_CT_TESTING=ON` | Constant time: secret inputs are marked undefined for valgrind, which reports any branch or memory access that depends on them (ML-DSA keygen/sign, SLH-DSA keygen/sign, ML-KEM keygen/encaps/decaps incl. implicit rejection) | `valgrind --error-exitcode=1 tests/pq_ct_test` |
| `FC_PQ_FAULT_INJECTION=ON` | The dual-verification rule: forcing either verifier to the wrong answer makes the signature invalid and is counted | `tests/pq_fault_test` |
| (normal build) | Statistical timing test (dudect method, Welch t-test, \|t\| > 10 = leak) for ML-KEM decapsulation (valid vs invalid ciphertext; fixed vs random z), SLH-DSA signing (report only) and ECDH (hybrid KEM and `get_shared_secret`), with the former variable-time ECDH as positive control | `tests/pq_timing_test 20000` |
| (normal build, ARM64) | Cross-architecture determinism: a pinned digest over all deterministic outputs must be identical on x86-64 and ARM64 | `tests/pq_test` |

Measured locally (x86-64, 8000 samples per class): all constant-time targets |t| < 7; the
legacy ECDH control |t| = 52–70. CI runs a short timing test (8000 samples per class) on
every push on x86-64 and ARM64 runners (`pq-assurance.yml`, results in the job summary), and
a longer one nightly (`pq-nightly.yml`), together with 30 minutes of fuzzing per target on a
persistent, minimised corpus. The nightly workflow runs only from the default branch. The
audit package is in `AUDIT.md`.

**ARM64 timing differences (December 2026): analysed, no secret-dependent leak found.** On
GitHub's ARM64 runners (`ubuntu-24.04-arm`) the first fixed-vs-random runs showed differences
that grew with the number of samples (ML-KEM fixed vs random z: |t| = 38.6 at 8000 samples per
class, 75.3 at 32000; SLH-DSA-SHA2-128f signing: 31.8 / 50.5; ECDH up to 14 at 32000), while
x86-64 stayed below 8. The causes, established with a diagnostic mode of the timing test
(`pq_timing_test N ablation`, report-only step in CI: fixed vs random, fixed A vs fixed B and
random vs random for each operation):

- ML-KEM: a measurement artifact. The two classes built their keys along different code paths
  (copies of one object vs fresh objects). With both classes built the same way, all ARM64
  runs are clean (|t| <= 2.8 at up to 32000 samples, also fixed A vs fixed B and null).
- Repetition: on these runners even a plain `memcpy` of 3168 bytes shows fixed vs random
  |t| = 4.7-9.2 while fixed A vs fixed B stays <= 2.5. Repeating the very same data is
  measurably faster there, so fixed-vs-random alone overstates leaks on ARM64.
- SLH-DSA: a dependence on public data, by design. WOTS+ signing iterates each hash chain as
  many times as the corresponding digit of the signed value, and those values (the XMSS roots
  of the lower layers and the FORS public key) are public: a verifier recomputes them, and the
  vendored library declassifies them for exactly this reason. Different keys and different
  messages therefore cost a different number of hash calls; cachegrind shows about +-0.03 % of
  the instructions for SLH-DSA-SHA2-128f, across keys and across messages under one key. Two
  fixed keys accordingly differ (|t| = 1.9 to 51, depending on the pair drawn). The SLH-DSA
  case of the timing test is therefore report-only, like ML-DSA signing; the valgrind test
  (clean on x86-64 and ARM64, at both optimisation levels) is the gate for secret-dependent
  branches and memory accesses.
- ECDH: no reproducible effect (|t| between 1.8 and 14 across the runs, fixed A vs fixed B <= 5.1, not
  growing consistently with the sample count). Watched by the per-push and nightly jobs.

ARM's DIT bit (data-independent timing) is not available on these runners, so the remaining
hardware question (data-dependent instruction latency without DIT) can only be checked on
dedicated hardware with DIT; this is part of the requested aarch64 audit. The ARM64 timing job
is a regular gate again.

Linking: on Linux, fc links the static OpenSSL with `--exclude-libs,libcrypto.a:libssl.a`, so
executables do not re-export its symbols. Otherwise shared libraries that bring the system
OpenSSL (for example libcurl in bitshares-core) would be bound to the static copy, mixing two
OpenSSL versions in one process. macOS and Windows were reviewed for the same question and need
no linker option:

- macOS: executables and dylibs are linked with the two-level namespace (ld64's default, and fc
  sets neither `-flat_namespace` nor `-undefined dynamic_lookup`). Every undefined symbol of a
  dylib records the library it comes from, so libcurl's `SSL_*` calls bind to the libssl it was
  linked against, whatever the executable exports. Only `DYLD_FORCE_FLAT_NAMESPACE` or
  `DYLD_INSERT_LIBRARIES` (an attacker who controls the environment, outside the threat model)
  change that. The macOS workflow checks the `TWOLEVEL` flag of the test executable.
- Windows (MSVC and MinGW): a PE executable exports only symbols marked `__declspec(dllexport)`
  or listed in a `.def` file, and every import names its DLL. The static OpenSSL is not exported
  and cannot satisfy another DLL's imports. MinGW's automatic export applies to DLLs only, and
  fc is built as a static library.

`pq.hpp`'s serializers are forward-declared in
`fc/io/raw_fwd.hpp`, so `fc::raw::pack` / `unpack` find them whatever the include order.

The constant-time check does not see variable-latency instructions (such as division on
some CPUs) without a patched valgrind, and it does not cover OpenSSL's own code.

Build:

```
scripts/build-openssl-pq.sh $HOME/deps/openssl-pq
git submodule update --init --recursive
cmake -DOPENSSL_ROOT_DIR=$HOME/deps/openssl-pq -DFC_PQ_REQUIRE_PINNED_OPENSSL=ON ..
make fc pq_test && tests/pq_test
```

Still open in fc:

- HQC-128 in the hybrid KEM: NIST has not yet published a draft standard (FIPS 207
  expected); the component id is reserved.
- OSS-Fuzz: the project files are in `oss-fuzz/` (see its README); OSS-Fuzz must accept
  the project, and the maintainers must name the contacts.
- Timing measurements on dedicated, quiet hardware (on ARM64 with and without DIT) in
  addition to shared CI runners.
- FN-DSA once FIPS 206 is final.
- The external audits themselves (two firms, see `AUDIT.md`).

## Planned work

1. `include/fc/crypto/pq.hpp` + `src/crypto/pq_*.cpp`:
   - `enum class pq_scheme : uint8_t`: each scheme has a stable id that never changes.
   - `pq_private_key`: zeroized on destruction, never serialized unencrypted.
   - `pq_public_key`, `pq_signature`.
   - `keygen_from_seed(scheme, seed)`: deterministic, as in FIPS 204 / 205.
   - `sign(digest)`: ML-DSA hedged mode; pure variants only; empty context.
   - `verify(digest, sig)`: **dual verification** with two independent
     implementations; the result counts only if both agree.
   - `commitment()` = `(0x10 + scheme) || SHA3-256(public_key)`, 33 bytes.
   - `recovery_commitment(pk, salt)` = `SHA-256(pk||salt) || SHA3-256(pk||salt)`.
   - `hybrid_kem::encaps / decaps`, using the combiner from the core plan §4.2.
2. Backends:
   - Primary (vendored, pinned): PQ Code Package `mldsa-native` / `mlkem-native`
     (formally verified core routines) and an SLH-DSA reference implementation.
   - Secondary, for dual verification: OpenSSL >= 3.5, pinned to one release (3.5.10) and
     linked statically. It is an independent code base from the PQ Code Package.
   - Whatever OpenSSL version the system has installed must **never** be used for
     consensus verification: version differences could split the chain.
   - Dual verification rule: valid only if both accept. A disagreement is treated as
     invalid and raises an alert; it never halts block production.
   - CMake: `FC_PQ_DUAL_VERIFY=ON` is required for consensus nodes.
3. Serialization: `FC_REFLECT` and `fc::raw::pack` / `unpack`, with exact size checks per
   scheme before any memory is allocated.
4. Assurance:
   - NIST ACVP / KAT vectors and a cross-backend consistency suite.
   - Fuzz targets for every parser.
   - Timing-leak tests for signing.
   - ASan / UBSan CI.
   - External audit before HF-PQ1.
5. Canary keys (core plan §6.9): `canary_public_key(scheme, published_seed)` builds a
   valid public key for which no private key is known (ECDSA via hash-to-curve; ML-DSA
   and SLH-DSA from seed-derived public components), with published test vectors.
6. Cross-architecture determinism: consensus verification uses the portable C paths,
   unless CI proves that the optimised x86-64 / ARM64 paths give identical results on
   random and adversarial inputs.
7. Key derivation: `HKDF-SHA-512(seed, "BTS-PQ/" || scheme || "/" || role || "/" || index)`.
   There are no password-based key generation helpers for PQ keys, except an Argon2id
   wrapper for the light profile.
8. `fc::ecc` stays unchanged so historical blocks still validate.
