# fc::pq external audit package

This document prepares the external audit that the migration plan requires before
HF-PQ1 (bitshares-core `POST_QUANTUM_MIGRATION.md`, sections 7 and 9: two independent
firms). It defines scope, assumptions, invariants and how to build and test. It is not an
audit and does not replace one.

## 1. Scope

In scope (fc repository, branch `claude/post-quantum-migration-plan-7igkwy`):

| Path | Content |
|---|---|
| `include/fc/crypto/pq.hpp` | Public API, wire formats, strict parsers |
| `src/crypto/pq.cpp` | Wrappers, dual verification, hybrid KEM, ECDH, Argon2id, canaries |
| `src/crypto/pq/*` | Vendor build glue: configuration, namespacing, monolithic builds |
| `CMakeLists.txt` (PQ section) | Build options, OpenSSL pinning, consensus-build guards |
| `scripts/build-openssl-pq.sh` | Pinned OpenSSL build |

Pinned dependencies (review of the integration, and of upstream assurance evidence; a full
re-audit of upstream code is optional):

| Component | Version | Role |
|---|---|---|
| PQ Code Package `mldsa-native` | v2.1.0 | Primary ML-DSA |
| PQ Code Package `mlkem-native` | v2.1.0 | Primary ML-KEM |
| PQ Code Package `slhdsa-c` | `dbfe42e6` | Primary SLH-DSA |
| OpenSSL | 3.5.10 (static) | Second verifier; HKDF, SHA-3, AES-GCM, ECDH, Argon2id, RNG |
| secp256k1-zkp (existing) | as vendored | Point validation, legacy ECDSA |

Out of scope: bitshares-core consensus rules (separate audits per hardfork), wallets.

## 2. Security goals

1. A PQ signature is accepted only if both independent implementations accept it; any
   disagreement makes it invalid, is counted (`verifier_disagreement_count`) and logged,
   and never crashes or stalls the process.
2. Verification is deterministic across platforms and compilers (pinned digest test on
   x86-64 and ARM64; portable C paths only).
3. Parsers accept exactly one encoding per value, enforce exact sizes before allocating,
   and never read out of bounds.
4. Secret-dependent operations (key generation, signing, decapsulation, ECDH) run in
   constant time with respect to secrets; secrets are wiped after use.
5. Hybrid KEM: the derived key stays secret if either component holds; components cannot be
   stripped or reordered (downgrade); ciphertext, KEM ciphertexts and the recipient key are
   bound into the key; AES-GCM nonces never repeat under one key.
6. Light profile: password-derived seeds require Argon2id with at least 256 MiB, t = 3, and
   an entropy floor of 80 bits.
7. Test-only builds (fault injection, constant-time annotations, sanitizers, fuzzers) can
   never be combined with a consensus build.

## 3. Questions for the auditors

- Is the hybrid combiner (`detail::hybrid_combine`) sound per SP 800-227 / SP 800-56C, in
  particular the binding of ECDH (not a KEM in the IND-CCA sense) via the ciphertext and the
  recipient commitment in the HKDF info?
- Canary keys: are the ML-DSA / SLH-DSA canaries (SHAKE256 of a published seed as the whole
  public key) and the try-and-increment ECDSA canary free of known private keys and at least
  as hard to forge as real keys (plan section 6.14 asks for this confirmation)?
- Dual verification: can an input make one implementation accept while the other rejects
  in a way that is not caught (e.g. through context strings, lengths, or encoding)?
- SLH-DSA key generation from a 32-byte seed via HKDF-SHA-512 (`from_seed`): acceptable
  deviation from FIPS 205 key generation, which takes three independent n-byte values?
- Is `estimate_password_entropy_bits` a meaningful floor, or should a dictionary check be
  mandatory in fc?
- Residual timing risks: OpenSSL BIGNUM handling of the ECDH scalar; the valgrind check does
  not cover OpenSSL.

## 4. Known limitations and findings so far

- `fc::unsigned_int` accepts overlong varints (found by fuzzing). PQ types use a strict
  reader; legacy types are unchanged because historical data depends on them.
- `fc::ecc::private_key::get_shared_secret` (legacy memo ECDH, P2P sockets) used the
  variable-time `secp256k1_ecmult` with the secret scalar (detected by the timing test).
  Fixed: it now calls the constant-time `ecdh_shared_secret`, which returns the same value
  (checked against the former routine for 500 random key pairs and a fixed known answer), so
  old memos, wallets and peers stay compatible. The timing test gates it.
- HQC is reserved but not implemented (no NIST draft yet).
- The ML-KEM timing test varies only the implicit-rejection secret z; varying the seed d
  also varies the public rho, whose rejection sampling legitimately takes variable time.
- Fuzzing so far: CI minutes per target plus a nightly 30-minute run per target. OSS-Fuzz
  project files are ready in `oss-fuzz/` (build checked locally with the OSS-Fuzz
  environment variables); continuous fuzzing starts once OSS-Fuzz accepts the project.
- Static OpenSSL symbols were re-exported by executables, so shared libraries that load the
  system OpenSSL (libcurl in bitshares-core) could be bound to the static copy. Fixed on
  Linux with `--exclude-libs,libcrypto.a:libssl.a`. macOS (two-level namespace) and Windows
  (explicit PE exports, imports bound to their DLL) were reviewed and are not affected; see
  POST_QUANTUM.md, "Linking".
- Timing differences on ARM64 runners (ML-KEM fixed vs random z, SLH-DSA fixed vs random
  key; x86-64 clean). Analysed (see POST_QUANTUM.md): the ML-KEM effect was a measurement
  artifact (different construction paths of the two classes, fixed); the SLH-DSA effect is the
  by-design dependence of WOTS+ signing on public values (the case is now report-only, valgrind
  is the gate); repeating identical data is measurably faster on these runners, even for
  memcpy. DIT is not available there. Auditors are still asked to include an aarch64 review
  (compiled code, behaviour with and without DIT, on dedicated hardware).
- `uia_tests` / `cli_test` fixtures in bitshares-core failed intermittently with "Address
  already in use": the P2P node checked the port with a temporary server and then bound the
  real one, a documented race. Fixed in core (the real bind is retried, then falls back as the
  check already did).
- The PQ serializers were found by `fc::raw::pack` / `unpack` only if `pq.hpp` was included
  before `fc/io/raw.hpp` (otherwise a compile error, never a silent fallback). Fixed by
  forward declarations in `fc/io/raw_fwd.hpp`.

## 5. Build and test

```
scripts/build-openssl-pq.sh $HOME/openssl-pq
git submodule update --init --recursive
cmake -S . -B build -DOPENSSL_ROOT_DIR=$HOME/openssl-pq -DFC_PQ_REQUIRE_PINNED_OPENSSL=ON
make -C build pq_test pq_timing_test
build/tests/pq_test                     # ACVP vectors, cross-checks, determinism digest
build/tests/pq_timing_test 20000        # dudect-style timing test, exit 1 on a leak
```

Assurance builds (each in its own build directory): `-DFC_SANITIZE=address,undefined`,
`-DFC_BUILD_FUZZERS=ON` (Clang), `-DFC_PQ_CT_TESTING=ON` (run `pq_ct_test` under
`valgrind --error-exitcode=1`), `-DFC_PQ_FAULT_INJECTION=ON` (`pq_fault_test`). CI:
`.github/workflows/pq-assurance.yml` (every push) and `pq-nightly.yml` (nightly).

## 6. Deliverables expected from each firm

Findings with severity, proof-of-concept inputs added as regression tests and fuzz corpus
entries, an assessment of each goal in section 2, and answers to section 3. Findings are
fixed and re-reviewed before the go/no-go gate of HF-PQ1.
