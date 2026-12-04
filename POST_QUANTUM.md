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
  - `fc::raw` and variant serialization with exact size checks before allocation.
  - `kem::` ML-KEM-1024: keygen, encapsulation with the FIPS 203 key check, decapsulation.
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
    canaries.

Build:

```
scripts/build-openssl-pq.sh $HOME/deps/openssl-pq
git submodule update --init --recursive
cmake -DOPENSSL_ROOT_DIR=$HOME/deps/openssl-pq -DFC_PQ_REQUIRE_PINNED_OPENSSL=ON ..
make fc pq_test && tests/pq_test
```

Still open in fc:

- Hybrid KEM combiner (X25519 + ML-KEM-1024 [+ HQC] -> HKDF-SHA-512, SP 800-227) for memos
  and P2P; HQC once NIST publishes the standard.
- ECDSA canary keys via hash-to-curve.
- Fuzz targets for the parsers; ASan / UBSan and cross-architecture CI.
- Timing-leak tests; test of the dual-verify disagreement path with a fault-injection
  build.
- Argon2id wrapper (light profile); FN-DSA once FIPS 206 is final.
- External audit before HF-PQ1.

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
