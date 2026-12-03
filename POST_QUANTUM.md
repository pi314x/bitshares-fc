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
   - Secondary, for dual verification: a second, independent implementation, also vendored
     and pinned (e.g. PQClean or libcrux).
   - The system OpenSSL must **never** be used in consensus verification: version
     differences could split the chain. OpenSSL >= 3.5 may be used by wallets and P2P.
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
