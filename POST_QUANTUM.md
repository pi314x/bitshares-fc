# Post-Quantum Cryptography in fc

The full migration plan lives in `bitshares-core/POST_QUANTUM_MIGRATION.md`.
This file covers the fc part: the crypto library layer.

## NIST algorithms to provide

| Standard | Algorithm | Parameter sets | Use in BitShares |
|---|---|---|---|
| FIPS 204 | ML-DSA | 44, 65 (87 optional) | Transaction, block and node signatures |
| FIPS 205 | SLH-DSA | SHA2-128s (128f optional) | Owner / cold keys |
| FIPS 206 (draft) | FN-DSA | 512 | Later, once finalised |
| FIPS 203 | ML-KEM | 768 (1024 optional) | Memo encryption, P2P handshake |
| HQC (pending) | HQC | 128 / 192 | Non-lattice KEM, combined with ML-KEM |
| SP 800-227 | Hybrid KEM | ECDH(secp256k1) + ML-KEM-768 | Transition phase |

**Crypto-agility (see core plan §2.1):** Anthropic's Dec 2026 papers show a theoretical,
impractical (> 2^1000 quantum steps per CIRG) quantum attack on structured lattices. ML-DSA
and ML-KEM remain the defaults, but the API must be fully scheme-agile so any single
scheme can be disabled. SLH-DSA and, later, HQC provide a second, non-lattice family.

SP 800-208 stateful schemes (LMS / XMSS) are deliberately excluded: reusing their state by
accident (e.g. a node restored from backup) breaks security.

## Planned work

1. `include/fc/crypto/pq.hpp` + `src/crypto/pq_*.cpp`
   - `enum class pq_scheme : uint8_t { ml_dsa_44 = 1, ml_dsa_65 = 2, slh_dsa_sha2_128s = 3, ... }`
   - `pq_private_key` (zeroized on destruction), `pq_public_key`, `pq_signature`
   - `keygen_from_seed(scheme, seed)` (deterministic, FIPS 204 / 205 seed-based keygen)
   - `sign(digest)` / `verify(digest, sig)`: pure variants only, empty context string
   - `ml_kem_768::keygen / encaps / decaps`, plus a hybrid combiner with ECDH
   - `commitment()` = `0x10 + scheme || SHA3-256(public_key)` (33 bytes, fits `public_key_type`)
2. Backend selection: CMake `FC_PQ_IMPL=vendored|openssl`.
   - `vendored` (required for consensus nodes): a pinned copy under `vendor/` of PQ Code
     Package (`mldsa-native`, `mlkem-native`) or PQClean / liboqs.
   - `openssl`: OpenSSL >= 3.5 native ML-DSA / SLH-DSA / ML-KEM.
3. Serialization: `FC_REFLECT`, `fc::raw::pack` / `unpack` with strict size checks per scheme.
4. Tests (`tests/crypto/pq_test.cpp`): NIST ACVP / KAT vectors, a cross-backend
   consistency check, malformed input, fuzz targets, benchmarks.
5. `fc::ecc` stays unchanged so historical blocks still validate.
