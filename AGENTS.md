# AGENTS.md

Guidance for AI coding agents working in this repository (bitshares-fc).

## Language and authorship
- All commits, code comments and Markdown files are written in **English**.
- Commits are authored by the repository owner (pi314x). Do not add AI tools as authors or
  co-authors.

## Build
- CMake project; out-of-source build: `mkdir build && cd build && cmake .. && make -j$(nproc)`.
- Tests are Boost.Test based and live under `tests/`.
- fc requires **OpenSSL >= 3.5** (post-quantum algorithms). Build the pinned release with
  `scripts/build-openssl-pq.sh <prefix>` and configure with `-DOPENSSL_ROOT_DIR=<prefix>`.
  Consensus builds add `-DFC_PQ_REQUIRE_PINNED_OPENSSL=ON`.
- Post-quantum tests: `make pq_test && tests/pq_test` (NIST ACVP vectors and OpenSSL
  cross-checks). Assurance builds (separate build directories, never for nodes):
  `-DFC_SANITIZE=address,undefined`, `-DFC_BUILD_FUZZERS=ON` (Clang),
  `-DFC_PQ_CT_TESTING=ON` (run `pq_ct_test` under valgrind) and
  `-DFC_PQ_FAULT_INJECTION=ON` (`pq_fault_test`); see `POST_QUANTUM.md` and
  `.github/workflows/pq-assurance.yml`. Every change to `src/crypto/pq*` must pass all of
  them, plus `tests/pq_timing_test` (timing leaks) and the pinned determinism digest in
  `pq_test`. Timing test design: build both classes along the same code path, and check a
  fixed-vs-random finding with `pq_timing_test N ablation` (fixed A vs fixed B, null test)
  before calling it a leak; on ARM64 runners repetition of identical data alone changes
  timing. Operations whose time depends on public data by design (ML-DSA rejection
  sampling, SLH-DSA WOTS+ chain lengths) are report-only; valgrind is their gate. If an intended format change alters a pinned known answer, say so explicitly
  in the commit message. Known unrelated failures in `all_tests` without network access:
  `websocket_test`, `websocket_test_with_proxy_header`, `api_tests/login_test`,
  `api_tests/optionals_test`.
- Never modify files under `vendor/mldsa-native`, `vendor/mlkem-native` or
  `vendor/slhdsa-c`. Configure them through `src/crypto/pq/pq_vendor_config.h` and
  `slh_namespace.h`; update them only by moving the pinned submodule commit, with review.

## Ongoing work: post-quantum migration
- Plan: `POST_QUANTUM_MIGRATION.md` in bitshares-core; fc-specific notes in `POST_QUANTUM.md`
  in bitshares-fc.
- Follow NIST standards only: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA),
  FIPS 206 (FN-DSA, once final), SP 800-227 (hybrid KEM), and the NIST IR 8547 timeline.
- Consensus rules: every protocol change must sit behind a hardfork time
  (`libraries/chain/hardfork.d/`) and must not change how historical blocks validate.
- Consensus-critical PQ verification must use the two pinned implementations (vendored PQ
  Code Package and the pinned OpenSSL release), never
  whatever system library version happens to be installed.

## Security rules for agents (AI- and quantum-resilience)
- Never implement cryptographic primitives yourself. Use only the vendored, pinned
  implementations, through `fc::pq` / `fc::ecc`.
- Changes to crypto code, `vendor/`, `libraries/protocol`, `libraries/chain` or
  `hardfork.d` must be marked for **two human reviewers**. Agent-generated changes in
  these areas are drafts until a human has reviewed them.
- Every new key or signature format must carry a scheme id (crypto-agility). Never
  hard-code a single algorithm.
- New hashes in protocol formats must be 256 bits or longer.
- Every parser must enforce size limits before it allocates memory. Add a fuzz target
  for every new deserializer, and list it in `tests/CMakeLists.txt`, in both fuzz loops of
  `.github/workflows/pq-assurance.yml` / `pq-nightly.yml`, and in `oss-fuzz/build.sh`.
- Never log, print or serialize private keys or seeds unencrypted.
