# OSS-Fuzz integration

Project files for continuous fuzzing of fc's post-quantum layer by
[OSS-Fuzz](https://github.com/google/oss-fuzz):

| File | Purpose |
|------|---------|
| `project.yaml` | Project definition: engines (libFuzzer, AFL++, honggfuzz), sanitizers (ASan, UBSan) |
| `Dockerfile` | Build image: base-builder, build tools, fc checkout |
| `build.sh` | Builds the pinned OpenSSL (3.5.10) and the Boost libraries fc links (1.83.0) with the OSS-Fuzz compiler and flags, then the five targets in `tests/fuzz/` into `$OUT` |

The targets are the ones the CI and nightly jobs run (see `POST_QUANTUM.md`): the PQ
deserializers, variant parsing, hybrid KEM `open`, and the differential targets that abort if
the vendored implementations and OpenSSL disagree on a signature verification or an ML-KEM
decapsulation. `FC_FUZZING_ENGINE` (CMake) links them with `$LIB_FUZZING_ENGINE`; the
instrumentation comes from OSS-Fuzz's `CFLAGS` / `CXXFLAGS`. Seed corpora are taken from
`tests/fuzz/corpus/<target>` when that directory exists.

Dependency tarballs are checked against pinned SHA-256 values. Boost and OpenSSL are built from
source because OSS-Fuzz compiles C++ against libc++, which the distribution packages are not
built for. MemorySanitizer is not enabled: it would need every dependency and libc++ built
with MSan.

## Submitting

1. Fill in `primary_contact` (and `auto_ccs`) in `project.yaml`: OSS-Fuzz sends crash reports
   there, so it must be a maintainer address.
2. Copy this directory to `projects/bitshares-fc/` in a fork of google/oss-fuzz and check it:

   ```
   python3 infra/helper.py build_image bitshares-fc
   python3 infra/helper.py build_fuzzers --sanitizer address bitshares-fc
   python3 infra/helper.py check_build bitshares-fc
   python3 infra/helper.py run_fuzzer bitshares-fc fuzz_pq_verify_diff -- -max_total_time=60
   ```
3. Open a pull request against google/oss-fuzz. Acceptance is decided by the OSS-Fuzz team.

## Local check without Docker

`build.sh` also runs on an ordinary Linux machine with Clang, using the OSS-Fuzz environment
variables:

```
export CC=clang CXX=clang++
export CFLAGS="-O1 -fno-omit-frame-pointer -gline-tables-only -fsanitize=address,fuzzer-no-link"
export CXXFLAGS="$CFLAGS" LIB_FUZZING_ENGINE=-fsanitize=fuzzer
export SRC=/path/to/parent-of-bitshares-fc WORK=/tmp/work OUT=/tmp/out
mkdir -p "$WORK" "$OUT" && bash oss-fuzz/build.sh
```

Without `-stdlib=libc++` in `CXXFLAGS`, `FC_OSS_FUZZ_SYSTEM_BOOST=1` uses the installed Boost
instead of building it.
