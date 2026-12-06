#!/bin/bash -eu
# OSS-Fuzz build script for bitshares-fc: builds the pinned OpenSSL and the needed Boost
# libraries with $CC / $CXX and the OSS-Fuzz flags, then fc's fuzz targets (tests/fuzz),
# linked with $LIB_FUZZING_ENGINE, into $OUT. Each target gets a seed corpus from
# tests/fuzz/corpus/<target> if present.
#
# Also runs outside OSS-Fuzz for a local check (see README.md): set CC, CXX, CFLAGS,
# CXXFLAGS, LIB_FUZZING_ENGINE, SRC, WORK and OUT; FC_OSS_FUZZ_SYSTEM_BOOST=1 skips the
# Boost build and uses the system Boost (only valid without -stdlib=libc++).
set -euo pipefail

OPENSSL_TAG=openssl-3.5.10
OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
BOOST_VERSION=1.83.0
BOOST_SHA256=c0685b68dd44cc46574cce86c4e17c0f611b15e195be9848dfd0769a0a207628
JOBS=$(nproc)
DEPS="$WORK/deps"
mkdir -p "$DEPS"

fetch() {   # fetch <url> <sha256> <file>
   [ -f "$3" ] || curl -fsSL --retry 3 -o "$3" "$1"
   echo "$2  $3" | sha256sum -c -
}

# --- OpenSSL (static, as in scripts/build-openssl-pq.sh) ---
if [ ! -f "$DEPS/openssl/lib/libcrypto.a" ]; then
   fetch "https://github.com/openssl/openssl/releases/download/$OPENSSL_TAG/$OPENSSL_TAG.tar.gz" \
         "$OPENSSL_SHA256" "$WORK/$OPENSSL_TAG.tar.gz"
   rm -rf "$WORK/$OPENSSL_TAG" && tar -xzf "$WORK/$OPENSSL_TAG.tar.gz" -C "$WORK"
   ( cd "$WORK/$OPENSSL_TAG" &&
     ./Configure --prefix="$DEPS/openssl" --libdir=lib no-shared no-tests no-docs no-module \
                 CC="$CC" CFLAGS="$CFLAGS" &&
     make -j"$JOBS" build_libs && make install_dev )
fi

# --- Boost (only the libraries fc links) ---
if [ "${FC_OSS_FUZZ_SYSTEM_BOOST:-0}" != 1 ] && [ ! -f "$DEPS/boost/lib/libboost_system.a" ]; then
   b="boost_${BOOST_VERSION//./_}"
   fetch "https://archives.boost.io/release/$BOOST_VERSION/source/$b.tar.gz" \
         "$BOOST_SHA256" "$WORK/$b.tar.gz"
   rm -rf "$WORK/$b" && tar -xzf "$WORK/$b.tar.gz" -C "$WORK"
   ( cd "$WORK/$b" &&
     ./bootstrap.sh --with-toolset=clang \
        --with-libraries=coroutine,thread,date_time,filesystem,system,program_options,chrono,test,context,iostreams,regex &&
     ./b2 -j"$JOBS" --prefix="$DEPS/boost" toolset=clang link=static \
        variant=release threading=multi -sNO_BZIP2=1 -sNO_ZSTD=1 -sNO_LZMA=1 \
        "cflags=$CFLAGS" "cxxflags=$CXXFLAGS" "linkflags=$CXXFLAGS" install )
fi
boost_args=()
if [ "${FC_OSS_FUZZ_SYSTEM_BOOST:-0}" != 1 ]; then
   boost_args=( -DBOOST_ROOT="$DEPS/boost" -DBoost_NO_SYSTEM_PATHS=ON -DBoost_USE_STATIC_LIBS=ON )
fi

# --- fc and its fuzz targets ---
targets="fuzz_pq_unpack fuzz_pq_verify_diff fuzz_mlkem_decaps_diff fuzz_hybrid_open fuzz_pq_variant"
cmake -S "$SRC/bitshares-fc" -B "$WORK/fc" -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_C_COMPILER="$CC" -DCMAKE_CXX_COMPILER="$CXX" \
      -DCMAKE_C_FLAGS="$CFLAGS" -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
      -DOPENSSL_ROOT_DIR="$DEPS/openssl" -DOPENSSL_USE_STATIC_LIBS=ON "${boost_args[@]}" \
      -DFC_BUILD_FUZZERS=ON -DFC_FUZZING_ENGINE="$LIB_FUZZING_ENGINE"
# shellcheck disable=SC2086
make -C "$WORK/fc" -j"$JOBS" $targets

for t in $targets; do
   cp "$WORK/fc/tests/$t" "$OUT/"
   corpus="$SRC/bitshares-fc/tests/fuzz/corpus/$t"
   if [ -d "$corpus" ]; then
      ( cd "$corpus" && zip -q -r "$OUT/${t}_seed_corpus.zip" . )
   fi
   printf '[libfuzzer]\nrss_limit_mb = 4096\ntimeout = 30\n' > "$OUT/$t.options"
done
