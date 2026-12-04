#!/usr/bin/env bash
# Build the pinned OpenSSL release used by fc's post-quantum layer.
#
# OpenSSL >= 3.5 ships ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205).
# fc uses it as the *second, independent* verifier next to the vendored PQ Code
# Package implementations (see POST_QUANTUM.md). Consensus builds must link this
# exact, statically built version and never the system OpenSSL: different OpenSSL
# versions could disagree on edge cases and split the chain.
#
# Usage: scripts/build-openssl-pq.sh [install-prefix]
#        then configure fc with -DOPENSSL_ROOT_DIR=<install-prefix>
set -euo pipefail

OPENSSL_TAG="openssl-3.5.10"       # 3.5 LTS line, supported until April 2030
PREFIX="${1:-$(pwd)/openssl-pq}"
SRC_DIR="${PREFIX}-src"
JOBS="$(nproc 2>/dev/null || echo 2)"

if [ -x "${PREFIX}/bin/openssl" ] && "${PREFIX}/bin/openssl" version | grep -q "${OPENSSL_TAG#openssl-}"; then
   echo "OpenSSL ${OPENSSL_TAG} already installed in ${PREFIX}"
   exit 0
fi

if [ ! -d "${SRC_DIR}/.git" ]; then
   git clone --depth 1 --branch "${OPENSSL_TAG}" https://github.com/openssl/openssl.git "${SRC_DIR}"
fi
cd "${SRC_DIR}"
test "$(git describe --tags --exact-match)" = "${OPENSSL_TAG}"

# Static libraries only, so the binary cannot pick up another libcrypto at run time.
./Configure --prefix="${PREFIX}" --libdir=lib --openssldir="${PREFIX}/ssl" \
            no-shared no-tests no-docs
make -j"${JOBS}"
make install_sw

"${PREFIX}/bin/openssl" version
