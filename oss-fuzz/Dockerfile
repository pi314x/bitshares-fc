# OSS-Fuzz build image for bitshares-fc (see README.md).
FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y --no-install-recommends \
        autoconf automake libtool pkg-config make perl zlib1g-dev python3-pip && \
    pip3 install --no-cache-dir "cmake>=3.24,<4"
# Boost and OpenSSL are built from source in build.sh with the OSS-Fuzz compiler and flags
# (libc++), so the system packages cannot be used. Versions are pinned and checksummed there.
RUN git clone --recursive --depth 1 https://github.com/bitshares/bitshares-fc $SRC/bitshares-fc
WORKDIR $SRC/bitshares-fc
COPY build.sh $SRC/
