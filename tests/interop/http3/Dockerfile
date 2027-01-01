# HTTP/3 toolchain for navi's transport bring-up: OpenSSL 3.5 (client QUIC API),
# nghttp3 (HTTP/3 + QPACK), ngtcp2 (QUIC + the OpenSSL crypto binding), Nim, and
# Caddy as a zero-config live h3 origin. This image lets us write and verify the
# ngtcp2/nghttp3 FFI against real headers and a real server before it lands in
# src/navi/backend/quic.nim.
#
#   docker build -f tests/interop/http3/Dockerfile -t navi-h3 .
#   docker run --rm navi-h3            # starts Caddy (h3) and runs the probe
#
# A stage of its own (`--target fuzz`) is the image of the HTTP/3 fuzz target, which needs
# the same libraries and clang: tests/fuzz/README.md.
#
# Every input is pinned, because the job that runs this image gates merges: base images
# by digest, the C libraries and Nim packages by commit, the Python ones by hash. How each
# is moved: "Pinned inputs" in TESTING.md. (Debian's own packages are not pinned; within a
# stable release they only take fixes.)
FROM caddy:2.11.9@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7 AS caddy

FROM nimlang/nim:2.2.10@sha256:4018f7a1d6a54d735412678b7a29c02eb453dd9f8a9dad93128681d70c47a60e AS toolchain

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential git ca-certificates pkg-config curl \
      autoconf automake libtool \
    && rm -rf /var/lib/apt/lists/*

ENV OSSL=/opt/ossl NGHTTP3=/opt/nghttp3 NGTCP2=/opt/ngtcp2

# OpenSSL 3.5.x: the client QUIC API that ngtcp2's crypto_ossl binding requires.
# (QUIC is built by default in 3.5, so no extra Configure flag.)
# openssl-3.5 branch, 2026-08-13.
ARG OPENSSL_COMMIT=701178f81421442a622da7df23029feb8d138374
RUN git init -q /src/openssl && cd /src/openssl \
 && git fetch --depth 1 https://github.com/openssl/openssl "$OPENSSL_COMMIT" \
 && git checkout -q FETCH_HEAD \
 && ./Configure --prefix=$OSSL --libdir=lib \
 && make -j"$(nproc)" && make install_sw \
 && rm -rf /src/openssl

# nghttp3: HTTP/3 framing + QPACK.
# main, 2026-08-09.
ARG NGHTTP3_COMMIT=e4988cdb1ca9c5bfb2a591a5b132ddcadf5c739a
RUN git init -q /src/nghttp3 && cd /src/nghttp3 \
 && git fetch --depth 1 https://github.com/ngtcp2/nghttp3 "$NGHTTP3_COMMIT" \
 && git checkout -q FETCH_HEAD \
 && git submodule update --init --recursive --depth 1 \
 && autoreconf -i \
 && ./configure --prefix=$NGHTTP3 --enable-lib-only \
 && make -j"$(nproc)" && make install \
 && rm -rf /src/nghttp3

# ngtcp2: QUIC transport + the libngtcp2_crypto_ossl binding (built when it finds
# an OpenSSL >= 3.5 via pkg-config).
# main, 2026-09-26.
ARG NGTCP2_COMMIT=a4925d70647b75286b28c37be260de3729c2de3d
RUN git init -q /src/ngtcp2 && cd /src/ngtcp2 \
 && git fetch --depth 1 https://github.com/ngtcp2/ngtcp2 "$NGTCP2_COMMIT" \
 && git checkout -q FETCH_HEAD \
 && git submodule update --init --recursive --depth 1 \
 && autoreconf -i \
 && PKG_CONFIG_PATH=$OSSL/lib/pkgconfig ./configure --prefix=$NGTCP2 \
      --enable-lib-only --with-openssl \
 && make -j"$(nproc)" && make install \
 && rm -rf /src/ngtcp2

ENV PKG_CONFIG_PATH=$OSSL/lib/pkgconfig:$NGHTTP3/lib/pkgconfig:$NGTCP2/lib/pkgconfig
ENV LD_LIBRARY_PATH=$OSSL/lib:$NGHTTP3/lib:$NGTCP2/lib

WORKDIR /navi

# The fuzz target. Its runtime is clang's (see tests/fuzz/Dockerfile); lcov and llvm are for
# the coverage reports and the symbols in a stack trace.
FROM toolchain AS fuzz
RUN apt-get update && apt-get install -y --no-install-recommends \
      clang libclang-rt-dev llvm lcov \
    && rm -rf /var/lib/apt/lists/*
COPY . .
ENV NAVI_FUZZ_IMAGE=h3
ENTRYPOINT ["bash", "/navi/tests/fuzz/run.sh"]

# The interop image: the last stage, so that it is the one a plain build makes.
FROM toolchain
# A zero-config HTTP/3 origin for the probe to dial.
COPY --from=caddy /usr/bin/caddy /usr/bin/caddy

# aioquic: a scriptable QUIC stack, used for the one peer Caddy cannot be -- a
# listener that completes the handshake and selects no ALPN protocol at all, which is
# what the #445 gate is about (tests/interop/http3/noalpn_server.py), and the origins
# with defective certificates (verify_server.py).
COPY tests/interop/http3/requirements.txt /tmp/requirements.txt
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-pip \
 && pip3 install --no-cache-dir --break-system-packages -r /tmp/requirements.txt \
 && rm -rf /var/lib/apt/lists/*

COPY . .
RUN sh tests/packaging/nimble_deps.sh checksums chronos

ENTRYPOINT ["bash", "tests/interop/http3/run.sh"]
