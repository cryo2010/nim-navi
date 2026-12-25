# HTTP/3 toolchain for navi's transport bring-up: OpenSSL 3.5 (client QUIC API),
# nghttp3 (HTTP/3 + QPACK), ngtcp2 (QUIC + the OpenSSL crypto binding), Nim, and
# Caddy as a zero-config live h3 origin. This image lets us write and verify the
# ngtcp2/nghttp3 FFI against real headers and a real server before it lands in
# src/navi/backend/quic.nim.
#
#   docker build -f tests/interop/http3/Dockerfile -t navi-h3 .
#   docker run --rm navi-h3            # starts Caddy (h3) and runs the probe
#
# Every input is pinned, because the job that runs this image gates merges: base images
# by digest, the C libraries by commit, the Python and Nim packages by exact version. To
# move one, change it here and rerun the image. (Debian's own packages are not pinned;
# within a stable release they only take fixes.)
FROM nimlang/nim:2.2.10@sha256:4018f7a1d6a54d735412678b7a29c02eb453dd9f8a9dad93128681d70c47a60e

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

# A zero-config HTTP/3 origin for the probe to dial.
COPY --from=caddy:2.11.4@sha256:844f60b64e4724a5aa8245e019dace0d3f199f7433ce6c57676cb30a920dbad9 /usr/bin/caddy /usr/bin/caddy

# aioquic: a scriptable QUIC stack, used for the one peer Caddy cannot be -- a
# listener that completes the handshake and selects no ALPN protocol at all, which is
# what the #445 gate is about (tests/interop/http3/noalpn_server.py), and the origins
# with defective certificates (verify_server.py). Its dependencies are listed in full,
# hence --no-deps.
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-pip \
 && pip3 install --no-cache-dir --break-system-packages --no-deps \
      aioquic==1.3.0 attrs==26.1.0 certifi==2026.7.22 cffi==2.1.1 \
      cryptography==50.0.2 pycparser==3.0 pylsqpack==0.3.24 pyOpenSSL==26.4.0 \
      service-identity==26.1.0 \
 && rm -rf /var/lib/apt/lists/*

ENV PKG_CONFIG_PATH=$OSSL/lib/pkgconfig:$NGHTTP3/lib/pkgconfig:$NGTCP2/lib/pkgconfig
ENV LD_LIBRARY_PATH=$OSSL/lib:$NGHTTP3/lib:$NGTCP2/lib

WORKDIR /navi
COPY . .
# nimble's own cache of the Nim release list, so it does not ask nim-lang.org and wait
# 20 s per package when that site is down. It lists only the Nim this image has.
RUN mkdir -p /root/.nimble \
    && printf '[{"version":"2.2.10"}]\n' > /root/.nimble/official-nim-releases.json
# Dependencies first, so chronos finds them satisfied. The directory name nimble gives a
# package ends in a hash of its contents: listing them checks the versions and the bytes.
RUN nimble install -y checksums@0.2.2 unittest2@0.3.1 results@0.5.1 stew@0.7.0 \
      bearssl@0.2.15 httputils@0.6.0 chronos@4.6.0 \
 && cd ~/.nimble/pkgs2 && ls -d \
      checksums-0.2.2-6357ab195ec23e0e0a54d4d8b5e0212456bf899e \
      unittest2-0.3.1-eb89cf1b7c057b6963482873e112695089c0e54b \
      results-0.5.1-a9c011f74bc9ed5c91103917b9f382b12e82a9e7 \
      stew-0.7.0-7901f172488133eb3bfd24e4a0204840ed12c24d \
      bearssl-0.2.15-cf0dda3ff528136291ece46a30c6f31840c33add \
      httputils-0.6.0-f9b3c4d8e8b90cdb96003469977dae890c10b437 \
      chronos-4.6.0-9399c2664ead862fefef8b75a6956e5f5f68d5ab

ENTRYPOINT ["bash", "tests/interop/http3/run.sh"]
