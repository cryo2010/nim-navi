# Valgrind leak check for navi's TLS client path. Valgrind is Linux-only, so this
# image gives a reproducible environment to run it from any host (including macOS).
#
#   docker build -f tests/valgrind/Dockerfile -t navi-valgrind .
#   docker run --rm navi-valgrind
FROM nimlang/nim:2.2.10@sha256:4018f7a1d6a54d735412678b7a29c02eb453dd9f8a9dad93128681d70c47a60e

RUN apt-get update && apt-get install -y --no-install-recommends \
      valgrind nghttp2-server openssl libbrotli1 libzstd1 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /navi
COPY . .
RUN sh tests/packaging/nimble_deps.sh checksums   # navi's MD5/SHA-256 dependency (Digest auth)

ENTRYPOINT ["bash", "tests/valgrind/run.sh"]
