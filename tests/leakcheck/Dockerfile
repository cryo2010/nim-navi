# Reproducible environment for navi's leak-check matrix (Valgrind + ASan/UBSan for
# the native backends; a Node heap/fd check for the js backend). Valgrind is
# Linux-only, so this image lets it run from any host, including macOS.
#
#   docker build -f tests/leakcheck/Dockerfile -t navi-leakcheck .
#   docker run --rm navi-leakcheck valgrind asyncdispatch streamdownc
#   docker run --rm navi-leakcheck sanitize sync http1s
#   docker run --rm navi-leakcheck js streamdownc
FROM nimlang/nim:2.2.10@sha256:4018f7a1d6a54d735412678b7a29c02eb453dd9f8a9dad93128681d70c47a60e

RUN apt-get update && apt-get install -y --no-install-recommends \
      valgrind openssl curl ca-certificates \
      libbrotli1 libzstd1 \
      python3 python3-pip python3-venv \
    && rm -rf /var/lib/apt/lists/*

# The js backend calls `new WebSocket(...)`, which only exists in Node >= 22. The base
# image carries Node 24; fail here if a later one does not.
RUN node -e 'process.exit(typeof WebSocket === "function" ? 0 : 1)'

# FastAPI + Hypercorn serve every scenario (plaintext h1 and TLS h1/h2-ALPN).
COPY tests/leakcheck/requirements.txt /tmp/requirements.txt
RUN pip3 install --no-cache-dir --break-system-packages -r /tmp/requirements.txt

WORKDIR /navi
COPY . .
# checksums: navi's MD5/SHA-256 dependency (Digest auth). chronos: the chronos cells.
RUN sh tests/packaging/nimble_deps.sh checksums chronos

# Dispatch: `js <scenario>` -> run-js.sh; otherwise `<mode> <target> <scenario>`.
ENTRYPOINT ["bash", "tests/leakcheck/entry.sh"]
