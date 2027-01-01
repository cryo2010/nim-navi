# navi's fuzz targets under libFuzzer. Its runtime ships with clang on Linux but not with
# macOS's clang, so this image gives the same run on any host.
#
#   docker build -f tests/fuzz/Dockerfile -t navi-fuzz .
#   docker run --rm -e NAVI_FUZZ_SECONDS=60 navi-fuzz h2conn
#
# Usually driven by `nimble fuzz` (see navi.nimble), which also mounts the corpus. The
# settings are in tests/fuzz/run.sh.
FROM nimlang/nim:2.2.10@sha256:4018f7a1d6a54d735412678b7a29c02eb453dd9f8a9dad93128681d70c47a60e

# libclang-rt-dev carries the compiler-rt runtimes, including libFuzzer's
# (-fsanitize=fuzzer). Debian's `clang` package does not pull it in the way
# Ubuntu's does, so install it explicitly or the fuzzer link fails. lcov is for the
# coverage reports, llvm for the symbols in a stack trace.
RUN apt-get update && apt-get install -y --no-install-recommends \
      clang libclang-rt-dev llvm ca-certificates lcov libbrotli1 libzstd1 zlib1g \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /navi
# Only the dependency script first, so that an edit does not install them again.
COPY tests/packaging/nimble_deps.sh tests/packaging/
# navi's MD5/SHA-256 dependency (Digest auth), and chronos for the target client-chronos.
RUN sh tests/packaging/nimble_deps.sh checksums chronos
COPY . .

ENV NAVI_FUZZ_IMAGE=base
ENTRYPOINT ["bash", "/navi/tests/fuzz/run.sh"]
