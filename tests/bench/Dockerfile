# Light cross-language benchmark image: Nim + Go + Rust + Node + Python for h1/h2
# cells (no HTTP/3 toolchain, no Caddy). Used when NAVI_PROTO is h1 or h2.
#
#   docker build -f tests/bench/Dockerfile -t navi-bench .
#   docker run --rm -e NAVI_WORKLOAD=requests -e NAVI_PROTO=h2 navi-bench
FROM golang:1.22.12-bookworm@sha256:3d699e4d15d0f8f13c9195c0632a16702b8cbdece2955af1c23b37ae5d55a253 AS go

# The Rust reference client, built here so the image carries no Rust toolchain.
FROM rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS rust-client
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY tests/bench/clients/rust_client ./
RUN cargo build --release --locked

FROM nimlang/nim:2.2.10@sha256:4018f7a1d6a54d735412678b7a29c02eb453dd9f8a9dad93128681d70c47a60e

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential git ca-certificates pkg-config openssl \
      iproute2 python3 python3-pip \
    && rm -rf /var/lib/apt/lists/*

COPY --from=go /usr/local/go /usr/local/go
ENV PATH="/usr/local/go/bin:${PATH}" GOFLAGS=-buildvcs=false GOTOOLCHAIN=local

COPY tests/packaging/nimble_deps.sh /opt/nimble_deps.sh
RUN sh /opt/nimble_deps.sh checksums zippy chronos

# The navi/js and node clients need the global WebSocket of Node >= 22. The base image
# carries Node 24; fail here if a later one does not.
RUN node -e 'process.exit(typeof WebSocket === "function" ? 0 : 1)'
COPY tests/bench/requirements.txt /opt/requirements.txt
RUN pip3 install --no-cache-dir --break-system-packages -r /opt/requirements.txt

WORKDIR /app
COPY src ./src
COPY tests/bench ./tests/bench
COPY --from=rust-client /build/target/release/rust_client \
     ./tests/bench/clients/rust_client/target/release/rust_client

ENTRYPOINT ["bash", "/app/tests/bench/run.sh"]
