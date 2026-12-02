# Build and test image for the OSS Scanner. Mirrors the CI build-and-test job
# (cargo build / cargo test --workspace --locked); everything the build and the
# tests need is fetched before CARGO_NET_OFFLINE is set.
FROM rust:1.100.0-trixie

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential ca-certificates clang cmake git pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY . /src
WORKDIR /src

ARG CARGO_BUILD_JOBS=4
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS} \
    RUSTFLAGS="-C force-frame-pointers=yes"

# rust-toolchain.toml pins 1.100.0 with clippy and rustfmt; install them now
# so cargo does not try to reach rustup once the network is gone.
RUN rustup show active-toolchain || rustup toolchain install
RUN cargo fetch --locked

ENV CARGO_NET_OFFLINE=true

RUN cargo build --locked --workspace --all-targets

RUN cargo test --locked --workspace
