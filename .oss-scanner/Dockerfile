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

# The image ships exactly the 1.100.0 that rust-toolchain.toml pins. Naming it
# here stops rustup from trying to fetch the pinned file's clippy/rustfmt
# components (CI-only tools) when the network is gone.
ENV RUSTUP_TOOLCHAIN=1.100.0
# Retried: a transient registry or GitHub failure should not fail the whole build.
RUN for attempt in 1 2 3 4 5; do cargo fetch --locked && exit 0; sleep 10; done; exit 1

ENV CARGO_NET_OFFLINE=true

RUN cargo build --locked --workspace --all-targets

RUN cargo test --locked --workspace
