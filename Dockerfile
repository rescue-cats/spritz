# syntax=docker/dockerfile:1

FROM rust:1.100-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS builder

ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes" \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes" \
    CC_x86_64_unknown_linux_musl=musl-gcc \
    CC_aarch64_unknown_linux_musl=musl-gcc

WORKDIR /src

RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/*

COPY rust-toolchain.toml ./
RUN MUSL_TARGET="$(uname -m)-unknown-linux-musl" \
    && rustup target add "${MUSL_TARGET}" \
    && echo "${MUSL_TARGET}" > /tmp/musl-target

# Cache dependency compilation across all workspace crates first
COPY Cargo.toml Cargo.lock ./
COPY crates/spritz-proto/Cargo.toml crates/spritz-proto/Cargo.toml
COPY crates/spritz/Cargo.toml crates/spritz/Cargo.toml
COPY crates/spritz-cloud/Cargo.toml crates/spritz-cloud/Cargo.toml
RUN mkdir -p crates/spritz-proto/src crates/spritz/src crates/spritz-cloud/src \
    && echo '' > crates/spritz-proto/src/lib.rs \
    && echo 'fn main() {}' > crates/spritz/src/main.rs \
    && echo '' > crates/spritz/src/lib.rs \
    && echo 'fn main() {}' > crates/spritz-cloud/src/main.rs \
    && cargo build --workspace --release --locked --target "$(cat /tmp/musl-target)" \
    && rm -rf crates/spritz-proto/src crates/spritz/src crates/spritz-cloud/src

# Copy full workspace source + curated jails and build fully static musl release binaries
ARG SPRITZ_VERSION=""
ENV SPRITZ_VERSION=${SPRITZ_VERSION}
COPY jails ./jails
COPY crates ./crates
RUN MUSL_TARGET="$(cat /tmp/musl-target)" \
    && touch crates/spritz-proto/src/lib.rs crates/spritz/src/main.rs crates/spritz/src/lib.rs crates/spritz-cloud/src/main.rs \
    && cargo build --workspace --release --locked --target "${MUSL_TARGET}" \
    && cp "/src/target/${MUSL_TARGET}/release/spritz" /usr/local/bin/spritz \
    && cp "/src/target/${MUSL_TARGET}/release/spritz-cloud" /usr/local/bin/spritz-cloud \
    && chmod 0755 /usr/local/bin/spritz /usr/local/bin/spritz-cloud

# Test stage: runs full workspace unit/integration/exploit test suite in release mode on the static musl target
FROM builder AS tester
COPY spritz.toml.example ./spritz.toml.example
COPY cloud.toml.example ./cloud.toml.example
RUN cargo test --workspace --release --locked --target "$(cat /tmp/musl-target)"

# Cross-compilation stage: builds fully static Linux musl release binaries (x86_64 & aarch64)
FROM rust:1.100-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS cross-builder

ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes" \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes" \
    CC_x86_64_unknown_linux_musl=musl-gcc \
    CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc

WORKDIR /src

RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools gcc-aarch64-linux-gnu libc6-dev-arm64-cross \
    && rm -rf /var/lib/apt/lists/*

COPY rust-toolchain.toml ./
RUN rustup target add \
        x86_64-unknown-linux-musl \
        aarch64-unknown-linux-musl

COPY Cargo.toml Cargo.lock ./
COPY jails ./jails
COPY crates ./crates

ARG SPRITZ_VERSION=""
ENV SPRITZ_VERSION=${SPRITZ_VERSION}
ARG TARGETS="x86_64-unknown-linux-musl aarch64-unknown-linux-musl"

RUN set -eu; \
    mkdir -p /out; \
    for target in ${TARGETS}; do \
      echo "==> Building static musl release binaries for ${target}..."; \
      cargo build --workspace --release --locked --target "${target}"; \
      mkdir -p "/out/${target}"; \
      cp "/src/target/${target}/release/spritz" "/out/${target}/spritz"; \
      cp "/src/target/${target}/release/spritz-cloud" "/out/${target}/spritz-cloud"; \
      chmod 0755 "/out/${target}/spritz" "/out/${target}/spritz-cloud"; \
    done

# Minimal Alpine runtime image with nftables (runs the standalone static musl spritz core binary)
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime

RUN apk add --no-cache nftables

COPY --from=builder /usr/local/bin/spritz /usr/local/bin/spritz
COPY spritz.toml.example /etc/spritz/spritz.toml.example
COPY jails/ /usr/share/spritz/jails/

ENTRYPOINT ["/usr/local/bin/spritz"]
CMD ["run", "-c", "/etc/spritz/spritz.toml"]

# Zero-capability Alpine runtime image for spritz-cloud (unprivileged HTTPS feed sync & webhooks)
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime-cloud

RUN apk add --no-cache ca-certificates \
    && addgroup -S -g 10001 spritz \
    && adduser -S -u 10001 -G spritz -H -s /sbin/nologin spritz-cloud \
    && install -d -m 0750 -o spritz-cloud -g spritz /var/lib/spritz/feeds /run/spritz

COPY --from=builder /usr/local/bin/spritz-cloud /usr/local/bin/spritz-cloud
COPY cloud.toml.example /etc/spritz/cloud.toml.example

USER spritz-cloud:spritz
ENTRYPOINT ["/usr/local/bin/spritz-cloud"]
CMD ["run", "-c", "/etc/spritz/cloud.toml"]

# E2E & benchmark harness image: stays on debian:bookworm-slim for apples-to-apples nftables comparisons against fail2ban & CrowdSec
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS e2e

RUN apt-get update \
    && apt-get install -y --no-install-recommends nftables iproute2 ca-certificates python3 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /usr/local/bin/spritz /usr/local/bin/spritz
COPY --from=builder /usr/local/bin/spritz-cloud /usr/local/bin/spritz-cloud
COPY spritz.toml.example /etc/spritz/spritz.toml.example
COPY cloud.toml.example /etc/spritz/cloud.toml.example

ENTRYPOINT ["/usr/local/bin/spritz"]
CMD ["run", "-c", "/etc/spritz/spritz.toml"]
