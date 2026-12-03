# syntax=docker/dockerfile:1

FROM rust:1.100-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS builder

ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes" \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes" \
    CC_x86_64_unknown_linux_musl=musl-gcc \
    CC_aarch64_unknown_linux_musl=musl-gcc

WORKDIR /src

RUN rm -f /etc/apt/apt.conf.d/docker-clean \
    && echo 'Binary::apt::APT::Keep-Downloaded-Packages "true";' > /etc/apt/apt.conf.d/keep-cache
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get update \
    && apt-get install -y --no-install-recommends musl-tools

COPY rust-toolchain.toml ./
RUN MUSL_TARGET="$(uname -m)-unknown-linux-musl" \
    && rustup target add "${MUSL_TARGET}" \
    && echo "${MUSL_TARGET}" > /tmp/musl-target

# Cache dependency compilation across all workspace crates first
COPY Cargo.toml Cargo.lock ./
COPY crates/spritz-proto/Cargo.toml crates/spritz-proto/Cargo.toml
COPY crates/spritz/Cargo.toml crates/spritz/Cargo.toml
COPY crates/spritz-cloud/Cargo.toml crates/spritz-cloud/Cargo.toml
RUN --mount=type=cache,id=spritz-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=spritz-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=spritz-target-native,target=/src/target,sharing=locked \
    mkdir -p crates/spritz-proto/src crates/spritz/src crates/spritz-cloud/src \
    && echo '' > crates/spritz-proto/src/lib.rs \
    && echo 'fn main() {}' > crates/spritz/src/main.rs \
    && echo '' > crates/spritz/src/lib.rs \
    && echo 'fn main() {}' > crates/spritz-cloud/src/main.rs \
    && cargo build --workspace --release --locked --target "$(cat /tmp/musl-target)" \
    && rm -rf crates/spritz-proto/src crates/spritz/src crates/spritz-cloud/src

# Copy full workspace source + curated jails and build fully static musl release binaries
COPY jails ./jails
COPY crates ./crates
ARG SPRITZ_VERSION=""
ENV SPRITZ_VERSION=${SPRITZ_VERSION}
RUN --mount=type=cache,id=spritz-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=spritz-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=spritz-target-native,target=/src/target,sharing=locked \
    MUSL_TARGET="$(cat /tmp/musl-target)" \
    && touch crates/spritz-proto/src/lib.rs crates/spritz/src/main.rs crates/spritz/src/lib.rs crates/spritz-cloud/src/main.rs \
    && cargo build --workspace --release --locked --target "${MUSL_TARGET}" \
    && cp "/src/target/${MUSL_TARGET}/release/spritz" /usr/local/bin/spritz \
    && cp "/src/target/${MUSL_TARGET}/release/spritz-cloud" /usr/local/bin/spritz-cloud \
    && chmod 0755 /usr/local/bin/spritz /usr/local/bin/spritz-cloud

# Lint stage: runs rustfmt and clippy directly without triggering a full LTO musl release build
FROM rust:1.100-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS lint
WORKDIR /src
COPY rust-toolchain.toml ./
RUN rustc --version && cargo fmt --version && cargo clippy --version
COPY Cargo.toml Cargo.lock ./
COPY jails ./jails
COPY crates ./crates
RUN --mount=type=cache,id=spritz-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=spritz-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=spritz-target-lint,target=/src/target,sharing=locked \
    cargo fmt --all -- --check \
    && cargo clippy --all-targets --locked -- -D warnings

# Test stage: runs full workspace unit/integration/exploit test suite in release mode on the static musl target
FROM builder AS tester
COPY spritz.toml.example ./spritz.toml.example
COPY cloud.toml.example ./cloud.toml.example
RUN --mount=type=cache,id=spritz-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=spritz-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=spritz-target-native,target=/src/target,sharing=locked \
    cargo test --workspace --release --locked --target "$(cat /tmp/musl-target)"

# Cross-compilation stage: builds fully static Linux musl release binaries (x86_64 & aarch64)
FROM --platform=$BUILDPLATFORM rust:1.100-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS cross-builder
ARG BUILDARCH

ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes" \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes" \
    CC_x86_64_unknown_linux_musl=/usr/local/bin/cc-x86_64 \
    CC_aarch64_unknown_linux_musl=/usr/local/bin/cc-aarch64

WORKDIR /src

RUN rm -f /etc/apt/apt.conf.d/docker-clean \
    && echo 'Binary::apt::APT::Keep-Downloaded-Packages "true";' > /etc/apt/apt.conf.d/keep-cache
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    set -eu; \
    apt-get update; \
    if [ "${BUILDARCH}" = "arm64" ]; then \
      apt-get install -y --no-install-recommends musl-tools gcc-x86-64-linux-gnu libc6-dev-amd64-cross; \
      ln -sf /usr/bin/x86_64-linux-gnu-gcc /usr/local/bin/cc-x86_64; \
      ln -sf /usr/bin/musl-gcc /usr/local/bin/cc-aarch64; \
    else \
      apt-get install -y --no-install-recommends musl-tools gcc-aarch64-linux-gnu libc6-dev-arm64-cross; \
      ln -sf /usr/bin/musl-gcc /usr/local/bin/cc-x86_64; \
      ln -sf /usr/bin/aarch64-linux-gnu-gcc /usr/local/bin/cc-aarch64; \
    fi

COPY rust-toolchain.toml ./
RUN rustup target add \
        x86_64-unknown-linux-musl \
        aarch64-unknown-linux-musl

ARG TARGETS="x86_64-unknown-linux-musl aarch64-unknown-linux-musl"

# Cache cross-compiled dependency layers across all targets before copying source
COPY Cargo.toml Cargo.lock ./
COPY crates/spritz-proto/Cargo.toml crates/spritz-proto/Cargo.toml
COPY crates/spritz/Cargo.toml crates/spritz/Cargo.toml
COPY crates/spritz-cloud/Cargo.toml crates/spritz-cloud/Cargo.toml
RUN --mount=type=cache,id=spritz-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=spritz-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=spritz-target-cross,target=/src/target,sharing=locked \
    set -eu; \
    mkdir -p crates/spritz-proto/src crates/spritz/src crates/spritz-cloud/src; \
    echo '' > crates/spritz-proto/src/lib.rs; \
    echo 'fn main() {}' > crates/spritz/src/main.rs; \
    echo '' > crates/spritz/src/lib.rs; \
    echo 'fn main() {}' > crates/spritz-cloud/src/main.rs; \
    for target in ${TARGETS}; do \
      cargo build --workspace --release --locked --target "${target}"; \
    done; \
    rm -rf crates/spritz-proto/src crates/spritz/src crates/spritz-cloud/src

COPY jails ./jails
COPY crates ./crates
ARG SPRITZ_VERSION=""
ENV SPRITZ_VERSION=${SPRITZ_VERSION}

RUN --mount=type=cache,id=spritz-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=spritz-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=spritz-target-cross,target=/src/target,sharing=locked \
    set -eu; \
    touch crates/spritz-proto/src/lib.rs crates/spritz/src/main.rs crates/spritz/src/lib.rs crates/spritz-cloud/src/main.rs; \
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
ARG SPRITZ_VERSION=""

LABEL org.opencontainers.image.title="spritz" \
      org.opencontainers.image.description="Lightweight Fail2Ban replacement using Linux nftables timeout sets" \
      org.opencontainers.image.url="https://github.com/rescue-cats/spritz" \
      org.opencontainers.image.source="https://github.com/rescue-cats/spritz" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${SPRITZ_VERSION}"

RUN --mount=type=cache,target=/var/cache/apk \
    apk add --cache-dir /var/cache/apk nftables \
    && addgroup -S -g 10001 spritz \
    && install -d -m 0755 /etc/spritz/jails.d /usr/share/spritz/jails /var/lib/spritz /run \
    && install -d -m 0750 -o 10001 -g 10001 /var/lib/spritz/feeds /run/spritz

COPY --from=builder --chmod=0755 /usr/local/bin/spritz /usr/local/bin/spritz
COPY --chmod=0644 spritz.toml.example /etc/spritz/spritz.toml.example
COPY --chmod=0644 jails/ /usr/share/spritz/jails/

ENTRYPOINT ["/usr/local/bin/spritz"]
CMD ["run", "-c", "/etc/spritz/spritz.toml"]

# Independent prep stage for scratch runtime-cloud rootfs so Rust source edits never bust this layer
FROM --platform=$BUILDPLATFORM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS cloud-rootfs
RUN install -d -m 0755 /cloud-rootfs/etc /cloud-rootfs/etc/spritz /cloud-rootfs/var/lib/spritz /cloud-rootfs/run \
    && install -d -m 0750 -o 10001 -g 10001 /cloud-rootfs/var/lib/spritz/feeds /cloud-rootfs/run/spritz \
    && printf 'spritz-cloud:x:10001:10001:spritz-cloud:/nonexistent:/sbin/nologin\n' > /cloud-rootfs/etc/passwd \
    && printf 'spritz:x:10001:\n' > /cloud-rootfs/etc/group

# Zero-capability scratch runtime image for spritz-cloud (static musl + bundled webpki-roots, no shell or OS userland)
FROM scratch AS runtime-cloud
ARG SPRITZ_VERSION=""

LABEL org.opencontainers.image.title="spritz-cloud" \
      org.opencontainers.image.description="Zero-capability HTTPS threat feed sync and webhook companion for spritz" \
      org.opencontainers.image.url="https://github.com/rescue-cats/spritz" \
      org.opencontainers.image.source="https://github.com/rescue-cats/spritz" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${SPRITZ_VERSION}"

COPY --from=cloud-rootfs /cloud-rootfs/ /
COPY --from=builder --chmod=0755 /usr/local/bin/spritz-cloud /usr/local/bin/spritz-cloud
COPY --chmod=0644 cloud.toml.example /etc/spritz/cloud.toml.example

USER 10001:10001
ENTRYPOINT ["/usr/local/bin/spritz-cloud"]
CMD ["run", "-c", "/etc/spritz/cloud.toml"]

# E2E & benchmark harness image: stays on debian:bookworm-slim for apples-to-apples nftables comparisons against fail2ban & CrowdSec
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS e2e

RUN rm -f /etc/apt/apt.conf.d/docker-clean \
    && echo 'Binary::apt::APT::Keep-Downloaded-Packages "true";' > /etc/apt/apt.conf.d/keep-cache
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get update \
    && apt-get install -y --no-install-recommends nftables iproute2 ca-certificates python3 \
    && install -d -m 0755 /etc/spritz

COPY --from=builder --chmod=0755 /usr/local/bin/spritz /usr/local/bin/spritz
COPY --from=builder --chmod=0755 /usr/local/bin/spritz-cloud /usr/local/bin/spritz-cloud
COPY --chmod=0644 spritz.toml.example /etc/spritz/spritz.toml.example
COPY --chmod=0644 cloud.toml.example /etc/spritz/cloud.toml.example

ENTRYPOINT ["/usr/local/bin/spritz"]
CMD ["run", "-c", "/etc/spritz/spritz.toml"]
