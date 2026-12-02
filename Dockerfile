# syntax=docker/dockerfile:1

FROM rust:1.100-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS builder

ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes" \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes"

WORKDIR /src

COPY rust-toolchain.toml ./
RUN MUSL_TARGET="$(uname -m)-unknown-linux-musl" \
    && rustup target add "${MUSL_TARGET}" \
    && echo "${MUSL_TARGET}" > /tmp/musl-target

# Cache dependency compilation first
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && echo 'fn main() {}' > src/main.rs && echo '' > src/lib.rs \
    && cargo build --release --locked --target "$(cat /tmp/musl-target)" \
    && rm -rf src

# Copy full source and build fully static musl release binary (optional version override from release tag)
ARG SPRITZ_VERSION=""
ENV SPRITZ_VERSION=${SPRITZ_VERSION}
COPY src ./src
RUN MUSL_TARGET="$(cat /tmp/musl-target)" \
    && touch src/main.rs src/lib.rs \
    && cargo build --release --locked --target "${MUSL_TARGET}" \
    && cp "/src/target/${MUSL_TARGET}/release/spritz" /usr/local/bin/spritz \
    && chmod 0755 /usr/local/bin/spritz

# Test stage: runs full unit/integration/exploit test suite in release mode on the static musl target
FROM builder AS tester
COPY tests ./tests
COPY spritz.toml.example ./spritz.toml.example
RUN cargo test --release --locked --target "$(cat /tmp/musl-target)"

# Cross-compilation stage: builds fully static Linux musl release binaries (x86_64 & aarch64)
FROM rust:1.100-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS cross-builder

ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes" \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes"

WORKDIR /src

COPY rust-toolchain.toml ./
RUN rustup target add \
        x86_64-unknown-linux-musl \
        aarch64-unknown-linux-musl

COPY Cargo.toml Cargo.lock ./
COPY src ./src

ARG SPRITZ_VERSION=""
ENV SPRITZ_VERSION=${SPRITZ_VERSION}
ARG TARGETS="x86_64-unknown-linux-musl aarch64-unknown-linux-musl"

RUN mkdir -p /out && \
    for target in ${TARGETS}; do \
      echo "==> Building static musl release binary for ${target}..."; \
      cargo build --release --locked --target "${target}"; \
      mkdir -p "/out/${target}"; \
      cp "/src/target/${target}/release/spritz" "/out/${target}/spritz"; \
      chmod 0755 "/out/${target}/spritz"; \
    done

# Minimal Alpine runtime image with nftables (runs the fully static musl binary)
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime

RUN apk add --no-cache nftables ca-certificates

COPY --from=builder /usr/local/bin/spritz /usr/local/bin/spritz
COPY spritz.toml.example /etc/spritz/spritz.toml.example

ENTRYPOINT ["/usr/local/bin/spritz"]
CMD ["run", "-c", "/etc/spritz/spritz.toml"]

# E2E & benchmark harness image: stays on debian:bookworm-slim for apples-to-apples nftables comparisons against fail2ban
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS e2e

RUN apt-get update \
    && apt-get install -y --no-install-recommends nftables iproute2 ca-certificates python3 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /usr/local/bin/spritz /usr/local/bin/spritz
COPY spritz.toml.example /etc/spritz/spritz.toml.example

ENTRYPOINT ["/usr/local/bin/spritz"]
CMD ["run", "-c", "/etc/spritz/spritz.toml"]
