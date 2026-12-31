# syntax=docker/dockerfile:1
# Multi-stage container build for myctx (Edition 2024, rustls + aws-lc-rs + Leptos Wasm UI).
# Build from repository root:
#   docker build -f self-hosting/docker/Dockerfile -t myctx:latest .

FROM rust:1-slim-bookworm AS base

ARG TARGETARCH
ARG TRUNK_VERSION=0.22.2
ARG WASM_BINDGEN_VERSION=0.2.130
ARG BINARYEN_VERSION=131

WORKDIR /src

# Install wasm32 target and SHA-256-verified Trunk, wasm-bindgen, and Binaryen binaries
# so Trunk runs completely offline with zero unauthenticated tool downloads.
RUN set -eu; \
    rustup target add wasm32-unknown-unknown; \
    case "${TARGETARCH}" in \
      amd64) \
        TRUNK_TRIPLE="x86_64-unknown-linux-musl"; \
        TRUNK_SHA256="4a90216d93c553f3d8b7401fce0dee588e0fb1eb1c6a379ebac81fabe820f25b"; \
        WBG_TRIPLE="x86_64-unknown-linux-musl"; \
        WBG_SHA256="9687f3bb551b9f66f37ed32a40d7913a00f7962db653054e56857bc306c3227f"; \
        BINARYEN_ARCH="x86_64-linux"; \
        BINARYEN_SHA256="b5bf1f0eaf17c63ee588ff7a5954dc8f6ce2c26989051c66f24dfe9ece3e46db" ;; \
      arm64) \
        TRUNK_TRIPLE="aarch64-unknown-linux-musl"; \
        TRUNK_SHA256="3485963cc854763d098a9702b5c98834fa7bfed7240a457ef00a5612b403c9e1"; \
        WBG_TRIPLE="aarch64-unknown-linux-musl"; \
        WBG_SHA256="99ffc93ce80081b91632e2b539b782821a8f3439ab0fddc645287462b2f55d3d"; \
        BINARYEN_ARCH="aarch64-linux"; \
        BINARYEN_SHA256="ba991f677edd9a21d2bc96c0144bc8ac5b112d4d98a3eb266e075e22e557df2a" ;; \
      *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*; \
    curl -fsSL --retry 3 "https://github.com/trunk-rs/trunk/releases/download/v${TRUNK_VERSION}/trunk-${TRUNK_TRIPLE}.tar.gz" -o /tmp/trunk.tar.gz; \
    echo "${TRUNK_SHA256}  /tmp/trunk.tar.gz" | sha256sum -c -; \
    tar xzf /tmp/trunk.tar.gz -C /usr/local/bin trunk; \
    curl -fsSL --retry 3 "https://github.com/wasm-bindgen/wasm-bindgen/releases/download/${WASM_BINDGEN_VERSION}/wasm-bindgen-${WASM_BINDGEN_VERSION}-${WBG_TRIPLE}.tar.gz" -o /tmp/wbg.tar.gz; \
    echo "${WBG_SHA256}  /tmp/wbg.tar.gz" | sha256sum -c -; \
    tar xzf /tmp/wbg.tar.gz -C /usr/local/bin --strip-components=1 "wasm-bindgen-${WASM_BINDGEN_VERSION}-${WBG_TRIPLE}/wasm-bindgen"; \
    curl -fsSL --retry 3 "https://github.com/WebAssembly/binaryen/releases/download/version_${BINARYEN_VERSION}/binaryen-version_${BINARYEN_VERSION}-${BINARYEN_ARCH}.tar.gz" -o /tmp/binaryen.tar.gz; \
    echo "${BINARYEN_SHA256}  /tmp/binaryen.tar.gz" | sha256sum -c -; \
    tar xzf /tmp/binaryen.tar.gz -C /usr/local/bin --strip-components=2 "binaryen-version_${BINARYEN_VERSION}/bin/wasm-opt"; \
    rm -f /tmp/trunk.tar.gz /tmp/wbg.tar.gz /tmp/binaryen.tar.gz

# Build the WebAssembly console bundle (offline Trunk, path-remapped). Cargo needs every workspace member
# to resolve, so stub the server and test crates. Server and test edits then reuse this layer.
FROM base AS web
ARG TARGETARCH
COPY Cargo.toml Cargo.lock ./
COPY --parents crates/*/Cargo.toml database/*/Cargo.toml e2e/Cargo.toml server/*/Cargo.toml webapp/myctx-*-tests/Cargo.toml ./
RUN for crate in crates/* database/* e2e server/* webapp/myctx-*-tests; do mkdir -p "$crate/src" && touch "$crate/src/lib.rs"; done && \
    mkdir -p server/myctx-api-tests/benches/search && touch server/myctx-api-tests/benches/search/main.rs
COPY domain ./domain
COPY crates/myctx-hidden-text ./crates/myctx-hidden-text
COPY crates/myctx-markdown ./crates/myctx-markdown
COPY crates/myctx-secret ./crates/myctx-secret
COPY --exclude=dist webapp/myctx-console ./webapp/myctx-console
RUN --mount=type=cache,id=myctx-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=myctx-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=myctx-cargo-target-${TARGETARCH},target=/src/target,sharing=locked \
    find crates/myctx-hidden-text crates/myctx-markdown crates/myctx-secret domain webapp -type f -exec touch {} + && \
    cargo fetch --locked --target wasm32-unknown-unknown && \
    cd webapp/myctx-console && \
    CARGO_INCREMENTAL=0 \
    RUSTFLAGS="--remap-path-prefix=/root=/env --remap-path-prefix=/usr/local/rustup=/rustc --remap-path-prefix=/usr/local/cargo=/cargo --remap-path-prefix=/src=/myctx" \
    trunk build --offline --locked --release && \
    rm -f dist/.trunk-lock

# The bundle is the same on every architecture. CI builds this stage once and passes it to each image build
# with --build-context web-dist=<dir>.
FROM scratch AS web-dist
COPY --from=web /src/webapp/myctx-console/dist /

FROM base AS builder
ARG TARGETARCH
# Copy workspace manifests and crates required to build the unified myctx binary.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY database/myctx-schema ./database/myctx-schema
COPY database/myctx-schema-tests/Cargo.toml ./database/myctx-schema-tests/
COPY database/myctx-schema-tests/src/lib.rs ./database/myctx-schema-tests/src/
COPY database/sql/setup.sql database/sql/check.sql ./database/sql/
COPY database/sql/migrations ./database/sql/migrations
COPY database/sql/rules ./database/sql/rules
COPY domain ./domain
COPY --parents e2e/Cargo.toml e2e/src/lib.rs ./
COPY server ./server
COPY --exclude=**/dist --exclude=myctx-*-tests/tests webapp ./webapp
COPY --from=web-dist / ./webapp/myctx-console/dist

# Embed the console bundle into the server binary.
RUN --mount=type=cache,id=myctx-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=myctx-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=myctx-cargo-target-${TARGETARCH},target=/src/target,sharing=locked \
    find crates domain server webapp database -type f -exec touch {} + && \
    CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_STRIP=symbols cargo build --release --locked -p myctx --bin myctx && \
    install -D -m 0755 target/release/myctx /out/bin/myctx && \
    ln -s /usr/local/bin/myctx /out/bin/myctx-mcp && \
    mkdir -p /var/lib/myctx/blobs/sha256 /var/lib/myctx/blobs/.tmp && \
    mkdir -p /var/lib/myctx-keys && \
    chmod 0700 /var/lib/myctx-keys /var/lib/myctx /var/lib/myctx/blobs /var/lib/myctx/blobs/sha256 /var/lib/myctx/blobs/.tmp

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
COPY --from=builder /out/bin/ /usr/local/bin/
COPY --from=builder --chown=65532:65532 /var/lib/myctx /var/lib/myctx
# For the volume in which the setup makes the main key. A new volume gets the owner of this folder.
COPY --from=builder --chown=65532:65532 /var/lib/myctx-keys /var/lib/myctx-keys
COPY server/myctx-connector-bitwarden/NOTICE /usr/share/doc/myctx/NOTICE

ENV MYCTX_CONFIG=/etc/myctx/config.toml
ENV RUST_LOG=info,myctx=info,sqlx=warn

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/myctx", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/myctx"]
# One container does everything, unless the command says otherwise.
CMD ["serve", "--with-worker"]
