# syntax=docker/dockerfile:1
# Multi-stage container build for myctx (Edition 2024, pure-Rust rustls+ring).
# Build from repository root:
#   docker build -f examples/integrations/docker/Dockerfile -t myctx:latest .

FROM node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS ui-builder

WORKDIR /src/server/myctx-http/ui

COPY server/myctx-http/ui/package.json server/myctx-http/ui/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci

COPY server/myctx-http/ui/index.html server/myctx-http/ui/vite.config.ts server/myctx-http/ui/tsconfig.json ./
COPY server/myctx-http/ui/src ./src
RUN npm run build

FROM rust:1.100.1-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS builder

WORKDIR /src

# Copy workspace manifests and crates required to build the unified myctx binary.
COPY Cargo.toml Cargo.lock ./
COPY postgres/Cargo.toml ./postgres/
COPY postgres/src/lib.rs ./postgres/src/
COPY postgres/migrations ./postgres/migrations
COPY domain ./domain
# Only the fresh console build belongs in the Rust stage.
COPY --exclude=**/myctx-http/ui server ./server
# Cargo needs the other workspace members and their targets to load the workspace.
COPY tools/architecture ./tools/architecture
COPY webapp/myctx-text/Cargo.toml ./webapp/myctx-text/
COPY webapp/myctx-text/src/lib.rs ./webapp/myctx-text/src/
COPY webapp/myctx-http-client/Cargo.toml ./webapp/myctx-http-client/
COPY webapp/myctx-http-client/src/lib.rs ./webapp/myctx-http-client/src/
COPY webapp/myctx-ui/Cargo.toml ./webapp/myctx-ui/
COPY webapp/myctx-ui/src/lib.rs ./webapp/myctx-ui/src/
COPY webapp/myctx-web/Cargo.toml ./webapp/myctx-web/
COPY webapp/myctx-web/src/main.rs ./webapp/myctx-web/src/
COPY --from=ui-builder /src/server/myctx-http/ui/dist ./server/myctx-http/ui/dist

# A reused COPY layer can predate artifacts from another branch in the target cache.
# Refresh workspace inputs so Cargo rebuilds local crates and reuses dependencies.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target,sharing=locked \
    find domain server postgres/migrations -type f -exec touch {} + && \
    CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_STRIP=symbols cargo build --release --locked -p myctx --bin myctx && \
    install -D -m 0755 target/release/myctx /out/bin/myctx && \
    ln -s /usr/local/bin/myctx /out/bin/myctx-mcp && \
    mkdir -p /var/lib/myctx/blobs/sha256 /var/lib/myctx/blobs/.tmp && \
    chmod 0700 /var/lib/myctx /var/lib/myctx/blobs /var/lib/myctx/blobs/sha256 /var/lib/myctx/blobs/.tmp

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
COPY --from=builder /out/bin/ /usr/local/bin/
COPY --from=builder --chown=65532:65532 /var/lib/myctx /var/lib/myctx

ENV MYCTX_CONFIG=/etc/myctx/config.toml
ENV RUST_LOG=info,myctx=info,sqlx=warn

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/myctx", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/myctx"]
CMD ["serve"]
