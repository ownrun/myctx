# syntax=docker/dockerfile:1
# Multi-stage container build for myctx (Edition 2024, pure-Rust rustls+ring).
# Build from repository root:
#   docker build -f examples/integrations/docker/Dockerfile -t myctx:latest .

FROM node:24-bookworm-slim AS ui-builder

WORKDIR /src/server/myctx-console/ui

COPY server/myctx-console/ui/package.json server/myctx-console/ui/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci

COPY server/myctx-console/ui/index.html server/myctx-console/ui/vite.config.ts server/myctx-console/ui/tsconfig.json ./
COPY server/myctx-console/ui/src ./src
RUN npm run build

FROM rust:1-slim-bookworm AS builder

WORKDIR /src

# Copy workspace manifests and crates required to build the unified myctx binary.
COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
COPY domain ./domain
COPY server ./server
COPY webapp ./webapp
COPY --from=ui-builder /src/server/myctx-console/ui/dist ./server/myctx-console/ui/dist

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p myctx && \
    cp /src/target/release/myctx /usr/local/bin/myctx && \
    ln -sf /usr/local/bin/myctx /usr/local/bin/myctx-mcp && \
    mkdir -p /var/lib/myctx/blobs/sha256 /var/lib/myctx/blobs/.tmp && \
    chmod 0700 /var/lib/myctx /var/lib/myctx/blobs /var/lib/myctx/blobs/sha256 /var/lib/myctx/blobs/.tmp && \
    chown -R 65532:65532 /var/lib/myctx

FROM gcr.io/distroless/cc-debian13:nonroot

COPY --from=builder /usr/local/bin/myctx /usr/local/bin/myctx
COPY --from=builder /usr/local/bin/myctx-mcp /usr/local/bin/myctx-mcp
COPY --from=builder --chown=65532:65532 /var/lib/myctx /var/lib/myctx

ENV MYCTX_CONFIG=/etc/myctx/config.toml
ENV RUST_LOG=info,myctx=info,sqlx=warn

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/myctx", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/myctx"]
CMD ["serve"]
