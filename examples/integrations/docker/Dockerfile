# syntax=docker/dockerfile:1
# Multi-stage container build for lifecontext (Edition 2024, pure-Rust rustls+ring).
# Build from repository root:
#   docker build -f examples/integrations/docker/Dockerfile -t lifecontext:latest .

FROM node:24-bookworm-slim AS ui-builder

WORKDIR /src/crates/lifecontext-console/ui

COPY crates/lifecontext-console/ui/package.json crates/lifecontext-console/ui/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci

COPY crates/lifecontext-console/ui/index.html crates/lifecontext-console/ui/vite.config.ts crates/lifecontext-console/ui/tsconfig.json ./
COPY crates/lifecontext-console/ui/src ./src
RUN npm run build

FROM rust:1-slim-bookworm AS builder

WORKDIR /src

# Copy workspace manifests and crates required to build the unified lifecontext binary.
COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
COPY crates ./crates
COPY --from=ui-builder /src/crates/lifecontext-console/ui/dist ./crates/lifecontext-console/ui/dist

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p lifecontext && \
    cp /src/target/release/lifecontext /usr/local/bin/lifecontext && \
    ln -sf /usr/local/bin/lifecontext /usr/local/bin/lifecontext-mcp && \
    mkdir -p /var/lib/lifecontext/blobs/sha256 /var/lib/lifecontext/blobs/.tmp && \
    chmod 0700 /var/lib/lifecontext /var/lib/lifecontext/blobs /var/lib/lifecontext/blobs/sha256 /var/lib/lifecontext/blobs/.tmp && \
    chown -R 65532:65532 /var/lib/lifecontext

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /usr/local/bin/lifecontext /usr/local/bin/lifecontext
COPY --from=builder /usr/local/bin/lifecontext-mcp /usr/local/bin/lifecontext-mcp
COPY --from=builder --chown=65532:65532 /var/lib/lifecontext /var/lib/lifecontext

ENV LIFECONTEXT_CONFIG=/etc/lifecontext/config.toml
ENV RUST_LOG=info,lifecontext=info,sqlx=warn

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/lifecontext", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/lifecontext"]
CMD ["serve"]
