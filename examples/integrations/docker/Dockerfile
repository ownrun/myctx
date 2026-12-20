# syntax=docker/dockerfile:1
# Multi-stage container build for myctx (Edition 2024, pure-Rust rustls+ring).
# Build from repository root:
#   docker build -f examples/integrations/docker/Dockerfile -t myctx:latest .

# BuildKit skips the source stages when packaging the verified Linux binaries.
ARG BINARY_SOURCE=builder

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
    cp /src/target/release/myctx /usr/local/bin/myctx

FROM scratch AS prebuilt
ARG TARGETARCH
COPY dist/${TARGETARCH}/myctx /usr/local/bin/myctx

FROM ${BINARY_SOURCE} AS binary

FROM --platform=$BUILDPLATFORM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS prep
COPY --from=binary /usr/local/bin/myctx /usr/local/bin/myctx
RUN chmod 0755 /usr/local/bin/myctx && \
    ln -sf /usr/local/bin/myctx /usr/local/bin/myctx-mcp && \
    mkdir -p /var/lib/myctx/blobs/sha256 /var/lib/myctx/blobs/.tmp && \
    chmod 0700 /var/lib/myctx /var/lib/myctx/blobs /var/lib/myctx/blobs/sha256 /var/lib/myctx/blobs/.tmp && \
    chown -R 65532:65532 /var/lib/myctx

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
COPY --from=prep /usr/local/bin/ /usr/local/bin/
COPY --from=prep --chown=65532:65532 /var/lib/myctx /var/lib/myctx

ENV MYCTX_CONFIG=/etc/myctx/config.toml
ENV RUST_LOG=info,myctx=info,sqlx=warn

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/myctx", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/myctx"]
CMD ["serve"]
