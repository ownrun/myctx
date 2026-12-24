# Use the checked-in WebAssembly console bundle and a quick development build of the server.
FROM rust:1-slim-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY domain ./domain
COPY server ./server
# Cargo needs the workspace members and their targets, plus the checked-in webapp dist bundle.
COPY webapp/myctx-browser-tests/Cargo.toml ./webapp/myctx-browser-tests/
COPY webapp/myctx-browser-tests/src/lib.rs ./webapp/myctx-browser-tests/src/
COPY webapp/myctx-text/Cargo.toml ./webapp/myctx-text/
COPY webapp/myctx-text/src/lib.rs ./webapp/myctx-text/src/
COPY webapp/myctx-http-client/Cargo.toml ./webapp/myctx-http-client/
COPY webapp/myctx-http-client/src/lib.rs ./webapp/myctx-http-client/src/
COPY webapp/myctx-ui/Cargo.toml ./webapp/myctx-ui/
COPY webapp/myctx-ui/src/lib.rs ./webapp/myctx-ui/src/
COPY webapp/myctx-web/Cargo.toml ./webapp/myctx-web/
COPY webapp/myctx-web/src/main.rs ./webapp/myctx-web/src/
COPY webapp/myctx-web/dist ./webapp/myctx-web/dist
COPY postgres/Cargo.toml ./postgres/
COPY postgres/src/lib.rs ./postgres/src/
COPY postgres/migrations ./postgres/migrations
ENV CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
# A reused COPY layer can predate artifacts from another branch in the target cache.
# Refresh workspace inputs so Cargo rebuilds local crates and reuses dependencies.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,sharing=locked \
    find domain server webapp/myctx-web/dist postgres/migrations -type f -exec touch {} + && \
    cargo build --locked -p myctx && install -s target/debug/myctx /myctx && \
    mkdir -p /var/lib/myctx/blobs/sha256 /var/lib/myctx/blobs/.tmp

FROM gcr.io/distroless/cc-debian13:nonroot AS browser
COPY --from=builder /myctx /usr/local/bin/myctx
ENTRYPOINT ["/usr/local/bin/myctx"]
CMD ["serve"]

FROM browser AS agent
COPY --from=builder --chown=65532:65532 /var/lib/myctx /var/lib/myctx
COPY --chown=65532:65532 examples/integrations/rauthy-external-as/myctx.toml /etc/myctx/config.toml
