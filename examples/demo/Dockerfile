# Use the checked-in console bundle and a quick development build of the server.
FROM rust:1-slim-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY domain ./domain
COPY server ./server
# Cargo needs the workspace member and its target, but never builds the webapp here.
COPY webapp/Cargo.toml ./webapp/
COPY webapp/src/main.rs ./webapp/src/
COPY migrations ./migrations
ENV CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --locked -p myctx && cp target/debug/myctx /myctx && \
    mkdir -p /var/lib/myctx/blobs/sha256 /var/lib/myctx/blobs/.tmp

FROM gcr.io/distroless/cc-debian13:nonroot AS browser
COPY --from=builder /myctx /usr/local/bin/myctx
ENTRYPOINT ["/usr/local/bin/myctx"]
CMD ["serve"]

FROM browser AS agent
COPY --from=builder --chown=65532:65532 /var/lib/myctx /var/lib/myctx
COPY --chown=65532:65532 examples/integrations/rauthy-external-as/myctx.toml /etc/myctx/config.toml
