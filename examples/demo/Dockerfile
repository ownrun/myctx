# Quick development build of the server for browser and agent demos.
# The browser target embeds webapp/myctx-web/dist (built via trunk build --locked --release in webapp/myctx-web).
FROM rust:1-slim-bookworm AS builder-base
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY domain ./domain
COPY server ./server
# Cargo needs the workspace members and their entrypoints.
COPY webapp/myctx-browser-tests/Cargo.toml ./webapp/myctx-browser-tests/
COPY webapp/myctx-browser-tests/src/lib.rs ./webapp/myctx-browser-tests/src/
COPY webapp/myctx-text/Cargo.toml ./webapp/myctx-text/
COPY webapp/myctx-text/src/lib.rs ./webapp/myctx-text/src/
COPY webapp/myctx-web/Cargo.toml ./webapp/myctx-web/
COPY webapp/myctx-web/src/main.rs ./webapp/myctx-web/src/
COPY database/dbtype ./database/dbtype
COPY database/dbtype-lint/Cargo.toml ./database/dbtype-lint/
COPY database/dbtype-lint/src/lib.rs ./database/dbtype-lint/src/
COPY database/myctx-database ./database/myctx-database
COPY database/myctx-database-tests/Cargo.toml ./database/myctx-database-tests/
COPY database/myctx-database-tests/src/lib.rs ./database/myctx-database-tests/src/
COPY database/sql/setup.sql ./database/sql/
COPY database/sql/migrations ./database/sql/migrations
COPY database/sql/rules ./database/sql/rules
ENV CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0

FROM builder-base AS builder-browser
COPY webapp/myctx-web/dist ./webapp/myctx-web/dist
# A reused COPY layer can predate artifacts from another branch in the target cache.
# Refresh workspace inputs so Cargo rebuilds local crates and reuses dependencies.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,sharing=locked \
    find domain server webapp/myctx-web/dist database -type f -exec touch {} + && \
    MYCTX_REQUIRE_WEB_DIST=1 cargo build --locked -p myctx && install -s target/debug/myctx /myctx && \
    mkdir -p /var/lib/myctx/blobs/sha256 /var/lib/myctx/blobs/.tmp

FROM builder-base AS builder-agent
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,sharing=locked \
    find domain server database -type f -exec touch {} + && \
    cargo build --locked -p myctx && install -s target/debug/myctx /myctx && \
    mkdir -p /var/lib/myctx/blobs/sha256 /var/lib/myctx/blobs/.tmp

FROM gcr.io/distroless/cc-debian13:nonroot AS browser
COPY --from=builder-browser /myctx /usr/local/bin/myctx
ENTRYPOINT ["/usr/local/bin/myctx"]
CMD ["serve"]

FROM gcr.io/distroless/cc-debian13:nonroot AS agent
COPY --from=builder-agent /myctx /usr/local/bin/myctx
COPY --from=builder-agent --chown=65532:65532 /var/lib/myctx /var/lib/myctx
COPY --chown=65532:65532 examples/integrations/rauthy-external-as/myctx.toml /etc/myctx/config.toml
ENTRYPOINT ["/usr/local/bin/myctx"]
CMD ["serve"]
