# Use the checked-in console bundle and a quick development build of the server.
FROM rust:1-slim-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY migrations ./migrations
ENV CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --locked -p lifecontext && cp target/debug/lifecontext /lifecontext

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /lifecontext /usr/local/bin/lifecontext
ENTRYPOINT ["/usr/local/bin/lifecontext"]
CMD ["serve"]
