FROM rust:1.100-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p kestrel-cli --bins --features blake3/pure

FROM alpine:3.23 AS runtime
RUN apk add --no-cache coreutils iproute2 nftables procps-ng \
    && addgroup -S -g 10001 kestrel && adduser -S -D -H -G kestrel -u 10001 kestrel
COPY --from=build /src/target/release/kestrel /src/target/release/kestreld /usr/local/bin/
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/kestrel"]
CMD ["--help"]
