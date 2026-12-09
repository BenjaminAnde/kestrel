# rust:1.85 is too old for ml-kem 0.3 (MSRV 1.87); use 1.100 to keep the lockfile buildable.
FROM rust:1.100-alpine AS builder
RUN apk add --no-cache musl-dev openssl-dev pkgconfig
WORKDIR /src
COPY . .
RUN cargo build --release --target x86_64-unknown-linux-musl -p kestrel-cli --bin kestreld \
    && cp target/x86_64-unknown-linux-musl/release/kestreld /out/kestreld

FROM alpine:3.21
RUN apk add --no-cache iproute2 nftables ca-certificates \
    && mkdir -p /etc/kestrel
COPY --from=builder /out/kestreld /usr/local/bin/kestreld
# Run with: docker run --network host --cap-add NET_ADMIN \
#   -v $(pwd)/server.toml:/etc/kestrel/server.toml:ro ghcr.io/benjaminande/kestrel:v3.0.0
ENTRYPOINT ["/usr/local/bin/kestreld", "--config", "/etc/kestrel/server.toml"]
