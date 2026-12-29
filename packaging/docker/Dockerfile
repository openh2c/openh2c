# syntax=docker/dockerfile:1
FROM rust:1.89-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY brand ./brand
RUN cargo build --release --bin h2c-homed --bin h2c-popd --bin h2c-advd --bin h2c-admin

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates nftables iproute2 wireguard-tools \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /etc/h2c /var/lib/h2c-homed

COPY --from=builder /src/target/release/h2c-homed /usr/local/bin/h2c-homed
COPY --from=builder /src/target/release/h2c-popd /usr/local/bin/h2c-popd
COPY --from=builder /src/target/release/h2c-advd /usr/local/bin/h2c-advd
COPY --from=builder /src/target/release/h2c-admin /usr/local/bin/h2c-admin

EXPOSE 9801 9000 9443 2049 3389 9143 9587 5354/tcp 5354/udp

ENTRYPOINT ["/usr/local/bin/h2c-homed"]
CMD [ \
  "--domain", "#my-home", \
  "--platform-mode", "homelab", \
  "--root-key", "/etc/h2c/h2c-home-root.key", \
  "--data-dir", "/var/lib/h2c-homed", \
  "--panel-listen", "0.0.0.0:9801" \
]
