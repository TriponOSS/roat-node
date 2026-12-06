# roat node + hub image (slim: no GUI/Tauri dependencies)
FROM rust:1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY crates/ crates/
COPY node/ node/
RUN cargo build --release -p roat-node && cp target/release/roat /usr/local/bin/roat

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y -qq --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -d /var/lib/roat-node -u 10001 roat \
 && mkdir -p /var/lib/roat-node /var/lib/roat-hub \
 && chown -R roat:roat /var/lib/roat-node /var/lib/roat-hub
COPY --from=builder /usr/local/bin/roat /usr/local/bin/roat
USER roat
ENV ROAT_BIND=0.0.0.0:4001 ROAT_NODE_DIR=/var/lib/roat-node
VOLUME ["/var/lib/roat-node"]
EXPOSE 4001 4002
ENTRYPOINT ["/usr/local/bin/roat", "--node"]
