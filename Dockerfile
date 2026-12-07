# roat relay node image. The same binary is the desktop app; in this
# image it only ever runs with --node (headless mailbox relay).

FROM node:22-alpine AS frontend
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM rust:1.87-bookworm AS builder
RUN apt-get update && apt-get install -y -qq \
      libwebkit2gtk-4.1-dev libgtk-3-dev libsoup-3.0-dev \
      libjavascriptcoregtk-4.1-dev librsvg2-dev patchelf \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY backend/ backend/
COPY crates/ crates/
COPY --from=frontend /src/frontend/dist frontend/dist/
RUN cargo build --release --locked -p roat-backend && cp target/release/roat-backend /usr/local/bin/roat

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y -qq --no-install-recommends \
      libwebkit2gtk-4.1-0 libgtk-3-0 libsoup-3.0-0 \
      libjavascriptcoregtk-4.1-0 librsvg2-2 ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -d /var/lib/roat-node -u 10001 roat \
 && mkdir -p /var/lib/roat-node && chown roat:roat /var/lib/roat-node
COPY --from=builder /usr/local/bin/roat /usr/local/bin/roat
USER roat
ENV ROAT_BIND=0.0.0.0:4001 ROAT_NODE_DIR=/var/lib/roat-node
VOLUME ["/var/lib/roat-node"]
EXPOSE 4001
# TCP liveness probe (no curl/wget in the slim image): bash /dev/tcp connect.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD-SHELL timeout 2 bash -c '</dev/tcp/127.0.0.1/4001' || exit 1
ENTRYPOINT ["/usr/local/bin/roat", "--node"]
