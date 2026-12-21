FROM node:22-alpine AS hud-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM rust:1-bookworm AS rust-builder
WORKDIR /src
COPY Cargo.toml build.rs ./
COPY src/ ./src/
COPY --from=hud-builder /src/web/dist ./web/dist
RUN cargo build --release

FROM debian:bookworm-slim
LABEL io.modelcontextprotocol.server.name="io.github.joey-zhou/scrcpy-shield"
LABEL org.opencontainers.image.source="https://github.com/joey-zhou/scrcpy-shield"
LABEL org.opencontainers.image.licenses="Apache-2.0"
LABEL org.opencontainers.image.description="Rust security firewall, MCP gateway, and 60fps WebCodecs HUD for AI agents on real Android devices."
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=rust-builder /src/target/release/scrcpy-shield /usr/local/bin/scrcpy-shield
CMD ["scrcpy-shield", "mcp", "--no-hud"]
