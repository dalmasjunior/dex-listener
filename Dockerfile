# 🐳 DEX-LISTENER Dockerfile
# Multi-stage build for optimal image size

# ======================
# Stage 1: Builder
# ======================
FROM rust:1.89-alpine AS builder

# Install build dependencies
RUN apk add --no-cache \
    musl-dev \
    openssl-dev \
    openssl-libs-static \
    pkgconfig

# Create app directory
WORKDIR /app

# Copy manifests
COPY Cargo.toml Cargo.lock ./

# Copy source code
COPY src ./src

# Build release binary (static linking for alpine)
RUN cargo build --release

# ======================
# Stage 2: Runtime
# ======================
FROM alpine:3.19

# Install runtime dependencies
RUN apk add --no-cache \
    ca-certificates \
    libssl3 \
    libgcc

# Create non-root user
RUN adduser -D -u 1000 dexlistener

# Set working directory
WORKDIR /app

# Copy binary from builder
COPY --from=builder /app/target/release/dex-listener /app/dex-listener

# Copy config file
COPY dex-factories.yaml /app/dex-factories.yaml

# NOTE: .env should NOT be copied to container!
# Use environment variables via docker-compose or --env-file instead

# Set ownership
RUN chown -R dexlistener:dexlistener /app

# Switch to non-root user
USER dexlistener

# Expose ports (if needed for metrics/health)
# EXPOSE 9090

# Set environment variables
ENV RUST_LOG=info
ENV RUST_BACKTRACE=1

# Health check (alpine uses 'ps' instead of pgrep)
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
  CMD ps aux | grep -v grep | grep -q dex-listener || exit 1

# Default command
ENTRYPOINT ["/app/dex-listener"]
CMD ["--help"]

