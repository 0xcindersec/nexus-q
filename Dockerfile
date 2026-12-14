# syntax=docker/dockerfile:1

# NEXUS-Q server image (issue #241, phases 2a/2b).
# Build locally with: docker build -t nexusq-server:local .
# This Dockerfile does not publish anything. GHCR publication is manual
# only through .github/workflows/publish-image.yml, from a future
# annotated release tag, after environment approval.

FROM rust:1.88-bookworm@sha256:af306cfa71d987911a781c37b59d7d67d934f49684058f96cf72079c3626bfe0 AS builder
WORKDIR /build

# aws-lc-sys (via rustls/aws-lc-rs) needs a C toolchain and CMake.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        clang \
        cmake \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY . .

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --locked --release \
        --package nexusq-server \
        --package nexusq-cli \
        --bins \
    && install -Dm755 target/release/nexusq-server /out/nexusq-server \
    && install -Dm755 target/release/nexusq /out/nexusq

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime

ARG IMAGE_VERSION=local
ARG IMAGE_REVISION=unknown
ARG IMAGE_CREATED=1970-01-01T00:00:00Z
# Identifier of the Debian Bookworm apt indices (bookworm,
# bookworm-updates, bookworm-security) at build time, computed by
# deploy/docker/apt-security-index-id.sh. It is referenced by the apt
# layer below, so BuildKit reuses that layer only while the
# cryptographically verified Debian InRelease indices are unchanged
# and reruns the security upgrade as soon
# as Debian publishes new package metadata. Local builds that do not
# pass it keep the explicit "local-unpinned" marker; see
# docs/DOCKER.md for the controlled rebuild command.
ARG APT_SECURITY_INDEX_ID=local-unpinned

LABEL org.opencontainers.image.title="NEXUS-Q server" \
      org.opencontainers.image.description="Post-quantum cryptographic engine server (hybrid TLS 1.3)" \
      org.opencontainers.image.source="https://github.com/lecodev-26/nexus-q" \
      org.opencontainers.image.url="https://nexus-q.link" \
      org.opencontainers.image.documentation="https://github.com/lecodev-26/nexus-q/blob/main/docs/DOCKER.md" \
      org.opencontainers.image.version="${IMAGE_VERSION}" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      org.opencontainers.image.created="${IMAGE_CREATED}" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      io.nexusq.apt-security-index-id="${APT_SECURITY_INDEX_ID}"

# Apply Debian 12 security updates from the pinned bookworm-slim base
# before installing runtime tools. The base digest stays pinned; the
# apt layer upgrades packages already present in that base (glibc,
# util-linux, PAM, zlib, zstd, ...) from bookworm-security, which
# `apt-get install` alone would leave at base versions. --no-remove
# fails the build instead of removing packages to satisfy the upgrade.
COPY deploy/docker/apt-source-check.sh /usr/local/bin/nexusq-apt-source-check
RUN chmod 0755 /usr/local/bin/nexusq-apt-source-check \
    && printf 'Debian apt security index: %s\n' "${APT_SECURITY_INDEX_ID}" \
    && /usr/local/bin/nexusq-apt-source-check \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get dist-upgrade -y \
        --no-install-recommends --no-remove \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        openssl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 nexusq \
    && useradd --uid 10001 --gid 10001 --home-dir /var/lib/nexusq \
        --shell /usr/sbin/nologin nexusq \
    && install -d -o nexusq -g nexusq -m 0700 /var/lib/nexusq \
    && install -d -o nexusq -g nexusq -m 0700 /var/lib/nexusq/tls

COPY --from=builder /out/nexusq-server /usr/local/bin/nexusq-server
COPY --from=builder /out/nexusq /usr/local/bin/nexusq
COPY deploy/docker/entrypoint.sh /usr/local/bin/nexusq-entrypoint
RUN chmod 0755 /usr/local/bin/nexusq-entrypoint

# Secure container defaults: bind all container interfaces, but only
# with native TLS enabled by the entrypoint-provisioned certificate
# (or an operator-supplied pair). The anti-plaintext bind guard is not
# weakened: without TLS files the server still refuses this bind.
ENV NEXUSQ_VAULT_PATH=/var/lib/nexusq/vault.nqx \
    NEXUSQ_SERVER_ADDR=0.0.0.0:8443 \
    NEXUSQ_SERVER_TOKEN_FILE=/run/secrets/nexusq_server_token \
    NEXUSQ_TLS_CERT_FILE=/var/lib/nexusq/tls/cert.pem \
    NEXUSQ_TLS_KEY_FILE=/var/lib/nexusq/tls/key.pem \
    RUST_LOG=nexusq_server=info

USER 10001:10001
WORKDIR /var/lib/nexusq
VOLUME ["/var/lib/nexusq"]
EXPOSE 8443

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
    CMD curl --fail --silent --show-error --insecure \
        https://127.0.0.1:8443/health >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/nexusq-entrypoint"]
CMD ["nexusq-server"]
