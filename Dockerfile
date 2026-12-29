# Build the Rust supervisor.
FROM rust:1.100-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --locked --release --bin shallot

# Fetch and checksum-verify static-web-server for the target architecture.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS static-web-server-download

RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /download
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) \
        sws_arch="x86_64"; \
        sws_sha256="96b70fbe509f5f1daf02cd641248df8d0b9301d998b4d26a650d799fff1cb740" \
        ;; \
      arm64) \
        sws_arch="aarch64"; \
        sws_sha256="9a83cac3e44ca536c33afb60e70d24adfcea409a443a9c984bdb90ae87b87bf6" \
        ;; \
      *) \
        echo "unsupported architecture: ${arch}" >&2; \
        exit 1 \
        ;; \
    esac; \
    archive="static-web-server-v2.44.4-${sws_arch}-unknown-linux-musl.tar.gz"; \
    curl --fail --location --silent --show-error \
      --output "${archive}" \
      "https://github.com/static-web-server/static-web-server/releases/download/v2.44.4/${archive}"; \
    printf '%s  %s\n' "${sws_sha256}" "${archive}" | sha256sum --check --strict; \
    tar --extract --gzip --file "${archive}" --directory /download; \
    mv "/download/static-web-server-v2.44.4-${sws_arch}-unknown-linux-musl" /download/sws

# Runtime image: Debian Tor, static-web-server, and the shallot supervisor.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS runtime

LABEL org.opencontainers.image.title="shallot" \
      org.opencontainers.image.description="Static site container served as a Tor onion service" \
      org.opencontainers.image.source="https://github.com/tweedge/shallot" \
      org.opencontainers.image.licenses="MIT"

ENV TOR_BIN=/usr/local/bin/run-tor \
    WEB_BIN=/usr/local/bin/run-web

RUN apt-get update \
    && apt-get install --yes --no-install-recommends tor \
    && rm -f /etc/tor/torrc \
    && rm -rf /var/lib/apt/lists/* \
    && test -x /usr/bin/setpriv

COPY torrc/torrc /etc/tor/torrc
COPY docker/index.html /srv/site/index.html
COPY docker/run-tor.sh /usr/local/bin/run-tor
COPY docker/run-web.sh /usr/local/bin/run-web
COPY --from=builder /build/target/release/shallot /usr/local/bin/shallot
COPY --from=static-web-server-download /download/sws/static-web-server /usr/local/bin/static-web-server
COPY --from=static-web-server-download /download/sws/LICENSE-MIT /usr/share/doc/static-web-server/LICENSE-MIT
COPY --from=static-web-server-download /download/sws/LICENSE-APACHE /usr/share/doc/static-web-server/LICENSE-APACHE

RUN chmod 0755 \
      /usr/local/bin/shallot \
      /usr/local/bin/static-web-server \
      /usr/local/bin/run-tor \
      /usr/local/bin/run-web \
    && chmod 0644 /etc/tor/torrc /srv/site/index.html \
    && install -d -m 0755 -o root -g root /srv/site \
    && install -d -m 0700 -o debian-tor -g debian-tor /var/lib/tor

# Private orchestration health endpoint only. The onion service is outbound;
# there is no public HTTP/HTTPS listener in this image.
EXPOSE 8081

ENTRYPOINT ["/usr/local/bin/shallot"]
