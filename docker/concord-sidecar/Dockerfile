FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab

ARG TARGETARCH
ARG CONCORD_REPO=concord-net/concord
ARG CONCORD_RELEASE_TAG=v0.1.1+3
ARG CONCORD_ASSET_ARM64=concord-v0.1.1.3-aarch64-unknown-linux-musl.tar.gz
ARG CONCORD_ASSET_AMD64=concord-v0.1.1.3-x86_64-unknown-linux-musl.tar.gz
ARG CONCORD_SHA256_ARM64=b719544edbfd738bdb9582b32f2dc68800036606dc4ff15b57f9fc19280966a7
ARG CONCORD_SHA256_AMD64=1f85177be6808a7234d942f03fffb730a955ac2160d0ca9c3426abd50faae066

LABEL org.opencontainers.image.title="XMuse Concord Egress Sidecar" \
      org.opencontainers.image.source="https://github.com/zerorone/XMuse" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"

ENV PYTHONUNBUFFERED=1 \
    CONCORD_BIN=/opt/concord/concord \
    CONCORD_DATA_DIR=/data/concord \
    CONCORD_RPC_HOST=0.0.0.0 \
    CONCORD_RPC_PORT=9090 \
    CONCORD_RPC_SECRET_FILE=/run/xmuse-concord-secret/rpc.secret

RUN apk add --no-cache \
      libstdc++ \
      libgcc \
      ca-certificates \
      curl \
      tini \
      python3 \
      py3-yaml

RUN set -eux; \
    case "${TARGETARCH}" in \
      arm64) ASSET="${CONCORD_ASSET_ARM64}"; EXPECTED_SHA="${CONCORD_SHA256_ARM64}" ;; \
      amd64) ASSET="${CONCORD_ASSET_AMD64}"; EXPECTED_SHA="${CONCORD_SHA256_AMD64}" ;; \
      *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    TAG_ENC="$(printf '%s' "${CONCORD_RELEASE_TAG}" | sed 's/+/%2B/g')"; \
    BASE_URL="https://github.com/${CONCORD_REPO}/releases/download/${TAG_ENC}"; \
    tmpdir="$(mktemp -d)"; \
    trap 'rm -rf "${tmpdir}"' EXIT; \
    curl -fsSL "${BASE_URL}/${ASSET}" -o "${tmpdir}/${ASSET}"; \
    curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${tmpdir}/SHA256SUMS"; \
    grep -Eq "^${EXPECTED_SHA}[[:space:]]+(\./)?${ASSET}$" "${tmpdir}/SHA256SUMS"; \
    printf '%s  %s\n' "${EXPECTED_SHA}" "${tmpdir}/${ASSET}" | sha256sum -c -; \
    mkdir -p /opt/concord /opt/xmuse/concord; \
    tar -xzf "${tmpdir}/${ASSET}" -C /opt/concord; \
    chmod 0755 /opt/concord/concord; \
    test -x /opt/concord/concord; \
    test -f /opt/concord/libconcord_tsnet.so; \
    /opt/concord/concord --version

COPY LICENSE-GPL3.txt /opt/concord/LICENSE-GPL3.txt
COPY render_config.py /opt/xmuse/concord/render_config.py
COPY control.py /opt/xmuse/concord/control.py

# Build-time real-binary Fail-Closed self-check (malicious + empty subscriptions).
RUN python3 /opt/xmuse/concord/render_config.py --self-test-binary /opt/concord/concord

RUN adduser -D -u 10000 xmuse && \
    mkdir -p /data/concord /run/xmuse-concord-secret && \
    chown -R xmuse:xmuse /data/concord /run/xmuse-concord-secret /opt/xmuse/concord

USER xmuse
VOLUME ["/data/concord"]
EXPOSE 9090 17890 18001 18002 18003 18004 18005 18006 18007 18008 18009 18010

ENTRYPOINT ["/sbin/tini", "--"]
CMD ["python3", "/opt/xmuse/concord/control.py"]
