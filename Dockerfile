# Digest-pinned base image: bump deliberately, never via a moving tag.
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        iw \
        tcpdump \
        wireless-regdb \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md README-pypi.md LICENSE NOTICE requirements-hashes.txt ./
COPY packages ./packages
# Pin third-party dependencies by artifact hash first, then install the local
# packages with --no-deps (their declared ranges resolve to the pinned set).
RUN pip install --no-cache-dir --require-hashes -r requirements-hashes.txt \
 && pip install --no-cache-dir --no-deps \
        ./packages/wyrmtap \
        ./packages/wyrm-common \
        ./packages/wyrm-ids \
        ./packages/wyrm-vpn \
        ./packages/wyrm-pot \
        ./packages/wyrm-canary \
        ./packages/wyrm-uplink \
        .

# Non-root service user for detector/outbox. The capture service overrides
# this to root in docker-compose.yml because monitor-mode changes need
# CAP_NET_ADMIN; everything else runs as wyrm (uid 10001).
RUN groupadd --system -g 10001 wyrm \
    && useradd --system -u 10001 -g wyrm --home-dir /var/lib/wyrm --no-create-home wyrm \
    && install -d -o wyrm -g wyrm /var/lib/wyrm

USER 10001:10001
ENTRYPOINT ["wyrm"]
CMD ["--help"]
