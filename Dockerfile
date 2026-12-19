FROM python:3.12-slim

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
COPY pyproject.toml README.md README-pypi.md LICENSE NOTICE ./
COPY packages ./packages
RUN pip install --no-cache-dir \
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
