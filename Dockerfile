FROM golang:1.24-bookworm AS dnsproxy_builder
ARG DNSPROXY_VERSION=v0.81.4
RUN GOBIN=/out go install github.com/AdguardTeam/dnsproxy@${DNSPROXY_VERSION}

FROM python:3.12.10-slim-bookworm
ARG SELENIUM_VERSION=4.46.0
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       ca-certificates chromium chromium-driver iproute2 procps tshark \
    && rm -rf /var/lib/apt/lists/*
RUN python -m pip install --no-cache-dir "selenium==${SELENIUM_VERSION}"

COPY --from=dnsproxy_builder /out/dnsproxy /usr/local/bin/dnsproxy
WORKDIR /workspace
COPY collector/ /workspace/collector/
COPY config/ /workspace/config/
RUN useradd --create-home --uid 10001 collector \
    && mkdir -p /workspace/output /workspace/work \
    && chown -R collector:collector /workspace

# Live collection privileges are configured in docker-compose.yml.
# The default command is a dry run and makes no network visit.
CMD ["python", "-m", "collector.collect", "--config", "/workspace/config/collector.example.json"]
