FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc AS httpx-fetch

ARG PD_HTTPX_VERSION=1.12.0
ARG PD_HTTPX_SHA256=9d8439e8b6c9aa7d1e2314817a392e00d5178da3af5652f7475f88868f418f76

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl unzip \
    && curl --fail --location --retry 3 --retry-all-errors \
        "https://github.com/projectdiscovery/httpx/releases/download/v${PD_HTTPX_VERSION}/httpx_${PD_HTTPX_VERSION}_linux_amd64.zip" \
        --output /tmp/pd-httpx.zip \
    && echo "${PD_HTTPX_SHA256}  /tmp/pd-httpx.zip" | sha256sum --check - \
    && mkdir -p /tmp/pd-httpx \
    && unzip -q /tmp/pd-httpx.zip -d /tmp/pd-httpx \
    && install -m 0555 /tmp/pd-httpx/httpx /usr/local/bin/pd-httpx \
    && rm -rf /var/lib/apt/lists/* /tmp/pd-httpx.zip /tmp/pd-httpx

FROM node:22.18.0-bookworm-slim AS report-deps

WORKDIR /reports
COPY reports/package.json reports/package-lock.json ./
RUN npm ci --omit=dev

FROM python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90 AS scanner

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /srv/app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --create-home --uid 10001 appuser \
    && mkdir -p /var/lib/scanner \
    && chown 10001:10001 /var/lib/scanner

COPY --from=httpx-fetch /usr/local/bin/pd-httpx /usr/local/bin/pd-httpx
COPY --from=report-deps /usr/local/bin/node /usr/local/bin/node
COPY --from=report-deps /reports/node_modules ./reports/node_modules
COPY app ./app
COPY reports ./reports
COPY knowledge ./knowledge

USER 10001:10001
ENTRYPOINT ["python", "-m", "app.cli"]
CMD ["--help"]
