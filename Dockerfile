# syntax=docker/dockerfile:1.7
# Variantry API + scan workers. Small, non-root, read-only root filesystem.
# Build:  docker build -t variantry:dev .
# The base image is pinned by tag here; CI resolves and records the digest in the SBOM.
FROM python:3.12-slim-bookworm AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml ./
COPY variantry ./variantry
RUN python -m pip install --prefix=/install "cryptography>=44" "psycopg[binary]>=3.2" . \
 && python -m compileall -q /install

FROM python:3.12-slim-bookworm
LABEL org.opencontainers.image.source="https://github.com/S18-01/variantry" \
      org.opencontainers.image.description="Variantry: fix-to-detector synthesis, triage and admission" \
      org.opencontainers.image.licenses="NOASSERTION"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 VARIANTRY_CACHE=/tmp/variantry-cache
# patch OS packages at build time: the CI vulnerability gate fails on any fixable critical
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/* \
 && python -m pip install --no-cache-dir --upgrade pip setuptools wheel \
 && groupadd --gid 10001 variantry && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin variantry
COPY --from=build /install /usr/local
WORKDIR /app
COPY --chown=10001:10001 results ./results
COPY --chown=10001:10001 examples/fleet ./examples/fleet
COPY --chown=10001:10001 policy ./policy
COPY --chown=10001:10001 slo ./slo
USER 10001:10001
EXPOSE 8088 8443
ENTRYPOINT ["python", "-m"]
CMD ["variantry.service", "--host", "0.0.0.0", "--port", "8088"]
