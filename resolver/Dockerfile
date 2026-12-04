FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
# Apply Debian security updates to the pinned base (e.g. libzstd1), install the app, then
# remove packaging tools the service never uses at runtime (pip vendors setuptools code that
# Trivy flags) and drop root.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && pip install . \
 && python -m pip uninstall -y setuptools wheel pip \
 && rm -rf /app/src /app/build /root/.cache \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin bdns \
 && mkdir /secrets && chown 10001:10001 /secrets && chmod 0700 /secrets

USER 10001
# 5300 DNS over UDP+TCP, 8053 DoH, 853 DoT (when a certificate is configured), 9153 metrics
EXPOSE 5300/udp 5300/tcp 8053/tcp 853/tcp 9153/tcp
HEALTHCHECK --interval=5s --timeout=3s --retries=20 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(urllib.request.urlopen('http://127.0.0.1:9153/healthz', timeout=2).status != 200)"]
ENTRYPOINT ["python", "-m", "bdns_resolver"]
