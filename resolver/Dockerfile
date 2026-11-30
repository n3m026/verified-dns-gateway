FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
# Upgrade the base image's pip (scanner hygiene), install the app, then drop root.
RUN pip install --upgrade pip \
 && pip install . \
 && rm -rf /app/src /app/build \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin bdns

USER 10001
EXPOSE 5300/udp 8053/tcp
ENTRYPOINT ["python", "-m", "bdns_resolver"]
