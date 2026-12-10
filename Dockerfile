# Tip: pin by digest for reproducible, tamper-evident builds:
#   FROM python:3.12-slim@sha256:<digest>
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Pango is required by WeasyPrint (PDF export)
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpango-1.0-0 libpangoft2-1.0-0 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install ".[pdf]"

# Run as an unprivileged user; no shell login, no home secrets
RUN useradd --create-home --shell /usr/sbin/nologin reportiq
USER reportiq
WORKDIR /work

ENTRYPOINT ["reportiq"]
CMD ["--help"]
