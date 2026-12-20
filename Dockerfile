FROM python:3.12-slim

ARG AMBERINDEX_PACKAGE=amberindex-connectors

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_SYSTEM_PYTHON=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    exiftool \
    ffmpeg \
    libvips42 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /usr/local/bin/uv

WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY packages ./packages
COPY migrations ./migrations

# Default Data/Search/Web container installs ONLY read-only core + connectors (zero archiver code).
# Pass --build-arg AMBERINDEX_PACKAGE=amberindex-archiver for a cold-media control container.
RUN uv sync --no-dev --package "${AMBERINDEX_PACKAGE}"
