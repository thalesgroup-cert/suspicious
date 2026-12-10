#################################################
#                                               #
#   DOCKERFILE – Suspicious                     #
#                                               #
#################################################

#################################################
#               BUILD ARGS                      #
#################################################
ARG PYTHON_VERSION=3.12.13
ARG DEBIAN_SUITE=bookworm
ARG HTTP_PROXY
ARG HTTPS_PROXY
ARG NO_PROXY

################
# BUILDER     #
################
FROM python:${PYTHON_VERSION}-slim-${DEBIAN_SUITE} AS builder

ENV http_proxy=${HTTP_PROXY} \
    https_proxy=${HTTPS_PROXY} \
    no_proxy=${NO_PROXY} \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build

# Build deps (C extensions)
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        pkg-config \
        libssl-dev \
        libffi-dev \
        libldap2-dev \
        libsasl2-dev \
        libmariadb-dev \
        cargo \
        curl \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install uv (pinned)
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/

# Bring the base image's own pip to a patched release (it is copied into the runtime stage with the rest
# of /usr/local). pip itself, not uv: uv leaves the old pip-*.dist-info behind, which audits still flag.
RUN python -m pip install --no-cache-dir --upgrade pip

COPY requirements.txt .

# Install dependencies directly into system python
RUN uv pip install --system --no-cache -r requirements.txt

# Third-party connectors (suspicious.connectors entry points)
COPY requirements-connectors.txt .
RUN uv pip install --system --no-cache -r requirements-connectors.txt

# Pre-download NLTK data. nltk.download() returns False on failure instead
# of raising, which once produced images missing the stopwords corpus —
# fail the build instead.
RUN python - <<EOF
import sys
import nltk
for package in ("stopwords", "punkt", "punkt_tab"):
    if not nltk.download(package, download_dir="/usr/local/share/nltk_data"):
        sys.exit(f"NLTK download failed: {package}")
EOF

################
# RUNTIME     #
################
FROM python:${PYTHON_VERSION}-slim-${DEBIAN_SUITE}

LABEL title='Suspicious' \
        description='Suspicious is an AI-powered phishing & threat-analysis platform to automatically inspect, classify, and report suspicious emails, files, URLs, IPs, and hashes built for teams and organizations' \
        source='https://github.com/thalesgroup-cert/suspicious' \
        maintainer='Theo BHANG'

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NLTK_DATA=/usr/local/share/nltk_data

WORKDIR /app

# The base image lags the Debian archive: apply the pending security updates. The release build passes a new value
# each time so this layer is not served from the build cache.
ARG REFRESH_OS_PACKAGES=0
RUN echo "OS package refresh ${REFRESH_OS_PACKAGES}" && \
    apt-get update && \
    apt-get upgrade -y --no-install-recommends && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    gnupg \
    lsb-release && \
    curl -fsSL https://download.docker.com/linux/debian/gpg | gpg --dearmor -o /usr/share/keyrings/docker-archive-keyring.gpg && \
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/docker-archive-keyring.gpg] https://download.docker.com/linux/debian $(lsb_release -cs) stable" > /etc/apt/sources.list.d/docker.list && \
    apt-get update && \
    apt-get install -y docker-ce-cli && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

# Runtime libs only
RUN apt-get update && apt-get install -y --no-install-recommends \
        libldap-common \
        libsasl2-2 \
        libmariadb3 \
        libmagic1 \
        libcairo2 \
        libpango-1.0-0 \
        libgdk-pixbuf-2.0-0 \
        libffi8 \
        shared-mime-info \
        fonts-dejavu-core \
        cron \
        celery \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/log \
    && touch /var/log/cron.log

# This stage starts from its own base image, with its own pip. Upgrade it here too, before the copy:
# COPY merges the builder's /usr/local over it without deleting, so the old pip-*.dist-info would stay
# next to the new one and audits would still flag it.
RUN python -m pip install --no-cache-dir --upgrade pip

# Copy Python environment from builder
COPY --from=builder /usr/local /usr/local

# Copy NLTK data
COPY --from=builder /usr/local/share/nltk_data /usr/local/share/nltk_data

# Create non-root runtime user (S7).
# UID/GID 1000 matches the typical host developer account so bind-mounted
# settings.json / logs / certificates remain readable. Override via build
# args if your host uses a different UID range.
ARG APP_UID=1000
ARG APP_GID=1000
RUN groupadd --system --gid ${APP_GID} suspicious \
    && useradd --system --uid ${APP_UID} --gid ${APP_GID} \
        --home /app --shell /usr/sbin/nologin suspicious

# Copy application code
COPY . .

# Logs directory must be writable by the runtime user; settings.json is
# bind-mounted read-only at /app/settings.json so its host permissions
# (chmod 600 expected) govern access.
# /app/case and the mail work dir are shared with the Celery worker through named
# volumes (see deployment/compose_apps.yaml), so they must exist here with the runtime
# owner for a fresh volume to inherit it.
RUN mkdir -p /app/log /app/case /tmp/mail_feeder_global_submission \
    && chown -R suspicious:suspicious /app /var/log/cron.log /tmp/mail_feeder_global_submission

# The release this image is built from, shown in the UI (the release workflow passes the git tag; a local build says dev).
ARG APP_VERSION=dev
ENV APP_VERSION=${APP_VERSION}

WORKDIR /app/Suspicious

USER suspicious

EXPOSE 9020