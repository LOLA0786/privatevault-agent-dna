# TLS in this image offers hybrid ML-KEM (X25519MLKEM768) only if the base's
# OpenSSL is 3.5 or later: Debian 13 (trixie) and later qualify, Debian 12
# (bookworm, OpenSSL 3.0) does not. The build stops below on a base that
# cannot negotiate it (ADR 0055).
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PV_DB_PATH=/data/privatevault.db

RUN groupadd --system --gid 10001 privatevault \
    && useradd --system --uid 10001 --gid privatevault --home-dir /nonexistent privatevault \
    && install -d -o privatevault -g privatevault /data

COPY --chown=privatevault:privatevault requirements.txt deploy/image/requirements.lock ./
# PV_DATABASE_URL (several replicas, the Helm chart's default) needs the
# PostgreSQL driver: the `postgres` extra in pyproject.toml.
ARG PV_DB_PACKAGES="psycopg[binary]>=3.2 psycopg-pool>=3.2"
# Signing keys in a KMS (ADR 0023) need the cloud SDK in the image. AWS by
# default; for Google Cloud KMS build with
#   --build-arg PV_KMS_PACKAGES="boto3>=1.40 google-cloud-kms>=3"
# and with PV_KMS_PACKAGES="" for an image without KMS support.
ARG PV_KMS_PACKAGES="boto3>=1.40"
# CI and release compare this export with uv.lock and check the installed
# versions. Custom package lists retain the operator-controlled build path.
RUN set -eu; \
    if [ "$PV_DB_PACKAGES" = "psycopg[binary]>=3.2 psycopg-pool>=3.2" ] && \
       [ "$PV_KMS_PACKAGES" = "boto3>=1.40" ]; then \
        python -m pip install --no-cache-dir --require-hashes --only-binary=:all: -r requirements.lock; \
    else \
        echo "Custom dependency profile. Supply a separate inventory for this build." >&2; \
        set -f; \
        python -m pip install --no-cache-dir -r requirements.txt $PV_DB_PACKAGES $PV_KMS_PACKAGES; \
    fi; \
    python -m pip check

COPY --chown=privatevault:privatevault agent_dna/ agent_dna/
COPY --chown=privatevault:privatevault api/ api/
COPY --chown=privatevault:privatevault tools/ tools/
COPY --chown=privatevault:privatevault spec/ spec/
COPY --chown=privatevault:privatevault pyproject.toml README.md ./
# The licence, and the notices for code by others in this image
# (THIRD_PARTY_NOTICES.md: the noble bundle in agent_dna/, psycopg).
COPY --chown=privatevault:privatevault LICENSE LICENSING.md THIRD_PARTY_NOTICES.md ./
COPY --chown=privatevault:privatevault LICENSES/ LICENSES/

# ADR 0055: a TLS handshake inside the image must negotiate ML-KEM.
# --build-arg PV_PQ_TLS_CHECK=0 builds on a base you chose without it.
ARG PV_PQ_TLS_CHECK=1
RUN if [ "$PV_PQ_TLS_CHECK" = 1 ]; then python -m agent_dna.pq_tls --require; fi

USER 10001:10001
VOLUME /data

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/ready')"

CMD ["uvicorn", "agent_dna.api.server:app", "--host", "0.0.0.0", "--port", "8000"]
