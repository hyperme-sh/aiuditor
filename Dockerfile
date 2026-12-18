# syntax=docker/dockerfile:1
FROM python:3.15-alpine AS ckzg-wheel
RUN apk add --no-cache gcc make musl-dev
COPY --from=ghcr.io/astral-sh/uv:0.13.17@sha256:8378047194bd6f361220fb1a9af9cebb3f348ae967f2c7d5997d47fc3dd64fe9 /uv /usr/local/bin/uv
WORKDIR /ckzg
ENV UV_PYTHON_DOWNLOADS=never UV_NO_CACHE=1
COPY uv.lock ./
COPY scripts/fetch-locked-ckzg.py scripts/ckzg-build-requirements.txt ./
RUN uv venv /ckzg/tools \
    && uv pip sync --no-build --require-hashes --python /ckzg/tools/bin/python ckzg-build-requirements.txt \
    && python fetch-locked-ckzg.py \
    && mkdir wheels \
    && chown 65532:65532 wheels
USER 65532:65532
RUN --network=none set -eu; \
    set -- /ckzg/ckzg-*.tar.gz; \
    source_name=${1##*/}; \
    uv build --wheel --offline --no-build-isolation --python /ckzg/tools/bin/python --out-dir /ckzg/wheels "$1"; \
    set -- /ckzg/wheels/*.whl; \
    test "$#" -eq 1; test -f "$1"; test ! -L "$1"; \
    case "${1##*/}" in "${source_name%.tar.gz}"-*.whl) ;; *) exit 1 ;; esac

FROM python:3.15-alpine AS builder
COPY --from=ghcr.io/astral-sh/uv:0.13.17@sha256:8378047194bd6f361220fb1a9af9cebb3f348ae967f2c7d5997d47fc3dd64fe9 /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_HTTP_TIMEOUT=120
RUN apk add --no-cache git ca-certificates
COPY pyproject.toml uv.lock LICENSE NOTICE ./
COPY src src
COPY scripts/locked-wheel-packages.py /tmp/locked-wheel-packages.py
COPY --from=ckzg-wheel /ckzg/wheels/ckzg-*.whl /ckzg-wheel/
RUN wheel_packages="$(python /tmp/locked-wheel-packages.py)" \
    && UV_NO_BUILD_PACKAGE="$wheel_packages" uv sync --frozen --no-dev --no-editable --no-install-package ckzg
RUN --network=none uv pip install --python .venv/bin/python --no-index --no-build --no-deps /ckzg-wheel/*.whl \
    && uv pip check --python .venv/bin/python
RUN rm -rf /app/.venv/share/jupyter
RUN --network=none .venv/bin/python -c "import aiuditor_service.app"
FROM python:3.15-alpine
WORKDIR /app
COPY --from=builder /app/.venv /app/.venv
COPY docker-entrypoint.sh /docker-entrypoint.sh
COPY LICENSE NOTICE /usr/share/licenses/aiuditor/
ARG SOURCE_SHA
ARG BUILT_AT
LABEL org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/hyperme-sh/aiuditor" \
      org.opencontainers.image.revision="${SOURCE_SHA}"
ENV AIUDITOR_SOURCE_SHA=${SOURCE_SHA} GIT_SHA=${SOURCE_SHA} BUILT_AT=${BUILT_AT} PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
ENTRYPOINT ["/bin/sh", "/docker-entrypoint.sh"]
CMD ["/app/.venv/bin/python", "-m", "aiuditor_service.main"]
