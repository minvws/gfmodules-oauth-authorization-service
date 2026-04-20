# syntax=docker/dockerfile:1
# syntax directive is used to enable Docker BuildKit

ARG PYTHON_VERSION=3.14

FROM python:${PYTHON_VERSION}-slim AS base

ARG PROJECT_DIR="/src"
ARG APP_USER="app"
ARG APP_GROUP="app"
ARG NEW_UID
ARG NEW_GID

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Create a non-privileged user that the app will run under.
RUN groupadd --system ${APP_GROUP} --gid=${NEW_GID} && \
    adduser \
        --disabled-password \
        --gecos "" \
        --uid ${NEW_UID} \
        --gid ${NEW_GID} \
        ${APP_USER}

# Runtime-only system dependencies
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        postgresql-client \
        libssl3 \
        libsodium23 \
        gettext-base \
        curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR ${PROJECT_DIR}

# builder: install build tools + compile deps into a virtualenv
FROM base AS builder

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        git \
        gnupg2 \
        pkg-config \
        libssl-dev \
        libsodium-dev \
        build-essential \
    && rm -rf /var/lib/apt/lists/*

ENV POETRY_CACHE_DIR=/tmp/poetry-cache \
    POETRY_VIRTUALENVS_CREATE=true \
    POETRY_VIRTUALENVS_IN_PROJECT=true

RUN pip3 install --upgrade pip && \
    pip3 install poetry --no-cache-dir

COPY ./pyproject.toml ./poetry.lock ./
RUN --mount=type=cache,target=${POETRY_CACHE_DIR} poetry install --no-root --no-interaction --only main

# final: lean runtime image
FROM base AS final

# Set different virtualenv path for runtime to avoid issues when mounting source code
ENV VIRTUAL_ENV="/opt/app/docker-venv"
ENV PATH="${VIRTUAL_ENV}/bin:$PATH"

# Copy only the virtualenv — no pip, no poetry, no build tools
COPY --from=builder --chown=${APP_USER}:${APP_GROUP} /src/.venv ${VIRTUAL_ENV}

# Copy only what the app needs at runtime (no tests, docs, CI artifacts, etc.)
COPY --chown=${APP_USER}:${APP_GROUP} app/ /src/app/
COPY --chown=${APP_USER}:${APP_GROUP} sql/ /src/sql/
COPY --chown=${APP_USER}:${APP_GROUP} tools/ /src/tools/
COPY --chown=${APP_USER}:${APP_GROUP} oauth_client/ /src/oauth_client/
COPY --chown=${APP_USER}:${APP_GROUP} app.conf.example /src/

# version.json is generated from build args so CI workspace artifacts never leak in
ARG RELEASE_VERSION=dev
ARG GIT_SHA=unknown
RUN echo "{\"version\": \"${RELEASE_VERSION}\", \"git_ref\": \"${GIT_SHA}\"}" > /src/version.json \
    && chown ${APP_USER}:${APP_GROUP} /src/version.json

COPY ./docker/init-standalone.sh /usr/local/bin/
COPY ./docker/init.sh /usr/local/bin/

ARG standalone=false

RUN if [ "$standalone" = "true" ] ; then \
    ln -sf /usr/local/bin/init-standalone.sh /docker-entrypoint.sh; \
  else \
    ln -sf /usr/local/bin/init.sh /docker-entrypoint.sh ; \
  fi

USER ${APP_USER}

EXPOSE 8532
WORKDIR ${PROJECT_DIR}

CMD ["/docker-entrypoint.sh"]
