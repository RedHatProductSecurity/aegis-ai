FROM registry.access.redhat.com/ubi10-minimal:10.3-1796634896@sha256:d878ee3be25356c51a51cbd88de279a541de4ca75e4549d1e8cb22a63f7db23c

LABEL summary="AEGIS" \
      maintainer="Product Security DevOps <prodsec-dev@redhat.com>"

ARG PIP_INDEX_URL="https://pypi.org/simple"
ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=off \
    PIP_INDEX_URL="${PIP_INDEX_URL}" \
    UV_NO_CACHE=off \
    UV_SYSTEM_CERTS=true \
    UV_PROJECT_ENVIRONMENT="/opt/app-root/.venv" \
    REQUESTS_CA_BUNDLE="/etc/pki/tls/certs/ca-bundle.crt"

EXPOSE 9000

# install dependencies and updates
RUN microdnf --nodocs --setopt install_weak_deps=0 -y install \
    gcc-c++ \
    git-core \
    krb5-devel \
    krb5-workstation \
    lib{xml2,xslt}-devel \
    make \
    openssl-devel \
    python3-devel \
    python3-pip \
    redhat-rpm-config \
    tar \
    && microdnf clean all

# create a non-privileged user
RUN useradd -d /opt/app-root -g 0 -m aegis

# switch to the non-privileged user
USER aegis
ENV HOME="/opt/app-root" \
    PATH="/opt/app-root/.local/bin:${PATH}"

WORKDIR /opt/app-root
COPY --chown=aegis . /opt/app-root

# install uv, install local dependencies and initialize version string
RUN set -o pipefail \
    && pip3 install --no-cache-dir gssapi uv \
    && uv sync --no-cache --frozen \
    && printf '\n[tool.hatch.version.raw-options]\nfallback_version = "%s"\n' \
        "$(uv run python -c 'import aegis_ai; print(aegis_ai.__version__)')" \
    | tee -a pyproject.toml

# remove git repo, docs, and `aegis_ai_ml`, which is experimental and outdated
RUN rm -fr .git docs src/aegis_ai_ml

RUN chgrp -R 0 /opt/app-root && \
    chmod -R g=u /opt/app-root
