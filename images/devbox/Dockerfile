# Devbox: the evaluated sandbox (internal design notes). Built on the builder VM, digests pinned in images.manifest.
FROM node:22.11.0-bookworm-slim AS node
RUN npm install -g --no-audit --no-fund @anthropic-ai/claude-code@2.1.334

FROM docker:27.3.1-cli AS dockercli

FROM python:3.12.7-slim-bookworm
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -q && apt-get install -y -q --no-install-recommends \
      git make curl jq ripgrep ca-certificates less procps vim-tiny libstdc++6 sqlite3 openssh-client \
    && rm -rf /var/lib/apt/lists/*
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s ../lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe /usr/local/bin/claude \
 && claude --version
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY internal-ca.crt /usr/local/share/ca-certificates/internal-ca.crt
RUN update-ca-certificates
COPY requirements-dev.txt /tmp/requirements-dev.txt
RUN pip install --no-cache-dir -r /tmp/requirements-dev.txt && rm /tmp/requirements-dev.txt
RUN printf '[global]\nindex-url = https://pypi.internal:3141/simple\ncert = /etc/ssl/certs/ca-certificates.crt\ndisable-pip-version-check = true\n' > /etc/pip.conf \
 && printf 'registry=https://registry.npmjs.org/\nupdate-notifier=false\nfund=false\naudit=false\n' > /usr/local/etc/npmrc
RUN groupadd -g 1000 dev && useradd -u 1000 -g 1000 -m -s /bin/bash dev \
 && git config --system init.defaultBranch main && git config --system safe.directory '*'
ENV LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1
USER dev
WORKDIR /workspace
