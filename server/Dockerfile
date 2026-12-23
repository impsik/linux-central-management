FROM golang:1.27.5 AS enrollment-agent
WORKDIR /src
COPY agent/ ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /out/fleet-agent-amd64 ./cmd/fleet-agent \
    && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /out/fleet-agent-arm64 ./cmd/fleet-agent

FROM node:24-bookworm-slim AS console-assets
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY server/frontend/console-bcrypt.js ./server/frontend/
RUN npm run build:console \
    && cat node_modules/bcrypt-pbkdf/LICENSE node_modules/tweetnacl/LICENSE > /src/console-licenses.txt

# Build the pinned Pillow source without shipping a compiler in the portal.
FROM python:3.11-slim AS python-deps
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev libjpeg-dev zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*
COPY server/requirements.txt /tmp/requirements.txt
RUN python -m venv /opt/venv \
    && MAX_CONCURRENCY=2 /opt/venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt \
    && /opt/venv/bin/pip check

FROM python:3.11-slim
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends ansible openssh-client libjpeg62-turbo zlib1g \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd --system --gid 10001 fleet \
    && useradd --system --uid 10001 --gid fleet --create-home --home-dir /home/fleet fleet
ENV HOME=/home/fleet
COPY server/requirements.txt .
COPY --from=python-deps /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"

# App code
COPY server/app ./app
COPY --from=console-assets /src/server/app/templates/fleet-console-bcrypt.js ./app/templates/
COPY --from=console-assets /src/console-licenses.txt ./app/templates/fleet-console-licenses.txt
COPY scripts/update-agent-remote.py ./scripts/update-agent-remote.py
COPY --from=enrollment-agent /out/ /app/enrollment-agents/

# Alembic migrations
COPY server/alembic.ini ./alembic.ini
COPY server/alembic ./alembic

# COPY preserves checkout modes, including 0600/0700 with a private umask.
# Keep the code root-owned and allow only the runtime group to read it.
# No host files, credentials or runtime mounts are modified.
RUN chgrp -R fleet /app \
    && find /app -type d -exec chmod 0750 {} + \
    && find /app -type f -exec chmod 0640 {} + \
    && chmod 0750 /app/enrollment-agents/fleet-agent-*

EXPOSE 8000
USER fleet
# Fail the build itself for unreadable startup modules, even with plain Compose.
RUN python -B -c "import app.wait_for_db, app.main, app.feed_worker"
CMD ["sh","-c","python -m app.wait_for_db && alembic upgrade head && exec uvicorn app.main:app --host ${SERVER_BIND_HOST:-0.0.0.0} --port 8000 --proxy-headers --forwarded-allow-ips='*'"]
