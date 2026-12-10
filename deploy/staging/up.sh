#!/usr/bin/env bash
# Private local staging for PatchPR: fake secrets, API on 127.0.0.1 only, no GitHub App ID.
# State (generated secrets, fake key, work dir, results.json) lives in $PATCHPR_STAGING_DIR.
set -euo pipefail
mkdir -p "${PATCHPR_STAGING_DIR:-$HOME/.cache/patchpr-staging}"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
S="${PATCHPR_STAGING_DIR:-$HOME/.cache/patchpr-staging}"
cd "$REPO"
mkdir -p "$S/work" && chmod 0700 "$S/work"
rnd() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
if [ ! -f "$S/secrets.env" ]; then
  openssl genrsa -out "$S/fake-app.pem" 2048 2>/dev/null   # never registered with GitHub
  chmod 0644 "$S/fake-app.pem"
  cat > "$S/secrets.env" <<EOT
export COMPOSE_PROJECT_NAME=patchpr-staging
export POSTGRES_PASSWORD=$(rnd 16)
export ADMIN_KEY=admin-$(rnd 16)
export WEBHOOK_SECRET=whsec-$(rnd 16)
export MASTER_KEY=$(head -c 32 /dev/urandom | base64)
export METRICS_TOKEN=metrics-$(rnd 16)
export DOCKER_GID=$(stat -c %g /var/run/docker.sock)
export GITHUB_APP_PRIVATE_KEY_FILE=$S/fake-app.pem
export PATCHPR_WORK_DIR=$S/work
export PATCHPR_WORKER_USER=$(id -u):$(id -g)   # staging-only: work dir is owned by you; production uses 10010
export PATCHPR_API_PORT=18090
EOT
  chmod 0600 "$S/secrets.env"
fi
. "$S/secrets.env"
umask 077
cat > deploy/api.env <<EOT
PATCHPR_API_KEY=$ADMIN_KEY
GITHUB_WEBHOOK_SECRET=$WEBHOOK_SECRET
PATCHPR_MASTER_KEY=$MASTER_KEY
PATCHPR_RATE_LIMIT_PER_MIN=30
PATCHPR_RATE_LIMIT_BACKEND=database
PATCHPR_METRICS_TOKEN=$METRICS_TOKEN
EOT
# GITHUB_APP_ID deliberately empty: the worker must make no calls to GitHub.
cat > deploy/worker.env <<EOT
GITHUB_APP_ID=
GITHUB_APP_PRIVATE_KEY_PATH=/run/secrets/github-app.pem
PATCHPR_MASTER_KEY=$MASTER_KEY
PATCHPR_SANDBOX_MODE=docker
PATCHPR_SANDBOX_IMAGE=patchpr-sandbox:latest
PATCHPR_WORKER_CONCURRENCY=1
PATCHPR_METRICS_TOKEN=$METRICS_TOKEN
PATCHPR_WORKER_METRICS_PORT=9464
EOT
docker compose -f deploy/compose.yaml config -q
docker compose -f deploy/compose.yaml build -q api
docker compose -f deploy/compose.yaml up -d --wait --wait-timeout 120
