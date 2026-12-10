#!/usr/bin/env bash
# Private local staging for PatchPR: fake secrets, API on 127.0.0.1 only, no GitHub App ID.
# State (generated secrets, env files, fake key, work dir, results) lives in $PATCHPR_STAGING_DIR
# (default ~/.cache/patchpr-staging). Compose project is always "patchpr-staging"; the real
# deploy/*.env files are never touched.
set -euo pipefail
trap 'echo "up.sh: failed at line $LINENO (exit $?); run deploy/staging/down.sh to clean up" >&2' ERR
PROJECT=patchpr-staging
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
S="${PATCHPR_STAGING_DIR:-$HOME/.cache/patchpr-staging}"
case "$S" in /*) ;; *) echo "up.sh: PATCHPR_STAGING_DIR must be an absolute path" >&2; exit 2 ;; esac
command -v docker >/dev/null || { echo "up.sh: docker not found" >&2; exit 2; }
docker image inspect patchpr-sandbox:latest >/dev/null 2>&1 || {
  echo "up.sh: sandbox image missing; build it first:" >&2
  echo "  docker build -f docker/Dockerfile.sandbox -t patchpr-sandbox:latest ." >&2; exit 2; }
umask 077
mkdir -p "$S/work"
cd "$REPO"
rnd() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
if [ ! -f "$S/secrets.env" ]; then
  openssl genrsa -out "$S/fake-app.pem" 2048 2>/dev/null   # never registered with GitHub
  chmod 0644 "$S/fake-app.pem"                             # read by the worker container user
  cat > "$S/secrets.env" <<EOT
export PATCHPR_STAGING_DIR=$S
export COMPOSE_PROJECT_NAME=$PROJECT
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
fi
. "$S/secrets.env"
cat > "$S/api.env" <<EOT
PATCHPR_API_KEY=$ADMIN_KEY
GITHUB_WEBHOOK_SECRET=$WEBHOOK_SECRET
PATCHPR_MASTER_KEY=$MASTER_KEY
PATCHPR_RATE_LIMIT_PER_MIN=30
PATCHPR_RATE_LIMIT_BACKEND=database
PATCHPR_METRICS_TOKEN=$METRICS_TOKEN
EOT
# GITHUB_APP_ID deliberately empty: the worker must make no calls to GitHub.
cat > "$S/worker.env" <<EOT
GITHUB_APP_ID=
GITHUB_APP_PRIVATE_KEY_PATH=/run/secrets/github-app.pem
PATCHPR_MASTER_KEY=$MASTER_KEY
PATCHPR_SANDBOX_MODE=docker
PATCHPR_SANDBOX_IMAGE=patchpr-sandbox:latest
PATCHPR_WORKER_CONCURRENCY=1
PATCHPR_METRICS_TOKEN=$METRICS_TOKEN
PATCHPR_WORKER_METRICS_PORT=9464
EOT
DC=(docker compose -p "$PROJECT" -f deploy/compose.yaml -f deploy/staging/compose.staging.yaml)
"${DC[@]}" config -q
"${DC[@]}" build -q api
"${DC[@]}" up -d --wait --wait-timeout 120
echo "up.sh: staging running on http://127.0.0.1:$PATCHPR_API_PORT (project $PROJECT)"
