#!/usr/bin/env bash
# Removes only what up.sh / checks.py created.
REPO="$(cd "$(dirname "$0")/../.." && pwd)"; S="${PATCHPR_STAGING_DIR:-$HOME/.cache/patchpr-staging}"
cd "$REPO"; . "$S/secrets.env"
docker rm -f patchpr-staging-api2 patchpr-staging-restore >/dev/null 2>&1
docker compose -f deploy/compose.yaml down -v --remove-orphans
rm -f deploy/api.env deploy/worker.env
