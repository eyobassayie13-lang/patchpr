#!/usr/bin/env bash
# Removes only what up.sh / checks.py created: the "patchpr-staging" compose project (containers,
# network, its own volume), the two fixed-name helper containers, and the generated state files.
# It never touches another compose project or the real deploy/*.env files.
set -euo pipefail
PROJECT=patchpr-staging
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
S="${PATCHPR_STAGING_DIR:-$HOME/.cache/patchpr-staging}"
[ -f "$S/secrets.env" ] || { echo "down.sh: no staging state in $S (nothing started, or a different PATCHPR_STAGING_DIR)" >&2; exit 2; }
cd "$REPO"
. "$S/secrets.env"
for c in patchpr-staging-api2 patchpr-staging-restore; do
  docker rm -fv "$c" >/dev/null 2>&1 || true   # -v: also its anonymous volumes (H-1); absent is fine
done
docker compose -p "$PROJECT" -f deploy/compose.yaml -f deploy/staging/compose.staging.yaml down -v --remove-orphans
rm -f "$S/api.env" "$S/worker.env" "$S/secrets.env" "$S/fake-app.pem" "$S/backup.dump" \
      "$S/logs-before-down.txt" "$S/api-as-operator.yaml"
rm -rf "$S/work" 2>/dev/null || echo "down.sh: warning: could not remove all of $S/work (files left by containers?)" >&2
echo "down.sh: removed project $PROJECT and its state in $S (results.json kept)"
