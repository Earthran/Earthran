#!/usr/bin/env bash
set -euo pipefail
# Run from the extracted patch directory. Preserve the deployed .env and Docker volumes.
SOURCE_DIR=$(cd "$(dirname "$0")/.." && pwd)
TARGET_DIR=/opt/earthran
[ "$(id -u)" = 0 ] || { echo 'Run as root'; exit 1; }
[ -f "$TARGET_DIR/.env" ] && [ -f "$TARGET_DIR/compose.small.yaml" ] || { echo 'Existing personal deployment not found'; exit 1; }
cd "$TARGET_DIR"
for file in server.js node-protocols.js node-sharing.js panel-safety.js reality-auto.js Dockerfile public/index.html scripts/reality-probe.py task-guard.js; do
  [ -f "$SOURCE_DIR/$file" ] || { echo "Missing update file: $file"; exit 1; }
done
umask 077
STAMP=$(date +%Y%m%d-%H%M%S)
BACKUP=/root/earthran-code-before-update-$STAMP.tgz
files=(server.js node-protocols.js panel-safety.js task-guard.js Dockerfile public)
[ ! -f node-sharing.js ] || files+=(node-sharing.js)
[ ! -f reality-auto.js ] || files+=(reality-auto.js)
files+=(scripts)
tar -czf "$BACKUP" "${files[@]}"
echo "Code backup: $BACKUP"
OLD_CONTAINER=$(docker compose -p earthran -f compose.small.yaml ps -q app)
if [ -n "$OLD_CONTAINER" ]; then
 OLD_IMAGE=$(docker inspect --format '{{.Image}}' "$OLD_CONTAINER")
 docker image tag "$OLD_IMAGE" "earthran-app:backup-$STAMP"
 echo "Previous image: earthran-app:backup-$STAMP"
fi
for file in server.js node-protocols.js node-sharing.js panel-safety.js reality-auto.js task-guard.js Dockerfile; do
 install -m 0644 "$SOURCE_DIR/$file" "$TARGET_DIR/$file"
done
cp -a "$SOURCE_DIR/public/." "$TARGET_DIR/public/"
install -m 0644 "$SOURCE_DIR/scripts/reality-probe.py" "$TARGET_DIR/scripts/reality-probe.py"
docker compose -p earthran -f compose.small.yaml up -d --build app
HEALTH=''
for attempt in $(seq 1 30); do
 CURRENT=$(docker compose -p earthran -f compose.small.yaml ps -q app)
 [ -z "$CURRENT" ] || HEALTH=$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$CURRENT")
 [ "$HEALTH" != healthy ] || break
 sleep 2
done
docker compose -p earthran -f compose.small.yaml ps
[ "$HEALTH" = healthy ] || { echo 'App not healthy. Stop here and check logs; code and previous image backups are retained.'; exit 1; }
printf '\nApp updated. Check HTTPS health and sign in again. Do not recreate .env or delete volumes.\n'
