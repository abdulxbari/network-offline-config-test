#!/usr/bin/env bash
# Restore a backup made by backup.sh. This REPLACES all current data.
# Usage: ./restore.sh backups/abh2-backup-YYYYMMDDTHHMMSSZ.tar.gz
set -euo pipefail
cd "$(dirname "$0")"
FILE="${1:?Usage: ./restore.sh <backup file>}"
[ -f "$FILE" ] || { echo "No such file: $FILE" >&2; exit 1; }
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
tar -C "$WORK" -xzf "$FILE"
(cd "$WORK" && (sha256sum -c SHA256SUMS --quiet 2>/dev/null || shasum -a 256 -c SHA256SUMS --quiet)) || { echo "Checksum mismatch: the backup is damaged." >&2; exit 1; }
cat "$WORK/manifest.txt"
# The configs in the backup are encrypted: this server's .env must hold the same data key.
WANT="$(grep '^datakey=' "$WORK/manifest.txt" | cut -d= -f2 || true)"
HAVE="$(grep '^ABH2_DATA_KEY=' .env | cut -d= -f2- | (sha256sum 2>/dev/null || shasum -a 256) | cut -c1-16)"
if [ -n "$WANT" ] && [ "$WANT" != "$HAVE" ]; then
  echo "This backup was made with a different ABH2_DATA_KEY. Put the original key in .env first, or its configurations can't be read." >&2
  exit 1
fi
read -r -p "This replaces ALL current assessments, users, findings and reports with the backup. Type RESTORE to continue: " OK
[ "$OK" = "RESTORE" ] || { echo "Cancelled. Nothing was changed."; exit 1; }

echo "Stopping the app"
docker compose stop app
echo "Restoring the database"
docker compose exec -T db pg_restore -U abh2 -d abh2 --clean --if-exists --no-owner < "$WORK/db.dump"
echo "Restoring reports"
docker compose run --rm --no-deps -T --entrypoint sh app -c 'rm -rf /data/reports && tar -C /data -xzf -' < "$WORK/data.tar.gz" || true
echo "Starting the app (it applies any newer migrations)"
docker compose start app
echo "Restore complete."
