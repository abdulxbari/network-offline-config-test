#!/usr/bin/env bash
# Back up the database and generated reports into one file in ./backups (keep it as safe as the data itself).
# Usage: ./backup.sh [output-folder]
set -euo pipefail
cd "$(dirname "$0")"
OUT_DIR="${1:-backups}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
umask 077
mkdir -p "$OUT_DIR"

echo "Dumping the database"
docker compose exec -T db pg_dump -U abh2 -d abh2 --format=custom --no-owner > "$WORK/db.dump"
echo "Copying generated reports"
docker compose exec -T app tar -C /data -czf - reports 2>/dev/null > "$WORK/data.tar.gz" || : > "$WORK/data.tar.gz"
{
  echo "version=$(grep '^ABH2_VERSION=' .env | cut -d= -f2)"
  echo "created=${STAMP}"
  echo "migration=$(docker compose exec -T db psql -U abh2 -d abh2 -tAc 'select version_num from alembic_version')"
  # Which data key the configs in this backup are encrypted with (a fingerprint, never the key itself).
  echo "datakey=$(grep '^ABH2_DATA_KEY=' .env | cut -d= -f2- | (sha256sum 2>/dev/null || shasum -a 256) | cut -c1-16)"
} > "$WORK/manifest.txt"
(cd "$WORK" && (sha256sum db.dump data.tar.gz manifest.txt 2>/dev/null || shasum -a 256 db.dump data.tar.gz manifest.txt) > SHA256SUMS)
FILE="$OUT_DIR/abh2-backup-${STAMP}.tar.gz"
tar -C "$WORK" -czf "$FILE" db.dump data.tar.gz manifest.txt SHA256SUMS
echo "Backup written to $FILE ($(du -h "$FILE" | cut -f1)). It contains device configurations, encrypted with the data key in .env (not included): store the key separately."
