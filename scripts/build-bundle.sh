#!/usr/bin/env bash
# Build the offline install bundle (run on a machine WITH internet access; the result needs none).
# Output: dist/abh2-offline-<version>.tar.gz
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' backend/pyproject.toml | head -1)"
NAME="abh2-offline-${VERSION}"
OUT="dist/${NAME}"
PLATFORM="${ABH2_PLATFORM:-linux/amd64}"

echo "Building abh2/offline-network-test:${VERSION} for ${PLATFORM}"
docker build --platform "$PLATFORM" -t "abh2/offline-network-test:${VERSION}" .
docker pull --platform "$PLATFORM" postgres:16-alpine

rm -rf "$OUT" && mkdir -p "$OUT"
echo "Saving images"
docker save "abh2/offline-network-test:${VERSION}" postgres:16-alpine | gzip -6 > "$OUT/images.tar.gz"
cp deploy/docker-compose.yml deploy/install.sh deploy/backup.sh deploy/restore.sh deploy/README-INSTALL.md "$OUT/"
cp backend/app/reports/assets/OFL-archivo.txt backend/app/reports/assets/OFL-azeretmono.txt "$OUT/" 2>/dev/null || true
echo "$VERSION" > "$OUT/VERSION"
(cd "$OUT" && (sha256sum images.tar.gz docker-compose.yml install.sh backup.sh restore.sh VERSION 2>/dev/null \
  || shasum -a 256 images.tar.gz docker-compose.yml install.sh backup.sh restore.sh VERSION) > SHA256SUMS)
tar -C dist -czf "dist/${NAME}.tar.gz" "$NAME"
echo "Bundle: dist/${NAME}.tar.gz ($(du -h "dist/${NAME}.tar.gz" | cut -f1))"
