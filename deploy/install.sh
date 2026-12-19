#!/usr/bin/env bash
# Install or upgrade the ABH2 Offline Network Test Tool from this bundle. No internet access is needed.
# Usage: ./install.sh            (run from the unpacked bundle folder, as a user who can run docker)
# Unattended: set ABH2_HOSTNAME, ABH2_PORT, ABH2_ADMIN_EMAIL, ABH2_ADMIN_NAME and ABH2_ADMIN_PASSWORD first.
set -euo pipefail
cd "$(dirname "$0")"

say() { printf '\n== %s\n' "$*"; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

command -v docker >/dev/null || die "Docker is not installed. Install Docker Engine 24+ with the compose plugin first."
docker compose version >/dev/null 2>&1 || die "The docker compose plugin is missing."
[ -f images.tar.gz ] || die "images.tar.gz is missing from this folder."
VERSION="$(cat VERSION)"

say "Checking the bundle"
sha256sum -c SHA256SUMS --quiet 2>/dev/null || shasum -a 256 -c SHA256SUMS --quiet || die "Checksum mismatch: the bundle is damaged or was changed."

say "Loading images (offline)"
docker load -i images.tar.gz

FIRST_INSTALL=0
if [ ! -f .env ]; then
  FIRST_INSTALL=1
  say "First install: creating .env with a random database password"
  HOSTNAME_IN="${ABH2_HOSTNAME:-}"
  if [ -z "$HOSTNAME_IN" ] && [ -t 0 ]; then
    read -r -p "Host name people will use to reach this server [$(hostname -f 2>/dev/null || hostname)]: " HOSTNAME_IN || true
  fi
  HOSTNAME_IN="${HOSTNAME_IN:-$(hostname -f 2>/dev/null || hostname)}"
  DBPW="$(openssl rand -hex 24 2>/dev/null || head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  DATAKEY="$(openssl rand -base64 32 2>/dev/null || head -c 32 /dev/urandom | base64)"
  umask 077
  cat > .env <<ENV
# ABH2 Offline Network Test Tool settings. Keep this file private: it holds the database password and the data key.
# Keep a copy of ABH2_DATA_KEY somewhere safe and separate from backups: without it, stored configurations can't be read.
ABH2_VERSION=${VERSION}
ABH2_DB_PASSWORD=${DBPW}
ABH2_DATA_KEY=${DATAKEY}
ABH2_HOSTNAME=${HOSTNAME_IN}
ABH2_PORT=${ABH2_PORT:-8443}
ABH2_BIND=0.0.0.0
ABH2_WORKERS=2
ENV
else
  say "Upgrade: keeping your .env, setting the version to ${VERSION}"
  if docker compose ps -q db 2>/dev/null | grep -q .; then
    B=Y; [ -t 0 ] && { read -r -p "Take a backup before upgrading? [Y/n] " B || true; }
    if [ "${B:-Y}" != "n" ] && [ "${B:-Y}" != "N" ]; then ./backup.sh; fi
  fi
  sed -i.bak "s/^ABH2_VERSION=.*/ABH2_VERSION=${VERSION}/" .env && rm -f .env.bak
  if ! grep -q '^ABH2_DATA_KEY=' .env; then
    say "Adding a data key: stored configurations will be encrypted at rest on start-up"
    printf '# Keep a copy of this key somewhere safe and separate from backups.\nABH2_DATA_KEY=%s\n' \
      "$(openssl rand -base64 32 2>/dev/null || head -c 32 /dev/urandom | base64)" >> .env
  fi
fi

mkdir -p certs backups collect
if [ ! -s certs/tls.crt ]; then
  echo "No certificate in ./certs: the tool will create a self-signed one. To use your own, put tls.crt and tls.key in ./certs and run: docker compose restart app"
fi

say "Starting"
docker compose up -d

say "Waiting for the tool to become healthy"
for i in $(seq 1 60); do
  STATE="$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose ps -q app)" 2>/dev/null || echo starting)"
  [ "$STATE" = "healthy" ] && break
  sleep 3
done
[ "$STATE" = "healthy" ] || die "The app did not become healthy. See: docker compose logs app"

if [ "$FIRST_INSTALL" = 1 ]; then
  say "Create the first admin account"
  EMAIL="${ABH2_ADMIN_EMAIL:-}"; NAME="${ABH2_ADMIN_NAME:-}"
  [ -n "$EMAIL" ] || read -r -p "Admin email: " EMAIL
  [ -n "$NAME" ] || read -r -p "Admin name: " NAME
  if [ -n "${ABH2_ADMIN_PASSWORD:-}" ]; then
    docker compose exec -T -e ABH2_NEW_PASSWORD="$ABH2_ADMIN_PASSWORD" app abh2 create-user --email "$EMAIL" --name "$NAME" --role admin
  else
    docker compose exec app abh2 create-user --email "$EMAIL" --name "$NAME" --role admin
  fi
fi

PORT="$(grep '^ABH2_PORT=' .env | cut -d= -f2)"
HOST="$(grep '^ABH2_HOSTNAME=' .env | cut -d= -f2)"
say "Done. Open https://${HOST}:${PORT} in a browser."
