#!/bin/sh
# Start-up: pick the TLS certificate, apply database migrations and sync the check catalogue, then serve HTTPS.
set -eu

CERT=/certs/tls.crt
KEY=/certs/tls.key
if [ ! -s "$CERT" ] || [ ! -s "$KEY" ]; then
  # No certificate supplied: create a self-signed one once and keep it in the data volume.
  mkdir -p /data/tls
  CERT=/data/tls/self-signed.crt
  KEY=/data/tls/self-signed.key
  if [ ! -s "$CERT" ]; then
    NAME="${ABH2_HOSTNAME:-abh2.local}"
    echo "No certificate in /certs: creating a self-signed certificate for ${NAME}."
    openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/CN=${NAME}/O=ABH2 Offline Network Test Tool" \
      -addext "subjectAltName=DNS:${NAME},DNS:localhost,IP:127.0.0.1" -keyout "$KEY" -out "$CERT" 2>/dev/null
    chmod 600 "$KEY"
  fi
fi

abh2 migrate

exec uvicorn app.main:app --host 0.0.0.0 --port 8443 \
  --ssl-certfile "$CERT" --ssl-keyfile "$KEY" \
  --workers "${ABH2_WORKERS:-2}" --no-server-header --no-access-log --timeout-keep-alive 10
