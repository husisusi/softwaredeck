#!/bin/sh
# Real-cURL check against a local HTTPS server. Usage: local_tls_check.sh <plugin-dir>
set -e
HERE=$(cd "$(dirname "$0")/.." && pwd)
PLUGIN=${1:-$(cd "$HERE/.." && pwd)}
T=$(mktemp -d)
trap 'kill $SRV 2>/dev/null; rm -rf "$T"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$T/key.pem" -out "$T/cert.pem" \
  -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1
python3 -I "$HERE/tools/local_tls_server.py" "$T/cert.pem" "$T/key.pem" "$T/port" &
SRV=$!
for i in 1 2 3 4 5 6 7 8 9 10; do [ -s "$T/port" ] && break; sleep 0.3; done
SD_PORT=$(cat "$T/port") env -u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy -u ALL_PROXY -u all_proxy \
  php -d curl.cainfo="$T/cert.pem" "$HERE/tests/local_tls_probe.php" "$PLUGIN"
