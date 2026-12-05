#!/usr/bin/env bash
# Start a throwaway Keycloak over HTTPS for interop tests, on Docker's
# default bridge (reachable from the dev container by IP).
# Writes $OUT/env (KC_URL, KC_ADMIN_PASSWORD, NODE_EXTRA_CA_CERTS) and $OUT/ca.pem.
# Remove with scripts/interop/keycloak-down.sh.
set -euo pipefail
OUT="${1:?usage: keycloak-up.sh <output dir>}"
IMAGE="quay.io/keycloak/keycloak:26.8.1"
NAME=bench-oidc-keycloak
mkdir -p "$OUT"; chmod 700 "$OUT"
docker rm -f "$NAME" >/dev/null 2>&1 || true

cert() { # self-signed cert for IP $1
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
		-keyout "$OUT/key.pem" -out "$OUT/ca.pem" -subj "/CN=$1" -addext "subjectAltName=IP:$1" 2>/dev/null
	chmod 644 "$OUT/key.pem" "$OUT/ca.pem"
	docker cp "$OUT/ca.pem" "$NAME:/opt/keycloak/conf/tls.crt"
	docker cp "$OUT/key.pem" "$NAME:/opt/keycloak/conf/tls.key"
}
ip() { docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' "$NAME"; }

PASS="$(openssl rand -hex 16)"
docker create --name "$NAME" \
	-e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$PASS" \
	"$IMAGE" start-dev --https-port=8443 \
	--https-certificate-file=/opt/keycloak/conf/tls.crt --https-certificate-key-file=/opt/keycloak/conf/tls.key >/dev/null
# The bridge IP is known only once the container runs: start with a
# placeholder certificate, then restart with one for the real IP.
cert 127.0.0.1
docker start "$NAME" >/dev/null
IP="$(ip)"
cert "$IP"
docker restart "$NAME" >/dev/null
[ "$(ip)" = "$IP" ] || { echo "bridge IP changed on restart, rerun" >&2; exit 1; }

for _ in $(seq 1 60); do
	curl -sf -m 3 --cacert "$OUT/ca.pem" "https://$IP:8443/realms/master" >/dev/null && break
	sleep 2
done
curl -sf -m 3 --cacert "$OUT/ca.pem" "https://$IP:8443/realms/master" >/dev/null || { docker logs --tail 30 "$NAME"; exit 1; }
umask 077
printf 'KC_URL=https://%s:8443\nKC_ADMIN_PASSWORD=%s\nNODE_EXTRA_CA_CERTS=%s\n' "$IP" "$PASS" "$OUT/ca.pem" > "$OUT/env"
echo "Keycloak ready at https://$IP:8443 (env in $OUT/env)"
