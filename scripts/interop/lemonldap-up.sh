#!/usr/bin/env bash
# Start a throwaway LemonLDAP::NG (official image, Demo backend) as an
# OpenID Provider over HTTPS for interop tests, on Docker's default bridge.
# The relying party is registered by test/interop/lemonldap.test.ts via
# this script's second step (lemonldap-rp.sh). Remove with lemonldap-down.sh.
#
# Writes $OUT/env (LLNG_URL, NODE_EXTRA_CA_CERTS) and $OUT/ca.pem.
set -euo pipefail
OUT="${1:?usage: lemonldap-up.sh <output dir>}"
IMAGE="lemonldapng/lemonldap-ng:2.23.4"
NAME=bench-oidc-llng
mkdir -p "$OUT"; chmod 700 "$OUT"
docker rm -f "$NAME" >/dev/null 2>&1 || true

docker run -d --name "$NAME" -e SSODOMAIN=llng.test -e LOGLEVEL=info "$IMAGE" >/dev/null
IP="$(docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' "$NAME")"
URL="https://$IP"

# TLS on the portal vhost, for the container's IP.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
	-keyout "$OUT/tls.key" -out "$OUT/ca.pem" -subj "/CN=$IP" -addext "subjectAltName=IP:$IP" 2>/dev/null
docker cp "$OUT/ca.pem" "$NAME:/etc/nginx/tls.crt"
docker cp "$OUT/tls.key" "$NAME:/etc/nginx/tls.key"
docker exec "$NAME" sed -i \
	-e "0,/listen 80;/s//listen 80;\n  listen 443 ssl;\n  ssl_certificate \/etc\/nginx\/tls.crt;\n  ssl_certificate_key \/etc\/nginx\/tls.key;/" \
	-e "s/server_name auth.llng.test;/server_name auth.llng.test $IP;/" \
	/etc/nginx/sites-enabled/portal-nginx.conf

# OpenID Provider: issuer, RSA signing key.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$OUT/op.key" 2>/dev/null
openssl pkey -in "$OUT/op.key" -pubout -out "$OUT/op.pub" 2>/dev/null
perl -MJSON::PP -e '
	local $/; open my $k, "<", $ARGV[0]; my $priv = <$k>; open my $p, "<", $ARGV[1]; my $pub = <$p>;
	print JSON::PP->new->canonical->encode({
		portal => "$ARGV[2]/",
		issuerDBOpenIDConnectActivation => 1,
		oidcServiceMetaDataIssuer => $ARGV[2],
		oidcServicePrivateKeySig => $priv,
		oidcServicePublicKeySig => $pub,
		oidcServiceKeyIdSig => "op-key-1",
		oidcServiceKeyTypeSig => "RSA",
		oidcServiceMetaDataDisallowNoneAlg => 1,
		oidcServiceAllowImplicitFlow => 0,
		oidcServiceAllowHybridFlow => 0,
	});' "$OUT/op.key" "$OUT/op.pub" "$URL" > "$OUT/op.json"
docker cp "$OUT/op.json" "$NAME:/tmp/op.json"
docker exec "$NAME" /usr/share/lemonldap-ng/bin/lemonldap-ng-cli -yes 1 merge /tmp/op.json >/dev/null
docker restart "$NAME" >/dev/null

for _ in $(seq 1 60); do
	curl -sf -m 3 --cacert "$OUT/ca.pem" "$URL/.well-known/openid-configuration" >/dev/null && break
	sleep 2
done
curl -sf -m 3 --cacert "$OUT/ca.pem" "$URL/.well-known/openid-configuration" >/dev/null || { docker logs --tail 30 "$NAME"; exit 1; }
umask 077
printf 'LLNG_URL=%s\nNODE_EXTRA_CA_CERTS=%s\n' "$URL" "$OUT/ca.pem" > "$OUT/env"
echo "LemonLDAP::NG ready at $URL (env in $OUT/env)"
