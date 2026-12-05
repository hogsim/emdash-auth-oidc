#!/usr/bin/env bash
docker rm -f bench-oidc-keycloak >/dev/null 2>&1 || true
echo "Keycloak interop container removed"
