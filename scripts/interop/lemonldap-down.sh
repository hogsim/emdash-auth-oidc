#!/usr/bin/env bash
docker rm -f bench-oidc-llng >/dev/null 2>&1 || true
echo "LemonLDAP::NG interop container removed"
