#!/bin/bash

set -e

if [ ! -d "secrets" ] || [ -z "$(ls -A secrets)" ]; then
  echo "Secrets directory missing or empty. Generating required certificates..."
  exit 1
fi

CLIENT_CERT="dummy-ldn.crt"
SIGNING_CERT="dummy-uzi"

echo "Generating JWT for LDN using client cert: ${CLIENT_CERT}"
poetry run python tools/generate-oauth-jwt.py \
  --mtls-cert secrets/${CLIENT_CERT} \
  --signing-cert secrets/${SIGNING_CERT}.crt \
  --signing-key secrets/${SIGNING_CERT}.key \
  --scope 'epd:read epd:write' \
  --target-audience 'service.nvi' \
  --expires-in 86400 \
  --include-x5c \
  --token-url 'http://localhost:8532/oauth/token' \
  --out test.jwt

JWT=$(tr -d '\n' <./test.jwt)
CERT=$(tr -d '\n' <./secrets/${CLIENT_CERT})

echo "Exchanging JWT for OAuth token..."
# Get OAuth token using the generated JWT and mTLS client cert
curl -s -X POST \
  localhost:8532/oauth/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=client_credentials" \
  --data-urlencode "scope=foo:bar" \
  --data-urlencode "client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer" \
  --data-urlencode "client_assertion=$JWT" \
  --data-urlencode "authorized_role=abc" \
  -H "x-forwarded-tls-client-verify: SUCCESS" \
  -H "x-forwarded-tls-client-cert: $CERT" \
  -o oauth_token.json

echo "Obtained OAuth token:"
cat oauth_token.json
echo ""

REFRESH=$(jq -r '.refresh_token' oauth_token.json)

echo "Exchanging refresh token for new OAuth token..."
# Get OAuth token using the generated JWT and mTLS client cert
curl -s -X POST \
  localhost:8532/oauth/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=refresh_token" \
  --data-urlencode "refresh_token=${REFRESH}" \
  -H "x-forwarded-tls-client-verify: SUCCESS" \
  -H "x-forwarded-tls-client-cert: $CERT" \
  -o oauth_token.json

echo "Obtained new OAuth token:"
cat oauth_token.json
echo ""
