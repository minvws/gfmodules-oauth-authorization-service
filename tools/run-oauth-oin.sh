#!/bin/bash

set -e

if [ ! -d "secrets" ] || [ -z "$(ls -A secrets)" ]; then
  echo "Secrets directory missing or empty. Generate the required certificates..."
  exit 1
fi

CLIENT_CERT="dummy-oin.crt"

CERT=$(tr -d '\n' <./secrets/${CLIENT_CERT})

# Get OAuth token
curl -s -X POST \
  localhost:8532/oauth/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=client_credentials" \
  --data-urlencode "scope=epd:write" \
  --data-urlencode "source_id=some-source-id" \
  --data-urlencode "authorized_role=abc" \
  --data-urlencode "target_audience=service.nvi" \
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
