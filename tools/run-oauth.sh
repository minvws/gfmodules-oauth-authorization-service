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
  localhost:8532/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=client_credentials" \
  --data-urlencode "scope=epd:read epd:write" \
  --data-urlencode "source_id=src-001" \
  --data-urlencode "authorized_role=abc" \
  --data-urlencode "target_audience=service.nvi" \
  -H "x-forwarded-tls-client-verify: SUCCESS" \
  -H "x-forwarded-tls-client-cert: $CERT" \
  -o oauth_token.json

echo "Obtained OAuth token:"
cat oauth_token.json
echo ""

