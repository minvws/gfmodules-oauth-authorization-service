#!/bin/sh

set -e

# Generate a JWT for EPD1 LDN, signed by EPD-uzi certificate
CLIENT_CERT="epd-1.ldn.crt"

echo "Generating JWT for EPD1 LDN using client cert: ${CLIENT_CERT}"
poetry run python generate-oauth-jwt.py \
    --mtls-cert secrets/${CLIENT_CERT} \
    --signing-cert secrets/epd-uzi.crt \
    --signing-key secrets/epd-uzi.key \
    --scope 'epd:read epd:write' \
    --target-audience 'service.nvi' \
    --expires-in 86400 \
    --include-x5c \
    --token-url 'http://localhost:8532/oauth/token' \
    --out test.jwt

JWT=$(tr -d '\n' < ./test.jwt)
CERT=$(tr -d '\n' < ./secrets/${CLIENT_CERT})

echo "Exchanging JWT for OAuth token..."
# Get OAuth token using the generated JWT and mTLS client cert
curl -s -X POST \
    localhost:8532/oauth/token \
    -H "Content-Type: application/x-www-form-urlencoded" \
    --data-urlencode "grant_type=client_credentials" \
    --data-urlencode "scope=foo:bar" \
    --data-urlencode "client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer" \
    --data-urlencode "client_assertion=$JWT" \
    -H "x-proxy-ssl_client_verify: SUCCESS" \
    -H "x-proxy-ssl_client_cert: $CERT" \
    -o oauth_token.json

echo "Obtained OAuth token:"
cat oauth_token.json
echo ""
BEARER=$(jq -r '.access_token' oauth_token.json)

# Access protected resource using the obtained OAuth token and mTLS client cert
echo "Accessing protected resource with OAuth token..."
curl -X GET \
    localhost:8532/test/endpoint \
    -H "Authorization: bearer $BEARER" \
    -H "x-proxy-ssl_client_verify: SUCCESS" \
    -H "x-proxy-ssl_client_cert: $CERT"

echo ""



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
    -H "x-proxy-ssl_client_verify: SUCCESS" \
    -H "x-proxy-ssl_client_cert: $CERT" \
    -o oauth_token.json

echo "Obtained new OAuth token:"
cat oauth_token.json
echo ""
BEARER=$(jq -r '.access_token' oauth_token.json)

# Access protected resource using the obtained OAuth token and mTLS client cert
echo "Accessing again the protected resource with OAuth token..."
curl -X GET \
    localhost:8532/test/endpoint \
    -H "Authorization: bearer $BEARER" \
    -H "x-proxy-ssl_client_verify: SUCCESS" \
    -H "x-proxy-ssl_client_cert: $CERT"

echo ""
