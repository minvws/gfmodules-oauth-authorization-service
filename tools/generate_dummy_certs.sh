#! /bin/bash
set -e

#
# Script to create dummy certificates and JWKS to be used in the run-oauth.sh script for testing purposes.
# The certificates are created in the secrets/ directory and will be used for mTLS authentication and JWT signing.
# Usage: ./tools/generate_dummy_certs.sh <URA_NUMBER>
# Example: ./tools/generate_dummy_certs.sh 90000380
#

URA_NUMBER=${1:-90000380}
OIN_NUMBER="00000099000000001000"
SECRET_DIR=secrets

echo "Creating test flow certificates."


if [ ! -d "$SECRET_DIR" ]; then
  mkdir -p "$SECRET_DIR"
fi

create_ca(){
  local name=$1
  openssl req -x509 -newkey rsa:2048 -sha256 -nodes -keyout "$SECRET_DIR"/$name.key -out "$SECRET_DIR"/$name.crt -days 3650 \
    -subj "/C=NL/O=$name/CN=dummy $name Root CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" 2>/dev/null
}

create_jwks() {
  local name=$1
  mkdir -p "$SECRET_DIR"/jwks
  openssl req -x509 -newkey rsa:2048 -sha256 -nodes -keyout "$SECRET_DIR"/jwks/$name.key -out "$SECRET_DIR"/jwks/$name.crt -days 3650 \
    -subj "/C=NL/O=$name/CN=dummy $name JWKS" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
    -addext "extendedKeyUsage=clientAuth,serverAuth" \
    -addext "subjectKeyIdentifier=hash" 2>/dev/null
  # Extract the public key and put it in secrets/jwks/$name.pub
  openssl x509 -in "$SECRET_DIR"/jwks/$name.crt -pubkey -noout > "$SECRET_DIR"/jwks/$name.pub
}

sign_cert() {
  local cert_name=$1
  local ca_name=$2
  
  openssl x509 -req -days 500 -sha256 \
		-in "$SECRET_DIR"/$cert_name.csr \
		-CA "$SECRET_DIR"/$ca_name.crt \
		-CAkey "$SECRET_DIR"/$ca_name.key \
		-CAcreateserial \
		-copy_extensions copyall \
		-out "$SECRET_DIR"/$cert_name.crt  2>/dev/null
}

# Generate a CA certificates
create_ca "uzi-server-ca"
create_ca "ldn-server-ca"
create_ca "oin-server-ca"

for n in 1 2 3; do
  create_jwks "oauth-issuer-2026-0$n"
done

# Generate a dummy server certificate signed by the UZI CA
openssl req \
  -nodes \
  -keyout "$SECRET_DIR"/dummy-uzi.key \
  -newkey rsa:2048 \
  -out "$SECRET_DIR"/dummy-uzi.csr \
  -subj "/C=NL/O=MockTest Cert/CN=localhost/serialNumber=1234ABCD" \
  -addext "subjectAltName = otherName:2.5.5.5;IA5STRING:2.16.528.1.1003.1.3.5.5.2-1-12345678-S-$URA_NUMBER-00.000-00000000,DNS:localhost,IP:127.0.0.1" \
   2>/dev/null
sign_cert dummy-uzi uzi-server-ca

# Generate a dummy server certificate signed by the LDN CA
openssl req \
  -nodes \
  -keyout "$SECRET_DIR"/dummy-ldn.key \
  -newkey rsa:2048 \
  -out "$SECRET_DIR"/dummy-ldn.csr \
  -subj "/C=NL/O=MockTest Cert/CN=localhost/serialNumber=1234ABCD" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "extendedKeyUsage=serverAuth,clientAuth" \
   2>/dev/null
sign_cert dummy-ldn ldn-server-ca

# Generate a dummy server certificate signed by the OIN CA
openssl req \
  -nodes \
  -keyout "$SECRET_DIR"/dummy-oin.key \
  -newkey rsa:2048 \
  -out "$SECRET_DIR"/dummy-oin.csr \
  -subj "/C=NL/O=MockTest Cert/CN=localhost/serialNumber=$OIN_NUMBER" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "extendedKeyUsage=serverAuth,clientAuth" \
   2>/dev/null
sign_cert dummy-oin oin-server-ca

rm -f "$SECRET_DIR"/*.csr || true
rm -f "$SECRET_DIR"/*.srl || true

echo "Test certificates generated in $SECRET_DIR"
echo "Generated certificates:"
ls -LRA "$SECRET_DIR"

echo "Generating pfx file from dummy-uzi.crt and dummy-uzi.key"
openssl pkcs12 -export \
  -out "$SECRET_DIR"/dummy-uzi.pfx \
  -inkey "$SECRET_DIR"/dummy-uzi.key \
  -in "$SECRET_DIR"/dummy-uzi.crt \
  -certfile "$SECRET_DIR"/uzi-server-ca.crt \
  -passout pass:password

echo "Generating pfx file from dummy-oin.crt and dummy-oin.key"
openssl pkcs12 -export \
  -out "$SECRET_DIR"/dummy-oin.pfx \
  -inkey "$SECRET_DIR"/dummy-oin.key \
  -in "$SECRET_DIR"/dummy-oin.crt \
  -certfile "$SECRET_DIR"/oin-server-ca.crt \
  -passout pass:password

echo "Import PFX into your browser to connect to the test server with mTLS authentication. \
 Use password 'password' when importing the PFX file."