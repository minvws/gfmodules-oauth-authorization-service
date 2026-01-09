#! /bin/bash
set -e

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 <kid>"
  exit 1
fi

KID=$1
echo "Creating keypair: ${KID}"

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out ${KID}.key
openssl pkey -in ${KID}.key -pubout -out ${KID}.pub
