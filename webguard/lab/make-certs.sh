#!/bin/sh
# Runs once in the "certs" service: a lab CA, a certificate it issues for
# the hardened site, and a deliberately bad self-signed one for the weak
# site. Kept in a Docker volume; `just lab-down` deletes them.
set -eu
cd /certs
[ -f good.crt ] && exit 0

openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -sha256 \
  -subj "/CN=WebGuard Lab CA" -keyout ca.key -out ca.crt \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"

openssl req -newkey rsa:2048 -nodes -subj "/CN=good" -keyout good.key -out good.csr
cat > good.ext <<EXT
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:good,IP:172.29.0.30
EXT
openssl x509 -req -in good.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 397 -sha256 \
  -extfile good.ext -out good.crt

# Weak: self-signed, RSA 1024, a name that matches nothing the scanner uses.
openssl req -x509 -newkey rsa:1024 -nodes -days 365 -sha256 -subj "/CN=weak.invalid" \
  -addext "subjectAltName=DNS:weak.invalid" -keyout weak.key -out weak.crt

rm -f good.csr good.ext
chmod 644 ./*.crt ./*.key
