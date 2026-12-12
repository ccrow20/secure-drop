#!/usr/bin/env bash
set -euo pipefail

# delete existing
rm -rf ca* server* 

# (1) generate CA key (will prompt for passphrase if -esa256 used)
openssl genpkey -algorithm RSA -out ca.key -aes256

# (2)create CA cert with CA extensions using openssl.cnf
openssl req -x509 -new -key ca.key -sha256 -days 3650 -out ca.crt \
  -subj "/CN=My Test CA" \
  -config openssl.cnf -extensions v3_ca