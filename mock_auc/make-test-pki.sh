#!/bin/bash
# Copyright 2026 volte.io
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Test PKI for the mock AuC: one CA, the server certificate of the AuC and the
# client certificate of the HSS.
#
# usage: make-test-pki.sh <out-dir> <auc-dns-name>[,<more-names-or-IPs>]
# Never commit the output: it contains private keys.
set -euo pipefail
[ $# -eq 2 ] || { sed -n '5,10p' "$0"; exit 2; }
OUT=$1; NAMES=$2
mkdir -p "$OUT"; cd "$OUT"

openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 365 -subj "/CN=mock AuC test CA" -out ca.crt

issue() { # <file base> <common name> <extension lines>
    openssl ecparam -name prime256v1 -genkey -noout -out "$1.key"
    openssl req -new -key "$1.key" -subj "/CN=$2" -out "$1.csr"
    openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
        -sha256 -days 365 -extfile <(echo "$3") -out "$1.crt" 2>/dev/null
    rm "$1.csr"
}

SAN=$(echo "$NAMES" | tr ',' '\n' | sed -E 's/^([0-9.]+)$/IP:\1/; t; s/^/DNS:/' | paste -sd,)
issue auc "${NAMES%%,*}" "subjectAltName=$SAN
extendedKeyUsage=serverAuth"
issue hss "hss" "extendedKeyUsage=clientAuth"
ls -1
