#!/bin/bash

# Auto gen script for the DICE certificates that unit_test/test_spdm_sample reads.
#
# Writes three files to dice_cert/:
#   dice_root_cert.der   the root CA certificate.
#   dice_cert.bin        the leaf certificate, which carries the TCG DiceTcbInfo extension
#                        (OID 2.23.133.5.4.1).
#   dice_cert_chain.bin  the chain in the SPDM certificate chain format: Length (4 bytes,
#                        little-endian), the SHA-384 hash of the root certificate, then the root,
#                        intermediate and leaf certificates in DER.
#
# The algorithms are ECDSA P-384 and SHA-384, which test_spdm_sample negotiates. The DiceTcbInfo
# fields (dice_tcb_info in openssl.cnf) are the reference values in
# os_stub/spdm_cert_verify_callback_sample/spdm_cert_verify_callback.c, encoded as the TCG DICE
# Attestation Architecture defines them. The extension is not marked critical: by default
# libspdm's OpenSSL and Mbed TLS builds reject a certificate with an unknown critical extension
# (see X509_IGNORE_CRITICAL in CMakeLists.txt).
#
# The keys and the intermediate certificate are made in a temporary directory and are not kept.
# Run from any directory. Use openssl 3.0+.

set -e

# On Windows/MSYS (Git bash), keep openssl subject/path args from being mangled.
export MSYS2_ARG_CONV_EXCL="*"
export MSYS_NO_PATHCONV=1

OPENSSL=${OPENSSL:-openssl}

cd "$(dirname "$0")"
CNF=openssl.cnf
OUT=dice_cert
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

$OPENSSL genpkey -genparam -out $TMP/param.pem -algorithm EC -pkeyopt ec_paramgen_curve:P-384
$OPENSSL req -nodes -x509 -days 3650 -newkey ec:$TMP/param.pem -keyout $TMP/ca.key -out $TMP/ca.cert -sha384 -subj "/CN=DMTF libspdm DICE ECP384 CA"
$OPENSSL req -nodes -newkey ec:$TMP/param.pem -keyout $TMP/inter.key -out $TMP/inter.req -sha384 -batch -subj "/CN=DMTF libspdm DICE ECP384 intermediate cert"
$OPENSSL req -nodes -newkey ec:$TMP/param.pem -keyout $TMP/alias.key -out $TMP/alias.req -sha384 -batch -subj "/CN=DMTF libspdm DICE ECP384 alias cert"
$OPENSSL x509 -req -in $TMP/inter.req -out $TMP/inter.cert -CA $TMP/ca.cert -CAkey $TMP/ca.key -sha384 -days 3650 -set_serial 1 -extensions v3_inter -extfile $CNF
$OPENSSL x509 -req -in $TMP/alias.req -out $TMP/alias.cert -CA $TMP/inter.cert -CAkey $TMP/inter.key -sha384 -days 3650 -set_serial 2 -extensions v3_end_with_dice_tcb_info -extfile $CNF

mkdir -p $OUT
$OPENSSL x509 -in $TMP/ca.cert -outform der -out $OUT/dice_root_cert.der
$OPENSSL x509 -in $TMP/inter.cert -outform der -out $TMP/inter.cert.der
$OPENSSL x509 -in $TMP/alias.cert -outform der -out $OUT/dice_cert.bin

# SPDM certificate chain: Length covers the 4-byte header, the root hash and the certificates.
cat $OUT/dice_root_cert.der $TMP/inter.cert.der $OUT/dice_cert.bin > $TMP/certs.der
$OPENSSL dgst -sha384 -binary $OUT/dice_root_cert.der > $TMP/root_hash.bin
length=$((4 + $(wc -c < $TMP/root_hash.bin) + $(wc -c < $TMP/certs.der)))
printf "$(printf '\\%03o\\%03o\\%03o\\%03o' $((length & 0xff)) $(((length >> 8) & 0xff)) \
    $(((length >> 16) & 0xff)) $(((length >> 24) & 0xff)))" > $OUT/dice_cert_chain.bin
cat $TMP/root_hash.bin $TMP/certs.der >> $OUT/dice_cert_chain.bin

echo "dice_cert_chain.bin: $length bytes"
