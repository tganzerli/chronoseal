#!/usr/bin/env bash
# Generates the local-TSA fixtures in test/fixtures/local/ with the OpenSSL CLI.
# Run once, by hand; the test suite only reads the output and never calls openssl.
#
#   bash tool/make_fixtures.sh            # from packages/chronoseal
#
# Every case gets: tsr (TimeStampResp), nonce.txt (hex), and the certificates it needs (PEM).
# Shared: digest.txt (hex SHA-256 of the fixed message), roots.pem (the trusted root), openssl.txt (version).
set -euo pipefail

cd "$(dirname "$0")/.."
OUT=test/fixtures/local
OPENSSL=${OPENSSL:-openssl}
rm -rf "$OUT" && mkdir -p "$OUT"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

"$OPENSSL" version > openssl.txt
printf 'chronoseal test vector' | "$OPENSSL" dgst -sha256 -r | cut -d' ' -f1 > digest.txt
DIGEST=$(cat digest.txt)

cat > ext.cnf <<'EOF'
[root]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[inter]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[inter_open]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[inter_noca]
basicConstraints = critical,CA:FALSE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[inter_nocertsign]
basicConstraints = critical,CA:TRUE
keyUsage = critical,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[tsa]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[tsa_eku_noncritical]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[tsa_eku_extra]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,timeStamping,serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[tsa_unknown_critical]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
1.3.6.1.4.1.55555.1 = critical,ASN1:NULL
EOF

cat > tsa.cnf <<'EOF'
[tsa]
default_tsa = tsa_config
[tsa_config]
serial = ./serial
crypto_device = builtin
signer_digest = sha256
default_policy = 1.3.6.1.4.1.55555.2.1
digests = sha256, sha384, sha512
accuracy = secs:1, millisecs:500, microsecs:100
ordering = no
tsa_name = no
ess_cert_id_chain = no
ess_cert_id_alg = sha256
EOF
echo 01 > serial

key_rsa() { "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1" 2>/dev/null; }
key_ec() { "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$1" 2>/dev/null; }

# cert <name> <key> <issuer-cert|self> <issuer-key> <ext-section> [extra x509 args...]
cert() {
  local name=$1 key=$2 issuer=$3 ikey=$4 sect=$5
  shift 5
  "$OPENSSL" req -new -key "$key" -subj "/O=chronoseal tests/CN=${CERT_CN:-$name}" -out "$name.csr"
  if [ "$issuer" = self ]; then
    "$OPENSSL" x509 -req -in "$name.csr" -key "$key" -out "$name.pem" \
      -extfile ext.cnf -extensions "$sect" -set_serial "${CERT_SERIAL:-0x$(openssl rand -hex 8)}" "$@" 2>/dev/null
  else
    "$OPENSSL" x509 -req -in "$name.csr" -CA "$issuer" -CAkey "$ikey" -out "$name.pem" \
      -extfile ext.cnf -extensions "$sect" -set_serial "${CERT_SERIAL:-0x$(openssl rand -hex 8)}" "$@" 2>/dev/null
  fi
}

DAYS=(-not_before 20250101000000Z -not_after 20450101000000Z)
key_rsa root.key && cert root root.key self root.key root "${DAYS[@]}"
key_rsa inter.key && cert inter inter.key root.pem root.key inter "${DAYS[@]}"
# A second intermediate signed with RSASSA-PSS, to exercise the PSS path in the chain.
key_rsa inter_pss.key && cert inter_pss inter_pss.key root.pem root.key inter "${DAYS[@]}" \
  -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 -sha256

# reply <case> <signer-cert> <signer-key> <chain-pem> [hash] [ess_alg]
reply() {
  local c=$1 scert=$2 skey=$3 chain=$4 hash=${5:-sha256} ess=${6:-sha256}
  local d=$OUT_ABS/$c
  mkdir -p "$d"
  local dg
  dg=$(printf 'chronoseal test vector' | "$OPENSSL" dgst "-$hash" -r | cut -d' ' -f1)
  "$OPENSSL" ts -query -digest "$dg" "-$hash" -cert -out "$c.tsq"
  "$OPENSSL" ts -query -in "$c.tsq" -text | awk '/Nonce:/{print $2}' | sed 's/^0x//' > "$d/nonce.txt"
  sed -i.bak "s/^ess_cert_id_alg = .*/ess_cert_id_alg = $ess/" tsa.cnf
  "$OPENSSL" ts -reply -config tsa.cnf -queryfile "$c.tsq" -signer "$scert" -inkey "$skey" -chain "$chain" \
    -out "$d/tsr" 2>/dev/null
  echo "$dg" > "$d/digest.txt"
  echo "$hash" > "$d/hash.txt"
  cat "$scert" "$chain" > "$d/certs.pem"
}
OUT_ABS=$(cd "$OLDPWD" && pwd)/$OUT

# Positive cases.
key_rsa tsa_rsa.key && cert tsa_rsa tsa_rsa.key inter.pem inter.key tsa "${DAYS[@]}"
reply rsa_sha256 tsa_rsa.pem tsa_rsa.key inter.pem
reply rsa_sha512 tsa_rsa.pem tsa_rsa.key inter.pem sha512
reply rsa_ess_v1 tsa_rsa.pem tsa_rsa.key inter.pem sha256 sha1
key_ec tsa_ec.key && cert tsa_ec tsa_ec.key inter.pem inter.key tsa "${DAYS[@]}"
reply ecdsa_p384 tsa_ec.pem tsa_ec.key inter.pem sha384
key_rsa tsa_pss.key && cert tsa_pss tsa_pss.key inter_pss.pem inter_pss.key tsa "${DAYS[@]}"
reply rsa_pss_chain tsa_pss.pem tsa_pss.key inter_pss.pem

# Negative certificate variants. `openssl ts -reply` refuses to sign with a signer whose purpose or validity is
# wrong, so these tokens re-sign the TSTInfo of the rsa_sha256 case with `openssl cms -sign -cades` (CAdES adds the
# ESS signingCertificateV2 attribute). They are bare tokens (ContentInfo), verified with verifyToken; the digest and
# nonce are those of rsa_sha256.
"$OPENSSL" ts -reply -in "$OUT_ABS/rsa_sha256/tsr" -token_out -out base_token.der
"$OPENSSL" cms -verify -noverify -binary -inform DER -in base_token.der -out tstinfo.der 2>/dev/null

# token <case> <signer-cert> <signer-key> <chain-pem>
token() {
  local c=$1 scert=$2 skey=$3 chain=$4
  local d=$OUT_ABS/$c
  mkdir -p "$d"
  "$OPENSSL" cms -sign -cades -binary -nodetach -md sha256 -econtent_type 1.2.840.113549.1.9.16.1.4 \
    -in tstinfo.der -signer "$scert" -inkey "$skey" -certfile "$chain" -outform DER -out "$d/token" 2>/dev/null
  cp "$OUT_ABS/rsa_sha256/digest.txt" "$OUT_ABS/rsa_sha256/nonce.txt" "$OUT_ABS/rsa_sha256/hash.txt" "$d/"
  cat "$scert" "$chain" > "$d/certs.pem"
}

# Control: a CMS-signed token with the good TSA certificate must verify, so a failure below is the variant's.
token cms_control tsa_rsa.pem tsa_rsa.key inter.pem

# R11: extendedKeyUsage variants.
key_rsa t1.key
cert tsa_eku_noncritical t1.key inter.pem inter.key tsa_eku_noncritical "${DAYS[@]}"
token eku_noncritical tsa_eku_noncritical.pem t1.key inter.pem
cert tsa_eku_extra t1.key inter.pem inter.key tsa_eku_extra "${DAYS[@]}"
token eku_extra tsa_eku_extra.pem t1.key inter.pem

# R15: unknown critical extension.
cert tsa_unknown_critical t1.key inter.pem inter.key tsa_unknown_critical "${DAYS[@]}"
token unknown_critical tsa_unknown_critical.pem t1.key inter.pem

# R14: signer not valid at genTime (expired; not yet valid).
cert tsa_expired t1.key inter.pem inter.key tsa -not_before 20200101000000Z -not_after 20210101000000Z
token expired tsa_expired.pem t1.key inter.pem
cert tsa_future t1.key inter.pem inter.key tsa -not_before 20400101000000Z -not_after 20410101000000Z
token not_yet_valid tsa_future.pem t1.key inter.pem

# R13: issuer that is not a CA; issuer without keyCertSign; pathLenConstraint exceeded.
key_rsa noca.key && cert inter_noca noca.key root.pem root.key inter_noca "${DAYS[@]}"
cert tsa_under_noca t1.key inter_noca.pem noca.key tsa "${DAYS[@]}"
token issuer_not_ca tsa_under_noca.pem t1.key inter_noca.pem
key_rsa nks.key && cert inter_nocertsign nks.key root.pem root.key inter_nocertsign "${DAYS[@]}"
cert tsa_under_nks t1.key inter_nocertsign.pem nks.key tsa "${DAYS[@]}"
token issuer_no_certsign tsa_under_nks.pem t1.key inter_nocertsign.pem
key_rsa deep.key && cert inter_deep deep.key inter.pem inter.key inter_open "${DAYS[@]}"
cert tsa_deep t1.key inter_deep.pem deep.key tsa "${DAYS[@]}"
cat inter_deep.pem inter.pem > deep_chain.pem
token pathlen_exceeded tsa_deep.pem t1.key deep_chain.pem

# R12: a chain to a root the caller does not trust (the token even carries that root).
key_rsa other_root.key && cert other_root other_root.key self other_root.key root "${DAYS[@]}"
key_rsa other_inter.key && cert other_inter other_inter.key other_root.pem other_root.key inter "${DAYS[@]}"
cert tsa_other t1.key other_inter.pem other_inter.key tsa "${DAYS[@]}"
cat other_inter.pem other_root.pem > other_chain.pem
token untrusted_root tsa_other.pem t1.key other_chain.pem

# R9: ESS names another certificate. Two certificates for the same key, with the same issuer and serial and
# same-length subjects; the token is signed with A and the test swaps A's bytes for B's (the signature still
# verifies, the ESS hash no longer matches). Also a token without any ESS attribute.
SERIAL=0x$(openssl rand -hex 8)
CERT_SERIAL=$SERIAL cert tsa_ess_a t1.key inter.pem inter.key tsa "${DAYS[@]}"
CERT_SERIAL=$SERIAL cert tsa_ess_b t1.key inter.pem inter.key tsa "${DAYS[@]}"
token ess_swap tsa_ess_a.pem t1.key inter.pem
cp tsa_ess_a.pem "$OUT_ABS/ess_swap/signed_with.pem"
cp tsa_ess_b.pem "$OUT_ABS/ess_swap/swap_in.pem"

# signed_variant <case> <cms args...>: the good TSA certificate, one cms option changed.
signed_variant() {
  local c=$1
  shift
  local d=$OUT_ABS/$c
  mkdir -p "$d"
  "$OPENSSL" cms -sign -binary -nodetach -md sha256 -in tstinfo.der -signer tsa_rsa.pem -inkey tsa_rsa.key \
    -outform DER -out "$d/token" "$@" 2>/dev/null
  cp "$OUT_ABS/rsa_sha256/digest.txt" "$OUT_ABS/rsa_sha256/nonce.txt" "$OUT_ABS/rsa_sha256/hash.txt" "$d/"
  cp "$OUT_ABS/rsa_sha256/certs.pem" "$d/"
}
TST=(-econtent_type 1.2.840.113549.1.9.16.1.4)
# R9: no ESS attribute at all (plain CMS signature, without -cades).
signed_variant no_ess "${TST[@]}" -certfile inter.pem
# R6: no signed attributes at all.
signed_variant no_attrs "${TST[@]}" -noattr -certfile inter.pem
# R10: no certificates in the token (the caller can supply them).
signed_variant no_certs "${TST[@]}" -cades -nocerts
# R3: encapsulated content type id-data instead of id-ct-TSTInfo; and two signers.
signed_variant wrong_content_type -cades -certfile inter.pem
signed_variant two_signers "${TST[@]}" -cades -certfile inter.pem -signer tsa_ec.pem -inkey tsa_ec.key

# Hostile: a "chain bomb" — N self-issued certificates with the same name and key, all signing each other, under
# which a valid-looking TSA certificate hangs. The verifier must reject it quickly (bounded path search).
key_ec loop.key
for i in 1 2 3 4 5 6 7 8 9 10; do
  "$OPENSSL" req -new -key loop.key -subj "/O=chronoseal tests/CN=loop" -out loop.csr
  "$OPENSSL" x509 -req -in loop.csr -key loop.key -out "loop$i.pem" -extfile ext.cnf -extensions inter_open \
    -set_serial "$i" "${DAYS[@]}" 2>/dev/null
done
cat loop*.pem > loops.pem
cert tsa_loop t1.key loop1.pem loop.key tsa "${DAYS[@]}"
token chain_bomb tsa_loop.pem t1.key loops.pem

# Hostile: an impostor root with the trusted root's exact name but another key, carried in the token.
key_rsa imp.key
"$OPENSSL" req -new -key imp.key -subj "/O=chronoseal tests/CN=root" -out imp.csr
"$OPENSSL" x509 -req -in imp.csr -key imp.key -out impostor_root.pem -extfile ext.cnf -extensions root \
  "${DAYS[@]}" 2>/dev/null
key_rsa imp_inter.key && cert imp_inter imp_inter.key impostor_root.pem imp.key inter "${DAYS[@]}"
cert tsa_imp t1.key imp_inter.pem imp_inter.key tsa "${DAYS[@]}"
cat imp_inter.pem impostor_root.pem > imp_chain.pem
token impostor_root tsa_imp.pem t1.key imp_chain.pem

# A token that also carries a certificate with a key this verifier does not support (Ed25519): it is skipped and the
# token still verifies.
"$OPENSSL" genpkey -algorithm ED25519 -out ed.key 2>/dev/null
cert ed_extra ed.key self ed.key root "${DAYS[@]}"
cat inter.pem ed_extra.pem > inter_and_ed.pem
token unsupported_extra tsa_rsa.pem tsa_rsa.key inter_and_ed.pem

# 70 decoy certificates (EC keys) named like the TSA certificate's issuer; with the no_certs token and these as the
# only extra certificates, the path search must stop at its cap of signature checks.
d=$OUT_ABS/decoys && mkdir -p "$d" && : > "$d/decoys.pem"
for i in $(seq 1 70); do
  key_ec dk.key
  CERT_CN=inter CERT_SERIAL=$i cert "decoy$i" dk.key self dk.key inter_open "${DAYS[@]}"
  cat "decoy$i.pem" >> "$d/decoys.pem"
done

cp root.pem "$OUT_ABS/roots.pem"
cp openssl.txt digest.txt "$OUT_ABS/"
echo "fixtures written to $OUT_ABS ($(ls "$OUT_ABS" | wc -l | tr -d ' ') entries)"
