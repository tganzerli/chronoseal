#!/usr/bin/env bash
# Generates the RFC 4998 fixtures in test/fixtures/ers/ with the OpenSSL CLI (local TSAs) and Bouncy Castle (its own
# renewals and its verdicts on ours). Run once, by hand; the test suite only reads the output. Takes ~20 s: the
# timestamps need distinct seconds, and one TSA certificate must expire between two of them.
#
#   bash tool/make_ers_fixtures.sh            # from packages/chronoseal; needs openssl, java 17+, dart
set -euo pipefail

cd "$(dirname "$0")/.."
PKG=$(pwd)
OUT=$PKG/test/fixtures/ers
OPENSSL=${OPENSSL:-openssl}
BC="bash $PKG/tool/crosscheck_bc/bc.sh"
rm -rf "$OUT" && mkdir -p "$OUT"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

"$OPENSSL" version > "$OUT/openssl.txt"
printf 'chronoseal evidence vector' | "$OPENSSL" dgst -sha256 -r | cut -d' ' -f1 > "$OUT/digest.txt"

cat > ext.cnf <<'CNF'
[root]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[tsa]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
CNF
cat > tsa.cnf <<'CNF'
[tsa]
default_tsa = tsa_config
[tsa_config]
serial = ./serial
crypto_device = builtin
signer_digest = sha256
default_policy = 1.3.6.1.4.1.55555.2.1
digests = sha256, sha384, sha512
ordering = no
tsa_name = no
ess_cert_id_chain = no
ess_cert_id_alg = sha256
CNF
echo 01 > serial

key() { "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1.key" 2>/dev/null; }
# cert <name> <issuer|self> <section> <not_before> <not_after>
cert() {
  "$OPENSSL" req -new -key "$1.key" -subj "/O=chronoseal tests/CN=$1" -out "$1.csr"
  local sign=(-CA "$2.pem" -CAkey "$2.key")
  [ "$2" = self ] && sign=(-key "$1.key")
  "$OPENSSL" x509 -req -in "$1.csr" "${sign[@]}" -out "$1.pem" -extfile ext.cnf -extensions "$3" \
    -set_serial "0x$("$OPENSSL" rand -hex 8)" -not_before "$4" -not_after "$5" 2>/dev/null
}
utc_in() { date -u -v+"$1"S +%Y%m%d%H%M%SZ 2>/dev/null || date -u -d "+$1 seconds" +%Y%m%d%H%M%SZ; }

key root && cert root self root 20250101000000Z 20450101000000Z
cp root.pem "$OUT/roots.pem"
key tsa_a && cert tsa_a root tsa 20250101000000Z "$(utc_in 25)" # expires in 25 s
key tsa_b && cert tsa_b root tsa 20250101000000Z 20450101000000Z
key tsa_c && cert tsa_c root tsa 20250101000000Z 20450101000000Z
key tsa_d && cert tsa_d root tsa 20250101000000Z "$(utc_in 4)"  # expires in 4 s

# stamp <tsa> <hex-digest> <out.tsr>: a local TSA reply over a SHA-256 digest.
stamp() {
  "$OPENSSL" ts -query -digest "$2" -sha256 -cert -out q.tsq
  "$OPENSSL" ts -reply -config tsa.cnf -queryfile q.tsq -signer "$1.pem" -inkey "$1.key" -out "$3" 2>/dev/null
}
# reply <tsa> <in.tsq> <out.tsr>: a local TSA reply to a request built elsewhere.
reply() {
  "$OPENSSL" ts -reply -config tsa.cnf -queryfile "$2" -signer "$1.pem" -inkey "$1.key" -out "$3" 2>/dev/null
}

# The main chain: A stamps the data, B renews it while A is valid, C renews again. A expires afterwards.
stamp tsa_a "$(cat "$OUT/digest.txt")" "$OUT/ts1.tsr"
sleep 2
$BC renew-request "$OUT/ts1.tsr" r2.tsq > "$OUT/renewal2.txt"
reply tsa_b r2.tsq "$OUT/ts2.tsr"
$BC renew "$OUT/ts1.tsr" "$OUT/ts2.tsr" "$OUT/bc_2.ers"
sleep 2
$BC renew-request "$OUT/bc_2.ers" r3.tsq > "$OUT/renewal3.txt"
reply tsa_c r3.tsq "$OUT/ts3.tsr"
$BC renew "$OUT/bc_2.ers" "$OUT/ts3.tsr" "$OUT/bc_3.ers"

# A late renewal: D stamps the data, expires, and only then B renews.
stamp tsa_d "$(cat "$OUT/digest.txt")" "$OUT/late1.tsr"
sleep 6
$BC renew-request "$OUT/late1.tsr" rl.tsq > /dev/null
reply tsa_b rl.tsq "$OUT/late2.tsr"

# First timestamps over reduced hash trees (RFC 4998 §4.2): the data digest with one sibling, and one level more.
h() { printf '%s' "$1" | xxd -r -p | "$OPENSSL" dgst -sha256 -r | cut -d' ' -f1; }
# pair <hexA> <hexB>: the node over two hashes, sorted in binary ascending order.
pair() { if [[ "$1" < "$2" ]]; then h "$1$2"; else h "$2$1"; fi; }
D=$(cat "$OUT/digest.txt")
S1=$(h 01); S2=$(h 02)
echo "$S1" > "$OUT/sibling1.txt"; echo "$S2" > "$OUT/sibling2.txt"
N1=$(pair "$D" "$S1")
stamp tsa_b "$N1" "$OUT/tree1.tsr"
stamp tsa_b "$(pair "$N1" "$S2")" "$OUT/tree2.tsr"

# A renewal in the same second as the timestamp it renews: genTime does not increase (second resolution).
for _ in 1 2 3 4 5; do
  stamp tsa_b "$D" "$OUT/same1.tsr"
  "$OPENSSL" ts -reply -in "$OUT/same1.tsr" -token_out -out same1.tok 2>/dev/null
  stamp tsa_c "$("$OPENSSL" dgst -sha256 -r same1.tok | cut -d' ' -f1)" "$OUT/same2.tsr"
  t1=$("$OPENSSL" ts -reply -in "$OUT/same1.tsr" -text | grep 'Time stamp')
  t2=$("$OPENSSL" ts -reply -in "$OUT/same2.tsr" -text | grep 'Time stamp')
  [ "$t1" = "$t2" ] && break
done
[ "$t1" = "$t2" ] || { echo "could not get two timestamps in the same second" >&2; exit 1; }

# chronoseal's own records and the tampered ones Bouncy Castle must refuse.
cd "$PKG"
dart run tool/write_ers_fixtures.dart "$OUT"
bash tool/crosscheck_bc/run.sh --write
