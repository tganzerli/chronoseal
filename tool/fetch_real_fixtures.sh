#!/usr/bin/env bash
# Records real timestamp responses from public TSAs as fixtures in test/fixtures/real/.
# Run by hand, once (it sends one request per TSA: only the SHA-256 of a fixed message). Not part of the test suite,
# which reads the recorded files offline.
#
#   bash tool/fetch_real_fixtures.sh       # from packages/chronoseal
#
# The trust anchors are downloaded from each authority and must match the pinned SHA-256 fingerprints below;
# a mismatch aborts before anything is written.
set -euo pipefail

cd "$(dirname "$0")/.."
OUT=test/fixtures/real
OPENSSL=${OPENSSL:-openssl}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

MESSAGE='chronoseal real-TSA fixture'
DIGEST=$(printf '%s' "$MESSAGE" | "$OPENSSL" dgst -sha256 -r | cut -d' ' -f1)

# name | TSA URL | root source (https URL to DER, or keychain:<name> for the macOS system roots) | pinned SHA-256
TSAS=(
  "digicert|http://timestamp.digicert.com|https://cacerts.digicert.com/DigiCertTrustedRootG4.crt|552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988"
  "globalsign|http://timestamp.globalsign.com/tsa/r6advanced1|https://secure.globalsign.com/cacert/root-r6.crt|2cabeafe37d06ca22aba7391c0033d25982952c453647349763a3ab5ad6ccf69"
  "sectigo|http://timestamp.sectigo.com|keychain:USERTrust RSA Certification Authority|e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2"
)

for entry in "${TSAS[@]}"; do
  IFS='|' read -r name url root_url pin <<< "$entry"
  d=$WORK/$name && mkdir -p "$d"
  "$OPENSSL" ts -query -digest "$DIGEST" -sha256 -cert -out "$d/tsq"
  "$OPENSSL" ts -query -in "$d/tsq" -text | awk '/Nonce:/{print $2}' | sed 's/^0x//' > "$d/nonce.txt"
  curl -sS --fail -m 30 -H 'Content-Type: application/timestamp-query' --data-binary "@$d/tsq" -o "$d/tsr" "$url"
  if [[ "$root_url" == keychain:* ]]; then
    security find-certificate -c "${root_url#keychain:}" -p /System/Library/Keychains/SystemRootCertificates.keychain \
      | "$OPENSSL" x509 -outform DER -out "$d/root.der"
  else
    curl -sS --fail -m 30 -o "$d/root.der" "$root_url"
  fi
  {
    got=$("$OPENSSL" dgst -sha256 -r "$d/root.der" | cut -d' ' -f1)
    [ "$got" = "$pin" ] || { echo "ABORT: $name root fingerprint $got != pinned $pin" >&2; exit 1; }
    "$OPENSSL" x509 -inform DER -in "$d/root.der" -out "$d/root.pem"
    rm "$d/root.der"
  }
  echo "$DIGEST" > "$d/digest.txt"
  echo sha256 > "$d/hash.txt"
  printf '%s\n%s\n%s\n' "url=$url" "fetched=$(date -u +%Y-%m-%dT%H:%M:%SZ)" "message=$MESSAGE" > "$d/source.txt"
  rm "$d/tsq"
  echo "$name: $(wc -c < "$d/tsr" | tr -d ' ') bytes"
done

rm -rf "$OUT" && mkdir -p "$OUT"
cp -R "$WORK"/* "$OUT/"
"$OPENSSL" version > "$OUT/openssl.txt"
echo "fixtures written to $OUT"
