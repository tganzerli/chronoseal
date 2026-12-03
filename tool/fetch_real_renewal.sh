#!/usr/bin/env bash
# Renews the recorded DigiCert timestamp (test/fixtures/real/digicert/tsr) with GlobalSign, as an RFC 4998
# timestamp renewal, and records the reply in test/fixtures/real/renewal/. Run by hand, once: it sends one request,
# carrying only the SHA-256 of the DigiCert token. The test suite reads the recorded file offline.
#
#   bash tool/fetch_real_renewal.sh       # from packages/chronoseal
set -euo pipefail

cd "$(dirname "$0")/.."
OUT=test/fixtures/real/renewal
OPENSSL=${OPENSSL:-openssl}
URL=http://timestamp.globalsign.com/tsa/r6advanced1
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# The renewal digest of a one-timestamp record: SHA-256 of the token's DER ContentInfo.
"$OPENSSL" ts -reply -in test/fixtures/real/digicert/tsr -token_out -out "$WORK/token" 2>/dev/null
DIGEST=$("$OPENSSL" dgst -sha256 -r "$WORK/token" | cut -d' ' -f1)
"$OPENSSL" ts -query -digest "$DIGEST" -sha256 -cert -out "$WORK/tsq"
curl -sS --fail -m 30 -H 'Content-Type: application/timestamp-query' --data-binary "@$WORK/tsq" \
  -o "$WORK/tsr" "$URL"
"$OPENSSL" ts -verify -digest "$DIGEST" -in "$WORK/tsr" -CAfile test/fixtures/real/globalsign/root.pem >/dev/null

rm -rf "$OUT" && mkdir -p "$OUT"
cp "$WORK/tsr" "$OUT/globalsign.tsr"
echo "$DIGEST" > "$OUT/renewal_digest.txt"
printf '%s\n%s\n%s\n' "url=$URL" "fetched=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  "renews=test/fixtures/real/digicert/tsr" > "$OUT/source.txt"
echo "renewal written to $OUT"
