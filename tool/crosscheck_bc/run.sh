#!/usr/bin/env bash
# Asks Bouncy Castle to verify the evidence records in test/fixtures/ers (chronoseal's and its own) and compares
# the verdicts with test/fixtures/ers/bc.txt. Run by hand, after tool/make_ers_fixtures.sh; needs Java 17+.
#
#   bash tool/crosscheck_bc/run.sh            # check
#   bash tool/crosscheck_bc/run.sh --write    # rewrite bc.txt
set -euo pipefail
cd "$(dirname "$0")/../.."
F=test/fixtures/ers
DIGEST=$(cat $F/digest.txt)
OTHER=$(printf 'another vector' | openssl dgst -sha256 -r | cut -d' ' -f1)
out=$(
  echo "bouncycastle 1.87, $(java -version 2>&1 | head -1)"
  for e in chronoseal_1 chronoseal_2 chronoseal_3 bc_2 bc_3 skip_middle; do
    echo "$e.ers expected-digest: $(bash tool/crosscheck_bc/bc.sh verify $F/$e.ers "$DIGEST")"
    echo "$e.ers other-digest: $(bash tool/crosscheck_bc/bc.sh verify $F/$e.ers "$OTHER" | cut -d: -f1)"
  done
  for e in broken_link swapped_order; do
    echo "$e.ers expected-digest: $(bash tool/crosscheck_bc/bc.sh verify $F/$e.ers "$DIGEST" | cut -d: -f1)"
  done
)
if [ "${1:-}" = --write ]; then
  echo "$out" > $F/bc.txt
  echo "wrote $F/bc.txt"
else
  diff <(echo "$out") $F/bc.txt && echo "bc.txt matches"
fi
