#!/usr/bin/env bash
# Cross-checks the recorded fixtures with `openssl ts -verify`, the reference the README cites.
# Positive fixtures must print OK; negative ones that OpenSSL also checks must fail.
#
#   bash tool/crosscheck_openssl.sh        # from packages/chronoseal
set -uo pipefail

cd "$(dirname "$0")/.."
L=test/fixtures/local
R=test/fixtures/real
OPENSSL=${OPENSSL:-openssl}
fail=0

verify() { # <kind: tsr|token> <dir> <CAfile>
  local flag=()
  [ "$1" = token ] && flag=(-token_in)
  local untrusted=()
  [ -f "$2/certs.pem" ] && untrusted=(-untrusted "$2/certs.pem")
  "$OPENSSL" ts -verify ${flag[@]+"${flag[@]}"} -in "$2/$1" -digest "$(cat "$2/digest.txt")" -CAfile "$3" ${untrusted[@]+"${untrusted[@]}"} \
    >/dev/null 2>&1
}

expect() { # <want: ok|fail> <kind> <dir> <CAfile>
  if verify "$2" "$3" "$4"; then got=ok; else got=fail; fi
  printf '%-5s %-28s %s\n' "$got" "$(basename "$3")" "$([ "$got" = "$1" ] && echo agrees || echo DISAGREES)"
  [ "$got" = "$1" ] || fail=1
}

"$OPENSSL" version
for c in rsa_sha256 rsa_sha512 rsa_ess_v1 ecdsa_p384 rsa_pss_chain; do expect ok tsr "$L/$c" "$L/roots.pem"; done
expect ok token "$L/cms_control" "$L/roots.pem"
for c in eku_noncritical eku_extra unknown_critical expired not_yet_valid issuer_not_ca issuer_no_certsign \
  pathlen_exceeded untrusted_root no_ess impostor_root chain_bomb; do
  expect fail token "$L/$c" "$L/roots.pem"
done
for c in digicert globalsign sectigo; do expect ok tsr "$R/$c" "$R/$c/root.pem"; done
exit $fail
