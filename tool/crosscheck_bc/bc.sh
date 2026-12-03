#!/usr/bin/env bash
# Fetches the pinned Bouncy Castle jars into .dart_tool/crosscheck_bc (ignored) and runs ErsCross.java with them.
#
#   bash tool/crosscheck_bc/bc.sh <ErsCross arguments>
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
V=1.87
LIB=$HERE/../../.dart_tool/crosscheck_bc
mkdir -p "$LIB"
fetch() {
  local a=$1 sum=$2 f=$LIB/$1-jdk18on-$V.jar
  if [ ! -f "$f" ]; then
    curl -fsS -o "$f.part" "https://repo1.maven.org/maven2/org/bouncycastle/$a-jdk18on/$V/$a-jdk18on-$V.jar"
    mv "$f.part" "$f"
  fi
  echo "$sum  $f" | shasum -a 256 -c - >/dev/null
}
fetch bcprov 12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa
fetch bcpkix a44be2660d72ed88673372b8cc2d53a25a5aaf27122fb803ed93f07147536aa1
fetch bcutil af46dd381553fdc466cd0c18f8bf2144c7dbcb7337eee3e16cab15e96613ddf0
exec java -cp "$LIB/bcprov-jdk18on-$V.jar:$LIB/bcpkix-jdk18on-$V.jar:$LIB/bcutil-jdk18on-$V.jar" "$HERE/ErsCross.java" "$@"
