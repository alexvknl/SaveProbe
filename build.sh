#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
test "$#" -eq 1 || { echo "Usage: bash build.sh /absolute/path/to/compatible-sdk.zip"; exit 1; }
sdk_zip=$(realpath -- "$1")
test -f "$sdk_zip"
test -f private/config.json || { echo "Run configure.py first"; exit 1; }
test ! -e private/build || { echo "Build directory exists; refusing overwrite"; exit 1; }
python3 test-sync-v13.py
python3 test-public.py
umask 077
mkdir private/build
docker run --rm -v "$PWD:/work" -v "$sdk_zip:/sdk.zip:ro" -w /work ubuntu:24.04 bash -euc '
  apt-get update -qq
  apt-get install -y --no-install-recommends build-essential clang-18 llvm-18 lld-18 unzip binutils ca-certificates libsqlite3-dev
  export PATH="/usr/lib/llvm-18/bin:$PATH"
  export LLVM_CONFIG="$(command -v llvm-config)"
  work=$(mktemp -d)
  trap '\''rm -rf -- "$work"'\'' EXIT
  cc -std=gnu11 -O2 -Wall -Wextra -Werror test-db-v09.c -lsqlite3 -o "$work/db-tests"
  "$work/db-tests"
  cc -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-unused-function -I. test-create-v11.c -lsqlite3 -o "$work/create-tests"
  "$work/create-tests"
  cc -std=c11 -O2 -Wall -Wextra -Werror test-sfo-v05.c -o "$work/sfo-tests"
  "$work/sfo-tests"
  cc -std=c11 -O2 -Wall -Wextra -Werror test-ppr-v13.c -o "$work/ppr-tests"
  "$work/ppr-tests"
  cc -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-unused-function test-zelda-v10.c -o "$work/zelda-tests"
  "$work/zelda-tests"
  cc -std=c11 -O2 -Wall -Wextra -Werror test-ppr-credentials-v131.c -o "$work/credential-tests"
  "$work/credential-tests"
  cc -std=c11 -O2 -Wall -Wextra -Werror test-ppr-key-v132.c -o "$work/key-tests"
  "$work/key-tests"
  cc -std=gnu11 -O2 -Wall -Wextra -Werror test-zelda-publish-v132.c -o "$work/zelda-publish-tests"
  "$work/zelda-publish-tests"
  cc -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-unused-function test-zelda-owner-v134.c -o "$work/zelda-owner-tests"
  "$work/zelda-owner-tests"
  unzip -q /sdk.zip -d "$work"
  sdk="$work/ps5-payload-sdk/bin/prospero-clang"
  "$sdk" -O2 -D_BSD_SOURCE -std=gnu11 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_WAL -w -c sqlite3.c -o "$work/sqlite3.o"
  for cid in console_a console_b; do
    "$sdk" -std=gnu11 -O2 -Wall -Wextra -Werror -I"/work/private/generated/$cid" -o "$work/$cid.elf" agent-v13.c "$work/sqlite3.o" -lkernel_sys -lkernel -lSceSystemService -lSceUserService -ldl
    readelf -h "$work/$cid.elf" | grep -Eq "Machine:.*X86-64"
    readelf -h "$work/$cid.elf" | grep -Eq "Type:.*DYN"
  done
  for cid in console_a console_b; do
    out="/work/private/build/saveprobe-$cid.elf"
    install -m 0600 "$work/$cid.elf" "$out"
    chown --reference=/work/private "$out"
    sha256sum "$out"
  done
  echo "BUILD OK: private ELFs; not executed on a console."
'
