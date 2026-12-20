#!/usr/bin/env bash
# Invoked by the encrypted-store test with a fresh database and an empty destination.
set -euo pipefail
source_db=$1
target_db=$2
store=$3
[[ "$source_db" =~ ^lc_e2e_[0-9a-f]+$ && "$target_db" =~ ^lc_e2e_[0-9a-f]+$ && "$source_db" != "$target_db" ]]
umask 077
# Archive the same NUL-delimited path list as backup-manifest --null.
# tar strips leading slashes so the restored tree is independent of the original.
tar -cf store.tar --null -T paths

bash "$(dirname "$0")/../../../postgres/restore_pg.sh" "${MYCTX_TEST_POSTGRES_CONTAINER:?}" "$source_db" "$target_db"
mkdir restored
tar -C restored -xf store.tar
mkdir -m 700 "restored$store/.tmp"
touch "restored$store/.maintenance.lock"
