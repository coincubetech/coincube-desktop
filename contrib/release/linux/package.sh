#!/usr/bin/env bash
# Package the binaries contrib/release/linux/build.sh produced into the
# release tarball, deterministically:
#
#   contrib/release/linux/package.sh <rust-target> <version> [--no-key]
#
# Writes coincube-desktop-<version>-<target>.tar.gz in the current directory,
# holding one directory with coincube, coincube-mcp, coincube-spark-bridge,
# LICENCE, README.md and breez-api-key. The key file's content is
# BREEZ_API_KEY from the environment, which must be set and non-empty; the
# check that follows proves the file is present and non-empty and that no
# other file in the tarball contains the key. --no-key leaves the file out,
# for reproducibility checks made without the key.
#
# The archive is byte-stable: entries in name order, every mtime set to
# SOURCE_DATE_EPOCH (defaults to the commit time of HEAD), owner and group
# 0/0 with no names, fixed permissions, GNU format, and gzip -n so the gzip
# header carries no name or time. Needs GNU tar and gzip.
set -euo pipefail

target="$1"
version="$2"
with_key=1
if [ "${3:-}" = "--no-key" ]; then with_key=0; elif [ -n "${3:-}" ]; then echo "unknown option $3" >&2; exit 2; fi

root="$(git rev-parse --show-toplevel)"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$root" show -s --format=%ct HEAD)}"
stage="coincube-desktop-$version-$target"
tarball="$stage.tar.gz"

rm -rf "$stage" "$tarball"
mkdir "$stage"
install -m 0755 "$root/target/$target/minimal/coincube" "$stage/coincube"
install -m 0755 "$root/target/$target/minimal/coincube-mcp" "$stage/coincube-mcp"
install -m 0755 "$root/coincube-spark-bridge/target/$target/minimal/coincube-spark-bridge" "$stage/coincube-spark-bridge"
install -m 0644 "$root/LICENCE" "$root/README.md" "$stage/"

if [ "$with_key" = 1 ]; then
  if [ -z "${BREEZ_API_KEY:-}" ]; then
    echo "BREEZ_API_KEY is empty: a tarball without breez-api-key ships a Spark wallet that reports \"not configured\"" >&2
    exit 1
  fi
  # printf, not echo: no interpretation of the value, one trailing newline.
  (umask 022 && printf '%s\n' "$BREEZ_API_KEY" > "$stage/breez-api-key")
  chmod 0644 "$stage/breez-api-key"
fi

tar --sort=name --format=gnu \
    --mtime="@$SOURCE_DATE_EPOCH" \
    --owner=0 --group=0 --numeric-owner \
    --mode='u+rwX,go+rX,go-w' \
    -cf - "$stage" | gzip -9 -n > "$tarball"

if [ "$with_key" = 1 ]; then
  python3 "$root/contrib/check_release_key_file.py" "$tarball" "$stage"
fi
sha256sum "$tarball"
