#!/usr/bin/env bash
# Build the three COINCUBE Desktop Linux release binaries the way the release
# workflow does, removing every build input that is known to differ from one
# build to the next. Run it from a checkout of the commit to build:
#
#   contrib/release/linux/build.sh [<rust-target>]     (default x86_64-unknown-linux-gnu)
#
# Output: target/<target>/minimal/{coincube,coincube-mcp} and
# coincube-spark-bridge/target/<target>/minimal/coincube-spark-bridge.
#
# What it pins, and why:
# - BREEZ_API_KEY is removed from the environment. The gui reads the key at
#   run time (docs/SPARK_WALLET.md#breez-api-key), so a release binary carries
#   none and anyone can rebuild it without the key.
# - The API URL and passkey flags come from contrib/release/build.env, the
#   same file every CI build loads.
# - SOURCE_DATE_EPOCH defaults to the commit time of HEAD (the tag commit in a
#   release). The vendored OpenSSL stamps its build time into the binary
#   ("built on: ...") unless this is set.
# - CONST_RANDOM_SEED fixes the value const-random (via rust-ini) otherwise
#   draws at compile time.
# - --remap-path-prefix and -ffile-prefix-map rewrite the checkout and Cargo
#   home paths that panic locations and C sources embed. That is not enough
#   for two checkouts at different paths to give the same bytes: the vendored
#   OpenSSL also records its compiler flags (these prefix maps included) and
#   its absolute build directory as strings. Building at one fixed path is the
#   lasting fix; reproducibility.yml shows what still differs.
# - Ambient compiler and linker flag variables (RUSTFLAGS, CFLAGS, CXXFLAGS,
#   CPPFLAGS, LDFLAGS, LDLIBS, and per-target variants) from the caller are
#   ignored (with a warning), so a local flag such as -C target-cpu=native
#   cannot slip in.
# - A repository-root .env is refused: coincube-gui/build.rs bakes every key in
#   it into the binary.
#
# What it does not pin yet: the compiler toolchain beyond rustc (gcc, binutils,
# glibc headers and protoc come from the host). That is the job of a pinned
# build container; until then a rebuild on a different host can differ.
set -euo pipefail

target="${1:-x86_64-unknown-linux-gnu}"
root="$(git rev-parse --show-toplevel)"
cd "$root"

if [ -e .env ]; then
  echo "refusing to build: $root/.env exists, and coincube-gui/build.rs compiles every key in it into the binary" >&2
  exit 1
fi

# Assign first: a failing loader then stops the script (set -e), where
# `eval "$(...)"` alone would carry on with no settings.
settings="$(python3 contrib/release/load_build_env.py --shell)"
eval "$settings"

unset BREEZ_API_KEY
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git show -s --format=%ct HEAD)}"
export CONST_RANDOM_SEED="${CONST_RANDOM_SEED:-coincube-desktop-release}"
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_RELEASE_LTO=true
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
export TZ=UTC LC_ALL=C

# The cc crate also reads per-target and host variants (TARGET_CFLAGS,
# CFLAGS_x86_64_unknown_linux_gnu, HOST_CXXFLAGS, ...), and the vendored
# OpenSSL's Configure reads CPPFLAGS, LDFLAGS and LDLIBS. (A hyphenated
# CFLAGS_x86_64-unknown-linux-gnu cannot be listed or unset from bash; none is
# set on the CI runners.)
# shellcheck disable=SC2207  # environment variable names contain no spaces
cc_flag_vars=($(compgen -e | grep -E '^((TARGET|HOST)_)?C(XX)?FLAGS(_.+)?$' || true))
for var in RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS CPPFLAGS LDFLAGS LDLIBS \
  ${cc_flag_vars[@]+"${cc_flag_vars[@]}"}; do
  if [ -n "${!var:-}" ]; then
    echo "warning: ignoring $var from the environment: the release recipe controls compiler and linker flags" >&2
  fi
  unset "$var"
done

cargo_home="${CARGO_HOME:-$HOME/.cargo}"
cargo_home="$(cd "$cargo_home" && pwd -P)"
src="$(pwd -P)"
# CFLAGS is split on whitespace, so a path with a space would break the maps.
case "$src$cargo_home" in
  *[[:space:]]*)
    echo "refusing to build: the checkout or Cargo home path contains whitespace ($src, $cargo_home)" >&2
    exit 1
    ;;
esac
export RUSTFLAGS="--remap-path-prefix=$src=/coincube-desktop --remap-path-prefix=$cargo_home=/cargo"
prefix_map="-ffile-prefix-map=$src=/coincube-desktop -ffile-prefix-map=$cargo_home=/cargo"
export CFLAGS="$prefix_map"
export CXXFLAGS="$prefix_map"

echo "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH ($(date -u -d "@$SOURCE_DATE_EPOCH" 2>/dev/null || date -u -r "$SOURCE_DATE_EPOCH"))"
echo "CONST_RANDOM_SEED=$CONST_RANDOM_SEED"
echo "RUSTFLAGS=$RUSTFLAGS"
echo "CFLAGS=$CFLAGS"
rustc --version --verbose
cargo --version
cc --version | head -1 || true
protoc --version || true

cargo build --package coincube-gui --bin coincube --profile minimal --target "$target" --locked
cargo build --package coincube-mcp --features adapter --profile minimal --target "$target" --locked
# The bridge is excluded from the root workspace, so the lines above cannot
# build it — this is the second half of `make build`.
cargo build --manifest-path coincube-spark-bridge/Cargo.toml --profile minimal --target "$target" --locked

sha256sum \
  "target/$target/minimal/coincube" \
  "target/$target/minimal/coincube-mcp" \
  "coincube-spark-bridge/target/$target/minimal/coincube-spark-bridge"
