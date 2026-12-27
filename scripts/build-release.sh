#!/usr/bin/env bash
# Builds target/release/phantomroom as it is released.
#
# The compilers write in a program the names of the source files, with the
# folders that hold them, and so the name of whoever built it. Here they are
# replaced: the program says nothing about the computer that it comes from.
set -euo pipefail

cd "$(dirname "$0")/.."

sources=$PWD
libraries=${CARGO_HOME:-$HOME/.cargo}

# Cargo separates these with a character that no path contains.
flags=(
  "--remap-path-prefix=$libraries=/cargo"
  "--remap-path-prefix=$sources=/phantom"
)
CARGO_ENCODED_RUSTFLAGS=$(IFS=$'\x1f'; printf '%s' "${flags[*]}")
export CARGO_ENCODED_RUSTFLAGS

cargo build --locked --release -p phantom-app --bin phantomroom

# Whatever has escaped is found here, before anybody receives it.
for folder in "$sources" "$libraries" "$HOME"; do
  if [ "$folder" != / ] && grep -qaF -- "$folder/" target/release/phantomroom; then
    echo "::error::the program contains the path $folder"
    exit 1
  fi
done
echo "ok   target/release/phantomroom contains no path of this computer"
