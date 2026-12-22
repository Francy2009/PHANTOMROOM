#!/usr/bin/env bash
# What the finished program needs from the computer it runs on: only the
# libraries that every glibc distribution has, and no newer glibc than promised.
#
# Usage: .github/scripts/binary-audit.sh PROGRAM [NEWEST_GLIBC]
set -euo pipefail

program=${1:?usage: binary-audit.sh PROGRAM [NEWEST_GLIBC]}
newest=${2:-}

needed=$(readelf -d "$program" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
[ -n "$needed" ] || { echo "::error::no library found in $program"; exit 1; }
extra=$(grep -vxE 'lib(c|m)\.so\.6|libgcc_s\.so\.1|ld-linux-x86-64\.so\.2' <<< "$needed" || true)
if [ -n "$extra" ]; then
  echo "::error::$program needs $(tr '\n' ' ' <<< "$extra")"
  exit 1
fi
echo "ok   needs only $(tr '\n' ' ' <<< "$needed")"

glibc=$(readelf -W --dyn-syms "$program" | grep -oE 'GLIBC_[0-9.]+' | sed 's/GLIBC_//' | sort -uV | tail -1)
if [ -n "$newest" ] && [ "$(printf '%s\n' "$glibc" "$newest" | sort -V | tail -1)" != "$newest" ]; then
  echo "::error::$program needs glibc $glibc, more than $newest"
  exit 1
fi
echo "ok   glibc $glibc or newer"
