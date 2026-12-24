#!/usr/bin/env bash
# Run inside the build container, under the runner's prepare lock.
set -euo pipefail

cache=$1
major=$2
jobs=$3
manifest="$(dirname "$0")/gcc.sha512"
binutils=$(grep '  binutils-' "$manifest")
gcc=$(grep "  gcc-$major\." "$manifest")
recipe=$(sha256sum < "$0")
target=bpf-unknown-none

build() (
  prefix="$cache/$1"
  source_line=$2
  archive=${source_line##* }
  package=${archive%.tar.xz}
  key=$(printf '%s\n' "$recipe" "$binutils" "$source_line" | sha256sum)

  if [[ -f $prefix/ready && $(< "$prefix/ready") == "$key" ]]; then
    echo "Using cached $package"
    exit
  fi

  echo "Building $package for $target"
  rm -rf "$prefix"
  mkdir -p "$prefix"
  work=$(mktemp -d "$prefix/build.XXXXXXXX")
  trap 'rm -rf "$work"' EXIT
  cd "$work"

  if [[ $1 == binutils ]]; then
    url=https://sourceware.org/pub/binutils/releases
  else
    url=https://gcc.gnu.org/pub/gcc/releases/$package
  fi
  curl -fsSL --retry 3 "$url/$archive" -o "$archive"
  sha512sum --check <<< "$source_line"
  tar -xf "$archive"

  mkdir obj
  cd obj
  export CFLAGS='-O1 -g0' CXXFLAGS='-O1 -g0'
  configure=("../$package/configure" "--target=$target" "--prefix=$prefix" --disable-nls --disable-werror)
  if [[ $1 == binutils ]]; then
    "${configure[@]}" --disable-gprof
    make -s -j"$jobs" all-gas all-binutils all-ld
    make -s -j"$jobs" install-strip-gas install-strip-binutils install-strip-ld
  else
    # GCC probes both tools for symbol visibility, even though bpftool links our objects.
    tools="$cache/binutils/bin/$target"
    "${configure[@]}" --enable-languages=c --disable-bootstrap --disable-multilib \
      --disable-lto --without-headers --with-as="$tools-as" --with-ld="$tools-ld"
    make -s -j"$jobs" all-gcc
    make -s -j"$jobs" install-strip-gcc
  fi
  echo "$key" > "$prefix/ready"
)

build binutils "$binutils"
build "gcc-$major" "$gcc"
