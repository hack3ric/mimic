#!/usr/bin/env bats

setup() {
  [[ $(uname -sm) == "Linux x86_64" ]] || skip "test-vm requires Linux amd64"
  cd "$BATS_TEST_TMPDIR" || return 1
  cp -R "$BATS_TEST_DIRNAME/../tools" .

  # Stop at image creation without requiring the VM dependencies.
  export PATH="$PWD:$PATH"
  for tool in curl git rsync; do
    ln -s /bin/false "$tool"
  done
  cat > docker <<'EOF'
#!/usr/bin/env bash
case "$1" in
  info) echo '{}' ;;
  image) exit 1 ;;
  build) printf '%s\n' "$@"; exit 42 ;;
  *) exit 1 ;;
esac
EOF
  chmod +x docker
}

@test "VM kernel selection follows Git-backed entries in the pinned LVH metadata" {
  source tools/vm/defaults.sh
  mkdir -p .cache/vm
  cat > ".cache/vm/kernels-$KERNEL_METADATA_REV.json" <<'EOF'
{"kernels":[{"name":"custom","url":"git://example.org/linux.git#next"},{"name":"no-source"}]}
EOF
  args=(prepare --resolve-only --kernel-revision 0123456789abcdef0123456789abcdef01234567)
  result=$(tools/test-vm "${args[@]}" --kernel custom)
  [ "$(jq -r .kernel <<< "$result")" = custom ]

  run tools/test-vm "${args[@]}" --kernel 6.12
  [ "$status" -eq 2 ]
  [[ $output == *"unknown LVH kernel"* ]]

  run tools/test-vm "${args[@]}" --kernel no-source
  [ "$status" -eq 2 ]
  [[ $output == *"no Git URL"* ]]
}

@test "VM builds cache images by the requested set of Clang major versions" {
  run tools/test-vm build --clang 23,15
  [ "$status" -eq 42 ]
  [[ $output == *"CLANG_VERSIONS=15 23"* ]]
  first_image=$(grep '^mimic-vm-build:' <<< "$output")

  run tools/test-vm build --clang 15,23 --gcc 16,14
  [ "$status" -eq 42 ]
  [[ $output == *"$first_image"* ]]

  run tools/test-vm build --clang 23
  [ "$status" -eq 42 ]
  [[ $output == *"CLANG_VERSIONS=23"* ]]
  [[ $output != *"$first_image"* ]]
}

@test "VM builds reject malformed compiler lists and unpinned GCC versions" {
  for option in --clang --gcc; do
    for versions in '' 0 -1 19.1 '19,' ,20 19,,20 latest; do
      run tools/test-vm build "$option" "$versions"
      [ "$status" -eq 2 ]
      [[ $output == *"$option requires"* ]]
    done
  done

  run tools/test-vm build --gcc 14,99
  [ "$status" -eq 2 ]
  [[ $output == *"no pinned release for GCC 99"* ]]
}

@test "VM builds select each requested BPF compiler once and keep separate artifacts" {
  ln -sf /bin/true git
  ln -sf /bin/true rsync
  cat > docker <<'EOF'
#!/usr/bin/env bash
case "$1" in
  info) echo '{}' ;;
  image) exit 0 ;;
  run) echo "${*: -4}" ;;
  *) exit 1 ;;
esac
EOF
  run tools/test-vm build --gcc 16,14,16 --clang 16 --jobs 4
  [ "$status" -eq 0 ]
  [ "${#lines[@]}" -eq 3 ]
  for compiler in clang-16 gcc-14 gcc-16; do
    [[ $output == *"cli /work/build/mimic-$compiler $compiler 4"* ]]
    [ -f "out/vm-binaries/mimic-$compiler.build.txt" ]
  done
}

@test "GCC selection is exclusive with prebuilt binaries and the Clang CI matrix" {
  run tools/test-vm run --kernel 6.12 --gcc 14 --binaries-dir out
  [ "$status" -eq 2 ]
  [[ $output == *"--binaries-dir cannot be combined"* ]]

  run tools/test-vm build --gcc 14 --ci-matrix
  [ "$status" -eq 2 ]
  [[ $output == *"--ci-matrix cannot be combined"* ]]
}

@test "VM runs recognize downloaded GCC binaries and ignore their sidecars" {
  source tools/vm/defaults.sh
  mkdir -p .cache/vm artifacts
  echo '{"kernels":[{"name":"6.12","url":"git://example.org/linux.git"}]}' \
    > ".cache/vm/kernels-$KERNEL_METADATA_REV.json"
  args=(run --kernel 6.12 --kernel-revision 0123456789abcdef0123456789abcdef01234567
    --binaries-dir artifacts)
  touch artifacts/mimic-gcc-16.{build.txt,bpf.o,dis}
  run tools/test-vm "${args[@]}"
  [ "$status" -eq 2 ]
  [[ $output == *"no Mimic binaries"* ]]

  # Stop after binary selection, before checking for KVM access.
  ln -sf /bin/false docker
  touch artifacts/mimic-gcc-16
  run tools/test-vm "${args[@]}"
  [ "$status" -eq 2 ]
  [[ $output == *"container engine is unavailable"* ]]
}
