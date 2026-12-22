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

  run tools/test-vm build --clang 15,23
  [ "$status" -eq 42 ]
  [[ $output == *"$first_image"* ]]

  run tools/test-vm build --clang 23
  [ "$status" -eq 42 ]
  [[ $output == *"CLANG_VERSIONS=23"* ]]
  [[ $output != *"$first_image"* ]]
}

@test "VM builds reject malformed Clang version lists" {
  for versions in '' 0 -1 19.1 '19,' ,20 19,,20 latest; do
    run tools/test-vm build --clang "$versions"
    [ "$status" -eq 2 ]
    [[ $output == *"--clang requires"* ]]
  done
}
