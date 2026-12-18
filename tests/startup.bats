#!/usr/bin/env bats

load util

setup() {
  [ "$UID" -eq 0 ] || skip
  ns="Mstartup-$BATS_TEST_NUMBER-$$"
  ip netns add "$ns"
  ip -n "$ns" link add mstart0 type dummy
  ip -n "$ns" link set mstart0 up
  mimic=(ip netns exec "$ns" "$BATS_TEST_DIRNAME/../out/mimic" run mstart0 -xskb)
  tc=(ip netns exec "$ns" tc)
  pass="$BATS_TEST_DIRNAME/../out/test-pass.bpf.o"
  memcheck=()
  if command -v valgrind >/dev/null; then
    memcheck=(valgrind --leak-check=full --errors-for-leak-kinds=all --error-exitcode=99
      --suppressions="$BATS_TEST_DIRNAME/data/libbpf.supp")
  fi
}

teardown() {
  teardown_namespace
}

xdp_id() {
  ip -n "$ns" -details -json link show dev mstart0 | jq -er '.[0].xdp.prog.id'
}

egress_filters() {
  "${tc[@]}" filter show dev mstart0 egress
}

add_egress_filter() {
  "${tc[@]}" qdisc add dev mstart0 clsact
  "${tc[@]}" filter add dev mstart0 egress pref "$1" handle 1 bpf da obj "$pass" sec tc
  before=$(egress_filters)
  [ -n "$before" ]
}

@test "epoll setup failure releases BPF attachments and allocations" {
  add_egress_filter 20
  run ip netns exec "$ns" "${memcheck[@]}" "$BATS_TEST_DIRNAME/../out/test-epoll-failure" \
    run mstart0 -Leth -xskb
  [ "$status" -eq 24 ] # EMFILE, rather than Valgrind's error exit code
  [[ "$output" == *"failed to create epoll"* ]]
  ip -n "$ns" -details -json link show dev mstart0 | jq -e '.[0].xdp == null'
  [ "$(egress_filters)" = "$before" ]
}

@test "an unrecognized interface requires an explicit link type from the CLI or file" {
  ip -n "$ns" link add mtun0 type ipip local 192.0.2.1 remote 192.0.2.2 ||
    skip "IP-in-IP tunnels unavailable"
  ip -n "$ns" link set mtun0 up
  local check=(ip netns exec "$ns" "$BATS_TEST_DIRNAME/../out/mimic"
    run mtun0 -xskb $MIMIC_TEST_EXTRA_ARGS --check)

  run "${check[@]}"
  [ "$status" -ne 0 ]
  [[ "$output" == *"unknown link type"*"mtun0"*"--link-type"* ]]
  ip -n "$ns" -details -json link show dev mtun0 | jq -e '.[0].xdp == null'
  "${tc[@]}" -json qdisc show dev mtun0 | jq -e 'all(.kind != "clsact")'

  run "${check[@]}" --link-type=none
  [ "$status" -eq 0 ]
  grep -q "Link Type:.* none" <<<"$output"

  echo "link_type=none" >"$BATS_TEST_TMPDIR/mtun0.conf"
  run "${check[@]}" -F "$BATS_TEST_TMPDIR/mtun0.conf"
  [ "$status" -eq 0 ]
  grep -q "Link Type:.* none" <<<"$output"
  [[ "$output" != *"unknown link type"* ]]
}

@test "quiet and verbose flags control the startup overview and address logs" {
  ip -n "$ns" addr add 192.0.2.1/24 dev mstart0
  local check=("${mimic[@]}" $MIMIC_TEST_EXTRA_ARGS -flocal=0.0.0.0:1234 --check)

  run "${check[@]}" -q
  [ "$status" -eq 0 ]
  [[ "$output" == *"check only, exiting"* && "$output" != *"Link Type:"* ]]

  run "${check[@]}" -v
  [ "$status" -eq 0 ]
  [[ "$output" == *"Debug"*"interface IPv4 address: 192.0.2.1/24"* ]]
  [[ "$output" == *"Info"*"Link Type:"* ]]
}

@test "check preserves an unrelated egress filter and removes only its own programs" {
  add_egress_filter 20
  "${mimic[@]}" $MIMIC_TEST_EXTRA_ARGS --check
  [ "$(egress_filters)" = "$before" ]
  ip -n "$ns" -details -json link show dev mstart0 | jq -e '.[0].xdp == null'
}

@test "check falls back to libbpf when libxdp cannot be loaded" {
  run "${mimic[@]}" --help
  [[ "$output" == *"--use-libxdp"* ]] || skip "built without libxdp support"

  # Shadow any installed libxdp with an invalid shared object.
  : > "$BATS_TEST_TMPDIR/libxdp.so.1"
  run env LD_LIBRARY_PATH="$BATS_TEST_TMPDIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    "${mimic[@]}" --use-libxdp --check
  [ "$status" -eq 0 ]
  [[ "$output" == *"falling back to using libbpf"* ]]
  ip -n "$ns" -details -json link show dev mstart0 | jq -e '.[0].xdp == null'
}

@test "check refuses an occupied TC handle and rolls back XDP" {
  add_egress_filter 1
  run "${mimic[@]}" $MIMIC_TEST_EXTRA_ARGS --check
  [ "$status" -ne 0 ]
  [[ "$output" == *"failed to attach to TC egress hook"* ]]
  [ "$(egress_filters)" = "$before" ]
  ip -n "$ns" -details -json link show dev mstart0 | jq -e '.[0].xdp == null'
}

@test "check refuses to replace an existing XDP program" {
  ip -n "$ns" link set mstart0 xdpgeneric obj "$pass" sec xdp
  before=$(xdp_id)
  run "${mimic[@]}" --check
  [ "$status" -ne 0 ]
  [[ "$output" == *"failed to attach XDP program"* ]]
  [ "$(xdp_id)" = "$before" ]
}

@test "shutdown preserves replacement TC and XDP programs" {
  log="$BATS_TEST_TMPDIR/mimic.log"
  "${mimic[@]}" >"$log" 2>&1 &
  pid=$!
  wait_for 5 grep -q "successfully deployed" "$log"
  if [[ $(egress_filters) == *matchall* ]]; then
    # matchall cannot be replaced in place. Reuse the handle with a different action.
    "${tc[@]}" filter del dev mstart0 egress pref 1 handle 1 matchall
    "${tc[@]}" filter add dev mstart0 egress pref 1 handle 1 matchall action pass
  else
    "${tc[@]}" filter replace dev mstart0 egress pref 1 handle 1 bpf da obj "$pass" sec tc
  fi
  ip -n "$ns" -force link set mstart0 xdpgeneric obj "$pass" sec xdp
  filters=$(egress_filters)
  xdp=$(xdp_id)
  kill -TERM "$pid"
  wait "$pid"
  unset pid
  [ "$(egress_filters)" = "$filters" ]
  [ "$(xdp_id)" = "$xdp" ]
}
