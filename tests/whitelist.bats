#!/usr/bin/env bats

setup() {
  [ "$UID" -eq 0 ] || skip
  ns="Mfilters-$BATS_TEST_NUMBER-$$"
  ip netns add "$ns"
  ip -n "$ns" link add mf0 type dummy
  ip -n "$ns" link set mf0 up
  ip -n "$ns" addr add 192.0.2.1/24 dev mf0
  mimic=(ip netns exec "$ns" "$BATS_TEST_DIRNAME/../out/mimic")
}

teardown() {
  if [ -n "${pid:-}" ]; then
    kill -TERM "$pid" || true
    wait "$pid" || true
  fi
  if [ -n "${ns:-}" ]; then ip netns del "$ns"; fi
}

@test "duplicate filters fail before the whitelist is published" {
  run "${mimic[@]}" run mf0 -xskb -flocal=192.0.2.1:1234 -flocal=192.0.2.1:1234 --check
  [ "$status" -ne 0 ]
  [[ "$output" == *"failed to add filter"* ]]
}

@test "wildcards track interface addresses and preserve explicit filters" {
  "${mimic[@]}" run mf0 -xskb -flocal=0.0.0.0:1234 -flocal=192.0.2.1:1234,padding=5 &
  pid=$!
  for i in {1..200}; do
    run "${mimic[@]}" show mf0 -p
    [[ "$output" == *"local=192.0.2.1:1234"*"padding=5"* ]] && break
    sleep 0.1
  done
  [[ "$output" == *"local=192.0.2.1:1234"*"padding=5"* ]]
  ip -n "$ns" addr add 192.0.2.2/24 dev mf0
  for i in {1..50}; do
    run "${mimic[@]}" show mf0 -p
    [[ "$output" == *"local=192.0.2.2:1234"* ]] && break
    sleep 0.1
  done
  [[ "$output" == *"local=192.0.2.2:1234"* ]]
  ip -n "$ns" addr flush dev mf0
  for i in {1..50}; do
    run "${mimic[@]}" show mf0 -p
    [[ "$output" != *"local=192.0.2.2:1234"* ]] && break
    sleep 0.1
  done
  [[ "$output" != *"local=192.0.2.2:1234"* ]]
  [[ "$output" == *"local=192.0.2.1:1234"*"padding=5"* ]]
}
