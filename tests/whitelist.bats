#!/usr/bin/env bats

source "$BATS_TEST_DIRNAME/util.bash"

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
  teardown_namespace
}

check_filters() {
  local filters
  filters=$("${mimic[@]}" show mf0 -p) || return 1
  [[ "$filters" == *"local=192.0.2.1:1234"*"padding=5"* ]] || return 1
  [[ "$filters" != *"local=192.0.2.3:1234"* ]] || return 1
  if [ "$1" = added ]; then
    [[ "$filters" == *"local=192.0.2.2:1234"* ]]
  else
    [[ "$filters" != *"local=192.0.2.2:1234"* ]]
  fi
}

@test "duplicate filters fail before the whitelist is published" {
  run "${mimic[@]}" run mf0 -xskb -flocal=192.0.2.1:1234 -flocal=192.0.2.1:1234 --check
  [ "$status" -ne 0 ]
  [[ "$output" == *"failed to add filter"* ]]
}

@test "wildcards track local addresses, exclude peers and preserve explicit filters" {
  ip -n "$ns" addr add 192.0.2.2 peer 192.0.2.3 dev mf0
  "${mimic[@]}" run mf0 -xskb -flocal=0.0.0.0:1234 -flocal=192.0.2.1:1234,padding=5 &
  pid=$!
  wait_for 20 check_filters added
  ip -n "$ns" addr flush dev mf0
  wait_for 5 check_filters absent
  ip -n "$ns" addr add 192.0.2.2 peer 192.0.2.3 dev mf0
  wait_for 5 check_filters added
}
