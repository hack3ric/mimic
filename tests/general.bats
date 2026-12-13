#!/usr/bin/env bats

TEST_NETWORK_ID="Mgeneral"
load env/switch
load traffic

setup_file() {
  [ "$UID" -eq 0 ] || skip
  switch_env_setup --no-offload
  sleep $((2 * SLEEP_MULTIPLIER))
  start_capture "$br" general.pcapng
}

teardown_file() {
  local status=0
  # Wireshark expert errors in the checksum group.
  check_captures '_ws.expert.severity == 8388608 && _ws.expert.group == 16777216' 0 || status=1
  switch_env_cleanup
  return "$status"
}

test_traffic() {
  local expected="$BATS_TEST_TMPDIR/expected" i
  setup_mimic_socat "$1"

  # Compare the initial burst before bidirectional traffic changes the output.
  for i in {1..6}; do
    head -c "$((1 + SRANDOM % 1400))" /dev/urandom | tee -a "$expected" >>"${fifo[0]}"
  done
  sleep "$SLEEP_MULTIPLIER"
  cmp "$expected" "${output[1]}"
  check_mimic_is_alive
  send_random_traffic
}

@test "Mimic delivers buffered packets and stays up during bidirectional UDP traffic (IPv4)" {
  test_traffic v4
}

@test "Mimic delivers buffered packets and stays up during bidirectional UDP traffic (IPv6)" {
  test_traffic v6
}
