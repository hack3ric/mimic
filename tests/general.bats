#!/usr/bin/env bats

TEST_NETWORK_ID="Mgeneral"
source "$BATS_TEST_DIRNAME/env/switch.bash"
source "$BATS_TEST_DIRNAME/traffic.bash"

setup_file() {
  [ "$UID" -eq 0 ] || skip
  switch_env_setup --no-offload
  # Exercise pending and completed UDP checksums in the same capture.
  ip netns exec "${netns[0]}" ethtool -K "${veth[0]}" tx on
  sleep $((2 * SLEEP_MULTIPLIER))
  start_capture "$br" general.pcapng
}

teardown_file() {
  local status=0
  # The host may also send multicast DNS or LLMNR queries on the bridge.
  local peers="(ip.src == $veth_ipv4_range && ip.dst == $veth_ipv4_range) ||
               (ipv6.src == $veth_ipv6_range && ipv6.dst == $veth_ipv6_range)"
  local malformed='_ws.expert.severity == 8388608 && _ws.expert.group == 16777216'
  # Both TX modes must produce complete TCP checksums. Buffered UDP must stay off the wire.
  local filter="($malformed) || (udp && ($peers)) || (tcp && !(tcp.checksum.status == 1))"
  check_captures "$filter" 0 || status=1
  switch_env_cleanup
  return "$status"
}

test_traffic() {
  local expected="$BATS_TEST_TMPDIR/expected"
  setup_mimic_socat "$1"

  # Compare the initial burst before bidirectional traffic changes the output.
  for _ in {1..6}; do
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
