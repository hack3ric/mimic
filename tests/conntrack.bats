#!/usr/bin/env bats

TEST_NETWORK_ID="Mconntr"
source "$BATS_TEST_DIRNAME/env/router.bash"
source "$BATS_TEST_DIRNAME/traffic.bash"

setup_file() {
  [ "$UID" -eq 0 ] || skip
  router_env_setup
  sleep $((2 * SLEEP_MULTIPLIER))
  start_capture "${br[0]}" conntrack-1.pcapng
  start_capture "${br[1]}" conntrack-2.pcapng
}

teardown_file() {
  local status=0
  check_captures 'tcp.flags.reset == 1' 4 || status=1
  router_env_cleanup
  return "$status"
}

@test "Mimic stays up during one-sided UDP traffic through conntrack (IPv4)" {
  setup_mimic_socat v4
  send_random_traffic $((RANDOM % 2))
}

@test "Mimic stays up during one-sided UDP traffic through conntrack (IPv6)" {
  setup_mimic_socat v6
  send_random_traffic $((RANDOM % 2))
}
