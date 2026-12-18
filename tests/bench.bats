#!/usr/bin/env bats

TEST_NETWORK_ID="Mbench"
source "$BATS_TEST_DIRNAME/env/switch.bash"

teardown() {
  if [ "$UID" -eq 0 ]; then switch_env_cleanup; fi
}

@test "benchmark peers immediately use their veth IPv6 addresses to reach WireGuard endpoints" {
  [ "$UID" -eq 0 ] || skip
  switch_env_setup --wg --wg-v6 --wg-mtu=1408

  local i peer route
  for i in 0 1; do
    peer=$((1 - i))
    route=$(ip -n "${netns[i]}" -6 route get "${veth_ipv6[peer]%/*}")
    [[ "$route" == *" src ${veth_ipv6[i]%/*} "* ]]
  done
}
