#!/usr/bin/env bats

BATS_NO_PARALLELIZE_WITHIN_FILE=true
TEST_NETWORK_ID="Mhand"
load env/switch

setup_file() {
  [ "$UID" -eq 0 ] || skip
  switch_env_setup --no-offload
  # Keep ARP out of the delay applied to the SYN-ACK.
  local i peer ip mac
  for i in 0 1; do
    peer=$((1 - i))
    ip=$(strip_ip_cidr "${veth_ipv4[peer]}")
    mac=$(ip -n "${netns[peer]}" -j link show "${veth[peer]}" | jq -r '.[0].address')
    ip -n "${netns[i]}" neigh replace "$ip" lladdr "$mac" dev "${veth[i]}" nud permanent
  done
  # Deliver the SYN-ACK after the 0:0 timeout (2s plus up to one sweep)
  # but before the 0:3 timeout (8s).
  ip netns exec "${netns[1]}" tc qdisc add dev "${veth[1]}" root netem delay 3500ms
}

teardown_file() {
  switch_env_cleanup
}

setup() {
  export LC_ALL=C
  mimic="$BATS_TEST_DIRNAME/../out/mimic"
  client=(ip netns exec "${netns[0]}")
  server=(ip netns exec "${netns[1]}")
  log="$BATS_TEST_TMPDIR/server.log"
  pids=()
}

teardown() {
  for pid in "${pids[@]}"; do
    kill -INT "$pid" 2>/dev/null || true
    wait "$pid" || true
  done
}

wait_for_log() {
  for _ in {1..100}; do
    if grep -q "$2" "$1"; then return 0; fi
    sleep 0.05
  done
  cat "$1" >&2
  return 1
}

hold_final_ack() {
  local ip port
  ip=$(strip_ip_cidr "${veth_ipv4[1]}")
  port=$(generate_port)
  "${server[@]}" "$mimic" run "${veth[1]}" -flocal="$ip:$port,handshake=0:$1" \
    $MIMIC_TEST_EXTRA_ARGS >"$log" 2>&1 &
  pids+=("$!")
  "${client[@]}" "$mimic" run "${veth[0]}" -fremote="$ip:$port,handshake=15:0" \
    $MIMIC_TEST_EXTRA_ARGS >"$BATS_TEST_TMPDIR/client.log" 2>&1 &
  pids+=("$!")
  wait_for_log "$log" "successfully deployed"
  wait_for_log "$BATS_TEST_TMPDIR/client.log" "successfully deployed"

  "${client[@]}" bash -c "echo test >/dev/udp/$ip/$port"
  wait_for_log "$log" "accepting connection"
  sleep 1.2
  "${server[@]}" "$mimic" show -c "${veth[1]}" | grep -q 'SYN received'
}

@test "a passive handshake accepts the final ACK after a timer sweep" {
  hold_final_ack 3
  wait_for_log "$log" "connection established"
}

@test "a passive handshake with zero retries still waits for the ACK and then expires" {
  hold_final_ack 0
  wait_for_log "$log" "connection destroyed (timed out)"
}
