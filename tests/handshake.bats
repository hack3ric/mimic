#!/usr/bin/env bats

export BATS_NO_PARALLELIZE_WITHIN_FILE=true
TEST_NETWORK_ID="Mhand"
source "$BATS_TEST_DIRNAME/env/switch.sh"

setup_file() {
  [ "$UID" -eq 0 ] || skip
  switch_env_setup --no-offload
  # Keep ARP and IPv6 neighbor discovery out of the delay applied to the SYN-ACK.
  local i peer ip mac
  for i in 0 1; do
    peer=$((1 - i))
    ip=$(strip_ip_cidr "${veth_ipv4[peer]}")
    mac=$(ip -n "${netns[peer]}" -j link show "${veth[peer]}" | jq -r '.[0].address')
    ip -n "${netns[i]}" neigh replace "$ip" lladdr "$mac" dev "${veth[i]}" nud permanent
    ip -n "${netns[i]}" addr add "fe80::$((i + 1))/64" dev "${veth[i]}" nodad
    ip -n "${netns[i]}" neigh replace "fe80::$((peer + 1))" lladdr "$mac" \
      dev "${veth[i]}" nud permanent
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
  wait_for 5 grep -q "$2" "$1" || {
    cat "$1" >&2
    return 1
  }
}

start_pair() {
  local endpoint=$1 retries=$2
  "${server[@]}" "$mimic" run "${veth[1]}" -flocal="$endpoint,handshake=0:$retries" \
    "${mimic_test_args[@]}" >"$log" 2>&1 &
  pids+=("$!")
  "${client[@]}" "$mimic" run "${veth[0]}" -fremote="$endpoint,handshake=15:0" \
    "${mimic_test_args[@]}" >"$BATS_TEST_TMPDIR/client.log" 2>&1 &
  pids+=("$!")
  wait_for_log "$log" "successfully deployed"
  wait_for_log "$BATS_TEST_TMPDIR/client.log" "successfully deployed"
}

start_receiver() {
  "${server[@]}" socat -u "$1" - >"$2" &
  pids+=("$!")
}

hold_final_ack() {
  local ip port
  ip=$(strip_ip_cidr "${veth_ipv4[1]}")
  port=$(generate_port)
  start_pair "$ip:$port" "$1"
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

@test "IPv6 link-local peers establish a connection and deliver the buffered datagram" {
  local port received="$BATS_TEST_TMPDIR/received"
  port=$(generate_port)
  start_pair "[fe80::2]:$port" 3
  start_receiver "udp6-recv:$port" "$received"
  echo test | "${client[@]}" socat -u - \
    "udp6-sendto:[fe80::2%${veth[0]}]:$port,bind=[fe80::1%${veth[0]}]"
  wait_for_log "$log" "connection established"
  wait_for 5 grep -qx test "$received"
}

@test "later TC filters see unmatched UDP and converted TCP but skip buffered UDP" {
  local ip port pref received="$BATS_TEST_TMPDIR/received"
  ip=$(strip_ip_cidr "${veth_ipv4[1]}")
  port=$(generate_port)
  start_pair "$ip:$port" 3
  local tc=("${client[@]}" tc)
  "${tc[@]}" filter add dev "${veth[0]}" egress protocol ip pref 20 flower ip_proto udp action pass
  # Mimic sets PSH on one-byte datagrams, so handshake packets cannot satisfy this check.
  "${tc[@]}" filter add dev "${veth[0]}" egress protocol ip pref 21 flower \
    ip_proto tcp dst_port "$port" tcp_flags 0x08/0x08 action pass
  start_receiver "udp4-recv:$port" "$received"
  "${client[@]}" bash -c "printf u >/dev/udp/$ip/9"
  "${client[@]}" bash -c "printf x >/dev/udp/$ip/$port"
  wait_for_log "$log" "connection established"
  wait_for 5 grep -qx x "$received"
  for pref in 20 21; do
    "${tc[@]}" -j -s filter show dev "${veth[0]}" egress pref "$pref" |
      jq -e '[.[].options.actions[]?.stats.packets] == [1]'
  done
}
