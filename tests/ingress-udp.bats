#!/usr/bin/env bats

export BATS_NO_PARALLELIZE_WITHIN_FILE=true
TEST_NETWORK_ID="Mingudp"
source "$BATS_TEST_DIRNAME/env/switch.sh"

setup_file() {
  [ "$UID" -eq 0 ] || skip
  switch_env_setup --no-offload
  # Seed neighbor entries so initial UDP probes do not race with ARP/NDP resolution.
  local i peer ip4 ip6 mac
  for i in 0 1; do
    peer=$((1 - i))
    ip4=$(strip_ip_cidr "${veth_ipv4[peer]}")
    ip6=$(strip_ip_cidr "${veth_ipv6[peer]}")
    mac=$(ip -n "${netns[peer]}" -j link show "${veth[peer]}" | jq -r '.[0].address')
    ip -n "${netns[i]}" neigh replace "$ip4" lladdr "$mac" dev "${veth[i]}" nud permanent
    ip -n "${netns[i]}" neigh replace "$ip6" lladdr "$mac" dev "${veth[i]}" nud permanent
  done
}

teardown_file() {
  switch_env_cleanup
}

setup() {
  mimic="$BATS_TEST_DIRNAME/../out/mimic"
  conf="$BATS_TEST_TMPDIR/mimic.conf"
  log="$BATS_TEST_TMPDIR/mimic.log"
  received="$BATS_TEST_TMPDIR/received"
  client=(ip netns exec "${netns[0]}")
  server=(ip netns exec "${netns[1]}")
  server_v4=$(strip_ip_cidr "${veth_ipv4[1]}")
  server_v6=$(strip_ip_cidr "${veth_ipv6[1]}")
  pids=()
  capture_pid=""
}

teardown() {
  if [ -n "$capture_pid" ]; then
    kill -TERM "$capture_pid" 2>/dev/null || true
    wait "$capture_pid" 2>/dev/null || true
  fi
  for p in "${pids[@]}"; do
    kill -TERM "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  if [ -z "${BATS_TEST_COMPLETED:-}" ]; then
    cat "$log" >&2 2>/dev/null || true
  fi
}

start_server() {
  "${server[@]}" "$mimic" run "${veth[1]}" -xskb "${mimic_test_args[@]}" "$@" >"$log" 2>&1 &
  mimic_pid=$!
  pids+=("$mimic_pid")
  wait_for 20 grep -q "successfully deployed" "$log"
}

start_listener() {
  : >"$received"
  "${server[@]}" socat -u "$1" - >"$received" &
  pids+=("$!")
  sleep 0.2
}

start_pcap() {
  pcap="$BATS_TEST_TMPDIR/capture.pcapng"
  tshark -i "$br" -w "$pcap" 2>/dev/null &
  capture_pid=$!
  sleep 0.5
}

stop_pcap() {
  sleep 0.5
  kill -TERM "$capture_pid"
  wait "$capture_pid" || true
  capture_pid=""
}

count_pcap() {
  tshark -r "$pcap" -Y "$1" -T fields -e frame.number | wc -l
}

send_udp_burst() {
  local family=$1 addr=$2 port=$3 count=$4 payload=$5
  "${client[@]}" python3 - "$family" "$addr" "$port" "$count" "$payload" <<'PY'
import socket, sys
fam = socket.AF_INET6 if sys.argv[1] == "v6" else socket.AF_INET
addr, port, count, payload = sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5].encode()
with socket.socket(fam, socket.SOCK_DGRAM) as s:
    for _ in range(count):
        s.sendto(payload, (addr, port))
PY
}

@test "default ingress_udp drops incoming UDP without sending ICMP (IPv4 and IPv6)" {
  local port
  port=$(generate_port)
  start_pcap
  start_server -flocal="$server_v4:$port" -flocal="[$server_v6]:$port"
  start_listener "udp4-recv:$port,bind=$server_v4"
  "${server[@]}" socat -u "udp6-recv:$port,bind=[$server_v6]" - >>"$received" &
  pids+=("$!")
  sleep 0.2

  send_udp_burst v4 "$server_v4" "$port" 1 "probe-v4"
  send_udp_burst v6 "$server_v6" "$port" 1 "probe-v6"
  stop_pcap

  [ ! -s "$received" ]
  [ "$(count_pcap "icmp.type == 3 && icmp.code == 3 && udp.dstport == $port")" -eq 0 ]
  [ "$(count_pcap "icmpv6.type == 1 && icmpv6.code == 4 && udp.dstport == $port")" -eq 0 ]
}

@test "ingress_udp=pass delivers incoming UDP to the local socket (IPv4 and IPv6)" {
  local port
  port=$(generate_port)
  start_server -u pass -flocal="$server_v4:$port" -flocal="[$server_v6]:$port"

  start_listener "udp4-recv:$port,bind=$server_v4"
  send_udp_burst v4 "$server_v4" "$port" 1 "hello-v4"
  wait_for 10 grep -qx "hello-v4" "$received"

  start_listener "udp6-recv:$port,bind=[$server_v6]"
  send_udp_burst v6 "$server_v6" "$port" 1 "hello-v6"
  wait_for 10 grep -qx "hello-v6" "$received"
}

@test "ingress_udp=icmp drops UDP and sends rate-limited ICMP Port Unreachable (IPv4)" {
  local port
  port=$(generate_port)
  start_pcap
  start_server -u icmp -flocal="$server_v4:$port"
  start_listener "udp4-recv:$port,bind=$server_v4"

  send_udp_burst v4 "$server_v4" "$port" 5 "probe"
  sleep 1.2
  send_udp_burst v4 "$server_v4" "$port" 1 "probe-after"
  stop_pcap

  [ ! -s "$received" ]
  local filter="icmp.type == 3 && icmp.code == 3 && icmp.checksum.status == 1 && ip.dsfield == 0xc0 && udp.dstport == $port"
  [ "$(count_pcap "$filter")" -eq 2 ]
}

@test "ingress_udp=icmp drops UDP and sends rate-limited ICMPv6 Port Unreachable (IPv6)" {
  local port
  port=$(generate_port)
  start_pcap
  start_server -u icmp -flocal="[$server_v6]:$port"
  start_listener "udp6-recv:$port,bind=[$server_v6]"

  send_udp_burst v6 "$server_v6" "$port" 5 "probe"
  sleep 1.2
  send_udp_burst v6 "$server_v6" "$port" 1 "probe-after"
  stop_pcap

  [ ! -s "$received" ]
  local filter="icmpv6.type == 1 && icmpv6.code == 4 && icmpv6.checksum.status == 1 && udp.dstport == $port"
  [ "$(count_pcap "$filter")" -eq 2 ]
}

@test "per-filter ingress_udp overrides and SIGHUP reload take effect immediately" {
  local port
  port=$(generate_port)
  printf 'ingress_udp=drop\nfilter=local=%s:%s,ingress_udp=pass\n' "$server_v4" "$port" >"$conf"
  start_server -F "$conf"
  start_listener "udp4-recv:$port,bind=$server_v4"

  run "${server[@]}" "$mimic" show "${veth[1]}" -p
  [ "$status" -eq 0 ]
  [[ "$output" == *"ingress udp drop"* && "$output" == *"local=$server_v4:$port"*"ingress_udp=pass"* ]]

  send_udp_burst v4 "$server_v4" "$port" 1 "before-reload"
  wait_for 10 grep -qx "before-reload" "$received"

  start_pcap
  printf 'ingress_udp=icmp\nfilter=local=%s:%s\n' "$server_v4" "$port" >"$conf"
  kill -HUP "$mimic_pid"
  wait_for 20 grep -q "configuration reloaded" "$log"

  run "${server[@]}" "$mimic" show "${veth[1]}" -p
  [ "$status" -eq 0 ]
  [[ "$output" == *"ingress udp icmp"* && "$output" != *"ingress_udp=pass"* ]]

  : >"$received"
  send_udp_burst v4 "$server_v4" "$port" 1 "after-reload"
  stop_pcap

  [ ! -s "$received" ]
  [ "$(count_pcap "icmp.type == 3 && icmp.code == 3 && icmp.checksum.status == 1 && udp.dstport == $port")" -eq 1 ]
}
