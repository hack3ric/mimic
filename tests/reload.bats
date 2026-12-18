#!/usr/bin/env bats

export BATS_NO_PARALLELIZE_WITHIN_FILE=true
TEST_NETWORK_ID="Mreload"
source "$BATS_TEST_DIRNAME/env/switch.bash"

setup_file() {
  [ "$UID" -eq 0 ] || skip
  switch_env_setup --no-offload
}

teardown_file() {
  switch_env_cleanup
}

setup() {
  mimic="$BATS_TEST_DIRNAME/../out/mimic"
  conf="$BATS_TEST_TMPDIR/mimic.conf"
  log="$BATS_TEST_TMPDIR/mimic.log"
  first=$(strip_ip_cidr "${veth_ipv4[0]}")
  second=$(strip_ip_cidr "${veth_ipv4[1]}")
  client=(ip netns exec "${netns[0]}")
  client_if=${veth[0]}
  server=(ip netns exec "${netns[1]}")
  pids=()
}

teardown() {
  for p in "${pids[@]}"; do
    kill -TERM "$p" 2>/dev/null || true
    wait "$p" || true
  done
  if [ -z "${BATS_TEST_COMPLETED:-}" ]; then
    cat "$BATS_TEST_TMPDIR"/*.log >&2 || true
  fi
}

start_client() {
  "${client[@]}" "$mimic" run "$client_if" -xskb "${mimic_test_args[@]}" "$@" >"$log" 2>&1 &
  pid=$!
  pids+=("$pid")
  wait_for 20 grep -q "successfully deployed" "$log"
}

show_client() {
  "${client[@]}" "$mimic" show "$client_if" "$@"
}

has_filter() {
  show_client -p | grep -Fq "$1"
}

reload_count() {
  [ "$(grep -c "$1" "$log")" -ge "$2" ]
}

reload() {
  local result="${1:-configuration reloaded}" count
  count=$(grep -c "$result" "$log" || true)
  kill -HUP "$pid"
  wait_for 20 reload_count "$result" "$((count + 1))"
  kill -0 "$pid"
}

@test "show prints an unprefixed overview after a reload silences info logs" {
  : >"$conf"
  start_client -F "$conf"
  wait_for 20 grep -q 'Info.*Link Type:' "$log"

  printf 'log.verbosity=error\nfilter=local=%s:1000\n' "$first" >"$conf"
  kill -HUP "$pid"
  wait_for 20 has_filter "local=$first:1000"
  local overview
  overview=$(show_client -p)
  [[ "$overview" == *"Link Type:"* && "$overview" != *"Info"* ]]
  [[ $(<"$log") != *"configuration reloaded"* ]]
}

@test "SIGHUP replaces file settings and wildcards while keeping CLI rules and attachments" {
  printf 'padding=8\nfilter=local=%s:1000\n' "$first" >"$conf"
  start_client -F "$conf" -p3 -fremote="$second:2000"
  local lock before xdp tc
  lock=$(grep -lx "pid=$pid" "${MIMIC_TEST_RUNTIME_DIR:-/run/mimic}"/*.lock)
  before=$(cat "$lock")
  [[ "$before" == *"conns_id="* ]]
  xdp=$(ip -n "${netns[0]}" -j -d link show "${veth[0]}" | jq -er '.[0].xdp.prog.id')
  tc=$("${client[@]}" tc filter show dev "${veth[0]}" egress | grep ' id ')
  has_filter "local=$first:1000"
  printf 'filter=local=0.0.0.0:3000,keepalive=12:::\nfilter=local=[::]:3001\nlink_type=none\nxdp_mode=native\n' >"$conf"
  reload
  grep -q 'ignoring change to link_type' "$log"
  grep -q 'ignoring change to xdp_mode' "$log"
  run show_client -p
  [ "$status" -eq 0 ]
  [[ "$output" == *"local=$first:3000"*"keepalive=12:::"* ]]
  [[ "$output" == *"local=[$(strip_ip_cidr "${veth_ipv6[0]}")]:3001"* ]]
  [[ "$output" == *"padding 3"* && "$output" == *"remote=$second:2000"* ]]
  [[ "$output" != *"local=$first:1000"* ]]
  ip -n "${netns[0]}" addr add 192.0.2.88/24 dev "${veth[0]}"
  wait_for 20 has_filter "local=192.0.2.88:3000"
  : >"$conf"
  reload
  ip -n "${netns[0]}" addr del 192.0.2.88/24 dev "${veth[0]}"
  run show_client -p
  [[ "$output" != *":3000"* && "$output" == *"remote=$second:2000"* ]]
  [ "$(cat "$lock")" = "$before" ]
  [ "$(ip -n "${netns[0]}" -j -d link show "${veth[0]}" | jq -er '.[0].xdp.prog.id')" = "$xdp" ]
  [ "$("${client[@]}" tc filter show dev "${veth[0]}" egress | grep ' id ')" = "$tc" ]
}

@test "failed reads, invalid settings and duplicate filters leave the old configuration active" {
  echo "filter=local=$first:1001" >"$conf"
  start_client -F "$conf"
  local before
  before=$(show_client -p)
  rm "$conf"
  reload "configuration reload failed"
  [ "$(show_client -p)" = "$before" ]
  printf 'log.verbosity=error\npadding=8\ninvalid=1\n' >"$conf"
  reload "configuration reload failed"
  [ "$(show_client -p)" = "$before" ]
  printf 'filter=local=0.0.0.0:1002\n%.0s' 1 2 >"$conf"
  reload "configuration reload failed"
  [ "$(show_client -p)" = "$before" ]
  echo "filter=local=$first:1003" >"$conf"
  reload
  has_filter "local=$first:1003"
}

@test "a failed wildcard address dump keeps the previous filters active" {
  client_if=mdump0
  "${client[@]}" ip link add "$client_if" index 1000 type dummy
  "${client[@]}" ip link set "$client_if" up
  echo "filter=remote=$second:1001" >"$conf"
  start_client -F "$conf"

  # A strict address dump for a missing interface returns -ENODEV in NLMSG_DONE.
  "${client[@]}" ip link del "$client_if"
  echo "filter=local=0.0.0.0:1002" >"$conf"
  reload "configuration reload failed"
  grep -q "failed to prepare wildcard filters" "$log"

  # Reuse the index so show can find the daemon's lock file and active map.
  "${client[@]}" ip link add "$client_if" index 1000 type dummy
  has_filter "remote=$second:1001"
}

@test "reload collects the worker when the launcher ignored SIGCHLD" {
  # shellcheck disable=SC2030
  client+=(env --ignore-signal=CHLD)
  : >"$conf"
  start_client -F "$conf"
  echo "filter=local=$first:1006" >"$conf"
  reload
  has_filter "local=$first:1006"
}

@test "SIGHUP without a file warns and keeps the daemon running" {
  start_client -flocal="$first:1001"
  reload "ignoring SIGHUP"
  has_filter "local=$first:1001"
}

# A FIFO makes the worker block deterministically without relying on DNS timing.
worker_reading() {
  local child
  read -r child <"/proc/$pid/task/$pid/children" || true
  [ -n "$child" ] && readlink /proc/"$child"/fd/* | grep -Fxq "$conf"
}

block_reload() {
  rm "$conf"
  mkfifo "$conf"
  exec 8<>"$conf"
  kill -HUP "$pid"
  wait_for 20 worker_reading
}

@test "a busy worker coalesces SIGHUP and can be stopped without waiting for input" {
  : >"$conf"
  start_client -F "$conf"
  block_reload
  rm "$conf"
  echo "filter=local=$first:1005" >"$conf"
  for _ in {1..10}; do kill -HUP "$pid"; done
  echo "filter=local=$first:1004" >&8
  exec 8>&-
  wait_for 20 reload_count "configuration reloaded" 2
  has_filter "local=$first:1005"
  [ "$(grep -c 'configuration reloaded' "$log")" -eq 2 ]
  block_reload
  kill -TERM "$pid"
  wait_for 20 test ! -d "/proc/$pid"
  exec 8>&-
  wait "$pid"
  # shellcheck disable=SC2030
  pids=()
}

# setup resets client and pids for every test.
# shellcheck disable=SC2031
@test "reload updates BPF tracing and preserves traffic until the last matching filter disappears" {
  local received="$BATS_TEST_TMPDIR/received" peer_log="$BATS_TEST_TMPDIR/peer.log"
  local port1 port2 before
  port1=$(generate_port)
  port2=$(generate_port)
  "${server[@]}" "$mimic" run "${veth[1]}" -xskb "${mimic_test_args[@]}" \
    -flocal="$second:$port2" >"$peer_log" 2>&1 &
  pids+=("$!")
  printf 'filter=local=%s:%s\nlog.verbosity=info\n' "$first" "$port1" >"$conf"
  start_client -F "$conf"
  wait_for 20 grep -q "successfully deployed" "$peer_log"
  "${server[@]}" socat -u "udp4-recv:$port2" - >"$received" &
  pids+=("$!")
  # Wait for both sockets and the first handshake before measuring continuity.
  for _ in {1..60}; do
    echo before | "${client[@]}" socat -u - "udp4-sendto:$second:$port2,sourceport=$port1"
    sleep 0.2
    if grep -q before "$received"; then break; fi
  done
  grep -q before "$received"
  before=$(show_client -c)
  [[ "$before" == *"Established"* ]]
  [[ $(<"$log") != *"sent - len="* ]]
  printf 'filter=remote=%s:%s\npadding=8\nlog.verbosity=trace\n' "$second" "$port2" >"$conf"
  reload
  [ "$(show_client -c)" = "$before" ]
  local payload=after
  printf '%s' "$payload" | "${client[@]}" socat -u - "udp4-sendto:$second:$port2,sourceport=$port1"
  wait_for 20 grep -q "$payload" "$received"
  # Only the BPF program logs data packets. Userspace control packets have length zero.
  wait_for 20 grep -q "sent - len=${#payload}," "$log"
  : >"$conf"
  reload
  [[ "$(show_client -c)" == *"no active connection"* ]]
}
