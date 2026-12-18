#!/usr/bin/env bash

export BATS_TEST_RETRIES=2
export BATS_NO_PARALLELIZE_WITHIN_FILE=true

: "${SLEEP_MULTIPLIER:=1}"
if [ "$SLEEP_MULTIPLIER" -lt 1 ]; then
  echo "SLEEP_MULTIPLIER cannot be less than 1" >&2
  exit 1
fi

setup() {
  fifo=("$BATS_TEST_TMPDIR/"{1..2}.pipe)
  output=("$BATS_TEST_TMPDIR/"{1..2}.output)
  mkfifo "${fifo[@]}"
  local i
  for i in 0 1; do
    sleep infinity >"${fifo[i]}" &
    fifo_pid[i]=$!
  done
}

teardown() {
  kill -9 "${fifo_pid[@]}" 2>/dev/null
  kill -INT "${socat_pid[@]}" "${mimic_pid[@]}" 2>/dev/null
  wait "${mimic_pid[@]}"
}

# The calling suite sources either the switch or router environment.
# shellcheck disable=SC2154
setup_mimic_socat() {
  local port=("$(generate_port)" "$(generate_port)") i peer self_ip_port opposite_ip_port

  for i in 0 1; do
    peer=$((1 - i))
    if [ "$1" = v6 ]; then
      self_ip_port="[$(strip_ip_cidr "${veth_ipv6[i]}")]:${port[i]}"
      opposite_ip_port="[$(strip_ip_cidr "${veth_ipv6[peer]}")]:${port[peer]}"
    else
      self_ip_port="$(strip_ip_cidr "${veth_ipv4[i]}"):${port[i]}"
      opposite_ip_port="$(strip_ip_cidr "${veth_ipv4[peer]}"):${port[peer]}"
    fi

    ip netns exec "${netns[i]}" "$BATS_TEST_DIRNAME/../out/mimic" \
      run "${veth[i]}" -flocal="$self_ip_port" "${mimic_test_args[@]}" &
    mimic_pid[i]=$!
    echo "$! is mimic"

    # FIXME: Sometimes the second socat will exit without any messages
    ip netns exec "${netns[i]}" socat - \
      "udp:$opposite_ip_port,bind=$self_ip_port" \
      <"${fifo[i]}" >"${output[i]}" &
    socat_pid[i]=$!
    echo "$! is socat"
  done

  # Wait for socat and mimic to set up
  sleep $((5 * SLEEP_MULTIPLIER))
}

# UDP can still reach the peer if both daemons exit.
check_mimic_is_alive() {
  local pid
  for pid in "${mimic_pid[@]}"; do
    kill -0 "$pid"
  done
}

# Without a fixed sender, choose a direction independently for each write.
send_random_traffic() {
  local i sender delay_ms delay
  for ((i = 0; i < 500; i++)); do
    sender=${1:-$((RANDOM % 2))}
    head -c "$((SRANDOM % 1400))" /dev/urandom >>"${fifo[sender]}"
    delay_ms=$((SLEEP_MULTIPLIER * (RANDOM % 10)))
    printf -v delay '%d.%03d' "$((delay_ms / 1000))" "$((delay_ms % 1000))"
    sleep "$delay"
  done
  check_mimic_is_alive
}

start_capture() {
  tshark -i "$1" -w "$BATS_RUN_TMPDIR/$2" &
  capture_pids+=("$!")
  captures+=("$2")
}

# Stop writers before reading the captures. Check every bridge, even if one fails.
check_captures() {
  local filter=$1 limit=$2 pid file failed=0
  for pid in "${capture_pids[@]}"; do
    kill -TERM "$pid" || failed=1
    wait "$pid" || failed=1
  done
  for file in "${captures[@]}"; do
    install -m 644 "$BATS_RUN_TMPDIR/$file" "$BATS_TEST_DIRNAME/../out/$file" || failed=1
    check_capture "$BATS_RUN_TMPDIR/$file" "$filter" "$limit" || failed=1
  done
  return "$failed"
}

check_capture() (
  set -o pipefail
  local file=$1 filter=$2 limit=$3 count
  local read_capture=(tshark -r "$file" -o tcp.check_checksum:TRUE -T fields -e frame.number)
  count=$("${read_capture[@]}" -Y tcp | wc -l) || return 1
  if [ "$count" -eq 0 ]; then
    echo "$file contains no TCP packets" >&2
    return 1
  fi
  count=$("${read_capture[@]}" -Y "$filter" | wc -l) || return 1
  if [ "$count" -gt "$limit" ]; then
    echo "$file contains $count packets matching '$filter' (maximum $limit)" >&2
    return 1
  fi
)
