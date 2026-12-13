wait_for() {
  local attempts=$(($1 * 10)) i
  shift
  for ((i = 0; i < attempts; i++)); do
    if "$@"; then return 0; fi
    sleep 0.1
  done
  echo "timed out waiting for $*" >&2
  return 1
}

teardown_namespace() {
  if [ -n "${pid:-}" ]; then
    kill -TERM "$pid" || true
    wait "$pid" || true
  fi
  if [ -n "${ns:-}" ]; then ip netns del "$ns"; fi
}

generate_port() {
  echo $((SRANDOM % (65536 - 10000) + 10000))
}

strip_ip_cidr() {
  sed 's/\/[0-9]\+$//' <(echo "$1")
}
