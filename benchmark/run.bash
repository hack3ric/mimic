#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
umask 077

usage() {
  echo "Usage: benchmark/run.bash [--vm] [direct wg udp2raw phantun mimic ...]"
}

vm=false
case ${1:-} in
  --vm) vm=true; shift ;;
  --help|-h) usage; exit ;;
esac
if [[ -f benchmark/config ]]; then
  # shellcheck source=benchmark/config.example
  source benchmark/config
elif ! $vm; then
  echo "Copy benchmark/config.example to benchmark/config or pass --vm" >&2
  exit 2
fi
: "${duration:=20}" "${repeat:=5}" "${rate:=500M}"
if ! [[ $duration =~ ^[1-9][0-9]*$ && $repeat =~ ^[1-9][0-9]*$ && $rate =~ ^[1-9][0-9]*[KMG]?$ ]]; then
  echo "Invalid duration, repeat or rate" >&2
  exit 2
fi

declare -A mtu=([direct]=1500 [wg]=1440 [udp2raw]=1342 [phantun]=1428 [mimic]=1428)
if (( ! $# )); then set -- direct wg udp2raw phantun mimic; fi
scenarios=()
for name; do
  case $name in
    direct|wg|udp2raw|phantun|mimic) ;;
    *) usage >&2; exit 2 ;;
  esac
  [[ " ${scenarios[*]} " != *" $name "* ]] || { echo "Duplicate scenario $name" >&2; exit 2; }
  scenarios+=("$name")
done

run=$PWD/out/benchmark/$(date -u +%Y%m%dT%H%M%SZ)-$$
mkdir -p "$run"/{raw,logs}
echo "Results: $run"
tmp=$(mktemp -d)
declare -A work root key
ssh_args=(-o BatchMode=yes -o ConnectTimeout=8 -o ServerAliveInterval=10
  -o ControlMaster=auto -o ControlPersist=60 -o "ControlPath=$tmp/%C")
# shellcheck source=benchmark/vm.bash
source benchmark/vm.bash

remote() {
  local role=$1 command wrapped
  shift
  printf -v command '%q ' "$@"
  printf -v wrapped '%sbash -c %q' "${root[$role]}" "cd ${work[$role]} && $command"
  # The arguments are quoted locally for the remote shell.
  # shellcheck disable=SC2029
  ssh "${ssh_args[@]}" "${!role}" "$wrapped" \
    2>>"$run/logs/$role.log"
}

host() {
  local role=$1 dev=$1_dev addr=$1_ip peer=server_ip
  shift
  if [[ $role == server ]]; then peer=client_ip; fi
  remote "$role" bash host.bash "$role" "${!dev}" "${!addr}" "${!peer}" "$@"
}

finish() {
  local status=$? role
  trap - EXIT
  trap '' INT TERM
  set +e
  for role in client server; do
    if [[ -n ${work[$role]:-} ]]; then
      host "$role" finish >>"$run/logs/$role.log" || {
        echo "Check cleanup on $role in ${work[$role]}" >&2
        status=1
      }
      ssh "${ssh_args[@]}" -O exit "${!role}" 2>/dev/null
    fi
  done
  if $vm; then vm_stop; fi
  rm -r -- "$tmp"
  if [[ -f $run/config.txt ]]; then
    python3 benchmark/report.py "$run" || { (( status )) || status=1; }
  fi
  if (( status )); then echo "Benchmark failed. See $run/logs" >&2; fi
  exit "$status"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

{
  git rev-parse HEAD
  git status --short
  uname -a
  cat /etc/os-release
  if [[ " ${scenarios[*]} " == *" mimic "* ]]; then echo "MODE=release CHECKSUM_HACK=kfunc"; fi
} >"$run/environment.txt"
if $vm; then
  vm_start
  ssh_args+=(-F "$tmp/ssh.conf")
fi
: "${client:?}" "${server:?}" "${client_ip:?}" "${server_ip:?}" "${client_dev:?}" "${server_dev:?}"
{
  echo "scenarios=${scenarios[*]}"
  for name in "${scenarios[@]}"; do echo "mtu_$name=${mtu[$name]}"; done
  echo "repeat=$repeat"
  echo "duration=$duration"
  echo "rate=$rate"
  echo "vm=$vm"
  echo "client=$client_ip $client_dev"
  echo "server=$server_ip $server_dev"
} >"$run/config.txt"

if [[ " ${scenarios[*]} " == *" mimic "* ]]; then
  git ls-files -co --exclude-standard -z -- Makefile bpf common kmod src tools |
    while IFS= read -r -d '' path; do
      if [[ -f $path ]]; then printf '%s\0' "$path"; fi
    done | tar czf "$tmp/src.tar.gz" --null -T -
  sha256sum <"$tmp/src.tar.gz" >>"$run/environment.txt"
fi
for role in server client; do
  echo "Preparing $role"
  root[$role]=''
  if [[ $(ssh "${ssh_args[@]}" "${!role}" id -u) != 0 ]]; then root[$role]='sudo -n '; fi
  mkwork="${root[$role]}mktemp -d /tmp/mimic-bench.XXXXXXXX"
  # shellcheck disable=SC2029
  path=$(ssh "${ssh_args[@]}" "${!role}" "$mkwork")
  [[ $path =~ ^/tmp/mimic-bench\.[a-zA-Z0-9]+$ ]] || exit 1
  work[$role]=$path
  remote "$role" tee host.bash <benchmark/host.bash >/dev/null
  if [[ -f $tmp/src.tar.gz ]]; then remote "$role" tar xzf - <"$tmp/src.tar.gz"; fi
  echo "=== $role ===" >>"$run/environment.txt"
  host "$role" prepare "${scenarios[@]}" >>"$run/environment.txt"
  key[$role]=unused
  if [[ ${scenarios[*]} != direct ]]; then key[$role]=$(host "$role" key); fi
done

measure() {
  local prefix=$run/raw/$scenario-$round-$1
  shift
  host server stat >"$prefix-server.stat"
  host client stat >"$prefix-client.stat"
  host client measure "$scenario" "$duration" "$@" >"$prefix.json"
  host client stat >>"$prefix-client.stat"
  host server stat >>"$prefix-server.stat"
}

for ((round=1; round<=repeat; round++)); do
  for ((j=0; j<${#scenarios[@]}; j++)); do
    scenario=${scenarios[(round-1+j) % ${#scenarios[@]}]}
    echo "Round $round/$repeat: $scenario"
    host server setup "$scenario" "${key[client]}" "${mtu[$scenario]}" >>"$run/logs/server.log"
    host client setup "$scenario" "${key[server]}" "${mtu[$scenario]}" >>"$run/logs/client.log"
    host client measure "$scenario" 3 >>"$run/logs/warmup.log"
    for role in server client; do
      host "$role" check "$scenario" >>"$run/logs/$role.log"
    done
    measure speed
    measure fixed -b "$rate"
    for role in client server; do host "$role" cleanup; done
  done
done
