#!/usr/bin/env bash
# Invoked over SSH, in a private directory on the endpoint.
set -euo pipefail
export LC_ALL=C
umask 077
role=$1 dev=$2 addr=$3 peer=$4 action=$5
shift 5
wgdev=wg-bench
tun='tun-bench'
table=mimic_bench
if [[ $role == client ]]; then
  inner=198.18.0.1 other=198.18.0.2
else
  inner=198.18.0.2 other=198.18.0.1
fi

die() { echo "$role: $*" >&2; exit 1; }

start() {
  local name=$1
  shift
  nohup "$@" </dev/null >>"$name.log" 2>&1 &
  echo "$!" >"$name.pid"
}

stop() {
  local file=$1 pid
  [[ -f $file ]] || return 0
  pid=$(<"$file")
  # A stale PID must never target an unrelated process.
  if [[ /proc/$pid/cwd -ef . ]]; then
    kill "$pid" || :
    for ((i=0; i<50; i++)); do
      [[ /proc/$pid/cwd -ef . ]] || break
      sleep 0.1
    done
    if [[ /proc/$pid/cwd -ef . ]]; then kill -KILL "$pid"; fi
  fi
  rm "$file"
}

cleanup() {
  stop transfer.pid
  stop iperf.pid
  stop transport.pid
  if [[ -f have-wg ]]; then
    ip link del "$wgdev"
    rm have-wg
  fi
  if [[ -f have-table ]]; then
    nft delete table ip "$table"
    rm have-table
  fi
}

prepare() {
  local scenario tool
  local tools=(ip ss ping ethtool iperf3 timeout)
  for scenario; do
    case $scenario in
      direct) continue ;;
      mimic) tools+=(clang bpftool make insmod rmmod) ;;
      udp2raw) tools+=(udp2raw nft) ;;
      phantun)
        tools+=("phantun_$role" nft)
        [[ $(</proc/sys/net/ipv4/ip_forward) == 1 ]] || die "Enable IPv4 forwarding first"
        [[ -c /dev/net/tun ]] || die "Missing /dev/net/tun"
        if ip link show "$tun" &>/dev/null; then die "$tun is in use"; fi
        ;;
    esac
    tools+=(wg)
  done
  for tool in "${tools[@]}"; do command -v "$tool" >/dev/null || die "Missing $tool"; done
  [[ $(<"/sys/class/net/$dev/mtu") == 1500 ]] || die "$dev must have MTU 1500"
  ip -4 -o addr show dev "$dev" | grep -F " $addr/" || die "Missing $addr on $dev"
  ip route get "$peer" from "$addr" | grep -F " dev $dev " || die "Wrong route to $peer"
  ping -4 -I "$addr" -c1 -W3 "$peer"
  uname -a
  cat /etc/os-release
  lscpu
  ip -d link show "$dev"
  ethtool -i "$dev"
  ethtool -k "$dev"
  iperf3 --version
  sha256sum "$(command -v iperf3)"
  if [[ " $* " == *" phantun "* ]]; then
    "phantun_$role" --version
    sha256sum "$(command -v "phantun_$role")"
  fi
  if [[ " $* " == *" udp2raw "* ]]; then sha256sum "$(command -v udp2raw)"; fi
  if [[ $* != direct ]]; then
    wg --version
    wg genkey >private
    wg pubkey <private >public
  fi
  if [[ " $* " == *" mimic "* ]]; then
    [[ ! -d /sys/module/mimic ]] || die "mimic module already loaded"
    clang --version
    cc --version
    bpftool version
    make -j2 build MODE=release CHECKSUM_HACK=kfunc BPFTOOL=bpftool >build.log 2>&1
    sha256sum out/mimic out/mimic.ko
    insmod out/mimic.ko
    touch have-module
    out/mimic run "$dev" --check
  fi
}

# Only handle packets between the benchmark endpoints on the test port.
rules() {
  nft create table ip "$table"
  touch have-table
  nft -f - <<RULES
table ip $table {
  chain bench {
    $1
  }
}
RULES
}

setup() {
  local scenario=$1 pubkey=$2 mtu=$3 endpoint=$peer:51820 target=$addr
  local match="iifname \"$dev\" ip saddr $peer ip daddr $addr"
  if [[ $scenario != direct ]]; then
    target=$inner
    ip link add "$wgdev" type wireguard
    touch have-wg
    ip addr add "$inner/30" dev "$wgdev"
    case $scenario in
      mimic)
        start transport out/mimic run "$dev" -f "local=$addr:51820"
        ;;
      udp2raw|phantun)
        endpoint=127.0.0.1:51821
        if [[ $scenario == udp2raw ]]; then
          local port='sport 41194'
          local args=(-c -l 127.0.0.1:51821 -r "$peer:41194")
          if [[ $role == server ]]; then
            port='dport 41194'
            args=(-s -l "$addr:41194" -r 127.0.0.1:51820)
          fi
          rules "type filter hook input priority 0; policy accept;
            $match tcp $port drop"
          start transport udp2raw "${args[@]}" --raw-mode faketcp --fix-gro
        elif [[ $role == server ]]; then
          rules "type nat hook prerouting priority dstnat; policy accept;
            $match tcp dport 41194 dnat to 192.168.201.2"
          start transport phantun_server -4 --tun "$tun" -l 41194 -r 127.0.0.1:51820
        else
          rules "type nat hook postrouting priority srcnat; policy accept;
            oifname \"$dev\" ip saddr 192.168.200.2 ip daddr $peer tcp dport 41194 masquerade"
          start transport phantun_client -4 --tun "$tun" -l 127.0.0.1:51821 -r "$peer:41194"
        fi
        ;;
    esac
    local options=()
    if [[ $role == client ]]; then options=(endpoint "$endpoint"); fi
    wg set "$wgdev" private-key private listen-port 51820 peer "$pubkey" \
      allowed-ips "$other/32" "${options[@]}"
    ip link set "$wgdev" mtu "$mtu" up
    ip route get "$other" | grep -F " dev $wgdev " || die "Incorrect tunnel route"
  fi
  if [[ $role == server ]]; then
    start iperf iperf3 -4 -s -B "$target"
    for ((i=0; i<50; i++)); do
      if ss -Hltpn 'sport = :5201' | grep -F "pid=$(<iperf.pid),"; then return; fi
      sleep 0.1
    done
    die "iperf3 failed to listen"
  fi
}

case $action in
  prepare) prepare "$@" ;;
  key) cat public ;;
  setup) setup "$@" ;;
  check)
    if [[ $1 != direct ]]; then
      wg show "$wgdev" latest-handshakes | awk '$2>0 {ok=1} END {exit !ok}'
    fi
    if [[ $1 == mimic ]]; then
      out/mimic show "$dev" | tee /dev/stderr | grep Established >/dev/null
    fi
    if [[ -f transport.pid ]]; then kill -0 "$(<transport.pid)"; fi
    ;;
  measure)
    target=$other
    if [[ $1 == direct ]]; then target=$peer; fi
    seconds=$2
    shift 2
    echo "$$" >transfer.pid
    exec timeout "$((seconds+15))" iperf3 -4 -c "$target" -t "$seconds" -J "$@"
    ;;
  stat) grep -E '^cpu[0-9]+ ' /proc/stat ;;
  cleanup) cleanup ;;
  finish)
    cleanup
    if [[ -f have-module ]]; then rmmod mimic; fi
    for log in *.log; do if [[ -f $log ]]; then cat "$log"; fi; done
    [[ $PWD == /tmp/mimic-bench.* ]] || exit 1
    rm -r -- "$PWD"
    ;;
esac
