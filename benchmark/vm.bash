#!/usr/bin/env bash
# Sourced by run.bash. Only vm_start changes the SSH targets.
# shellcheck disable=SC2154
vm_pids=()
staging=

vm_stop() {
  local pid
  for pid in "${vm_pids[@]}"; do
    kill "$pid" 2>/dev/null || :
    wait "$pid" 2>/dev/null || :
  done
  vm_pids=()
  if [[ -n $staging ]]; then rm -f "$staging"; fi
}

vm_boot() {
  local name=$1 port=$2 disk=$3 n=$4
  local -a link=()
  local mode=on
  if (( n )); then
    if (( n == 2 )); then mode=off; fi
    link=(-netdev "stream,id=data,server=$mode,addr.type=unix,addr.path=$tmp/link"
      -device "$vm_nic,netdev=data,mac=52:54:00:12:00:0$n")
  fi

  echo "instance-id: ${tmp##*/}-$name" >"$tmp/meta-data"
  echo "local-hostname: bench-$name" >>"$tmp/meta-data"
  (cd "$tmp" && mkisofs -quiet -o "$name.iso" -V cidata -r -J user-data meta-data)
  cat >>"$tmp/ssh.conf" <<CONFIG
Host $name
  HostName 127.0.0.1
  User debian
  Port $port
  IdentityFile $tmp/id
  IdentitiesOnly yes
  StrictHostKeyChecking accept-new
  UserKnownHostsFile $tmp/$name.known
CONFIG
  # Keep the guests alive through Ctrl-C until finish has collected their logs.
  setsid qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp "$vm_cpus" -m "$vm_memory" \
    -display none -serial "file:$run/logs/$name.console" -no-reboot \
    -drive "file=$disk,if=virtio,format=qcow2" -cdrom "$tmp/$name.iso" \
    -netdev "user,id=mgmt,hostfwd=tcp:127.0.0.1:$port-:22" \
    -device virtio-net-pci,netdev=mgmt,mac=52:54:00:11:00:0"$n" \
    "${link[@]}" >"$run/logs/$name.qemu" 2>&1 &
  vm_pids+=("$!")
}

vm_ready() {
  local name=$1 pid=$2 i
  for ((i=0; i<120; i++)); do
    kill -0 "$pid" || { cat "$run/logs/$name.qemu" >&2; return 1; }
    if ssh -F "$tmp/ssh.conf" -o BatchMode=yes -o ConnectTimeout=2 "$name" true 2>/dev/null; then
      ssh -F "$tmp/ssh.conf" "$name" 'sudo timeout 120 cloud-init status --wait'
      return
    fi
    sleep 1
  done
  echo "Timed out waiting for $name SSH" >&2
  return 1
}

vm_shutdown() {
  timeout 60 tail --pid="${vm_pids[0]}" -f /dev/null
  wait "${vm_pids[0]}"
  vm_pids=()
}

vm_prepare() {
  local release=20261209-2687
  local image=debian-13-generic-amd64-$release.qcow2
  local digest=57c43b80ddfa1d097bbc97d4cade1b13e6804bbd292e529354a5abe492e43a4f9b215f38ec6229cd517621caa2970fba7905a3df5b7869de26faa42e5ad77795
  local cache=$PWD/.cache/benchmark key
  key=$(sha256sum benchmark/provision.bash | cut -d' ' -f1)
  base="$cache/${digest:0:16}-$key.qcow2"
  echo "VM image $image sha512=$digest provision=$key" >>"$run/environment.txt"
  if [[ -f $base && -f $cache/$image ]]; then return; fi

  echo "Preparing Debian 13 benchmark image"
  if [[ ! -f $cache/$image ]]; then
    staging="$cache/$image.part"
    curl -fsSL --retry 3 -o "$staging" "https://cloud.debian.org/images/cloud/trixie/$release/$image"
    echo "$digest  $staging" | sha512sum -c
    mv "$staging" "$cache/$image"
  else
    echo "$digest  $cache/$image" | sha512sum -c
  fi
  staging="$base.part"
  qemu-img create -q -f qcow2 -F qcow2 -b "$cache/$image" "$staging" 12G
  vm_boot prepare 2221 "$staging" 0
  vm_ready prepare "${vm_pids[0]}"
  ssh -F "$tmp/ssh.conf" prepare 'sudo bash -se' <benchmark/provision.bash \
    >"$run/logs/provision.log" 2>&1
  ssh -F "$tmp/ssh.conf" prepare 'sudo systemctl poweroff'
  vm_shutdown
  vm_boot prepare 2221 "$staging" 0
  vm_ready prepare "${vm_pids[0]}"
  ssh -F "$tmp/ssh.conf" prepare 'sudo bash -se' <<'CHECK'
test -d "/lib/modules/$(uname -r)/build"
test -e /sys/kernel/btf/vmlinux
for bin in clang bpftool wg iperf3 udp2raw phantun_client phantun_server; do
  command -v "$bin"
done
cloud-init clean --logs --machine-id
rm -f /home/debian/.ssh/authorized_keys /root/.ssh/authorized_keys /etc/ssh/ssh_host_*
systemctl poweroff
CHECK
  vm_shutdown
  mv "$staging" "$base"
  staging=
}

vm_start() {
  local tool i n name
  : "${vm_cpus:=4}" "${vm_memory:=2G}" "${vm_nic:=e1000e}"
  for tool in qemu-img qemu-system-x86_64 curl ssh-keygen mkisofs setsid; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; return 1; }
  done
  [[ -w /dev/kvm && -r /dev/kvm ]] || { echo "Need access to /dev/kvm" >&2; return 1; }
  if [[ $vm_nic != e1000e && $vm_nic != virtio-net-pci ]]; then
    echo "vm_nic must be e1000e or virtio-net-pci" >&2
    return 1
  fi
  mkdir -p .cache/benchmark
  exec 9>.cache/benchmark/lock
  flock -n 9 || { echo "Another VM benchmark is running" >&2; return 1; }
  ssh-keygen -q -t ed25519 -N '' -f "$tmp/id"
  printf '#cloud-config\nssh_authorized_keys:\n  - %s\n' "$(cat "$tmp/id.pub")" >"$tmp/user-data"
  {
    qemu-system-x86_64 --version
    echo "vCPUs=$vm_cpus RAM=$vm_memory NIC=$vm_nic"
    lscpu
  } >>"$run/environment.txt"
  vm_prepare
  echo "Booting benchmark guests"
  for name in client server; do
    qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$tmp/$name.qcow2"
  done
  vm_boot client 2221 "$tmp/client.qcow2" 1
  for ((i=0; i<100; i++)); do
    [[ -S $tmp/link ]] && break
    kill -0 "${vm_pids[0]}" || { cat "$run/logs/client.qemu" >&2; return 1; }
    sleep 0.1
  done
  vm_boot server 2222 "$tmp/server.qcow2" 2
  vm_ready client "${vm_pids[0]}"
  vm_ready server "${vm_pids[1]}"
  for n in 1 2; do
    if (( n == 1 )); then name=client; else name=server; fi
    ssh -F "$tmp/ssh.conf" "$name" "sudo bash -se -- $n" <<'LINK'
dev=$(ip -o link | awk -F': ' -v mac="52:54:00:12:00:0$1" 'index($0, mac) {print $2}')
ip link set "$dev" down
ip link set "$dev" name bench0
ip addr add "192.0.2.$1/24" dev bench0
ip link set bench0 up
LINK
  done
  # shellcheck disable=SC2034
  client=client server=server client_ip=192.0.2.1 server_ip=192.0.2.2 client_dev=bench0 server_dev=bench0
}
