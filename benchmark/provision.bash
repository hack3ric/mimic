#!/usr/bin/env bash
# Run once inside the stock Debian guest, before caching its disk.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
systemctl mask --now apt-daily.timer apt-daily-upgrade.timer
apt-get -o Acquire::Retries=3 update
apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
  linux-image-amd64 linux-headers-amd64 build-essential clang bpftool libbpf-dev \
  libelf-dev pkg-config pahole kmod ethtool iproute2 iputils-ping nftables iptables \
  iperf3 wireguard-tools unzip ca-certificates curl
systemctl disable --now iperf3.service
echo net.ipv4.ip_forward=1 >/etc/sysctl.d/90-benchmark.conf

cd "$(mktemp -d)"
curl -fsSL --retry 3 -o udp2raw.tar.gz \
  https://github.com/wangyu-/udp2raw/releases/download/20261129.0/udp2raw_amd64.tar.gz
curl -fsSL --retry 3 -o phantun.zip \
  https://github.com/dndx/phantun/releases/download/v0.8.1/phantun_x86_64-unknown-linux-gnu.zip
sha256sum -c <<'SUMS'
78ae0506693d628083bcb0c34d1d6cf22ccc5c2dfb4a569c73aaefe6538378e8  udp2raw.tar.gz
8a7e143db2eb06ad8969bbafd8dcaedd5483b7f3683090865074872e0938e14a  phantun.zip
SUMS
tar xzf udp2raw.tar.gz
unzip phantun.zip
install -m755 udp2raw_amd64 /usr/local/bin/udp2raw
install -m755 phantun_client phantun_server /usr/local/bin/
apt-get clean
