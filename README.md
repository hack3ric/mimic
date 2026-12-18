# Mimic

[Getting Started](docs/getting-started.md) | [mimic(1)](docs/mimic.1.md)

Mimic is a UDP to TCP obfuscator designed to bypass UDP QoS and port blocking. Based on eBPF, it directly mangles data inside Traffic Control (TC) subsystem in the kernel space and restores data using XDP, achieving remarkably high performance compared to other projects, such as [udp2raw](https://github.com/wangyu-/udp2raw) or [Phantun](https://github.com/dndx/phantun).

## Installation

Install from official Debian repository (>= 13, though version may not be the newest):

```console
# apt install mimic
```

On Arch Linux, build and install the PKGBUILD `mimic-bpf` or `mimic-bpf-git` from AUR.

If you're installing **Mimic 0.7.2 or earlier**, see [Kernel module for older releases](docs/getting-started.md#kernel-module-for-older-releases).

For Debian 12 (bookworm), Debian 13 (trixie) and Ubuntu 24.04 (noble), download `<codename>_mimic_<ver>_<arch>.deb` from [GitHub releases](https://github.com/hack3ric/mimic/releases). Choose the file for your distribution and architecture, then install it and check deployment on loopback.

```console
# apt install ./*_mimic_*.deb
# mimic run lo --check
```

OpenWrt support is currently experimental, see [`openwrt` branch](https://github.com/hack3ric/mimic/tree/openwrt) and [OpenWrt Support](docs/openwrt.md) documentation.

For building from source (including AUR and other Debian and Ubuntu versions), see [Building from Source](docs/building.md) for more information.

## Details

Mimic extends every UDP packet with 12 bytes. First 12 bytes of the data is moved to the back, and the UDP header is transformed into TCP header in place.

When used with a tunnel protocol, make sure to lower the MTU bytes by 12. For example, a WireGuard tunnel over IPv6 and Ethernet would need to change its MTU from 1420 to 1408. For IPv4, the default value of 1420 will work, with the maximum MTU being 1428.

The following shows how Mimic works visually:

```
+---------------+-------------------------+---------+----------------------------------------+
| Ethernet (14) |    IPv4 Header (20)     | UDP (8) |               Data  ...                |
+---------------+-------------------------+---------+----------------------------------------+
                                                    |<------------->|
                                                     Part to be moved                             ...here
                                                                                             |<-------------->|
+---------------+-------------------------+-------------------------+------------------------+----------------+
| Ethernet (14) |    IPv4 Header (20)     |     TCP Header (20)     |   Remaining Data  ...  |  Fragment (12) |
+---------------+-------------------------+-------------------------+------------------------+----------------+
```

## Benchmark

Run `benchmark/run.bash --vm` with the default settings to repeat these tests. The [benchmark guide](benchmark/README.md) covers VM prerequisites, running on two existing Linux hosts and regenerating the tables.

### Environment

- Intel Core i9-13900F host running Arch Linux and QEMU/KVM 11.1.4
- 2 Debian 13 guests running Linux 6.12.122, each with 4 vCPUs, 2 GiB RAM and an emulated e1000e NIC on a private link
- Mimic `f64f28e` built with Clang 19.1.7 in release mode and XDP in skb mode
- udp2raw 20261129.0 with FakeTCP and `--fix-gro`, Phantun 0.8.1
- iperf3 3.18

Each table shows medians from five 20-second runs with one IPv4 TCP stream. Throughput is measured at the receiver. CPU columns show total busy cores inside each guest and the average utilization of its busiest core. A value of 1.00 core means the equivalent of one fully occupied vCPU.

### Speed

| Connection | MTU | Recv Mbps | Send cores | Send peak | Recv cores | Recv peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct | 1500 | 7307.24 | 0.91 | 64.7% | 1.75 | 97.6% |
| WireGuard | 1440 | 2364.57 | 1.44 | 99.5% | 1.61 | 60.8% |
| WireGuard + udp2raw | 1342 | 619.18 | 1.27 | 50.7% | 1.49 | 73.6% |
| WireGuard + Phantun | 1428 | 932.73 | 1.40 | 41.6% | 1.31 | 42.4% |
| WireGuard + Mimic | 1428 | 2360.63 | 1.52 | 99.2% | 1.73 | 69.2% |

### CPU usage at 500 Mbps

| Connection | MTU | Recv Mbps | Send cores | Send peak | Recv cores | Recv peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct | 1500 | 500.02 | 0.29 | 19.0% | 0.40 | 24.1% |
| WireGuard | 1440 | 500.03 | 0.50 | 30.7% | 0.53 | 19.2% |
| WireGuard + udp2raw | 1342 | 500.00 | 1.08 | 43.2% | 1.25 | 53.6% |
| WireGuard + Phantun | 1428 | 499.98 | 0.76 | 22.6% | 0.70 | 22.7% |
| WireGuard + Mimic | 1428 | 500.03 | 0.52 | 29.7% | 0.50 | 19.6% |

## License

The project is licensed under GNU General Public License version 2 only (GPL-2.0-only). See LICENSE for more details.
