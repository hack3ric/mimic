# Mimic

[Getting Started](docs/getting-started.md) | [mimic(1)](docs/mimic.1.md)

Mimic is a UDP to TCP obfuscator designed to bypass UDP QoS and port blocking. Based on eBPF, it directly mangles data inside Traffic Control (TC) subsystem in the kernel space and restores data using XDP, achieving remarkably high performance compared to other projects, such as [udp2raw](https://github.com/wangyu-/udp2raw) or [Phantun](https://github.com/dndx/phantun).

## Installation

Install from official Debian repository (>= 13, though version may not be the newest):

```console
# apt install mimic
```

On Arch Linux, build and install the PKGBUILD `mimic-bpf` or `mimic-bpf-git` from AUR.

Mimic currently ships prebuilt packages for Debian 12 (bookworm), 13 (trixie) and Ubuntu 24.04 (noble) for x86_64 in [GitHub releases](https://github.com/hack3ric/mimic/releases). Release artifacts contains:

- **`<codename>_mimic_<ver>_<arch>.deb`: Mimic CLI**
- **`<codename>_mimic-dkms_<ver>_<arch>.deb`: Mimic kernel module for DKMS**
- `<codename>_mimic{,-dkms}_dbgsym_<ver>_<arch>.{,d}deb`: Debug symbols
- `*.sha256`: SHA256 checksum of the corresponding file

To install, download both `mimic` and `mimic-dkms` packages (the first two of the above) *prefixed with the correct distribution codename* and install with:

```console
# apt install ./*_mimic_*.deb ./*_mimic-dkms_*.deb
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

Run `benchmark/run.bash --vm` to repeat these tests. The [benchmark guide](benchmark/README.md) covers VM prerequisites, running on two existing Linux hosts and regenerating the tables.

### Environment

- Intel Core i9-13900F host running Arch Linux and QEMU/KVM 11.1.4
- 2 Debian 13 guests running Linux 6.12.122, each with 4 vCPUs, 2 GiB RAM and an emulated e1000e NIC on a private link
- Mimic `65699f6` built with Clang 19.1.7, the kfunc checksum module and XDP in skb mode
- udp2raw 20261129.0 with FakeTCP and `--fix-gro`, Phantun 0.8.1
- iperf3 3.18

Each table shows medians from five 20-second runs with one IPv4 TCP stream. Throughput is measured at the receiver. CPU columns show total busy cores inside each guest and the average utilization of its busiest core. A value of 1.00 core means the equivalent of one fully occupied vCPU.

### Speed

| Connection | MTU | Recv Mbps | Send cores | Send peak | Recv cores | Recv peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct | 1500 | 7040.62 | 0.93 | 63.3% | 1.72 | 96.8% |
| WireGuard | 1440 | 2273.80 | 1.42 | 99.6% | 1.61 | 59.3% |
| WireGuard + udp2raw | 1342 | 608.78 | 1.28 | 62.6% | 1.50 | 69.5% |
| WireGuard + Phantun | 1428 | 926.59 | 1.37 | 39.2% | 1.33 | 42.5% |
| WireGuard + Mimic | 1428 | 2131.87 | 1.54 | 99.5% | 1.49 | 60.8% |

### CPU usage at 500 Mbps

| Connection | MTU | Recv Mbps | Send cores | Send peak | Recv cores | Recv peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct | 1500 | 500.01 | 0.26 | 13.6% | 0.34 | 20.4% |
| WireGuard | 1440 | 500.03 | 0.54 | 33.7% | 0.48 | 17.3% |
| WireGuard + udp2raw | 1342 | 499.99 | 1.13 | 44.5% | 1.29 | 59.0% |
| WireGuard + Phantun | 1428 | 499.95 | 0.76 | 23.6% | 0.72 | 24.1% |
| WireGuard + Mimic | 1428 | 499.99 | 0.54 | 33.2% | 0.48 | 17.3% |

## License

The project is licensed under GNU General Public License version 2 only (GPL-2.0-only). See LICENSE for more details.
