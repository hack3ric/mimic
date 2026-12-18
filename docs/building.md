# Building from Source

## Dependencies

- **GNU make**
- **A C compiler** for the CLI
- **Clang 15 or later** with the BPF target
- **bpftool** to link the eBPF objects and generate the skeleton
- **libbpf 1.x**: `apt install libbpf-dev` on Debian or similar
- **argp-standalone** (if not glibc)
- (optional) **libxdp**

## Building

Run `make` or `make build` to build the CLI with the eBPF programs embedded.
Check the [kernel requirements](getting-started.md#platform-support) and test deployment on loopback.

```console
$ make build
$ sudo out/mimic run lo --check
```

Use `make STATIC=1` for a statically linked CLI.

For kernels without BTF, use `make NO_CORE=1`. This disables CO-RE relocations
while retaining the BTF function metadata required by `bpf_loop()` callbacks.
`STRIP_BTF_EXT=1` remains a legacy alias for `NO_CORE=1`.

## Building Distro Packages

Arch Linux users can use `mimic-bpf` or `mimic-bpf-git` packages in AUR:

```console
$ git clone https://aur.archlinux.org/mimic-bpf.git  # or mimic-bpf-git.git
$ cd mimic-bpf*
$ makepkg -si
```

Debian (>= 12, bookworm or later) and Ubuntu (>= 23.04, lunar or later) users can directly build Mimic as a .deb package.

```console
$ sudo apt build-dep .
$ debuild -b -us -uc
```

Then install with:

```console
# apt install ../mimic_*.deb
```

Debian < 12 (bullseye, buster or earlier) and Ubuntu < 23.04 (kinetic, jammy or earlier) are not supported due to outdated libbpf 0.x and Linux kernel < 6.1.
Debian 12 and Ubuntu before 24.10 need to enable Backports repository for the build dependency `dh-sequence-dlopenlibdeps`.

## Tests & Benchmark

Mimic uses [network namespaces](https://www.man7.org/linux/man-pages/man7/network_namespaces.7.html) for test environments, [bats](https://github.com/bats-core/bats-core) for integration tests, and [iperf3](https://github.com/esnet/iperf) for benchmark.

To run tests or benchmark, first install test dependencies:

```
# apt install bats conntrack ethtool iperf3 jq socat tshark wireguard-tools
```

Then simply:

```
# make test
# make bench
```

If you want to pass extra arguments to test frameworks, use:

```
# bats tests/ <extra args for bats>
# tests/bench.bash [clean|veth|wg|mimic] <extra args for iperf3>
```

First argument of `tests/bench.bash` allows users to also benchmark against virtual ETH interface and raw WireGuard. `mimic` (default if not specified) benchmarks against WireGuard through Mimic.

## Kernel and Clang checks in a VM

See [VM compatibility tests](vm-tests.md) for local and CI checks with specific kernel and Clang versions.
