# Building from Source

## Dependencies

- **GNU make**
- **A C compiler** for the CLI
- **Clang 15 or later** with the BPF target, or [GCC for BPF](#experimental-gcc-bpf-build)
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

## Experimental GCC BPF build

Clang remains the default. To try the GCC BPF backend, install the BPF
cross-compiler and assembler (Debian packages `gcc-bpf` and `binutils-bpf`).
Keep the native compiler for the CLI. Run the checks on the target kernel.

```console
$ make build test-helpers BPF_CC=bpf-gcc
$ sudo out/mimic run lo --check
$ sudo out/test-pktbuf-bpf
```

Both compilers enable CO-RE by default. GCC uses fixed offsets for `struct iphdr`,
`struct tcphdr` and `union tcp_word_hdr` because GCC 14 can emit invalid relocations
and GCC 16 can misread IPv4 bitfields. Clang retains CO-RE for these types.

GCC 14.2 and 16.2 passed the checks above on x86-64 Debian Linux 6.12.122.
On the same kernel, the verifier rejected the egress program built with
GCC 15.2 and 15.3 (`R2 invalid mem access 'scalar'`). Use Clang on Linux 6.1,
where both GCC 14.2 and 16.2 failed verification.

## Regenerating the kernel headers

Normal builds use the headers in `bpf/vmlinux/`. To refresh them, install the
Linux kernel build dependencies, including LLVM, LLD, pahole and bc. Use a
bpftool that emits `__bpf_relocatable` on individual records. The Linux 6.18.68
headers were generated with [bpftool a5ffcd8](https://github.com/libbpf/bpftool/tree/a5ffcd841a3819529147baa327489e8f5e62849c).

```console
$ BPFTOOL=/path/to/bpftool tools/vendor-vmlinux-h
```

The script downloads and verifies the kernel source, builds each target in
`out/` and updates `bpf/vmlinux.h` and the architecture headers. Set `JOBS` to
limit parallel builds. To use the running kernel's BTF for a single build,
run `make BPF_USE_SYSTEM_VMLINUX=1 BPFTOOL=/path/to/bpftool`. GCC needs the same
per-record attributes in this mode.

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
# tests/bench.sh [clean|veth|wg|mimic] <extra args for iperf3>
```

First argument of `tests/bench.sh` allows users to also benchmark against virtual ETH interface and raw WireGuard. `mimic` (default if not specified) benchmarks against WireGuard through Mimic.

## Kernel and BPF compiler checks in a VM

See [VM compatibility tests](vm-tests.md) for local and CI checks with specific
kernel, Clang and GCC versions.
