# Checksum Hacks

The Linux kernel comes with support to [*checksum offload*](https://www.kernel.org/doc/html/v6.12/networking/checksum-offloads.html), which leaves calculations of [RFC 1071](https://datatracker.ietf.org/doc/html/rfc1071) checksum in TCP, UDP and more (and also CRC for SCTP) to the NIC if possible, reducing CPU usage. This is done using three fields inside [`struct sk_buff`](https://github.com/torvalds/linux/blob/b86545e02e8c22fb89218f29d381fa8e8b91d815/include/linux/skbuff.h#L867):

- `ip_summed`, if set to `CHECKSUM_PARTIAL`, will make the `skb` do the offloading;
- `csum_start` points to the start of the L4 packet to be summed; and
- `csum_offset` points to the 16-bit checksum field where it should be written.

When Mimic converts UDP to TCP, the checksum field moves from byte 6 to byte 16 of the transport header. TC eBPF cannot write `skb->csum_offset`. Leaving a UDP checksum pending would cause the NIC or kernel to overwrite part of the TCP sequence number.

Choose a checksum backend at [build time](building.md). The experimental [TC backend](#tc-checksum-action) completes the checksum in software. The two module backends update the offset to preserve TX checksum offload.

- `kfunc` (default): using [BPF kernel functions](https://www.kernel.org/doc/html/v6.12/bpf/kfuncs.html) to extend eBPF. This is the current way of extending eBPF in-tree, and requires BPF JIT (`CONFIG_BPF_JIT=y`) and BTF (`CONFIG_DEBUG_INFO_BTF=y`) support. `CONFIG_NET_SCH_INGRESS=m` and `CONFIG_DEBUG_INFO_BTF_MODULES=y` may also be needed.

- `kprobe`: change existing BPF helpers' behaviour using kprobe. This is way hackier, but can be used when kernel BTF is not present by building with `CHECKSUM_HACK=kprobe NO_CORE=1`. This disables CO-RE relocations while keeping the program's own BTF metadata. It also allows the kernel module to be optional, since [not every case requires checksum hack](#when-is-checksum-hack-not-necessary). The older `STRIP_BTF_EXT=1` option remains an alias for `NO_CORE=1`.

Normally with most Linux distros (Debian, Fedora, Arch, etc.), `kfunc` should be used. But in restricted environments like OpenWrt, `kprobe` might be the option.

## TC checksum action

Build with `make build CHECKSUM_HACK=tc` to run without `mimic.ko`. Add `NO_CORE=1` on systems without kernel BTF. Linux needs the standard `clsact` qdisc, `matchall` classifier, BPF action and checksum action (`CONFIG_NET_SCH_INGRESS`, `CONFIG_NET_CLS_MATCHALL`, `CONFIG_NET_ACT_BPF` and `CONFIG_NET_ACT_CSUM`). They can be built in or available as modules.

Mimic installs one egress filter with two actions. Only converted packets continue from the BPF action to [`csum tcp`](https://github.com/torvalds/linux/blob/v6.1/net/sched/act_csum.c#L204-L251). This computes the TCP checksum and clears the pending offload. You can leave TX checksumming enabled on the interface. To inspect both action counters while Mimic runs, use `tc -s filter show dev eth0 egress`.

The CPU reads the entire TCP segment for each conversion. This backend passes IPv6 packets with fragment headers (including atomic fragments) or mobility headers through unchanged because the checksum action skips them. The [UDP GSO restriction](offloads.md#udp-segmentation-offload) still applies.

The packaged systemd service requires `modprobe@mimic.service`. For this prototype, run the source-built CLI directly.

## When is Checksum Hack Not Necessary?

With a `kprobe` build, you can usually run Mimic without the kernel module when both conditions hold.

1. The driver ignores `csum_offset`, or you have disabled TX checksum offload on the outgoing interface.
2. A userspace application sends individual UDP datagrams without [UDP segmentation offload](offloads.md#udp-segmentation-offload).

Check your NIC driver's source for `csum_offset`. Many Intel drivers use it, while some Realtek and MediaTek drivers ignore it.

The default `kfunc` build always requires the module.

## UDP tunnel encapsulation

In-kernel tunnels can send packets with `CHECKSUM_PARTIAL` over [IPv4](https://github.com/torvalds/linux/blob/b86545e02e8c22fb89218f29d381fa8e8b91d815/net/ipv4/udp.c#L1041) and [IPv6](https://github.com/torvalds/linux/blob/b86545e02e8c22fb89218f29d381fa8e8b91d815/net/ipv6/ip6_checksum.c#L115). See [Network Offloads](offloads.md#udp-tunnel-encapsulation) for the tunnel device workaround and [how to handle WireGuard checksums](offloads.md#in-kernel-wireguard).

## Platform Support

`kfunc` hack requires `CONFIG_BPF_JIT=y` and `CONFIG_DEBUG_INFO_BTF=y` to be set. Below lists kernel support for BPF JIT and kfunc call per CPU architecture:

- x86_64, aarch64: >= v6.1
- riscv64: [>= v6.4](https://github.com/torvalds/linux/commit/d40c3847b485acc3522b62b020f77dcd38ca357f)
- i386: JIT will fail with `** NOT YET **: opcode 85` in kernel output
  - This means [eBPF on i386 does not implement BPF_PSEUDO_CALL](https://github.com/torvalds/linux/blob/786c8248dbd33a5a7a07f7c6e55a7bfc68d2ca48/arch/x86/net/bpf_jit_comp32.c#L2092)
- 32-bit arm: Does not support kfunc call
  - There are [patches](https://lwn.net/ml/linux-kernel/20221126094530.226629-1-yangjihong1@huawei.com/) to implement this, but not merged

`kprobe` hack requires `CONFIG_KRETPROBE=1`, and any Linux version >= 6.1 will work.
