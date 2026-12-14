# Checksum Hacks

The Linux kernel comes with support to [*checksum offload*](https://www.kernel.org/doc/html/v6.12/networking/checksum-offloads.html), which leaves calculations of [RFC 1071](https://datatracker.ietf.org/doc/html/rfc1071) checksum in TCP, UDP and more (and also CRC for SCTP) to the NIC if possible, reducing CPU usage. This is done using three fields inside [`struct sk_buff`](https://github.com/torvalds/linux/blob/b86545e02e8c22fb89218f29d381fa8e8b91d815/include/linux/skbuff.h#L867):

- `ip_summed`, if set to `CHECKSUM_PARTIAL`, will make the `skb` do the offloading;
- `csum_start` points to the start of the L4 packet to be summed; and
- `csum_offset` points to the 16-bit checksum field where it should be written.

This leaves us a problem: when Mimic transforms a UDP packet to fake TCP one, `csum_start` and `csum_offset` cannot be changed in eBPF alone; there is simply no such methods of doing that. This will make the NIC (or whatever that finishes the checksum) put the checksum in the wrong place and makes the packet malformed.

To solve this issue, we have to extend eBPF on the kernel side, and we also have to maintain compatibility across kernel versions. Mimic implements two kinds of **checksum hacks** implemented in its kernel module:

- `kfunc` (default): using [BPF kernel functions](https://www.kernel.org/doc/html/v6.12/bpf/kfuncs.html) to extend eBPF. This is the current way of extending eBPF in-tree, and requires BPF JIT (`CONFIG_BPF_JIT=y`) and BTF (`CONFIG_DEBUG_INFO_BTF=y`) support. `CONFIG_NET_SCH_INGRESS=m` and `CONFIG_DEBUG_INFO_BTF_MODULES=y` may also be needed.

- `kprobe`: change existing BPF helpers' behaviour using kprobe. This is way hackier, but can be used when kernel BTF is not present by building with `CHECKSUM_HACK=kprobe NO_CORE=1`. This disables CO-RE relocations while keeping the program's own BTF metadata. It also allows the kernel module to be optional, since [not every case requires checksum hack](#when-is-checksum-hack-not-necessary). The older `STRIP_BTF_EXT=1` option remains an alias for `NO_CORE=1`.

Normally with most Linux distros (Debian, Fedora, Arch, etc.), `kfunc` should be used. But in restricted environments like OpenWrt, `kprobe` might be the option.

## When is Checksum Hack Not Necessary?

When the two conditions below both matches, checksum hack is not necessary.

1. Driver does not use `csum_offset`, or checksum offload is manually disabled.

    You can check if your NIC's driver source code contains `csum_offset` by simple searching either inside Linux kernel source code or out-of-tree somewhere. Realtek and Mediatek's Ethernet driver does not use it, while Intel and many others uses it.

2. UDP socket in userspace.

    In-kernel tunnels such as [WireGuard](https://www.wireguard.com/), [FOU](#udp-tunnel-encapsulation), and [GENEVE](https://github.com/torvalds/linux/blob/master/drivers/net/geneve.c) can send packets with `CHECKSUM_PARTIAL` (see [udp4](https://github.com/torvalds/linux/blob/b86545e02e8c22fb89218f29d381fa8e8b91d815/net/ipv4/udp.c#L1041) and [udp6](https://github.com/torvalds/linux/blob/b86545e02e8c22fb89218f29d381fa8e8b91d815/net/ipv6/ip6_checksum.c#L115)). Userspace implementations are not affected, like [wireguard-go](https://git.zx2c4.com/wireguard-go), [OpenVPN](https://openvpn.net/) and [Hysteria](https://hysteria.network/). (However, since Hysteria uses (modified) QUIC, it is sometimes better to keep it as-is than using Mimic or other fake TCP solutions and turning it to something unknown to the middleboxes.)

## UDP tunnel encapsulation

If keepalives work but traffic inside the tunnel stalls ([#50](https://github.com/hack3ric/mimic/issues/50)), try disabling TX checksum offload on the **tunnel device** at both ends. Otherwise Mimic may mistake the inner checksum for the outer UDP checksum.

For example, if your tunnel device is `vxlan0`, run

```console
# ethtool -K vxlan0 tx off
# ethtool -k vxlan0
```

Check for `tx-checksumming: off`. To make it persistent with systemd, create `/etc/systemd/network/10-vxlan0.link`.

```ini
[Match]
OriginalName=vxlan0

[Link]
TransmitChecksumOffload=no
```

Run `udevadm control --reload` as root. The setting takes effect next time you create `vxlan0`.

Tested with VXLAN, Geneve, IPIP over FOU/GUE and GRE over FOU/GUE on Linux 6.18 (IPv4).

## Platform Support

`kfunc` hack requires `CONFIG_BPF_JIT=y` and `CONFIG_DEBUG_INFO_BTF=y` to be set. Below lists kernel support for BPF JIT and kfunc call per CPU architecture:

- x86_64, aarch64: >= v6.1
- riscv64: [>= v6.4](https://github.com/torvalds/linux/commit/d40c3847b485acc3522b62b020f77dcd38ca357f)
- i386: JIT will fail with `** NOT YET **: opcode 85` in kernel output
  - This means [eBPF on i386 does not implement BPF_PSEUDO_CALL](https://github.com/torvalds/linux/blob/786c8248dbd33a5a7a07f7c6e55a7bfc68d2ca48/arch/x86/net/bpf_jit_comp32.c#L2092)
- 32-bit arm: Does not support kfunc call
  - There are [patches](https://lwn.net/ml/linux-kernel/20221126094530.226629-1-yangjihong1@huawei.com/) to implement this, but not merged

`kprobe` hack requires `CONFIG_KRETPROBE=1`, and any Linux version >= 6.1 will work.
