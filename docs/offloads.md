# Network Offloads

| Symptom | What to try |
| --- | --- |
| UDP datagrams arrive merged or disappear in batches | [Disable UDP GSO in the sending application](#udp-segmentation-offload). |
| Throughput drops during bursts on PPPoE or a VLAN | [Disable GRO on the receiver's underlying Ethernet interface](#receive-offload-on-pppoe-and-vlan-interfaces). |
| Tunnel keepalives work but traffic inside the tunnel stalls | [Disable TX checksum offload on the tunnel device at both ends](#udp-tunnel-encapsulation). |

## Transmit checksums

Mimic installs one `matchall` filter on TC egress. Only packets converted by the BPF action continue to [`csum tcp`](https://github.com/torvalds/linux/blob/v6.1/net/sched/act_csum.c#L204-L251). This action reads the entire segment, computes its TCP checksum in software and clears any pending checksum offload. You can leave TX checksumming enabled on the outgoing interface.

Use `tc -s filter show dev eth0 egress` to inspect both action counters. Mimic passes IPv6 packets with fragment headers (including atomic fragments) or mobility headers through unchanged because the checksum action skips them.

## UDP segmentation offload

Linux applications can use [`UDP_SEGMENT`](https://man7.org/linux/man-pages/man7/udp.7.html) to send several datagrams in one buffer. Disable UDP segmentation offload (UDP GSO) in the sender.

- For [quic-go](https://quic-go.net/docs/quic/optimizations/#generic-segmentation-offload-gso), set `QUIC_GO_DISABLE_GSO=true` before starting the application.
- Upstream [wireguard-go](https://github.com/WireGuard/wireguard-go/blob/b3bc704ef0ee21a36298601a9e1e5ff90377ac52/conn/bind_std.go#L383-L397) enables UDP GSO when available on Linux. It has no configuration option or environment variable to disable it.
- If you control the sender's code, you can still batch sends with `sendmmsg()` using one message per datagram and no `UDP_SEGMENT`.

Disabling GSO on the interface where Mimic runs is too late. Linux runs [TC egress](https://github.com/torvalds/linux/blob/7d0a66e4bb9081d75c82ec4957c50034cb0ea449/net/core/dev.c#L4704-L4755) before [software segmentation](https://github.com/torvalds/linux/blob/7d0a66e4bb9081d75c82ec4957c50034cb0ea449/net/core/dev.c#L3977-L3997). When Mimic expands the UDP header into a TCP header, [`bpf_skb_change_tail()` clears the segmentation metadata](https://github.com/torvalds/linux/blob/7d0a66e4bb9081d75c82ec4957c50034cb0ea449/net/core/filter.c#L3828-L3843). The receiver may get one large datagram or lose the entire batch.

## Receive offload on PPPoE and VLAN interfaces

If Mimic runs directly on the receiving Ethernet interface, you can usually leave Generic Receive Offload (GRO) enabled.

If Mimic runs on `ppp0` or `eth0.100` over `eth0`, the Ethernet interface can merge fake TCP packets before Mimic's XDP program runs. Mimic then restores a single UDP datagram. Changing the application's `UDP_GRO` socket option cannot recover the original datagrams.

Try disabling GRO on the receiver's underlying Ethernet interface.

```console
# ethtool -K eth0 gro off
# ethtool -k eth0 | grep generic-receive-offload
```

Check for `generic-receive-offload: off`, then retry the transfer. This affects all traffic on `eth0` and may reduce throughput for other applications. If it doesn't help and GRO was previously enabled, restore it with `ethtool -K eth0 gro on`.

We reproduced this with IPv4 and IPv6 on VLAN (Linux 6.18.68) and PPPoE (Linux 7.3.8). [OpenWrt also backports PPPoE GRO to Linux 6.18](https://github.com/openwrt/openwrt/blob/28cd9397caf18fd3048239c6a57853c37e441848/target/linux/generic/backport-6.18/650-v7.2-net-pppoe-implement-GRO-GSO-support.patch).

## UDP tunnel encapsulation

If keepalives work but tunnel traffic stalls ([#50](https://github.com/hack3ric/mimic/issues/50)), try disabling TX checksum offload on the tunnel device at both ends. Replace `vxlan0` with your tunnel device.

```console
# ethtool -K vxlan0 tx off
# ethtool -k vxlan0 | grep tx-checksumming
```

Check for `tx-checksumming: off`, then retry the transfer. This makes Linux finish the inner checksum before encapsulation. The TC checksum action only completes the outer TCP checksum.

We tested VXLAN, Geneve, IPIP over FOU/GUE and GRE over FOU/GUE on Linux 6.18 (IPv4).

## In-kernel WireGuard

WireGuard [finishes the inner checksum before encryption](https://github.com/torvalds/linux/blob/7d0a66e4bb9081d75c82ec4957c50034cb0ea449/drivers/net/wireguard/send.c#L196-L199), then [builds a new UDP packet](https://github.com/torvalds/linux/blob/7d0a66e4bb9081d75c82ec4957c50034cb0ea449/drivers/net/wireguard/socket.c#L85-L87). Mimic computes the outer TCP checksum at egress, so you can leave TX checksum offload enabled on `wg0`.

For userspace WireGuard, see [UDP segmentation offload](#udp-segmentation-offload).

## Persistent settings with systemd

Once you've confirmed that an `ethtool` setting helps, you can make it persistent with [systemd.link(5)](https://man7.org/linux/man-pages/man5/systemd.link.5.html). For example, create `/etc/systemd/network/10-vxlan0.link` to disable TX checksum offload on `vxlan0`.

```ini
[Match]
OriginalName=vxlan0

[Link]
TransmitChecksumOffload=no
```

For GRO, add `GenericReceiveOffload=no` to the `[Link]` section of the file that matches the underlying Ethernet interface. Only the first matching `.link` file applies. If you create a new file, preserve any interface naming rules you rely on.

Run `udevadm control --reload` as root. The settings take effect the next time the interfaces are created. Verify them with `ethtool -k`.
