# Getting Started

## Platform Support

Mimic requires Linux 6.1 or later for BPF [dynptrs](https://lwn.net/Articles/910873/). The kernel must support BPF, XDP and these Traffic Control (TC) features.

| TC feature | Kernel option |
| --- | --- |
| `clsact` queueing discipline | `CONFIG_NET_SCH_INGRESS` |
| `matchall` classifier | `CONFIG_NET_CLS_MATCHALL` |
| BPF action | `CONFIG_NET_ACT_BPF` |
| Checksum action | `CONFIG_NET_ACT_CSUM` |

Run `sudo mimic run lo --check` to verify that Mimic can attach both programs on loopback. See [OpenWrt support](openwrt.md) for custom images.

### Kernel module for older releases

Mimic **0.7.2 and earlier** require the `mimic` kernel module. Newer versions use the kernel's TC checksum action instead.

For Debian and Ubuntu packages from GitHub, install both `mimic` and `mimic-dkms` from the same release. Choose the files for your distribution and architecture.

The packaged systemd service loads the module automatically. If you run the CLI directly, run `sudo modprobe mimic` first.

If you build from source, follow your release's instructions for loading the module, such as the [0.7.2 kernel module instructions](https://github.com/hack3ric/mimic/blob/v0.7.2/docs/getting-started.md#kernel-module).

## Running Mimic

Deploying Mimic does not require changing much of your existing configuration, as it directly interacts with packets in their ingress and egress paths, acting as a transparent overlay. You can keep the same IP and port number of the UDP sockets at both ends, and just need to make sure the binding network interface and filters are set up correctly.

If datagrams arrive merged, throughput drops during bursts, or tunnel traffic stalls, see [Network Offloads](offloads.md).

### Systemd

Distribution packages include a systemd service for each interface.

Create `/etc/mimic/<interface>.conf` using [`/usr/share/doc/mimic/eth0.conf.example`](../install/eth0.conf) as a starting point.

Then simply start the per-interface service, `eth0` in the following example:

``` console
# systemctl start mimic@eth0
```

After editing the file, reload the running service and check the journal for the result.

```console
# systemctl reload mimic@eth0
# journalctl -u mimic@eth0 -n 20
# mimic show eth0 -p
```

The reload command returns once it sends SIGHUP. Mimic keeps the current configuration if the new file cannot be read or applied. A valid empty file clears all file-defined filters. Connections that lose their last matching filter close.

Restart the service to change `link_type`, `xdp_mode` or `use_libxdp`. See [Reloading configuration](mimic.1.md#reloading-configuration) for details.

### Command Usage

The general command of running a Mimic instance looks like:

```console
# mimic run -f <filter1> [-f <filter2> [...]] <interface>
```

See [mimic(1)](mimic.1.md) for more information on command-line options and detailed configuration.

## Firewall

Mimic not only mangles packets from UDP to TCP transparently using eBPF, but also sends out control packets e.g. SYN and keepalive, using Linux's raw(7) socket. As TC eBPF happens after netfilter's output hook, and XDP before input hook, the former is recognized as UDP by netfilter. However, the latter is still regarded as TCP (as it really is). To make firewall work with Mimic, one should generally treat Mimic's traffic as *both TCP and UDP*. However this could vary in more complex setups.

## Hiding UDP Traffic

### Incoming UDP probes

By default (`ingress_udp = drop`), Mimic silently drops incoming plain UDP packets that match a configured filter in XDP, so probes cannot reach the underlying UDP socket.

To match Linux's default behavior on a closed port, set `ingress_udp = icmp` (globally or per filter). Mimic then drops matching incoming UDP packets and replies with ICMP / ICMPv6 Port Unreachable, rate-limited to 1/s. Set `ingress_udp = pass` if you need plain UDP traffic on a matched filter to pass through to the kernel unchanged.

### Preventing outbound UDP leaks at startup

Because netfilter's `OUTPUT` hook runs before TC egress while packets are still UDP, a local `OUTPUT` firewall rule cannot block unmasked UDP leaks without also blocking Mimic. Instead, order dependent UDP services after Mimic so Mimic is already attached before they transmit.

#### systemd

`mimic@<interface>.service` uses `Type=notify` and signals readiness only after its XDP program, TC egress program, and whitelist are active. Add a drop-in on any service that uses a Mimic-protected port (for example, `wg-quick@wg0.service` or a VPN/tunnel daemon):

```console
# systemctl edit wg-quick@wg0.service
```

```ini
[Unit]
After=mimic@eth0.service
BindsTo=mimic@eth0.service
```

- `After=` ensures the UDP service starts only after `mimic@eth0.service` is ready, and stops *before* Mimic detaches during shutdown.
- `BindsTo=` also stops the UDP service if `mimic@eth0.service` stops or exits unexpectedly, preventing plain UDP from leaking while Mimic is down. Use `Requires=` instead if you only want startup ordering and cascading restarts.

> [!NOTE]
> If you configure WireGuard as a `.netdev` inside `systemd-networkd`, both the physical interface (`eth0`) and the WireGuard tunnel belong to `systemd-networkd.service`, so ordering `systemd-networkd.service` after `mimic@eth0.service` creates a dependency cycle. Use `wg-quick@.service` or a separate tunnel unit when strict startup ordering is needed.

#### Other init systems

- **OpenWrt (`procd`):** Give Mimic's init script an earlier `START` priority and a later `STOP` priority than the UDP/VPN service, or bring the tunnel interface up after Mimic has started.
- **OpenRC:** Add `rc_need="mimic.eth0"` to `/etc/conf.d/<service>` (or `need mimic.eth0` / `after mimic.eth0` in the service's `depend()` function).

#### Defense in depth

For guaranteed protection even if Mimic crashes or is stopped manually, place a firewall rule or cloud security group *outside* the host (on an upstream router or cloud network) that allows only TCP and blocks UDP on the Mimic port.

## Notes on XDP Native Mode

Some network drivers, like Intel's e1000, igb, igc and Nvidia (Mellanox)'s mlx4, mlx5 have XDP offload function, running XDP programs in their drivers (native mode) in contrast to running in the Linux kernel (skb mode). However, one may exhibit unstable traffic when using Mimic on such drivers (especially Intel ones). I encountered several times on my router with Intel i225 NIC (igc driver), but none on another one using Realtek R8111 (r8169 driver), which does not support native mode and always falls back to skb mode. If you encounter sudden traffic loss, you may want to specify `xdp_mode = skb` in your configuration file, or pass `--xdp-mode skb` as arguments when running Mimic.

Virtual devices such as virtio_net or veth should prefer `xdp_mode = native` and use the default setting. However host machine could prevent guest VMs' virtio_net device from using XDP native mode (such as [#11](https://github.com/hack3ric/mimic/issues/11)). In this case `xdp_mode = skb` has to be forced.

XDP can also directly run on NIC hardware (hardware mode), but only a handful of SmartNICs support it. I don't have them so I can't test them.
