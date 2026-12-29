# OpenWrt Support

We are trying to bring Mimic to OpenWrt. The packaging effort is going on in the [`openwrt` branch](https://github.com/hack3ric/mimic/tree/openwrt), where one can download build artifacts from each commit's [GitHub Actions](https://github.com/hack3ric/mimic/actions/workflows/openwrt.yml), or build it locally according to [OpenWrt documentation](https://openwrt.org/docs/guide-developer/toolchain/single.package).

Check that the image includes the [required TC features](getting-started.md#platform-support). If the kernel lacks BTF, [build Mimic](building.md) with `NO_CORE=1`.

To prevent plain UDP packets from leaking at boot before Mimic attaches, see [Preventing outbound UDP leaks at startup](getting-started.md#preventing-outbound-udp-leaks-at-startup).
