# Running the benchmarks

Run commands from the repository root.

## Using VMs

Use x86-64 Linux with read/write access to `/dev/kvm`. Install the host tools
for your distribution, then run the benchmark as your normal user.

```bash
# Debian 13
sudo apt install bash curl git openssh-client python3 qemu-system-x86 qemu-utils genisoimage util-linux

# Arch Linux
sudo pacman -S bash curl git openssh python qemu-system-x86 qemu-img cdrtools util-linux
```

```bash
benchmark/run.bash --vm           # All five scenarios
benchmark/run.bash --vm wg mimic  # WireGuard with and without Mimic
```

The first run prepares and caches a Debian 13 image. Each run starts two
temporary VMs. Allow about 19 minutes for the full suite, plus setup time.

To run a subset, pass any of `direct`, `wg`, `udp2raw`, `phantun` or `mimic`.
For a quick check, set `duration=2` and `repeat=1` in `benchmark/config`
using [config.example](config.example) as a template.

## Using existing hosts

Use two dedicated Linux hosts with key-based SSH, root or passwordless sudo,
and an IPv4 link with MTU 1500. Install the tools for your selected scenarios
(see [provision.bash](provision.bash) and [Mimic build dependencies](../docs/building.md)).
Leave the Mimic module unloaded. Phantun requires IPv4 forwarding on both hosts.

```bash
cp benchmark/config.example benchmark/config
# Edit the SSH hosts, IPv4 addresses and interfaces in benchmark/config.
benchmark/run.bash
```

## Results

Find `report.md` and `results.csv` in `out/benchmark/<run-id>/`.
Regenerate both from the saved measurements with this command.

```bash
python3 benchmark/report.py out/benchmark/<run-id>
```
