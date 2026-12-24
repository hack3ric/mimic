# VM compatibility tests

`tools/test-vm` builds Mimic and a Linux kernel, then runs `mimic run lo --check`
in an LVH/QEMU guest. For traffic tests, see [Tests & Benchmark](building.md#tests--benchmark).

## Setup

Use Linux amd64 with Bash, coreutils, Docker or `podman-docker`, and read/write
access to `/dev/kvm`. The container includes LVH and QEMU.

```bash
# Debian/Ubuntu
sudo apt-get install openssh-client curl git jq rsync util-linux iproute2
# Arch Linux
sudo pacman -S openssh curl git jq rsync util-linux iproute2
```

Rootless Podman requires `crun` for KVM access. Set `runtime = "crun"` under
`[engine]` in `~/.config/containers/containers.conf` if needed.

## Run

Run as your regular user from the repository root.

```bash
tools/test-vm run --kernel 6.12 --clang 19
tools/test-vm run --kernel 6.6 --clang 18,20 --keep-vm
tools/test-vm run --kernel 6.12 --gcc 16 --jobs 8
tools/test-vm run --kernel 6.12 --clang 19 --gcc 14,16
```

- `--kernel` accepts Git-backed entries in LVH's `kernels.json` at the revision
  pinned in [defaults.sh](../tools/vm/defaults.sh). Use `--kernel-revision <full-commit-SHA>`
  to pin a kernel commit.
- `--clang` accepts comma-separated major versions with matching `clang-N` and
  `llvm-N` packages available from Ubuntu 24.04 or apt.llvm.org.
- `--gcc` selects [experimental BPF GCC](building.md#experimental-gcc-bpf-build).
  It accepts comma-separated major versions 14, 15 and 16. Combine it with
  `--clang` to check all selected binaries in the same VM.
- Run `tools/test-vm --help` for resource limits, ports, and defaults.

Builds include uncommitted changes. The runner caches images and kernels in `.cache/vm/`.

### BPF GCC builds

The first build downloads and verifies the source archives pinned in
[`gcc.sha512`](../tools/vm/gcc.sha512). It builds a C-only `bpf-unknown-none-gcc`
for each selected release and shares one binutils installation across releases.
The native compiler still builds the CLI. Use `--jobs` to adjust build parallelism.

The runner caches the installed tools in `.cache/vm/toolchains/` and removes
temporary source and build trees. Changing the selected Clang versions or kernel
reuses these tools. A changed GCC checksum rebuilds that release. Changes to
binutils or the toolchain build script rebuild all affected tools on next use.

## Results and debugging

The runner exits nonzero if any check fails. Find VM logs and per-binary exit
codes (`results.tsv`) in `out/vm/<run-id>/` and build logs in `out/vm-build/`.

`--keep-vm` prints an SSH command and leaves the VM running even after failed
checks. Use another `--ssh-port` for concurrent runs. Stop the VM with
`tools/test-vm stop <run-id>` before removing its cached root image.

## Separate builds and CI artifacts

```bash
tools/test-vm build --clang 19,20 --gcc 16
tools/test-vm prepare --kernel 6.6
tools/test-vm run --kernel 6.6 --binaries-dir out/vm-binaries
```

Each build replaces the artifacts in `out/vm-binaries/`. Use `--binaries-dir`
to reuse builds across kernels or test downloaded CI binaries.

[CI](../.github/workflows/test-lvh.yml) uses `build --ci-matrix` for Clang 15-23
and tests Linux 6.1, 6.6, 6.12, and 6.18. To test GCC on the same kernels,
run the **Run tests in LVH** workflow manually with the GCC option selected.
The workflow builds the three GCC variants in parallel and caches each toolchain.
The workflow reports [known verifier failures](building.md#experimental-gcc-bpf-build)
as failures, just like a local run.

`prepare --resolve-only` prints the kernel revision and cache metadata as JSON.
