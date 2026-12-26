# Repository Guidelines

## Project Structure

Mimic is a Linux networking tool. The CLI in `src/` loads the eBPF programs in
`bpf/`. Outgoing packets pass through TC in `egress.c`, and incoming packets
pass through XDP in `ingress.c`. Keep definitions shared by the CLI and eBPF
programs in `common/`.

Use `docs/` for guides and the man page, `install/` for the sample configuration
and systemd template, and `debian/` for packaging. Build artifacts go in `out/`.
Make generates `src/bpf_skel.h` from the eBPF objects. Edit the source files and
rebuild to update it.

## Intended behaviours

### Connection timeouts

The `stale` timer measures peer activity. A connection that expires despite
ongoing local UDP sends is **working as intended** if the peer shows no
progress. Outgoing traffic alone does not refresh `stale_tstamp`. A keepalive
reply refreshes it only when the peer acknowledges new bytes, including
window probe bytes.

### UDP packet loss during handshake

Handshake buffering is best effort. If the handshake completes before
userspace processes a packet or finishes attaching the first packet buffer
to the connection, Mimic can drop that datagram. This timing race is an
accepted edge case because UDP does not guarantee delivery.

## Build and Run Locally

See [docs/building.md](docs/building.md) for Linux dependencies.
Run these commands from the repository root.

- `make build` builds the CLI with embedded eBPF programs.
- `make build-cli MODE=debug` builds the CLI with debug symbols and embeds the eBPF programs.
- `sudo out/mimic run lo --check` checks deployment on loopback and exits.

## Coding Style and Naming

Use GNU C99 for CLI and eBPF code. Follow `.clang-format` with two-space
indentation, two-space continuation indents, and a 100-column limit. Format
changed files with a command such as `clang-format -i src/config.c`.
Use `snake_case` for functions and variables and uppercase names for macros
and enum constants such as `CMD_RUN`.

## Testing

Run `sudo make test` to build the CLI and C test helpers and run the Bats
suite. Network namespace tests skip without root privileges. After building
the helpers, run one suite with `sudo bats tests/startup.bats`.

Group tests by feature in `tests/<feature>.bats`. Describe the expected
behavior in each `@test` name. Reuse `tests/util.sh` and the network setups
in `tests/env/`. Add regression tests for non-trivial fixes. Prefer extending
existing tests when practical. Avoid redundant coverage.. CI sets no coverage
percentage.

For kernel or Clang compatibility changes, follow [docs/vm-tests.md](docs/vm-tests.md)
and run a relevant combination, such as `tools/test-vm run --kernel 6.12 --clang 19`.

## Commits and Pull Requests

Use a short, imperative subject with a type and optional scope, such as
`fix(bpf): preserve MSS parsing on older kernels`. In pull requests, explain
the behavior change, link related issues, and list test commands and results.
Include kernel and Clang versions for compatibility fixes.
