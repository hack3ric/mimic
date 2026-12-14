#!/usr/bin/env bats

@test "connection maintenance respects timer deadlines and releases packet buffers" {
  local memcheck=()
  if command -v valgrind >/dev/null; then
    memcheck=(valgrind --leak-check=full --errors-for-leak-kinds=all --error-exitcode=1)
  fi
  "${memcheck[@]}" "$BATS_TEST_DIRNAME/../out/test-memory"
}

@test "BPF preserves packet ownership, parses TCP options and round-trips IPv6 extension headers" {
  [ "$UID" -eq 0 ] || skip
  "$BATS_TEST_DIRNAME/../out/test-pktbuf-bpf"
}
