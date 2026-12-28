#!/usr/bin/env bats

@test "configuration loads inherit CLI options without changing prior settings" {
  "$BATS_TEST_DIRNAME/../out/test-config"
}

@test "an interrupted startup releases its lock without letting contenders erase live metadata" {
  "$BATS_TEST_DIRNAME/../out/test-config" lock "$BATS_TEST_TMPDIR/mimic.lock"
}
