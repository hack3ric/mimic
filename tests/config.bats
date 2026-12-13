#!/usr/bin/env bats

@test "configuration loads inherit CLI options without changing prior settings" {
  "$BATS_TEST_DIRNAME/../out/test-config"
}
