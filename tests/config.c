#include <assert.h>
#include <errno.h>  // IWYU pragma: keep
#include <stdlib.h>
#include <unistd.h>

#define main mimic_main
#include "src/main.c"
#undef main

static void replace_file(const char* path, const char* contents) {
  FILE* file = fopen(path, "w");
  assert(file && fputs(contents, file) >= 0 && fclose(file) == 0);
}

int main(void) {
  char path[] = "/tmp/mimic-config-XXXXXX";
  int fd = mkstemp(path);
  assert(fd >= 0);
  close(fd);

  assert(log_get_verbosity() == LOG_INFO);
  assert(log_enabled(LOG_INFO) && !log_enabled(LOG_DEBUG));
  log_set_verbosity(-1);
  assert(!log_enabled(LOG_ERROR));
  struct run_args base raii(run_args_destroy) = {
    .file = path, .gsettings = DEFAULT_SETTINGS, .verbosity = LOG_WARN};
  base.gsettings.padding = 3;
  char filter[] = "local=0.0.0.0:1000,keepalive=:5::";
  assert(parse_filter(filter, &base.filters, &base.wildcard_count) == 1);

  replace_file(path,
               "padding=8\nlog.verbosity=trace\nkeepalive=30:::\nfilter=remote=127.0.0.1:2000\n");
  struct run_args first raii(run_args_destroy) = {};
  assert(load_config(&base, &first, true) == 0);
  assert(first.verbosity == LOG_TRACE && log_get_verbosity() == -1);
  assert(first.wildcard_count == 1 && first.filters.head != base.filters.head);
  assert(first.filters.head->next == first.filters.tail && first.filters.tail->filter.port == 2000);
  assert(first.filters.head->info.settings.padding == 8);
  assert(first.filters.head->info.settings.k.t == 30 && first.filters.head->info.settings.k.i == 5);

  replace_file(path, "log.verbosity=error\nfilter=local=127.0.0.1:1234\ninvalid=1\n");
  struct run_args bad raii(run_args_destroy) = {};
  assert(load_config(&base, &bad, false) == -EINVAL && log_get_verbosity() == -1);
  assert(first.filters.head->info.settings.padding == 8 && first.verbosity == LOG_TRACE);

  replace_file(path, "");
  struct run_args next raii(run_args_destroy) = {};
  assert(load_config(&base, &next, false) == 0);
  assert(next.verbosity == LOG_WARN && next.filters.head == next.filters.tail);
  assert(next.filters.head->info.settings.padding == 3);
  assert(next.filters.head->info.settings.k.t == DEFAULT_SETTINGS.k.t);
  assert(base.filters.head->info.settings.padding == -1 && !base.filters.head->next);

  assert(unlink(path) == 0);
  run_args_destroy(&next);
  assert(load_config(&base, &next, false) == -ENOENT);
  run_args_destroy(&next);
  assert(load_config(&base, &next, true) == 0);
  return 0;
}
