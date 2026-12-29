#include <assert.h>
#include <errno.h>  // IWYU pragma: keep
#include <linux/if_link.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#define main mimic_main
#include "src/main.c"
#undef main

static void replace_file(const char* path, const char* contents) {
  FILE* file = fopen(path, "w");
  assert(file && fputs(contents, file) >= 0 && fclose(file) == 0);
}

static void assert_lock_reclaimed(const char* path) {
  struct lock_content prev = {.egress_id = -1, .ingress_id = -1};
  int fd = acquire_lock_file(path, &prev);
  assert(fd >= 0 && prev.egress_id == 0 && prev.ingress_id == 0);
  close(fd);
}

static void test_lock_file(const char* path) {
  // Exit during startup, before any metadata is available to identify the owner.
  pid_t pid = fork();
  assert(pid >= 0);
  if (!pid) {
    assert(acquire_lock_file(path, NULL) >= 0);
    assert(acquire_lock_file(path, NULL) == -EWOULDBLOCK);
    _exit(0);
  }
  int status;
  assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);

  int fd = acquire_lock_file(path, NULL);
  assert(fd >= 0);
  assert(write(fd, "pid=", 4) == 4);
  assert(acquire_lock_file(path, NULL) == -EWOULDBLOCK);
  assert(lseek(fd, 0, SEEK_END) == 4);
  close(fd);

  // A partial write must also be recoverable.
  assert_lock_reclaimed(path);

  // Earlier versions write their PID without holding flock.
  char metadata[160];
  int len =
    snprintf(metadata, sizeof(metadata), "version=0.7.2\npid=%d\nlink_type=eth\n", getpid());
  replace_file(path, metadata);
  assert(acquire_lock_file(path, NULL) == -EWOULDBLOCK);
  FILE* file = fopen(path, "r");
  char contents[sizeof(metadata)];
  assert(file && fread(contents, 1, sizeof(contents), file) == (size_t)len);
  assert(memcmp(contents, metadata, len) == 0);
  fclose(file);

  // 0.8.0+ always takes flock, so an unlocked file is stale even if its PID was reused.
  // Stale metadata is parsed into prev and kept on disk for orphan recovery.
  snprintf(metadata, sizeof(metadata),
           "version=0.8.0\npid=%d\nlink_type=eth\negress_id=101\ningress_id=202\n"
           "xdp_mode=skb\nuse_libxdp=true\n",
           getpid());
  replace_file(path, metadata);
  struct lock_content prev = {};
  fd = acquire_lock_file(path, &prev);
  assert(fd >= 0 && prev.egress_id == 101 && prev.ingress_id == 202 &&
         prev.xdp_mode == XDP_FLAGS_SKB_MODE && prev.use_libxdp);
  assert(lseek(fd, 0, SEEK_END) == (off_t)strlen(metadata));
  close(fd);

  // The child has been reaped, so its PID no longer owns the file.
  snprintf(metadata, sizeof(metadata), "version=0.7.2\npid=%d\nlink_type=eth\n", pid);
  replace_file(path, metadata);
  assert_lock_reclaimed(path);
  assert(unlink(path) == 0);
}

int main(int argc, char** argv) {
  if (argc == 3 && strcmp(argv[1], "lock") == 0) {
    test_lock_file(argv[2]);
    return 0;
  }
  assert(argc == 1);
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
  assert(base.gsettings.ingress_udp == INGRESS_UDP_DROP);
  base.gsettings.padding = 3;
  base.gsettings.ingress_udp = INGRESS_UDP_PASS;
  char filter[] = "local=0.0.0.0:1000,keepalive=:5::";
  assert(parse_filter(filter, &base.filters, &base.wildcard_count) == 1);

  replace_file(path,
               "  # indented comment\r\n   \t \r\npadding=8\r\ningress_udp=icmp\r\n"
               "log.verbosity=trace\r\nkeepalive=30:::\r\n"
               "filter=remote=127.0.0.1:2000,ingress_udp=pass\r\n");
  struct run_args first raii(run_args_destroy) = {};
  assert(load_config(&base, &first, true) == 0);
  assert(first.verbosity == LOG_TRACE && log_get_verbosity() == -1);
  assert(first.wildcard_count == 1 && first.filters.head != base.filters.head);
  assert(first.filters.head->next == first.filters.tail && first.filters.tail->filter.port == 2000);
  assert(first.filters.head->info.settings.padding == 8);
  assert(first.filters.head->info.settings.ingress_udp == INGRESS_UDP_ICMP);
  assert(first.filters.tail->info.settings.ingress_udp == INGRESS_UDP_PASS);
  assert(first.filters.head->info.settings.k.t == 30 && first.filters.head->info.settings.k.i == 5);

  replace_file(path, "ingress_udp=reject\n");
  struct run_args bad_udp raii(run_args_destroy) = {};
  assert(load_config(&base, &bad_udp, false) == -EINVAL);

  replace_file(path, "padding=99999999999999999999999\n");
  struct run_args overflow raii(run_args_destroy) = {};
  assert(load_config(&base, &overflow, false) == -E2BIG);

  replace_file(path, "log.verbosity=error\nfilter=local=127.0.0.1:1234\ninvalid=1\n");
  struct run_args bad raii(run_args_destroy) = {};
  assert(load_config(&base, &bad, false) == -EINVAL && log_get_verbosity() == -1);
  assert(first.filters.head->info.settings.padding == 8 && first.verbosity == LOG_TRACE);

  replace_file(path, "");
  struct run_args next raii(run_args_destroy) = {};
  assert(load_config(&base, &next, false) == 0);
  assert(next.verbosity == LOG_WARN && next.filters.head == next.filters.tail);
  assert(next.filters.head->info.settings.padding == 3);
  assert(next.filters.head->info.settings.ingress_udp == INGRESS_UDP_PASS);
  assert(next.filters.head->info.settings.k.t == DEFAULT_SETTINGS.k.t);
  assert(base.filters.head->info.settings.padding == -1 &&
         base.filters.head->info.settings.ingress_udp == -1 && !base.filters.head->next);

  assert(unlink(path) == 0);
  run_args_destroy(&next);
  assert(load_config(&base, &next, false) == -ENOENT);
  run_args_destroy(&next);
  assert(load_config(&base, &next, true) == 0);
  return 0;
}
