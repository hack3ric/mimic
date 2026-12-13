#include <signal.h>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include "reload.h"

// The child writes the filters into a private, inherited map. Only these
// scalars cross the pipe, in a single write smaller than PIPE_BUF.
struct reload_result {
  int verbosity, xdp_mode;
  enum link_type link_type;
  bool has_wildcards;
#ifdef MIMIC_USE_LIBXDP
  bool use_libxdp;
#endif
};

static int prepare_reload(const struct run_args* base, int fd, int pipe_fd) {
  struct run_args config raii(run_args_destroy) = {};
  try(load_config(base, &config, false));
  try(whitelist_populate(fd, &config));
  struct reload_result result;
  memset(&result, 0, sizeof(result));  // Include padding in the pipe message.
  result.verbosity = config.verbosity;
  result.xdp_mode = config.xdp_mode;
  result.link_type = config.link_type;
  result.has_wildcards = config.wildcard_count > 0;
#ifdef MIMIC_USE_LIBXDP
  result.use_libxdp = config.use_libxdp;
#endif
  return write(pipe_fd, &result, sizeof(result)) == sizeof(result) ? 0 : -EIO;
}

static int reap_worker(struct reload* job) {
  int status;
  pid_t pid;
  do {
    pid = waitpid(job->pid, &status, 0);
  } while (pid < 0 && errno == EINTR);
  job->pid = 0;
  if (pid < 0) return -errno;
  return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -ECHILD;
}

void reload_destroy(struct reload* job) {
  if (job->pid > 0) {
    kill(job->pid, SIGKILL);
    reap_worker(job);
  }
  closep(&job->pipe_fd);
  whitelist_destroy(&job->candidate);
  *job = RELOAD_INIT;
}

int reload_start(struct reload* job, int epfd, const struct run_args* base) {
  int fds[2];
  job->candidate.fd = try(whitelist_create());
  try_e(pipe(fds));
  job->pipe_fd = fds[0];
  int writer raii(closep) = fds[1];
  // Wait for hangup, including a worker that dies without sending a result.
  struct epoll_event ev = {.events = EPOLLHUP, .data.fd = job->pipe_fd};
  try_e(epoll_ctl(epfd, EPOLL_CTL_ADD, job->pipe_fd, &ev));

  pid_t parent = getpid();
  job->pid = try_e(fork());
  if (job->pid == 0) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 || getppid() != parent) _exit(1);
#ifdef SYS_close_range
    // A previous reload may have left gaps in the descriptor table. Keep
    // only standard streams, the new map and the reply pipe.
    int first = min(job->candidate.fd, writer), last = max(job->candidate.fd, writer);
    if (first > 3) syscall(SYS_close_range, 3u, first - 1, 0);
    int middle = max(first + 1, 3);
    if (middle < last) syscall(SYS_close_range, middle, last - 1, 0);
    syscall(SYS_close_range, max(last + 1, 3), ~0u, 0);
#else
    close(job->pipe_fd);
#endif
    int err = prepare_reload(base, job->candidate.fd, writer);
    close(job->candidate.fd);
    close(writer);
    _exit(err < 0);
  }
  return 0;
}

int reload_finish(struct reload* job, struct whitelist* active, const struct run_args* startup,
                  int outer_fd, int epfd, int ifindex) {
  struct reload_result result;
  try(reap_worker(job));
  if (read(job->pipe_fd, &result, sizeof(result)) != sizeof(result)) return -EIO;
  try(whitelist_install(&job->candidate, outer_fd, epfd, ifindex, result.has_wildcards));

  // Everything after publication must be infallible. The caller disposes of
  // the previous map and netlink subscription when destroying the job.
  swap(*active, job->candidate);
  if (result.link_type != startup->link_type)
    log_warn(_("ignoring change to link_type, restart required"));
  if (result.xdp_mode != startup->xdp_mode)
    log_warn(_("ignoring change to xdp_mode, restart required"));
#ifdef MIMIC_USE_LIBXDP
  if (result.use_libxdp != startup->use_libxdp)
    log_warn(_("ignoring change to use_libxdp, restart required"));
#endif
  log_set_verbosity(result.verbosity);
  return 0;
}
