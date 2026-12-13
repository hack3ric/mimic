#ifndef MIMIC_RELOAD_H
#define MIMIC_RELOAD_H

#include "whitelist.h"

struct reload {
  pid_t pid;
  int pipe_fd;
  struct whitelist candidate;
};

#define RELOAD_INIT ((struct reload){.pipe_fd = -1, .candidate = WHITELIST_INIT})

int reload_start(struct reload* job, int epfd, const struct run_args* base);
int reload_finish(struct reload* job, struct whitelist* active, const struct run_args* startup,
                  int outer_fd, int epfd, int ifindex);
void reload_destroy(struct reload* job);

#endif
