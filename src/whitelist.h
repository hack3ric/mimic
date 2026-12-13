#ifndef MIMIC_WHITELIST_H
#define MIMIC_WHITELIST_H

#include <bpf/bpf.h>

#include "main.h"

// Only the inner hash is replaced. Readers holding an fd can finish reading
// the previous set, including the defaults used to interpret its filters.
static inline int whitelist_create(void) {
  LIBBPF_OPTS(bpf_map_create_opts, opts, .map_flags = BPF_F_NO_PREALLOC);
  return bpf_map_create(BPF_MAP_TYPE_HASH, "mimic_whitelist", sizeof(struct filter),
                        sizeof(struct filter_info), WHITELIST_ENTRIES, &opts);
}

static inline int whitelist_activate(int outer_fd, int fd) {
  __u32 index = 0;
  return bpf_map_update_elem(outer_fd, &index, &fd, BPF_ANY);
}

static const struct filter settings_key = {.origin = O_SETTINGS};

struct whitelist {
  int fd, rtnl;
  struct filter_list wildcards;
};

#define WHITELIST_INIT ((struct whitelist){.fd = -1, .rtnl = -1})

void whitelist_destroy(struct whitelist* list);
int whitelist_populate(int fd, const struct run_args* config);
int whitelist_install(struct whitelist* list, int outer_fd, int epfd, int ifindex,
                      bool has_wildcards);
int whitelist_update_addrs(struct whitelist* list, int ifindex);

#endif
