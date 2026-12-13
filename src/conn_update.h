#ifndef MIMIC_CONN_UPDATE_H
#define MIMIC_CONN_UPDATE_H

#include <bpf/bpf.h>

#include "common/conn_update.h"

// BPF_F_LOCK protects a single map syscall, not a lookup followed by an
// update. Run the conditional change under the packet handlers' lock.
// Return 1 on success, 0 for a stale snapshot, or a negative syscall error.
static inline int update_conn(int fd, const struct conn_tuple* key, const struct connection* conn,
                              enum conn_action action, __u64 value) {
  struct conn_update update = {
    .key = *key,
    .action = action,
    .state = conn->state,
    .retry_tstamp = conn->retry_tstamp,
    .reset_tstamp = conn->reset_tstamp,
    .stale_tstamp = conn->stale_tstamp,
    .pktbuf = conn->pktbuf,
    .value = value,
  };
  LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &update, .data_size_in = sizeof(update));
  int err = bpf_prog_test_run_opts(fd, &opts);
  return err ? err : (int)opts.retval;
}

#endif
