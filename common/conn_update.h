#ifndef MIMIC_COMMON_CONN_UPDATE_H
#define MIMIC_COMMON_CONN_UPDATE_H

#include "defs.h"

// A userspace lookup is only a snapshot. Validate the fields on which the
// decision depended and change only the relevant fields under conn->lock.
struct conn_update {
  struct conn_tuple key;
  enum conn_action {
    CONN_SET_PKTBUF,
    CONN_KEEPALIVE,
    CONN_TIMEOUT,
    CONN_RETIRE,
  } action;
  __aligned_u64 retry_tstamp, reset_tstamp, stale_tstamp, pktbuf;
  __aligned_u64 value;  // New buffer for CONN_SET_PKTBUF, current time otherwise.
  enum conn_state state;
  __u32 reserved;
};

ASSERT_LAYOUT(struct conn_update, 88, 8);
ASSERT_OFFSET(struct conn_update, retry_tstamp, 40);
ASSERT_OFFSET(struct conn_update, state, 80);

static __always_inline bool conn_apply_update(struct connection* conn,
                                              const struct conn_update* u) {
  if (conn->state != u->state || conn->retry_tstamp != u->retry_tstamp ||
      conn->reset_tstamp != u->reset_tstamp || conn->stale_tstamp != u->stale_tstamp ||
      conn->pktbuf != u->pktbuf)
    return false;
  if (conn->retiring) return u->action == CONN_RETIRE;

  switch (u->action) {
    case CONN_SET_PKTBUF:
      if (conn->pktbuf || (conn->state != CONN_SYN_SENT && conn->state != CONN_SYN_RECV))
        return false;
      conn->pktbuf = u->value;
      break;
    case CONN_KEEPALIVE:
      if (conn->state != CONN_ESTABLISHED) return false;
      conn->reset_tstamp = u->value;
      conn->keepalive_sent = true;
      break;
    case CONN_TIMEOUT:
      if (conn->state == CONN_IDLE) return false;
      conn->pktbuf = 0;
      conn_reset(conn, u->value);
      break;
    case CONN_RETIRE:
      // Map deletion cannot run under a spin lock. Block packet handlers
      // from reusing this entry between the unlock and the deletion.
      conn->retiring = true;
      break;
    default: return false;
  }
  return true;
}

#endif
