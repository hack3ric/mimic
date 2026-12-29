#include <argp.h>
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <linux/bpf.h>
#include <linux/if_link.h>
#include <linux/tcp.h>
#include <linux/types.h>
#include <net/if.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

#include <linux/if_arp.h>

#ifdef MIMIC_USE_LIBXDP
#include "libxdp.h"
#endif

#include "common/checksum.h"
#include "common/defs.h"
#include "common/log.h"
#include "common/try.h"
#include "conn_update.h"
#include "log.h"
#include "main.h"
#include "nl.h"
#include "reload.h"

#include "bpf_skel.h"

static const struct argp_option options[] = {
  {"verbose", 'v', NULL, 0, N_("Output more information"), 0},
  {"quiet", 'q', NULL, 0, N_("Output less information"), 0},
  {"filter", 'f', N_("FILTER"), 0,
   N_("Specify what packets to process. This may be specified for multiple times."), 1},
  {"link-type", 'L', N_("TYPE"), 0,
   N_("Override link layer detection with 'eth' (Ethernet) or 'none' (no L2 header, like PPP "
      "or TUN). Required for unrecognized interface types."),
   1},
  {"xdp-mode", 'x', N_("MODE"), 0,
   N_("Force XDP attach mode, either 'skb' or 'native'. Defaults to 'native' if target interface "
      "supports it, or 'skb'."),
   1},
#ifdef MIMIC_USE_LIBXDP
  {"use-libxdp", 'X', NULL, 0, N_("Use libxdp instead of libbpf to load XDP program"), 1},
#endif
  {"handshake", 'h', N_("i:r"), 0, N_("Controls retry behaviour of initiating connection"), 2},
  {"keepalive", 'k', N_("t:i:r:s"), 0, N_("Controls keepalive mechanism"), 2},
  {"padding", 'p', N_("bytes"), 0,
   N_("Padding size appended to each packet. Pass 'random' to use random padding."), 2},
  {"max-window", 'W', NULL, 0, N_("Always use maximum window size in TCP packets"), 2},
  {"ingress-udp", 'u', N_("ACTION"), 0,
   N_("How to handle incoming UDP packets matching filters: 'pass', 'drop' (default) or 'icmp'"),
   2},
  {"file", 'F', N_("PATH"), 0, N_("Load configuration from file"), 3},
  {"check", 0xffff, NULL, 0, N_("Check if Mimic could be deployed, and exit"), 4},
  {},
};

static inline error_t args_parse_opt(int key, char* arg, struct argp_state* state) {
  struct run_args* args = (struct run_args*)state->input;
  switch (key) {
    case 'v':
      if (args->verbosity < LOG_TRACE) args->verbosity++;
      break;
    case 'q':
      if (args->verbosity > LOG_ERROR) args->verbosity--;
      break;
    case 'f': try(parse_filter(arg, &args->filters, &args->wildcard_count)); break;
    case 'L': try(parse_link_type(arg, &args->link_type)); break;
    case 'x': args->xdp_mode = try(parse_xdp_mode(arg)); break;
#ifdef MIMIC_USE_LIBXDP
    case 'X': args->use_libxdp = true; break;
#endif
    case 'h': try(parse_handshake(arg, &args->gsettings.handshake)); break;
    case 'k': try(parse_keepalive(arg, &args->gsettings.keepalive)); break;
    case 'p': try(parse_padding(arg, &args->gsettings.padding)); break;
    case 'W': args->gsettings.max_window = true; break;
    case 'u': try(parse_ingress_udp(arg, &args->gsettings.ingress_udp)); break;
    case 'F': args->file = arg; break;
    case 0xffff: args->check = true; break;
    case ARGP_KEY_ARG:
      if (!args->ifname)
        args->ifname = arg;
      else
        return ARGP_ERR_UNKNOWN;
      break;
    case ARGP_KEY_NO_ARGS: argp_usage(state); break;
    default: return ARGP_ERR_UNKNOWN;
  }
  return 0;
}

const struct argp run_argp = {
  .options = options,
  .parser = args_parse_opt,
  .args_doc = N_("<interface>"),
  .doc = N_("\vSee mimic(1) for detailed usage."),
};

static inline int tc_hook_create_attach(struct bpf_tc_hook* hook, struct bpf_tc_opts* opts,
                                        const struct bpf_program* prog) {
  // EEXIST causes libbpf_print_fn to log harmless 'libbpf: Kernel error message: Exclusivity flag
  // on, cannot modify'
  int retcode = bpf_tc_hook_create(hook);
  if (retcode && retcode != -EEXIST) {
    ret(retcode, "failed to create TC egress hook: %s", strerror(-retcode));
  }
  opts->prog_fd = bpf_program__fd(prog);
  try(tc_csum_attach(hook->ifindex, opts), _("failed to attach to TC egress hook: %s"), strret);
  return 0;
}

struct interface {
  const char* name;
  int index;
};

// This function is somewhat heavy (see comments below), and is called often. Probably does
// not really matter since this is not performance-critical either.
static int handle_send_ctrl_packet(struct send_options* s, struct interface iface) {
  // We don't store raw socket because if we do, kernel will forward all TCP traffic to it.
  //
  // Maybe setting reception buffer size to 0 will help, but it's just prevent packets from storing
  // and they will be forwarded to the socket and discarded anyway.
  int sk raii(closep) =
    try_e(socket(ip_proto(&s->conn.local), SOCK_RAW | SOCK_NONBLOCK, IPPROTO_TCP));

  int level = SOL_IP, opt = IP_FREEBIND, yes = 1;
  if (ip_proto(&s->conn.local) == AF_INET6) {
    level = SOL_IPV6;
    opt = IPV6_FREEBIND;
  }
  try_e(setsockopt(sk, level, opt, &yes, sizeof(yes)), _("failed to set IP free bind: %s"), strret);

  struct sockaddr_storage saddr, daddr;
  conn_tuple_to_addrs(&s->conn, iface.index, &saddr, &daddr);

  __u32 csum = IPPROTO_TCP;
  for (int i = 0; i < 8; i++) {
    csum += ntohs(s->conn.local.s6_addr16[i]);
    csum += ntohs(s->conn.remote.s6_addr16[i]);
  }

  try_e(bind(sk, (struct sockaddr*)&saddr, sizeof(saddr)), _("failed to bind: %s"), strret);

  __u32 flags = s->flags & TCP_FLAGS_MASK;
  bool syn = s->flags & TCP_FLAG_SYN;
  bool garbage_byte = s->flags & TCP_GARBAGE_BYTE;
  bool max_window = s->flags & TCP_MAX_WINDOW;

  // TCP header + (MSS + window scale + SACK PERM) if SYN
  size_t header_len = sizeof(struct tcphdr) + (syn ? 3 * 4 : 0);
  size_t buf_len = header_len + garbage_byte;
  csum += buf_len;

  void* buf raii(freep) = malloc(buf_len);
  struct tcphdr* tcp = (typeof(tcp))buf;
  *tcp = (typeof(*tcp)){
    .source = htons(s->conn.local_port),
    .dest = htons(s->conn.remote_port),
    .seq = htonl(s->seq),
    .ack_seq = htonl(s->ack_seq),
    .check = 0,
    .urg_ptr = 0,
  };
  tcp_flag_word(tcp) = flags;
  tcp->doff = header_len >> 2;
  if (max_window)
    tcp->window = 0xffff;
  else if (syn)
    tcp->window = htons(min(s->window, 0xffffu));
  else
    tcp->window = htons(s->window >> WINDOW_SCALE);

  if (syn) {
    // Look up MTU in time for (probably) correctness
    struct ifreq ifr;
    strncpy(ifr.ifr_name, iface.name, sizeof(ifr.ifr_name));
    ioctl(sk, SIOCGIFMTU, &ifr);
    __u16 mss = ip_proto(&s->conn.local) == AF_INET ? max(ifr.ifr_mtu, 576) - 40
                                                    : max(ifr.ifr_mtu, 1280) - 60;
    __u8 wscale = max_window ? MAX_WINDOW_SCALE : WINDOW_SCALE;
    // Specify TCP options. `1`s at the front of arrays are NOP paddings.
    struct _tlv_be16 {
      __u8 t, l;
      __be16 v;
    };
    __u8* opt = (__u8*)(tcp + 1);
    memcpy(opt, &(struct _tlv_be16){2, 4, htons(mss)}, 4);  // MSS
    memcpy(opt += 4, (__u8[]){1, 3, 3, wscale}, 4);         // window scaling
    memcpy(opt += 4, (__u8[]){1, 1, 4, 2}, 4);              // SACK permitted
  }

  // TODO: fill with random byte
  if (garbage_byte) ((__u8*)buf)[buf_len - 1] = 0;

  csum += calc_csum(buf, buf_len);
  tcp->check = htons(csum_fold(csum));

  try_e(sendto(sk, buf, buf_len, 0, (struct sockaddr*)&daddr, sizeof(daddr)),
        _("failed to send: %s"), strret);
  log_tcp(LOG_TRACE, &s->conn, tcp, 0);
  return 0;
}

static inline int send_ctrl_packet(struct conn_tuple* conn, __be32 flags, __u32 seq, __u32 ack_seq,
                                   __u32 window, struct interface iface) {
  struct send_options s = {
    .conn = *conn,
    .flags = flags,
    .seq = seq,
    .ack_seq = ack_seq,
    .window = window,
  };
  return handle_send_ctrl_packet(&s, iface);
}

static int handle_send_icmp_unreach(struct conn_tuple* conn, const __u8* data, __u16 len,
                                    struct interface iface) {
  int family = ip_proto(&conn->local);
  int proto = family == AF_INET ? IPPROTO_ICMP : IPPROTO_ICMPV6;
  size_t hdr_len = family == AF_INET ? sizeof(struct icmphdr) : sizeof(struct icmp6_hdr);
  size_t max_quote = family == AF_INET ? ICMPV4_MAX_QUOTE : ICMPV6_MAX_QUOTE;
  if (len == 0 || len > max_quote) return -EINVAL;

  int sk raii(closep) = try_e(socket(family, SOCK_RAW | SOCK_NONBLOCK, proto));

  int level = family == AF_INET ? SOL_IP : SOL_IPV6;
  int opt = family == AF_INET ? IP_FREEBIND : IPV6_FREEBIND;
  int yes = 1;
  try_e(setsockopt(sk, level, opt, &yes, sizeof(yes)), _("failed to set IP free bind: %s"), strret);
  if (family == AF_INET) {
    int tos = IPTOS_PREC_INTERNETCONTROL;
    try_e(setsockopt(sk, SOL_IP, IP_TOS, &tos, sizeof(tos)), _("failed to set IP TOS: %s"), strret);
  }

  struct sockaddr_storage saddr, daddr;
  conn_tuple_to_addrs(conn, iface.index, &saddr, &daddr);
  try_e(bind(sk, (struct sockaddr*)&saddr, sizeof(saddr)), _("failed to bind: %s"), strret);

  size_t buf_len = hdr_len + len;
  union {
    struct icmphdr icmp;
    struct icmp6_hdr icmp6;
    __u8 raw[sizeof(struct icmp6_hdr) + ICMPV6_MAX_QUOTE];
  } pkt;
  if (family == AF_INET) {
    pkt.icmp = (struct icmphdr){
      .type = ICMP_DEST_UNREACH,
      .code = ICMP_PORT_UNREACH,
    };
    memcpy(pkt.raw + sizeof(pkt.icmp), data, len);
    pkt.icmp.checksum = htons(csum_fold(calc_csum(pkt.raw, buf_len)));
  } else {
    pkt.icmp6 = (struct icmp6_hdr){
      .icmp6_type = ICMP6_DST_UNREACH,
      .icmp6_code = ICMP6_DST_UNREACH_NOPORT,
    };
    memcpy(pkt.raw + sizeof(pkt.icmp6), data, len);
  }

  try_e(sendto(sk, pkt.raw, buf_len, 0, (struct sockaddr*)&daddr, sizeof(daddr)),
        _("failed to send: %s"), strret);
  log_conn(LOG_TRACE, conn, _("sent ICMP port unreachable (%u bytes)"), len);
  return 0;
}

static int store_packet(struct bpf_map* conns, int update_fd, struct conn_tuple* conn_key,
                        const char* data, __u16 len) {
  int retcode = 0;
  struct connection conn = {};
  struct packet_buf* new_buf = NULL;
  try2(bpf_map__lookup_elem(conns, conn_key, sizeof(*conn_key), &conn, sizeof(conn), BPF_F_LOCK));

  if (conn.state != CONN_SYN_SENT && conn.state != CONN_SYN_RECV) {
    log_debug(_("store packet event processed when connection is in %s state"),
              conn_state_to_str(conn.state));
    // TODO: send out the packet directly if established
    return 0;
  }

  // Only this event loop dereferences buffers. If XDP detached this one,
  // its release event cannot run until we finish processing this packet.
  if (conn.pktbuf) return packet_buf_push((struct packet_buf*)(uintptr_t)conn.pktbuf, data, len);

  // Avoid allocating even an empty queue while the process budget is exhausted.
  if (!packet_buf_budget_available(len)) return -ENOBUFS;
  new_buf = try2_p(packet_buf_new(conn_key));
  try2(packet_buf_push(new_buf, data, len));
  if (!try2(update_conn(update_fd, conn_key, &conn, CONN_SET_PKTBUF, (__u64)(uintptr_t)new_buf)))
    goto cleanup;
  return 0;
cleanup:
  if (retcode == -ENOENT) {
    log_conn(LOG_DEBUG, conn_key,
             _("connection released when attempting to store packet; freeing packet buffer"));
    retcode = 0;
  }
  packet_buf_free(new_buf);
  return retcode;
}

// The match order differs between ingress and egress, but either endpoint
// keeps an existing connection alive. Only ENOENT means a rule is absent.
static int connection_matches(int fd, const struct conn_tuple* conn) {
  struct filter_info info;
  struct filter local = {.origin = O_LOCAL, .ip = conn->local, .port = conn->local_port};
  struct filter remote = {.origin = O_REMOTE, .ip = conn->remote, .port = conn->remote_port};
  int err = bpf_map_lookup_elem(fd, &local, &info);
  if (err == -ENOENT) err = bpf_map_lookup_elem(fd, &remote, &info);
  return err == -ENOENT ? 0 : err ?: 1;
}

static int retire_unmatched(int conns_fd, int update_fd, int whitelist_fd, struct interface iface) {
  struct bpf_map_iter iter = {.map_fd = conns_fd, .map_name = "mimic_conns"};
  struct conn_tuple next;
  int more = try(bpf_map_iter_next(&iter, &next));
  while (more) {
    struct conn_tuple key = next;
    // Advancing after deleting the current key would restart the iteration.
    more = try(bpf_map_iter_next(&iter, &next));
    if (try(connection_matches(whitelist_fd, &key))) continue;
    struct connection conn;
    int err = bpf_map_lookup_elem_flags(conns_fd, &key, &conn, BPF_F_LOCK);
    if (err == -ENOENT) continue;
    try(err);
    // Leave pktbuf attached for deletion unless a packet handler already claimed it.
    if (!try(update_conn(update_fd, &key, &conn, CONN_RETIRE, 0))) return -EAGAIN;
    err = bpf_map_lookup_and_delete_elem_flags(conns_fd, &key, &conn, BPF_F_LOCK);
    if (err == -ENOENT) continue;
    try(err);
    if (conn.state != CONN_IDLE) send_ctrl_packet(&key, TCP_FLAG_RST, conn.seq, 0, 0, iface);
    packet_buf_free((struct packet_buf*)(uintptr_t)conn.pktbuf);
    log_conn(LOG_INFO, &key, _("connection removed by configuration reload"));
  }
  return 0;
}

struct handle_rb_event_ctx {
  struct bpf_map* conns;
  int update_fd;
  struct interface iface;
  const struct whitelist* active;
  bool stopping;
};

// A packet already queued by the previous filter set may outlive its
// connection. Drop its work, but always release buffers owned by the ring.
static bool discard_rb_event(const struct handle_rb_event_ctx* ctx, const struct rb_item* item) {
  if (ctx->stopping) return true;
  const struct conn_tuple* key;
  switch (item->type) {
    case RB_ITEM_SEND_OPTIONS: key = &item->send_options.conn; break;
    case RB_ITEM_STORE_PACKET: key = &item->store_packet.conn_key; break;
    case RB_ITEM_SEND_ICMP_UNREACH: key = &item->icmp_unreach.conn_key; break;
    case RB_ITEM_CONSUME_PKTBUF:
      if (!item->pktbuf) return false;
      key = &((struct packet_buf*)(uintptr_t)item->pktbuf)->conn;
      break;
    default: return false;
  }
  return connection_matches(ctx->active->fd, key) <= 0;
}

static int handle_rb_event(void* data_ctx, void* data, size_t data_sz) {
  struct handle_rb_event_ctx* ctx = data_ctx;
  struct rb_item* item = data;
  if (discard_rb_event(ctx, item)) {
    if (item->type == RB_ITEM_CONSUME_PKTBUF || item->type == RB_ITEM_FREE_PKTBUF)
      packet_buf_free((struct packet_buf*)(uintptr_t)item->pktbuf);
    return 0;
  }

  struct conn_tuple* conn = &item->store_packet.conn_key;
  const char* name;
  int ret = 0;
  bool consumed = false;
  switch (item->type) {
    case RB_ITEM_LOG_EVENT:
      name = N_("logging event");
      ret = handle_log_event(&item->log_event);
      break;
    case RB_ITEM_SEND_OPTIONS:
      name = N_("sending control packets");
      ret = handle_send_ctrl_packet(&item->send_options, ctx->iface);
      break;
    case RB_ITEM_STORE_PACKET:
      name = N_("storing packet");
      log_conn(LOG_DEBUG, conn, _("userspace received packet, udp.len=%u"), item->store_packet.len);
      if (item->store_packet.len > data_sz - sizeof(*item)) break;
      ret =
        store_packet(ctx->conns, ctx->update_fd, conn, (char*)(item + 1), item->store_packet.len);
      if (ret == -ENOBUFS) {
        log_conn(LOG_DEBUG, conn, _("handshake buffer full, dropping packet"));
        return 0;
      }
      break;
    case RB_ITEM_CONSUME_PKTBUF:
      name = N_("consuming packet buffer");
      ret = packet_buf_consume((struct packet_buf*)(uintptr_t)item->pktbuf, ctx->iface.index,
                               &consumed);
      if (!consumed) packet_buf_free((struct packet_buf*)(uintptr_t)item->pktbuf);
      if (ret < 0) {
        log_debug(_("error %s: %s"), gettext(name), strerror(-ret));
        ret = 0;
      }
      break;
    case RB_ITEM_FREE_PKTBUF:
      name = N_("freeing packet buffer");
      packet_buf_free((struct packet_buf*)(uintptr_t)item->pktbuf);
      break;
    case RB_ITEM_SEND_ICMP_UNREACH:
      name = N_("sending ICMP port unreachable");
      if (item->icmp_unreach.len > data_sz - sizeof(*item)) break;
      ret = handle_send_icmp_unreach(&item->icmp_unreach.conn_key, (const __u8*)(item + 1),
                                     item->icmp_unreach.len, ctx->iface);
      break;
    default:
      name = N_("handling unknown ring buffer item");
      log_error(_("unknown ring buffer item type %d, size %zu"), item->type, data_sz);
      break;
  }
  if (ret < 0) log_error(_("error %s: %s"), gettext(name), strerror(-ret));
  return 0;
}

// Retry, keepalive, cleanup
static int do_routine(int conns_fd, int update_fd, struct interface iface, __u64 tstamp) {
  struct conn_tuple next;
  struct connection conn;
  struct bpf_map_iter iter = {.map_fd = conns_fd, .map_name = "mimic_conns"};
  int more = try(bpf_map_iter_next(&iter, &next));
  while (more) {
    struct conn_tuple key = next;
    // Advance before removal so deleting the current key cannot restart the walk.
    more = try(bpf_map_iter_next(&iter, &next));
    bool reset = false, remove = false;
    try(bpf_map_lookup_elem_flags(conns_fd, &key, &conn, BPF_F_LOCK),
        _("failed to get value from map '%s': %s"), "mimic_conns", strret);

    __u64 retry_secs = time_diff(SECOND, tstamp, conn.retry_tstamp);
    switch (conn.state) {
      case CONN_IDLE:
        if (time_diff(SECOND, tstamp, conn.stale_tstamp) >= conn_cooldown(&conn) * 2) remove = true;
        break;
      case CONN_SYN_SENT: {
        __u32 interval = conn.settings.handshake.interval;
        if (retry_secs >= (conn.settings.handshake.retry + 1) * interval) {
          reset = true;
        } else if (retry_secs != 0 && retry_secs % interval == 0) {
          log_conn(LOG_INFO, &key, _("retry sending SYN"));
          send_ctrl_packet(&key, TCP_FLAG_SYN | conn_max_window(&conn), conn.seq - 1, 0,
                           conn.window, iface);
        }
        break;
      }
      case CONN_SYN_RECV: {
        const struct filter_handshake* h = &conn.settings.handshake;
        // Passive mode disables initiation, but the peer still needs time to ACK.
        __u32 interval = h->interval ?: DEFAULT_SETTINGS.handshake.interval;
        reset = retry_secs >= (h->retry + 1) * interval;
        break;
      }
      case CONN_ESTABLISHED:
        if (conn.settings.keepalive.stale > 0 &&
            time_diff(SECOND, tstamp, conn.stale_tstamp) >= (__u32)conn.settings.keepalive.stale) {
          reset = remove = true;
        } else if (conn.settings.keepalive.time > 0 &&
                   retry_secs >= (__u32)conn.settings.keepalive.time) {
          if (conn.settings.keepalive.interval <= 0) {
            reset = true;
          } else if (conn.retry_tstamp >= conn.reset_tstamp) {
            if (!try(update_conn(update_fd, &key, &conn, CONN_KEEPALIVE, tstamp))) continue;
            log_conn(LOG_DEBUG, &key, _("sending keepalive"));
            send_ctrl_packet(&key, TCP_FLAG_ACK | conn_max_window(&conn), conn.seq - 1,
                             conn.ack_seq, conn.window, iface);
          } else {
            __u64 reset_secs = time_diff(SECOND, tstamp, conn.reset_tstamp);
            __u32 interval = conn.settings.keepalive.interval;
            if (reset_secs >= (conn.settings.keepalive.retry + 1) * interval) {
              reset = true;
            } else if (reset_secs != 0 && reset_secs % interval == 0) {
              log_conn(LOG_DEBUG, &key, _("sending keepalive"));
              send_ctrl_packet(&key, TCP_FLAG_ACK | conn_max_window(&conn), conn.seq - 1,
                               conn.ack_seq, conn.window, iface);
            }
          }
        }
        break;
      default: break;
    }

    if (!reset && !remove) continue;

    // A racing ACK or reset can hand pktbuf to the ring after our lookup.
    // Only the winner of the locked transition may release it or send RST.
    if (!try(update_conn(update_fd, &key, &conn, remove ? CONN_RETIRE : CONN_TIMEOUT, tstamp)))
      continue;
    if (remove) {
      try(bpf_map_lookup_and_delete_elem_flags(conns_fd, &key, &conn, BPF_F_LOCK));
      log_conn(LOG_DEBUG, &key, _("connection removed"));
    }
    packet_buf_free((struct packet_buf*)(uintptr_t)conn.pktbuf);
    if (reset) {
      __u32 seq = conn.seq;
      if (!remove) conn_reset(&conn, tstamp);
      log_destroy(LOG_WARN, &key, DESTROY_TIMED_OUT, conn_cooldown_display(&conn));
      send_ctrl_packet(&key, TCP_FLAG_RST, seq, 0, 0, iface);
    }
  }
  return 0;
}

#define EPOLL_MAX_EVENTS 10

#define _get_id(_Type, _TypeFull, _Name, _E1, _E2)                                              \
  ({                                                                                            \
    _Name##_fd = try2(bpf_##_TypeFull##__fd(skel->_Type##s._Name), _E1, #_Name, strret);        \
    memset(&_Type##_info, 0, _Type##_len);                                                      \
    try2(bpf_obj_get_info_by_fd(_Name##_fd, &_Type##_info, &_Type##_len), _E2, #_Name, strret); \
    _Type##_info.id;                                                                            \
  })

#define _get_prog_id(_name)                                                \
  _get_id(prog, program, _name, _("failed to get fd of program '%s': %s"), \
          _("failed to get info of program '%s': %s"))
#define _get_map_id(_name)                                        \
  _get_id(map, map, _name, _("failed to get fd of map '%s': %s"), \
          _("failed to get info of map '%s': %s"))

static inline int terminate_all_conns(int mimic_conns_fd, struct interface iface) {
  if (mimic_conns_fd < 0) return 0;
  struct conn_tuple key;
  struct connection conn;
  struct bpf_map_iter iter = {.map_fd = mimic_conns_fd, .map_name = "mimic_conns"};
  while (try(bpf_map_iter_next(&iter, &key))) {
    try(bpf_map_lookup_elem_flags(mimic_conns_fd, &key, &conn, BPF_F_LOCK),
        _("failed to get value from map '%s': %s"), "mimic_conns", strret);
    if (conn.state != CONN_IDLE) send_ctrl_packet(&key, TCP_FLAG_RST, conn.seq, 0, 0, iface);
  }
  return 0;
}

// Call after detaching BPF and draining its release events. Remaining buffers
// still belong to the map and will otherwise be lost when it is destroyed.
static int free_conn_packet_buffers(int conns_fd) {
  if (conns_fd < 0) return 0;
  struct conn_tuple key;
  struct connection conn;
  struct bpf_map_iter iter = {.map_fd = conns_fd, .map_name = "mimic_conns"};
  while (try(bpf_map_iter_next(&iter, &key))) {
    try(bpf_map_lookup_elem_flags(conns_fd, &key, &conn, BPF_F_LOCK),
        _("failed to get value from map '%s': %s"), "mimic_conns", strret);
    packet_buf_free((struct packet_buf*)(uintptr_t)conn.pktbuf);
  }
  return 0;
}

#ifdef MIMIC_USE_LIBXDP
static enum xdp_attach_mode to_libxdp_mode(int mode) {
  switch (mode) {
    case XDP_FLAGS_SKB_MODE: return XDP_MODE_SKB;
    case XDP_FLAGS_DRV_MODE: return XDP_MODE_NATIVE;
    case XDP_FLAGS_HW_MODE: return XDP_MODE_HW;
    default: return XDP_MODE_UNSPEC;
  }
}
#endif

static int xdp_detach_fd(int ifindex, int prog_fd, __u32 flags) {
  LIBBPF_OPTS(bpf_xdp_attach_opts, opts, .old_prog_fd = prog_fd);
  int err = bpf_xdp_detach(ifindex, flags | XDP_FLAGS_REPLACE, &opts);
  if (err == -ENOENT || err == -EEXIST) return 0;
  return err < 0 ? err : 1;
}

static inline int run_bpf(struct run_args* args, const struct run_args* base, int lock_fd,
                          int ifindex) {
  struct interface iface = {.name = args->ifname, .index = ifindex};
  struct reload job = RELOAD_INIT;
  bool reload_requested = false, retire_pending = false;
  int retcode;
  struct mimic_bpf* skel = NULL;
  typeof(skel->bss) live_bss = MAP_FAILED;
  raii(closep) int epfd = -1, sfd = -1, timer = -1;

  // These fds are actually reference of skel, so no need to use _cleanup_fd
  int egress_handler_fd = -1, ingress_handler_fd = -1;
  struct whitelist active raii(whitelist_destroy) = WHITELIST_INIT;
  int mimic_filters_fd = -1, mimic_conns_fd = -1, mimic_rb_fd = -1;

  bool tc_attached = false;
  struct bpf_tc_hook tc_hook_egress;
  struct bpf_tc_opts tc_opts_egress;

  bool xdp_attached = false;
#ifdef MIMIC_USE_LIBXDP
  struct libxdp lib raii(libxdp_close) = {};
  if (args->use_libxdp) {
    if (libxdp_open(&lib) < 0)
      log_warn(_("falling back to using libbpf for loading XDP programs"));
    else
      lib.libxdp_set_print((libxdp_print_fn_t)libbpf_print_fn);
  }

  struct xdp_program* xdp_ingress = NULL;
  enum xdp_attach_mode xdp_mode = to_libxdp_mode(args->xdp_mode);
#endif

  struct ring_buffer* rb = NULL;
  struct handle_rb_event_ctx ctx = {.iface = iface, .active = &active};

  // Block signals before attaching anything. signalfd will deliver them to
  // the event loop even if they arrive during startup.
  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, SIGINT);
  sigaddset(&mask, SIGTERM);
  sigaddset(&mask, SIGHUP);
  try2_e(sigprocmask(SIG_BLOCK, &mask, NULL), _("error setting signal mask: %s"), strret);

  // An inherited SIG_IGN would auto-reap reload workers before waitpid().
  struct sigaction child_action = {.sa_handler = SIG_DFL};
  sigemptyset(&child_action.sa_mask);
  try2_e(sigaction(SIGCHLD, &child_action, NULL), _("failed to reset SIGCHLD: %s"), strret);

  skel = try2_p(mimic_bpf__open(), _("failed to open BPF program: %s"), strret);

  skel->bss->log_verbosity = log_get_verbosity();
  skel->bss->link_type = args->link_type;

  bpf_program__set_flags(skel->progs.ingress_handler, BPF_F_ANY_ALIGNMENT);
  bpf_program__set_flags(skel->progs.egress_handler, BPF_F_ANY_ALIGNMENT);

  // XDP
#ifdef MIMIC_USE_LIBXDP
  if (lib.dl) {
    xdp_ingress = try2_p(lib.xdp_program__from_bpf_obj(skel->obj, "xdp.frags"),
                         _("failed to create XDP program: %s"), strret);
    // libxdp loads the BPF object when attaching.
    try2(lib.xdp_program__attach(xdp_ingress, ifindex, xdp_mode, 0),
         _("failed to attach XDP program: %s"), strret);
    xdp_attached = true;

    // libxdp bypasses the skeleton loader, so older libbpf versions leave
    // skel->bss pointing at the initialization image instead of the live map.
    live_bss = mmap(NULL, sizeof(*live_bss), PROT_READ | PROT_WRITE, MAP_SHARED,
                    bpf_map__fd(skel->maps.bss), 0);
    if (live_bss == MAP_FAILED) {
      int err = errno;
      cleanup(-err, _("failed to map BPF .bss: %s"), strerror(err));
    }
  } else
#endif
  {
    try2(mimic_bpf__load(skel), _("failed to load BPF program: %s"), strret);
    try2(bpf_xdp_attach(ifindex, bpf_program__fd(skel->progs.ingress_handler),
                        args->xdp_mode | XDP_FLAGS_UPDATE_IF_NOEXIST, NULL),
         _("failed to attach XDP program: %s"), strret);
    xdp_attached = true;
    live_bss = skel->bss;
  }

  // TC
  tc_hook_egress = (typeof(tc_hook_egress)){
    .sz = sizeof(tc_hook_egress), .ifindex = ifindex, .attach_point = BPF_TC_EGRESS};
  tc_opts_egress =
    (typeof(tc_opts_egress)){.sz = sizeof(tc_opts_egress), .handle = 1, .priority = 1};
  try2(tc_hook_create_attach(&tc_hook_egress, &tc_opts_egress, skel->progs.egress_handler));
  tc_attached = true;

  // ring buffer
  struct bpf_prog_info prog_info = {};
  struct bpf_map_info map_info = {};
  __u32 prog_len = sizeof(prog_info), map_len = sizeof(map_info);
  _get_map_id(mimic_rb);
  ctx.conns = skel->maps.mimic_conns;
  ctx.update_fd = try2(bpf_program__fd(skel->progs.update_conn));
  rb = try2_p(ring_buffer__new(mimic_rb_fd, handle_rb_event, &ctx, NULL),
              _("failed to attach BPF ring buffer '%s': %s"), "mimic_rb", strret);

  // Save state to lock file
  struct lock_content lock_content = {
    .pid = getpid(),
    .link_type = args->link_type,
    .egress_id = _get_prog_id(egress_handler),
    .ingress_id = _get_prog_id(ingress_handler),
    .filters_id = _get_map_id(mimic_filters),
    .conns_id = _get_map_id(mimic_conns),
    .xdp_mode = args->xdp_mode,
#ifdef MIMIC_USE_LIBXDP
    .use_libxdp = lib.dl != NULL,
#endif
  };
  struct epoll_event ev;
  struct epoll_event events[EPOLL_MAX_EVENTS];
  epfd = try2_e(epoll_create1(0), _("failed to create epoll: %s"), strret);

  // BPF log handler / packet sending handler
  int rb_epfd = ring_buffer__epoll_fd(rb);
  ev = (typeof(ev)){.events = EPOLLIN, .data.fd = rb_epfd};
  try2_e(epoll_ctl(epfd, EPOLL_CTL_ADD, rb_epfd, &ev), _("epoll_ctl error: %s"), strret);

  // Signal handler
  sfd = try2_e(signalfd(-1, &mask, SFD_NONBLOCK), _("error creating signalfd: %s"), strret);
  ev = (typeof(ev)){.events = EPOLLIN | EPOLLET, .data.fd = sfd};
  try2_e(epoll_ctl(epfd, EPOLL_CTL_ADD, sfd, &ev), _("epoll_ctl error: %s"), strret);

  // Timer
  timer =
    try2_e(timerfd_create(CLOCK_BOOTTIME, TFD_NONBLOCK), _("error creating timer: %s"), strret);
  struct itimerspec utmr = {.it_value.tv_sec = 1, .it_interval.tv_sec = 1};
  try2_e(timerfd_settime(timer, 0, &utmr, NULL), _("error setting timer: %s"), strret);
  ev = (typeof(ev)){.events = EPOLLIN | EPOLLET, .data.fd = timer};
  try2_e(epoll_ctl(epfd, EPOLL_CTL_ADD, timer, &ev), _("epoll_ctl error: %s"), strret);

  active.fd = try2(whitelist_create(), _("failed to create whitelist: %s"), strret);
  try2(whitelist_populate(active.fd, args));
  try2(whitelist_install(&active, mimic_filters_fd, epfd, ifindex, args->wildcard_count > 0));
  try2(write_lock_file(lock_fd, &lock_content));
  retcode = notify_ready();
  if (retcode < 0)
    log_warn(_("failed to notify supervisor: %s"), strerror(-retcode));
  else if (retcode)
    log_trace(_("notified supervisor we are ready"));

  log_info(_("Mimic successfully deployed on %s"), args->ifname);
  show_overview(ifindex, args->link_type, active.fd, &args->gsettings, true);
  if (!args->filters.head) log_warn(_("no filter specified"));
  if (args->check) {
    log_warn(_("check only, exiting"));
    cleanup(0);
  }

  while (true) {
    int nfds = try2_e(epoll_wait(epfd, events, EPOLL_MAX_EVENTS, -1),
                      _("error waiting for epoll: %s"), strret);

    bool reload_ready = false;
    for (int i = 0; i < nfds; i++) {
      if (events[i].data.fd == rb_epfd) {
        try2(ring_buffer__poll(rb, 0), _("failed to poll ring buffer '%s': %s"), "mimic_rb",
             strret);

      } else if (events[i].data.fd == sfd) {
        while (true) {
          struct signalfd_siginfo siginfo;
          ssize_t len = read(sfd, &siginfo, sizeof(siginfo));
          if (len < 0 && errno == EAGAIN) break;
          if (len < 0 && errno == EINTR) continue;
          try2_e(len, _("failed to read signalfd: %s"), strret);
          if (len != sizeof(siginfo)) cleanup(-EIO, _("short read from signalfd"));
          if (siginfo.ssi_signo == SIGHUP) {
            if (base->file)
              reload_requested = true;
            else
              log_warn(_("ignoring SIGHUP without a configuration file (-F)"));
          } else {
            const char* sigstr = siginfo.ssi_signo == SIGINT ? "SIGINT" : "SIGTERM";
            log_warn(_("%s received, exiting"), sigstr);
            cleanup(0);
          }
        }

      } else if (events[i].data.fd == job.pipe_fd) {
        reload_ready = true;

      } else if (events[i].data.fd == timer) {
        __u64 expirations;
        read(timer, &expirations, sizeof(expirations));
        if (retire_pending) {
          retire_pending = retire_unmatched(mimic_conns_fd, ctx.update_fd, active.fd, iface) < 0;
          if (retire_pending) continue;
        }
        struct timespec ts;
        clock_gettime(CLOCK_BOOTTIME, &ts);
        retcode = do_routine(mimic_conns_fd, ctx.update_fd, iface, ts.tv_sec * SECOND + ts.tv_nsec);
        if (retcode < 0) log_error(_("connection maintenance failed: %s"), strerror(-retcode));

      } else if (events[i].data.fd == active.rtnl) {
        retcode = whitelist_update_addrs(&active, ifindex);
        if (retcode < 0) log_error(_("failed to update wildcard filters: %s"), strerror(-retcode));

      } else {
        cleanup(-1, _("unknown fd: %d"), events[i].data.fd);
      }
    }

    // Finish this batch before replacing the rtnetlink fd. Shutdown takes
    // precedence, and any number of HUPs can queue one more read.
    if (reload_ready) {
      retcode = reload_finish(&job, &active, args, mimic_filters_fd, epfd, ifindex);
      if (retcode < 0) {
        log_error(_("configuration reload failed, keeping previous configuration"));
      } else {
        live_bss->log_verbosity = log_get_verbosity();
        retcode = retire_unmatched(mimic_conns_fd, ctx.update_fd, active.fd, iface);
        retire_pending = retcode < 0;
        if (retire_pending)
          log_error(_("failed to retire unmatched connections, will retry: %s"),
                    strerror(-retcode));
        log_info(_("configuration reloaded from %s"), base->file);
      }
      reload_destroy(&job);
    }
    if (reload_requested && !job.pid) {
      reload_requested = false;
      retcode = reload_start(&job, epfd, base);
      if (retcode < 0) {
        log_error(_("failed to start configuration reload: %s"), strerror(-retcode));
        reload_destroy(&job);
      }
    }
  }

  retcode = 0;
cleanup:
  reload_destroy(&job);
  terminate_all_conns(mimic_conns_fd, iface);
  if (tc_attached) {
    int err = tc_csum_detach_owned(ifindex, &tc_opts_egress);
    if (err < 0) log_warn(_("failed to detach TC egress program: %s"), strerror(-err));
  }
#ifdef MIMIC_USE_LIBXDP
  if (lib.dl) {
    if (live_bss != MAP_FAILED) munmap(live_bss, sizeof(*live_bss));
    if (xdp_attached) lib.xdp_program__detach(xdp_ingress, ifindex, xdp_mode, 0);
    if (xdp_ingress) lib.xdp_program__close(xdp_ingress);
  } else
#endif
  {
    if (xdp_attached) {
      int err =
        xdp_detach_fd(ifindex, bpf_program__fd(skel->progs.ingress_handler), args->xdp_mode);
      if (err < 0) log_warn(_("failed to detach XDP program: %s"), strerror(-err));
    }
  }
  if (rb) {
    ctx.stopping = true;
    ring_buffer__consume(rb);
    ring_buffer__free(rb);
  }
  free_conn_packet_buffers(mimic_conns_fd);
  if (skel) mimic_bpf__destroy(skel);
  return retcode;
}

static int recover_stale(int ifindex, const struct lock_content* prev) {
  if (prev->egress_id > 0) {
    struct bpf_tc_opts opts = {
      .sz = sizeof(opts), .handle = 1, .priority = 1, .prog_id = (__u32)prev->egress_id};
    if (try(tc_csum_detach_owned(ifindex, &opts),
            _("failed to detach stale TC egress program %d: %s"), prev->egress_id, strret))
      log_warn(_("detached stale TC egress program %d from previous run"), prev->egress_id);
  }
  if (prev->ingress_id <= 0) return 0;
  int fd raii(closep) = bpf_prog_get_fd_by_id((__u32)prev->ingress_id);
  if (fd == -ENOENT) return 0;
  try(fd, _("failed to inspect stale XDP program %d: %s"), prev->ingress_id, strret);

  int detached;
  if (!prev->use_libxdp) {
    detached = xdp_detach_fd(ifindex, fd, prev->xdp_mode);
  } else {
#ifdef MIMIC_USE_LIBXDP
    struct libxdp lib raii(libxdp_close) = {};
    try(libxdp_open(&lib));
    lib.libxdp_set_print((libxdp_print_fn_t)libbpf_print_fn);
    errno = 0;
    struct xdp_program* p = lib.xdp_program__from_id((__u32)prev->ingress_id);
    if (!p) {
      detached = errno == ENOENT ? 0 : -(errno ?: EIO);
    } else {
      int r = lib.xdp_program__detach(p, ifindex, to_libxdp_mode(prev->xdp_mode), 0);
      lib.xdp_program__close(p);
      detached = r == -ENOENT ? 0 : (r < 0 ? r : 1);
    }
#else
    detached = -EOPNOTSUPP;
#endif
  }
  if (try(detached, _("failed to detach stale XDP program %d: %s"), prev->ingress_id, strret))
    log_warn(_("detached stale XDP program %d from previous run"), prev->ingress_id);
  return 0;
}

int subcmd_run(struct run_args* args) {
  int retcode;
  log_set_verbosity(args->verbosity);

  int ifindex = if_nametoindex(args->ifname);
  if (!ifindex) ret(-1, _("no interface named '%s'"), args->ifname);

  struct run_args config raii(run_args_destroy) = {};
  try(load_config(args, &config, true));
  log_set_verbosity(config.verbosity);

  if (config.link_type == LINK_UNKNOWN) {
    int kind = try(get_l2_kind(args->ifname));
    switch (kind) {
      case ARPHRD_ETHER:
      case ARPHRD_LOOPBACK: config.link_type = LINK_ETH; break;
      case ARPHRD_PPP:
      case ARPHRD_NONE: config.link_type = LINK_NONE; break;
      default:
        ret(-EOPNOTSUPP,
            _("unknown link type %d on %s, specify --link-type=eth or --link-type=none"), kind,
            args->ifname);
    }
    // Keep the detected default for reloads that omit link_type.
    args->link_type = config.link_type;
  }

  if (access(MIMIC_RUNTIME_DIR, R_OK | W_OK) < 0) {
    if (errno == ENOENT) {
      try_e(mkdir(MIMIC_RUNTIME_DIR, 0755), _("failed to create directory %s: %s"),
            MIMIC_RUNTIME_DIR, strret);
    } else {
      ret(-errno, _("failed to access %s: %s"), MIMIC_RUNTIME_DIR, strerror(errno));
    }
  }

  char lock_path[64];
  get_lock_file_name(lock_path, sizeof(lock_path), ifindex);
  struct lock_content prev = {};
  int lock_fd raii(closep) = acquire_lock_file(lock_path, &prev);
  if (lock_fd == -EWOULDBLOCK)
    ret(-EEXIST, _("failed to lock on %s at %s: another process holds the lock"), args->ifname,
        lock_path);
  try(lock_fd, _("failed to lock on %s at %s: %s"), args->ifname, lock_path, strret);

  libbpf_set_print(libbpf_print_fn);
  try(recover_stale(ifindex, &prev));
  try_e(ftruncate(lock_fd, 0));
  try_e(lseek(lock_fd, 0, SEEK_SET));
  retcode = run_bpf(&config, args, lock_fd, ifindex);
  // Remove the metadata while we still own the lock.
  if (unlink(lock_path) < 0) log_warn(_("failed to remove %s: %s"), lock_path, strerror(errno));
  return retcode;
}
