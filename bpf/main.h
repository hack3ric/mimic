#ifndef MIMIC_BPF_MIMIC_H
#define MIMIC_BPF_MIMIC_H

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>

#include "common/defs.h"

extern int log_verbosity;
extern enum link_type link_type;
extern __aligned_u64 icmp_last_tstamp;

struct mimic_whitelist_map {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, WHITELIST_ENTRIES);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  // Older Clang versions emit only forward declarations for nested map types.
  __uint(key_size, sizeof(struct filter));
  __uint(value_size, sizeof(struct filter_info));
};

extern struct mimic_filters_map {
  __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
  __uint(max_entries, 1);
  __type(key, __u32);
  __array(values, struct mimic_whitelist_map);
} mimic_filters;

extern struct mimic_conns_map {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 65536);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, struct conn_tuple);
  __type(value, struct connection);
} mimic_conns;

extern struct mimic_rb_map {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 20);
} mimic_rb;

#define IPV4_CSUM_OFF (offsetof(struct iphdr, check))
#define TCP_UDP_HEADER_DIFF (sizeof(struct tcphdr) - sizeof(struct udphdr))
#define MAX_RESERVE_LEN (TCP_UDP_HEADER_DIFF + MAX_PADDING_LEN)

struct ph_part {
  __u8 _pad;
  __u8 protocol;
  __be16 len;
} __attribute__((packed));

// Pass the direction explicitly. Testing a packet pointer for NULL can make GCC
// reuse the pointer as a scalar zero on a path the verifier still explores.
// clang-format off
#define QUARTET_DEF bool outgoing, struct iphdr* ipv4, struct ipv6hdr* ipv6, __be16 src, __be16 dst
#define QUARTET_UDP true, ipv4, ipv6, udp->source, udp->dest
#define QUARTET_UDP_IN false, ipv4, ipv6, udp->source, udp->dest
#define QUARTET_TCP false, ipv4, ipv6, tcp->source, tcp->dest
// clang-format on

static __always_inline struct filter_settings* matches_whitelist(QUARTET_DEF) {
  struct filter local = {}, remote = {};
  local.origin = outgoing ? O_LOCAL : O_REMOTE;
  remote.origin = outgoing ? O_REMOTE : O_LOCAL;
  local.port = ntohs(src);
  remote.port = ntohs(dst);
  local.ip = ipv4 ? ipv4_mapped(ipv4->saddr) : ipv6 ? ipv6->saddr : IP_ANY;
  remote.ip = ipv4 ? ipv4_mapped(ipv4->daddr) : ipv6 ? ipv6->daddr : IP_ANY;

  __u32 index = 0;
  void* whitelist = bpf_map_lookup_elem(&mimic_filters, &index);
  if (!whitelist) return NULL;
  struct filter_info* result = bpf_map_lookup_elem(whitelist, &local);
  result = result ?: bpf_map_lookup_elem(whitelist, &remote);
  return result ? &result->settings : NULL;
}

static __always_inline struct conn_tuple gen_conn_key(QUARTET_DEF) {
  struct conn_tuple key = {};
  key.local_port = ntohs(outgoing ? src : dst);
  key.remote_port = ntohs(outgoing ? dst : src);
  key.local = ipv4 ? ipv4_mapped(ipv4->saddr) : ipv6 ? ipv6->saddr : IP_ANY;
  key.remote = ipv4 ? ipv4_mapped(ipv4->daddr) : ipv6 ? ipv6->daddr : IP_ANY;
  if (!outgoing) swap(key.local, key.remote);
  return key;
}

#define LOG_ALLOW_ERROR (log_verbosity >= LOG_ERROR)
#define LOG_ALLOW_WARN (log_verbosity >= LOG_WARN)
#define LOG_ALLOW_INFO (log_verbosity >= LOG_INFO)
#define LOG_ALLOW_DEBUG (log_verbosity >= LOG_DEBUG)
#define LOG_ALLOW_TRACE (log_verbosity >= LOG_TRACE)

static void log_any(enum log_level level, enum log_type type, union log_info* info) {
  if (unlikely(!info)) return;
  if (log_verbosity < (int)level) return;
  struct rb_item* item = bpf_ringbuf_reserve(&mimic_rb, sizeof(*item), 0);
  if (unlikely(!item)) return;
  item->type = RB_ITEM_LOG_EVENT;
  item->log_event = (struct log_event){.level = level, .type = type};
  item->log_event.info = *info;
  bpf_ringbuf_submit(item, 0);
  return;
}

// Log general connection information
static inline void log_conn(enum log_type type, struct conn_tuple* conn) {
  if (unlikely(!conn || !LOG_ALLOW_INFO)) return;
  log_any(LOG_INFO, type, &(union log_info){.conn = *conn});
}

// Log TCP packet trace
static inline void log_tcp(bool recv, struct conn_tuple* conn, struct tcphdr* tcp, __u16 len) {
  if (likely(!conn || !LOG_ALLOW_TRACE)) return;
  union log_info info = {
    .conn = *conn,
    .len = len,
    .flags = ntohl(tcp_flag_word(tcp)) >> 16,
    .seq = ntohl(tcp->seq),
    .ack_seq = ntohl(tcp->ack_seq),
  };
  return log_any(LOG_TRACE, recv ? LOG_PKT_RECV_TCP : LOG_PKT_SEND_TCP, &info);
}

// Warn about connection destruction
static inline void log_destroy(struct conn_tuple* conn, enum destroy_type type, __u32 cooldown) {
  if (unlikely(!conn || !LOG_ALLOW_WARN)) return;
  log_any(LOG_WARN, LOG_CONN_DESTROY,
          &(union log_info){.conn = *conn, .destroy_type = type, .cooldown = cooldown});
}

int send_ctrl_packet(struct conn_tuple* conn, __be32 flags, __u32 seq, __u32 ack_seq, __u32 window);
int store_packet(struct __sk_buff* skb, __u32 pkt_off, struct conn_tuple* key);
int send_icmp_unreach(struct xdp_md* xdp, __u32 pkt_off, __u32 quote_len, struct conn_tuple* key);
// Reserve before taking ownership of conn->pktbuf, so a full ring cannot lose it.
static __always_inline struct rb_item* reserve_pktbuf(struct connection* conn) {
  return conn->pktbuf ? bpf_ringbuf_reserve(&mimic_rb, sizeof(struct rb_item), 0) : NULL;
}

static __always_inline bool ringbuf_reserved(struct rb_item* item) {
  // A direct conversion to bool can produce arithmetic on a nullable pointer in GCC.
  if (!item) return false;
  bool reserved = true;
  // Linux 6.1 explores both sides of a repeated null check on PTR_TO_MEM,
  // even after the first check proved the reservation non-null. Keep that
  // first result as a scalar so later ownership checks cannot leak a reference.
  barrier_var(reserved);
  return reserved;
}

// The caller must have checked the reservation with ringbuf_reserved().
static __always_inline void use_pktbuf(struct rb_item* item, enum rb_item_type type, __u64 buf) {
  if (!buf) {
    bpf_ringbuf_discard(item, 0);
    return;
  }
  item->type = type;
  item->pktbuf = buf;
  bpf_ringbuf_submit(item, 0);
}

#define _log_a(_0, _1, _2, _3, N, ...) _##N
#define _log_b_0() (__u64[0]){}, 0
#define _log_b_1(_a) (__u64[1]){(__u64)(_a)}, sizeof(__u64)
#define _log_b_2(_a, _b) (__u64[2]){(__u64)(_a), (__u64)(_b)}, 2 * sizeof(__u64)
#define _log_b_3(_a, _b, _c) (__u64[3]){(__u64)(_a), (__u64)(_b), (__u64)(_c)}, 3 * sizeof(__u64)
#define _log_c(...) _log_a(__VA_ARGS__, 3, 2, 1, 0)
#define _log_d(_x, _y) _x##_y
#define _log_e(_x, _y) _log_d(_x, _y)
#define _log_f(_str, _size, _fmt, ...)  \
  bpf_snprintf((_str), (_size), (_fmt), \
               _log_e(_log_b, _log_c(_0 __VA_OPT__(, ) __VA_ARGS__))(__VA_ARGS__))

#define _log_rbprintf(_l, _fmt, ...)                                                         \
  ({                                                                                         \
    struct rb_item* item = bpf_ringbuf_reserve(&mimic_rb, sizeof(*item), 0);                 \
    if (likely(item)) {                                                                      \
      item->type = RB_ITEM_LOG_EVENT;                                                        \
      item->log_event.level = (_l);                                                          \
      item->log_event.type = LOG_MSG;                                                        \
      _log_f(item->log_event.info.msg, sizeof(item->log_event.info.msg), _fmt, __VA_ARGS__); \
      bpf_ringbuf_submit(item, 0);                                                           \
    }                                                                                        \
  })

#define log_error(fmt, ...) \
  if (likely(LOG_ALLOW_ERROR)) _log_rbprintf(LOG_ERROR, fmt, ##__VA_ARGS__)
#define log_warn(fmt, ...) \
  if (likely(LOG_ALLOW_WARN)) _log_rbprintf(LOG_WARN, fmt, ##__VA_ARGS__)
#define log_info(fmt, ...) \
  if (likely(LOG_ALLOW_INFO)) _log_rbprintf(LOG_INFO, fmt, ##__VA_ARGS__)
#define log_debug(fmt, ...) \
  if (unlikely(LOG_ALLOW_DEBUG)) _log_rbprintf(LOG_DEBUG, fmt, ##__VA_ARGS__)
#define log_trace(fmt, ...) \
  if (unlikely(LOG_ALLOW_TRACE)) _log_rbprintf(LOG_TRACE, fmt, ##__VA_ARGS__)

static inline bool ipv4_is_fragment(const struct iphdr* ipv4) {
  const __u16 more_fragments = 0x2000, offset_mask = 0x1fff;
  return ipv4->frag_off & htons(more_fragments | offset_mask);
}

static inline bool ipv4_is_non_first_fragment(const struct iphdr* ipv4) {
  const __u16 offset_mask = 0x1fff;
  return ipv4->frag_off & htons(offset_mask);
}

static inline bool ipv6_is_ext(__u8 nexthdr) {
  switch (nexthdr) {
    case IPPROTO_HOPOPTS:
    case IPPROTO_ROUTING:
    case IPPROTO_FRAGMENT:
    case IPPROTO_DSTOPTS:
    case IPPROTO_MH: return true;
    default: return false;
  }
}

// Walk only directly accessible headers. Callers validate the declared payload
// length after matching the ports. BIG TCP can have a zero length here.
static __always_inline __u8* ipv6_transport_proto(struct ipv6hdr* ipv6, void* data_end,
                                                  __u32* ext_len, bool tc_csum) {
  __u8* next = &ipv6->nexthdr;
  __u32 len = 0;
  for (int i = 0; i < 8 && ipv6_is_ext(*next); i++) {
    // act_csum stops at fragment (including atomic) and mobility headers.
    if (tc_csum && (*next == IPPROTO_FRAGMENT || *next == IPPROTO_MH)) break;
    struct ipv6_opt_hdr* opt = (void*)(ipv6 + 1) + len;
    if ((void*)opt + 8 > data_end) return NULL;
    if (*next == IPPROTO_FRAGMENT) {
      struct frag_hdr* frag = (void*)opt;
      // Leave fragmented datagrams unchanged. An atomic fragment's reserved
      // byte reads as hdrlen 0, giving the correct fixed length of eight bytes.
      if (frag->frag_off || frag->reserved) break;
    }
    len += (opt->hdrlen + 1) << 3;
    next = &opt->nexthdr;
  }
  *ext_len = len;
  return next;
}

// Keep the two bounds separate. GCC otherwise checks len - 1, leaving
// the original helper argument without an upper bound in the verifier.
static __always_inline bool valid_copy_len(__u32 len) {
  if (!len) return false;
  barrier_var(len);
  return len <= MAX_RESERVE_LEN;
}

// Call only after checking len != 0. The barrier keeps Clang from folding
// the clamp into that check. With len < 1 here, Clang 16 can still emit code
// that leaves the lower bound at zero on Linux 6.1 and 6.6.
static __always_inline __u32 nonzero_len(__u32 len) {
  barrier_var(len);
  return len < 2 ? 1 : len;
}

#endif  // MIMIC_BPF_MIMIC_H
