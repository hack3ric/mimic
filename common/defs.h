#ifndef MIMIC_COMMON_DEFS_H
#define MIMIC_COMMON_DEFS_H

#ifdef MIMIC_BPF
// clang-format off
#include "bpf/vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
// clang-format on
#else
#include <linux/bpf.h>
#include <linux/types.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#define min(x, y)       \
  ({                    \
    typeof(x) _x = (x); \
    typeof(y) _y = (y); \
    _x < _y ? _x : _y;  \
  })
#define max(x, y)       \
  ({                    \
    typeof(x) _x = (x); \
    typeof(y) _y = (y); \
    _x < _y ? _y : _x;  \
  })
#define cmp(x, y)          \
  ({                       \
    typeof(x) _x = (x);    \
    typeof(y) _y = (y);    \
    (_x > _y) - (_x < _y); \
  })

#define sizeof_array(arr) (sizeof(arr) / sizeof(arr[0]))
#define round_to_mul(val, mul)                                 \
  ({                                                           \
    typeof(val) _val = (val);                                  \
    typeof(mul) _mul = (mul);                                  \
    (_val % _mul == 0) ? _val : (_val + (_mul - _val % _mul)); \
  })

#define swap(x, y)   \
  ({                 \
    typeof(x) t = x; \
    x = y;           \
    y = t;           \
  })

#if __GNUC__ >= 11 || __clang_major__ >= 17
#if __has_c_attribute(fallthrough)
#define fallthrough [[fallthrough]]
#elif __has_c_attribute(clang::fallthrough)
#define fallthrough [[clang::fallthrough]]
#else
#define fallthrough
#endif
#else
#define fallthrough
#endif

#ifndef unlikely
#define unlikely(expr) __builtin_expect(!!(expr), 0)
#endif
#ifndef likely
#define likely(expr) __builtin_expect(!!(expr), 1)
#endif

#if __clang_major__ >= 17
#if __has_c_attribute(clang::unlikely)
#define br_unlikely [[clang::unlikely]]
#else
#define br_unlikely
#endif
#if __has_c_attribute(clang::likely)
#define br_likely [[clang::likely]]
#else
#define br_likely
#endif
#else
#define br_unlikely
#define br_likely
#endif

#define UNUSED(x) (void)(x)

// BPF aligns 64-bit integers to 8 bytes, but i386 and some other 32-bit ABIs
// align them to 4. Use this for 64-bit fields of structures shared with BPF.
#ifndef __aligned_u64
#define __aligned_u64 __u64 __attribute__((aligned(8)))
#endif

// Pin the layout of a structure shared between the CLI and BPF programs.
#define ASSERT_LAYOUT(type, size, align)                               \
  _Static_assert(sizeof(type) == (size), "size of " #type " differs"); \
  _Static_assert(_Alignof(type) == (align), "alignment of " #type " differs")
#define ASSERT_OFFSET(type, field, off) \
  _Static_assert(__builtin_offsetof(type, field) == (off), "offset of " #field " differs")

// act_bpf maps unknown return values to TC_ACT_UNSPEC, continuing to later filters.
// Returning TC_ACT_UNSPEC directly selects our configured default, TC_ACT_STOLEN.
#define MIMIC_TC_CONTINUE (-2)

#ifdef MIMIC_BPF

// Some missing declaration of vmlinux.h

#define htons bpf_htons
#define htonl bpf_htonl
#define ntohs bpf_ntohs
#define ntohl bpf_ntohl

#define AF_INET 2
#define AF_INET6 10

// defined in linux/pkt_cls.h
#define TC_ACT_UNSPEC (-1)
#define TC_ACT_OK 0
#define TC_ACT_RECLASSIFY 1
#define TC_ACT_SHOT 2
#define TC_ACT_PIPE 3
#define TC_ACT_STOLEN 4
#define TC_ACT_QUEUED 5
#define TC_ACT_REPEAT 6
#define TC_ACT_REDIRECT 7

// defined in linux/if_ether.h
#define ETH_HLEN 14       /* Total octets in header. */
#define ETH_DATA_LEN 1500 /* Max. octets in payload	*/
#define ETH_P_IP 0x0800   /* Internet Protocol packet	*/
#define ETH_P_IPV6 0x86DD /* IPv6 over bluebook	*/

// defined in linux/tcp.h
#ifndef tcp_flag_word
#define tcp_flag_word(tp) (((union tcp_word_hdr*)(tp))->words[3])
#endif

#define IPPROTO_HOPOPTS 0
#define IPPROTO_ROUTING 43
#define IPPROTO_FRAGMENT 44
#define IPPROTO_ICMPV6 58
#define IPPROTO_NONE 59
#define IPPROTO_DSTOPTS 60
#define IPPROTO_MH 135

#define s6_addr8 in6_u.u6_addr8
#define s6_addr16 in6_u.u6_addr16
#define s6_addr32 in6_u.u6_addr32

#else

// Cleanup utilities

static inline void closep(int* fd) {
  if (*fd >= 0) close(*fd);
}
static inline void fclosep(FILE** file) {
  if (*file) fclose(*file);
}
static inline void freep(void** ptr) {
  if (*ptr) free(*ptr);
}
static inline void freestrp(char** ptr) { freep((void*)ptr); }

#define raii(f) __attribute__((__cleanup__(f)))

#endif  // MIMIC_BPF

// max: "[%pI6]:%d\0"
#define IP_PORT_MAX_LEN (INET6_ADDRSTRLEN + 2 + 5 + 1)
// max: "remote=[%pI6]:%d\0"
#define FILTER_FMT_MAX_LEN (8 + INET6_ADDRSTRLEN + 2 + 5 + 1)

// Mainly used for limiting loop counts
#define MAX_PACKET_SIZE 10000

#define MAX_PADDING_LEN 16
#define PADDING_RANDOM (-127)

// Used for reading packet data in bulk
#define SEGMENT_SIZE 64

// RFC 1812 §4.3.2.3 (576 - 20 IPv4 - 8 ICMP) and RFC 4443 §3.1 (1280 - 40 IPv6 - 8 ICMPv6).
#define ICMPV4_MAX_QUOTE 548
#define ICMPV6_MAX_QUOTE 1232

// Value of window size should be calculated from:
//   2 * 1000 * speed (MB/s) * latency (ms)
// This ensures window probe packets have time to reach to peer before the window fills up, even if
// the data flows completely *one-sided*. (Two-sided traffic such as TCP in a tunnel should
// constantly refresh the window)
//
// The default value is slightly larger than that of when speed = 1 Gb/s (125 MB/s) and latency =
// 200 ms. This is huge (~54.5 MB) and probably could be slower for a lot of other scenarios, but it
// should be a good default and works in most cases.
//
// TODO: make window configurable
#define INIT_WINDOW 0xffff
#define DEFAULT_WINDOW 0x3400000
#define WINDOW_SCALE 12
#define MAX_WINDOW_SCALE 14

#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
enum {
  TCP_FLAGS_MASK = 0x00ff0000,
  TCP_GARBAGE_BYTE = 0x01000000,
  TCP_MAX_WINDOW = 0x02000000,
};
#else
enum {
  TCP_FLAGS_MASK = 0x0000ff00,
  TCP_GARBAGE_BYTE = 0x00000001,
  TCP_MAX_WINDOW = 0x00000002,
};
#endif

// Reserved for gettext use in the future.
//
// On eBPF, these markers are just for convenience, so that I can get a comprehensive list of texts.
// In the future, logging should be rewritten so that eBPF should only send structurized information
// and let userspace call gettext.
#ifndef MIMIC_BPF
// #define _(text) text
static inline __attribute__((__format_arg__(1))) const char* _(const char* text) { return text; }
#define gettext(text) _(text)
#endif
#define N_(text) text

// IP representation utilities

static const struct in6_addr IP_ANY = {};
static const struct in6_addr IPV4_ANY = {.s6_addr16 = {0, 0, 0, 0, 0, 0xffff, 0, 0}};
static const struct in6_addr IPV6_ANY = {};

static inline int ip_proto(const struct in6_addr* ip) {
  if (ip->s6_addr32[0] == 0 && ip->s6_addr32[1] == 0 && ip->s6_addr32[2] == htonl(0xffff))
    return AF_INET;
  else
    return AF_INET6;
}

static inline void* ip_buf(struct in6_addr* ip) {
  if (ip_proto(ip) == AF_INET)
    return &ip->s6_addr32[3];
  else
    return ip;
}

static inline const void* ip_buf_const(const struct in6_addr* ip) {
  if (ip_proto(ip) == AF_INET)
    return &ip->s6_addr32[3];
  else
    return ip;
}

static inline struct in6_addr ipv4_mapped(__be32 ipv4) {
  return (struct in6_addr){.s6_addr32 = {0, 0, htonl(0xffff), ipv4}};
}

static inline struct in6_addr ip_from_buf(int family, void* buf) {
  if (family == AF_INET)
    return ipv4_mapped(*(__be32*)buf);
  else
    return *(struct in6_addr*)buf;
}

static inline bool ip_is_wildcard(const struct in6_addr* ip) {
  return __builtin_memcmp(ip, &IPV4_ANY, sizeof(*ip)) == 0 ||
         __builtin_memcmp(ip, &IPV6_ANY, sizeof(*ip)) == 0;
}

// Reserve one entry for the defaults belonging to this filter set.
#define WHITELIST_ENTRIES (65536 + 1)

struct filter {
  enum { O_LOCAL, O_REMOTE, O_SETTINGS } origin : 16;
  __u16 port;
  struct in6_addr ip;
};

enum ingress_udp {
  INGRESS_UDP_PASS,
  INGRESS_UDP_DROP,
  INGRESS_UDP_ICMP,
};

static inline const char* ingress_udp_str(enum ingress_udp action) {
  switch (action) {
    case INGRESS_UDP_PASS: return "pass";
    case INGRESS_UDP_DROP: return "drop";
    case INGRESS_UDP_ICMP: return "icmp";
    default: return "(unknown)";
  }
}

// clang-format off
struct filter_settings {
  union {
    struct {
      union { struct filter_handshake {
        union {
          struct { __s16 interval, retry; };
          struct { __s16 i, r; };
          __s16 array[2];
        };
      } handshake, h; };
      union { struct filter_keepalive {
        union {
          struct { __s16 time, interval, retry, stale; };
          struct { __s16 t, i, r, s; };
          __s16 array[4];
        };
      } keepalive, k; };
      __s16 padding;
      __s16 max_window;
      __s16 ingress_udp;
    };
    __s16 array[9];
  };
};
// clang-format on

struct filter_info {
  bool from_wildcard;
  char host[127];
  struct filter_settings settings;
};

#define DEFAULT_COOLDOWN 5
#define MAX_COOLDOWN_MUL 3  // max 5 << (3 + 1) = 40s

static const struct filter_settings DEFAULT_SETTINGS = {
  .handshake.array = {2, 3},
  .keepalive.array = {180, 10, 3, 600},
  .padding = 0,
  .max_window = false,
  .ingress_udp = INGRESS_UDP_DROP,
};

static const struct filter_settings FALLBACK_SETTINGS = {
  .array = {-1, -1, -1, -1, -1, -1, -1, -1, -1},
};

static inline void filter_settings_apply(struct filter_settings* local,
                                         const struct filter_settings* global) {
  for (size_t i = 0; i < sizeof_array(local->array); i++)
    if (local->array[i] == -1) local->array[i] = global->array[i];
}

enum link_type {
  LINK_UNKNOWN,
  LINK_ETH,
  LINK_NONE,
};

static inline const char* link_type_str(enum link_type link) {
  switch (link) {
    case LINK_ETH: return "eth";
    case LINK_NONE: return "none";
    case LINK_UNKNOWN:
    default: return "(unknown)";
  }
}

struct conn_tuple {
  __u16 local_port, remote_port;
  struct in6_addr local, remote;
};

struct connection {
  struct bpf_spin_lock lock;
  __u32 seq, ack_seq;
  __u32 window, peer_window;

  struct {
    enum conn_state {
      CONN_IDLE,
      CONN_SYN_SENT,
      CONN_SYN_RECV,
      CONN_ESTABLISHED,
    } state;
    __u8 cooldown_mul;
    bool keepalive_sent;
    bool initiator;
    bool retiring;
  };

  struct {
    struct filter_settings settings;
    __u16 peer_mss;
    __u8 peer_wscale;
    __u32 peer_ack_seq;
  };

  __aligned_u64 retry_tstamp, reset_tstamp, stale_tstamp;
  __aligned_u64 wprobe_tstamp;
  __aligned_u64 pktbuf;
  __u32 local_isn, peer_isn;  // Initial sequence numbers for recognizing handshake retries.
};

static __always_inline struct connection conn_init(const struct filter_settings* settings,
                                                   __u64 tstamp) {
  struct connection conn = {.window = 0xffff};
  __builtin_memcpy(&conn.settings, settings, sizeof(*settings));
  conn.retry_tstamp = conn.reset_tstamp = conn.stale_tstamp = tstamp;
  conn.wprobe_tstamp = 0;
  return conn;
}

static __always_inline void conn_reset(struct connection* conn, __u64 tstamp) {
  if (conn->initiator && conn->state != CONN_IDLE && conn->cooldown_mul < MAX_COOLDOWN_MUL)
    conn->cooldown_mul += 1;
  conn->state = CONN_IDLE;
  conn->seq = conn->ack_seq = conn->peer_ack_seq = 0;
  // conn->pktbuf should be swapped out prior
  conn->window = DEFAULT_WINDOW;
  conn->peer_mss = 0;
  conn->peer_wscale = 0;
  conn->keepalive_sent = false;
  conn->retry_tstamp = conn->reset_tstamp = conn->stale_tstamp = tstamp;
  conn->wprobe_tstamp = 0;
}

static __always_inline __u32 conn_cooldown(struct connection* conn) {
  return conn->cooldown_mul ? DEFAULT_COOLDOWN * (1 << (conn->cooldown_mul - 1)) : 0;
}

static __always_inline __u32 conn_cooldown_display(struct connection* conn) {
  return conn->initiator ? conn_cooldown(conn) : 0;
}

static __always_inline __u32 conn_padding(struct connection* conn, __u32 seq, __u32 ack_seq) {
  return conn->settings.padding == PADDING_RANDOM ? (seq + ack_seq) % 11
                                                  : (__u32)conn->settings.padding;
}

static __always_inline __be32 conn_max_window(struct connection* conn) {
  return conn->settings.max_window ? TCP_MAX_WINDOW : 0;
}

#define SECOND 1000000000ull
#define MILISECOND 1000000ull

// Count only complete units so a timeout cannot fire before its deadline.
static __always_inline __u64 time_diff(__u64 unit, __u64 now, __u64 start) {
  return now > start ? (now - start) / unit : 0;
}

struct send_options {
  struct conn_tuple conn;
  __be32 flags;
  __u32 seq, ack_seq;
  __u32 window;
};

struct log_event {
  enum log_level {
    LOG_ERROR,
    LOG_WARN,
    LOG_INFO,
    LOG_DEBUG,
    LOG_TRACE,
  } level : 4;
  enum log_type {
    LOG_CONN_INIT,
    LOG_CONN_ACCEPT,
    LOG_CONN_ESTABLISH,
    LOG_CONN_DESTROY,
    LOG_PKT_SEND_TCP,
    LOG_PKT_RECV_TCP,
    LOG_MSG,
  } type : 4;
  union log_info {
    struct {
      struct conn_tuple conn;
      union {
        struct {
          __u16 len, flags;
          __u32 seq, ack_seq;
        };
        struct {
          enum destroy_type {
            DESTROY_RECV_RST,
            DESTROY_RECV_FIN,
            DESTROY_TIMED_OUT,
            DESTROY_INVALID,
          } destroy_type;
          __u32 cooldown;
        };
      };
    };
    char msg[52];
  } info;
};

extern struct log_event _e;
_Static_assert(sizeof(_e.info) == sizeof(_e.info.msg),
               "message length should match its parent union");

struct rb_item {
  enum rb_item_type {
    RB_ITEM_LOG_EVENT,
    RB_ITEM_SEND_OPTIONS,
    RB_ITEM_STORE_PACKET,
    RB_ITEM_CONSUME_PKTBUF,
    RB_ITEM_FREE_PKTBUF,
    RB_ITEM_SEND_ICMP_UNREACH,
  } type;
  union {
    struct log_event log_event;
    struct send_options send_options;
    struct {
      struct conn_tuple conn_key;
      __u16 len;
    } store_packet;
    struct {
      struct conn_tuple conn_key;
      __u16 len;
    } icmp_unreach;
    __aligned_u64 pktbuf;
  };
  // additional buffer follows
};

// Map keys and values, ring buffer records and the .bss section must match.
ASSERT_LAYOUT(struct filter, 20, 4);
ASSERT_OFFSET(struct filter, ip, 4);
ASSERT_LAYOUT(struct filter_settings, 18, 2);
ASSERT_LAYOUT(struct filter_info, 146, 2);
ASSERT_OFFSET(struct filter_info, settings, 128);
ASSERT_LAYOUT(struct conn_tuple, 36, 4);
ASSERT_LAYOUT(struct connection, 104, 8);
ASSERT_OFFSET(struct connection, settings, 28);
ASSERT_OFFSET(struct connection, peer_ack_seq, 52);
ASSERT_OFFSET(struct connection, retry_tstamp, 56);
ASSERT_OFFSET(struct connection, pktbuf, 88);
ASSERT_OFFSET(struct connection, peer_isn, 100);
ASSERT_LAYOUT(struct send_options, 52, 4);
ASSERT_LAYOUT(struct log_event, 56, 4);
ASSERT_OFFSET(struct log_event, info, 4);
ASSERT_LAYOUT(struct rb_item, 64, 8);
ASSERT_OFFSET(struct rb_item, log_event, 8);
ASSERT_OFFSET(struct rb_item, store_packet.len, 44);
ASSERT_OFFSET(struct rb_item, icmp_unreach.len, 44);
ASSERT_OFFSET(struct rb_item, pktbuf, 8);
ASSERT_LAYOUT(enum link_type, 4, 4);

#endif  // MIMIC_COMMON_DEFS_H
