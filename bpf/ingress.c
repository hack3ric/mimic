#include "vmlinux.h"

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "common/checksum.h"
#include "common/defs.h"
#include "common/try.h"
#include "main.h"

#ifdef MIMIC_USE_LIBXDP
#include <xdp/xdp_helpers.h>
struct {
  __uint(priority, 5);
  __uint(XDP_PASS, 1);
} XDP_RUN_CONFIG(mimic_xdp);
#endif

// Move back n bytes, shrink socket buffer and restore data.
//
// XXX: Not handling TCP options appended by middleboxes
static inline int restore_data(struct xdp_md* xdp, __u16 offset, __u32 buf_len, __be32* csum_diff,
                               __u32 padding_len) {
  size_t reserve_len = TCP_UDP_HEADER_DIFF + padding_len;
  __u8 buf[MAX_RESERVE_LEN + 4] = {};
  __u16 data_len = buf_len - offset - padding_len;
  __u32 copy_len = min(data_len, reserve_len);

  if (padding_len > 0) {
    padding_len = nonzero_len(padding_len);
    padding_len = min(padding_len, (__u32)MAX_PADDING_LEN);

    try_drop(bpf_xdp_load_bytes(xdp, offset, buf, padding_len));
    *csum_diff = bpf_csum_diff((__be32*)buf, round_to_mul(padding_len, 4), NULL, 0, *csum_diff);
    // The rounded checksum lengths can include bytes beyond a short payload.
    __builtin_memset(buf, 0, sizeof(buf));
  }

  if (likely(valid_copy_len(copy_len))) {
    copy_len = nonzero_len(copy_len);
    try_drop(bpf_xdp_load_bytes(xdp, buf_len - copy_len, buf + 1, copy_len));
    try_drop(bpf_xdp_store_bytes(xdp, offset - TCP_UDP_HEADER_DIFF, buf + 1, copy_len));

    // Fix checksum when moved bytes does not align with u16 boundaries
    if (max(data_len, reserve_len) % 2 != 0) {
      __u32 l = min(round_to_mul(copy_len, 4), MAX_RESERVE_LEN);
      *csum_diff = bpf_csum_diff((__be32*)buf, l + 4, (__be32*)(buf + 1), l, *csum_diff);
    }
  }

  try_drop(bpf_xdp_adjust_tail(xdp, -(int)reserve_len));
  return XDP_PASS;
}

static __always_inline __u32 next_ack_seq(struct tcphdr* tcp, __u16 payload_len) {
  return ntohl(tcp->seq) + payload_len + tcp->syn;
}

static __always_inline void advance_ack_seq(struct connection* conn, struct tcphdr* tcp,
                                            __u16 payload_len) {
  __u32 ack = next_ack_seq(tcp, payload_len);
  if ((__s32)(ack - conn->ack_seq) > 0) conn->ack_seq = ack;
}

// Track ACKs on all established traffic so a keepalive reply cannot count the
// same progress twice. Signed differences handle sequence number wraparound.
static __always_inline bool advance_peer_ack(struct connection* conn, const struct tcphdr* tcp) {
  __u32 ack = ntohl(tcp->ack_seq);
  if (!tcp->ack || (__s32)(ack - conn->peer_ack_seq) <= 0 || (__s32)(ack - conn->seq) > 0)
    return false;
  conn->peer_ack_seq = ack;
  return true;
}

struct tcp_options {
  __u16 mss;
  __u8 wscale;
  // more fields may be added in the future
};

struct tcp_options_ctx {
  __u8 buf[40];
  __u32 len, offset;
  struct tcp_options opt;
  int ret;
};

static long read_tcp_option(__u32 index, void* data) {
  UNUSED(index);
  struct tcp_options_ctx* ctx = data;
  __u32 i = ctx->offset;
  if (i >= ctx->len) return 1;
  if (unlikely(i > sizeof(ctx->buf) - 1)) goto invalid;

  __u8 kind = ctx->buf[i];
  if (kind == 0) return 1;  // end of option list
  if (kind == 1) {          // no-op
    ctx->offset = i + 1;
    return 0;
  }

  // Keep range checks intact for older verifiers.
  barrier_var(i);
  if (unlikely(i > sizeof(ctx->buf) - 2)) goto invalid;
  __u8 len = ctx->buf[i + 1];
  if (len < 2 || i + len > ctx->len) goto invalid;

  barrier_var(i);
  switch (kind) {
    case 2:  // MSS
      if (unlikely(i > sizeof(ctx->buf) - 4 || len != 4)) goto invalid;
      ctx->opt.mss = (ctx->buf[i + 2] << 8) + ctx->buf[i + 3];
      break;
    case 3:  // window scale
      if (unlikely(i > sizeof(ctx->buf) - 3 || len != 3 || ctx->buf[i + 2] > 14)) goto invalid;
      ctx->opt.wscale = ctx->buf[i + 2];
      break;
  }
  ctx->offset = i + len;
  return 0;

invalid:
  ctx->ret = XDP_DROP;
  return 1;
}

static inline int read_tcp_options(struct xdp_md* xdp, struct tcphdr* tcp, __u32 ip_end,
                                   struct tcp_options* opt) {
  // The TCP header is at most 60 bytes, including its 20-byte fixed part.
  struct tcp_options_ctx ctx = {.ret = XDP_PASS};
  __u32 len = (tcp->doff << 2) - sizeof(*tcp);
  if (unlikely(len > sizeof(ctx.buf)))  // TCP options too large
    return XDP_DROP;
  else if (len == 0)  // prevent zero-sized read
    return XDP_PASS;

  ctx.len = len;
  len = nonzero_len(len);
  try_drop(bpf_xdp_load_bytes(xdp, ip_end + sizeof(*tcp), ctx.buf, len));
  try_drop(bpf_loop(sizeof(ctx.buf), read_tcp_option, &ctx, 0));
  *opt = ctx.opt;
  return ctx.ret;
}

static __always_inline bool icmp_addrs_valid(const struct iphdr* ipv4, const struct ipv6hdr* ipv6) {
  if (ipv4) {
    __u32 saddr = ntohl(ipv4->saddr);
    __u32 daddr = ntohl(ipv4->daddr);
    // Reject unspecified (0.0.0.0/8), multicast (224.0.0.0/4) and reserved/broadcast (240.0.0.0/4).
    if ((saddr >> 24) == 0 || (daddr >> 24) == 0) return false;
    if ((saddr >> 28) >= 0xe || (daddr >> 28) >= 0xe) return false;
    return true;
  }
  if (ipv6) {
    if (ipv6->saddr.s6_addr8[0] == 0xff || ipv6->daddr.s6_addr8[0] == 0xff) return false;
    if ((ipv6->saddr.s6_addr32[0] | ipv6->saddr.s6_addr32[1] | ipv6->saddr.s6_addr32[2] |
         ipv6->saddr.s6_addr32[3]) == 0)
      return false;
    if ((ipv6->daddr.s6_addr32[0] | ipv6->daddr.s6_addr32[1] | ipv6->daddr.s6_addr32[2] |
         ipv6->daddr.s6_addr32[3]) == 0)
      return false;
    return true;
  }
  return false;
}

// Fixed 1/s rate limit across all CPUs before reserving ring buffer space.
static __always_inline bool icmp_rate_limit(__u64 now) {
  __u64 last = *(volatile __u64*)&icmp_last_tstamp;
  if (last && time_diff(SECOND, now, last) < 1) return false;
  return __sync_val_compare_and_swap(&icmp_last_tstamp, last, now) == last;
}

static __always_inline int handle_ingress_udp(struct xdp_md* xdp, struct iphdr* ipv4,
                                              struct ipv6hdr* ipv6, __u32 l2_end, __u32 ip_end,
                                              __u32 ip_len, __u32 hdr_len, bool l2_mcast,
                                              bool is_frag) {
  decl_pass(struct udphdr, udp, ip_end, xdp);
  struct filter_settings* settings = matches_whitelist(QUARTET_UDP_IN);
  if (!settings) return XDP_PASS;

  if (settings->ingress_udp == INGRESS_UDP_PASS) return XDP_PASS;
  if (settings->ingress_udp != INGRESS_UDP_ICMP || is_frag) return XDP_DROP;

  if ((ipv4 && hdr_len < sizeof(*ipv4)) || hdr_len > ip_len) return XDP_DROP;
  __u32 transport_len = ip_len - hdr_len;
  __u16 udp_len = ntohs(udp->len);
  if (udp_len < sizeof(*udp) || udp_len > transport_len ||
      ip_end + transport_len > bpf_xdp_get_buff_len(xdp))
    return XDP_DROP;

  // RFC 1122 / RFC 4443: never reply to broadcast, multicast, or unspecified addresses.
  if (l2_mcast || !icmp_addrs_valid(ipv4, ipv6)) return XDP_DROP;

  __u64 tstamp = bpf_ktime_get_boot_ns();
  if (!icmp_rate_limit(tstamp)) return XDP_DROP;

  __u32 quote_len = ipv4 ? min(ip_len, (__u32)ICMPV4_MAX_QUOTE)
                         : min((__u32)sizeof(*ipv6) + ip_len, (__u32)ICMPV6_MAX_QUOTE);
  struct conn_tuple conn_key = gen_conn_key(QUARTET_UDP_IN);
  send_icmp_unreach(xdp, l2_end, quote_len, &conn_key);
  return XDP_DROP;
}

SEC("xdp.frags")
int ingress_handler(struct xdp_md* xdp) {
  struct iphdr* ipv4 = NULL;
  struct ipv6hdr* ipv6 = NULL;
  __u8* ipv6_proto = NULL;
  __u32 l2_end, ip_end, ip_len, hdr_len;
  __u8 l4_proto = 0;
  bool l2_mcast = false, is_frag = false;

  switch (link_type) {
    case LINK_ETH:
      l2_end = ETH_HLEN;
      decl_pass(struct ethhdr, eth, 0, xdp);
      l2_mcast = eth->h_dest[0] & 1;
      __u16 eth_proto = ntohs(eth->h_proto);
      switch (eth_proto) {
        case ETH_P_IP: redecl_pass(struct iphdr, ipv4, l2_end, xdp); break;
        case ETH_P_IPV6: redecl_pass(struct ipv6hdr, ipv6, l2_end, xdp); break;
        default: return XDP_PASS;
      }
      break;
    case LINK_NONE:
      l2_end = 0;
      redecl_pass(struct iphdr, ipv4, l2_end, xdp);
      switch (ipv4->version) {
        case 4: break;
        case 6:
          ipv4 = NULL;
          redecl_pass(struct ipv6hdr, ipv6, 0, xdp);
          break;
        default: return XDP_PASS;
      }
      break;
    default: return XDP_PASS;
  }

  if (ipv4) {
    l4_proto = ipv4->protocol;
    if (l4_proto == IPPROTO_TCP) {
      if (ipv4_is_fragment(ipv4)) return XDP_PASS;
    } else if (l4_proto == IPPROTO_UDP) {
      if (ipv4_is_non_first_fragment(ipv4)) return XDP_PASS;
      is_frag = ipv4_is_fragment(ipv4);
    } else {
      return XDP_PASS;
    }
    hdr_len = ipv4->ihl << 2;
    // Keep the port lookup outside the fixed header. Reject a short IHL only after a match.
    ip_end = l2_end + max(hdr_len, sizeof(*ipv4));
    ip_len = ntohs(ipv4->tot_len);
  } else if (ipv6) {
    ipv6_proto = ipv6_transport_proto(ipv6, xdp_data_end(xdp), &hdr_len, false);
    if (!ipv6_proto) return XDP_PASS;
    ip_end = l2_end + sizeof(*ipv6) + hdr_len;
    ip_len = ntohs(ipv6->payload_len);
    if (*ipv6_proto == IPPROTO_TCP || *ipv6_proto == IPPROTO_UDP) {
      l4_proto = *ipv6_proto;
    } else if (*ipv6_proto == IPPROTO_FRAGMENT) {
      decl_pass(struct frag_hdr, frag, ip_end, xdp);
      if ((ntohs(frag->frag_off) & 0xfff8) != 0 || frag->nexthdr != IPPROTO_UDP) return XDP_PASS;
      is_frag = true;
      hdr_len += sizeof(*frag);
      ip_end += sizeof(*frag);
      l4_proto = IPPROTO_UDP;
    } else {
      return XDP_PASS;
    }
  } else {
    return XDP_PASS;
  }

  if (l4_proto == IPPROTO_UDP)
    return handle_ingress_udp(xdp, ipv4, ipv6, l2_end, ip_end, ip_len, hdr_len, l2_mcast, is_frag);

  decl_pass(struct tcphdr, tcp, ip_end, xdp);
  struct filter_settings* settings = matches_whitelist(QUARTET_TCP);
  if (!settings) return XDP_PASS;

  if ((ipv4 && hdr_len < sizeof(*ipv4)) || hdr_len > ip_len) return XDP_DROP;
  __u32 transport_len = ip_len - hdr_len;
  __u32 tcp_hdr_len = tcp->doff << 2;
  if (tcp_hdr_len < sizeof(*tcp) || tcp_hdr_len > transport_len ||
      ip_end + transport_len > bpf_xdp_get_buff_len(xdp))
    return XDP_DROP;
  __u32 payload_len = transport_len - tcp_hdr_len;

  struct conn_tuple conn_key = gen_conn_key(QUARTET_TCP);
  log_tcp(true, &conn_key, tcp, payload_len);
  struct connection* conn = bpf_map_lookup_elem(&mimic_conns, &conn_key);

  struct tcp_options opt = {};
  if (tcp->syn) try_xdp(read_tcp_options(xdp, tcp, ip_end, &opt));

  // XXX: handle matched packets regardless of their checksum. To verify checksum in XDP, loops have
  // to be used, and it is very hard to make verifier happy with variable-length loops. So we just
  // leave the verifying process to the kernel, since invalid packets will remain invalid after
  // processing.

  __u64 pktbuf = 0;
  __u64 tstamp = bpf_ktime_get_boot_ns();

  // Quick path for RST and FIN
  if (unlikely(tcp->rst || tcp->fin)) {
    if (conn) {
      __u32 cooldown;
      struct rb_item* pktbuf_item = reserve_pktbuf(conn);
      bool have_pktbuf_item = ringbuf_reserved(pktbuf_item);
      bpf_spin_lock(&conn->lock);
      if (unlikely(conn->retiring || (conn->pktbuf && !have_pktbuf_item))) {
        bpf_spin_unlock(&conn->lock);
        if (have_pktbuf_item) bpf_ringbuf_discard(pktbuf_item, 0);
        return XDP_DROP;
      }
      swap(pktbuf, conn->pktbuf);
      conn_reset(conn, tstamp);
      cooldown = conn_cooldown_display(conn);
      bpf_spin_unlock(&conn->lock);
      if (have_pktbuf_item) use_pktbuf(pktbuf_item, RB_ITEM_FREE_PKTBUF, pktbuf);
      if (tcp->rst) {
        log_destroy(&conn_key, DESTROY_RECV_RST, cooldown);
      } else {
        send_ctrl_packet(&conn_key, TCP_FLAG_RST, ntohl(tcp->ack_seq), 0, 0);
        log_destroy(&conn_key, DESTROY_RECV_FIN, cooldown);
      }
    }
    return XDP_DROP;
  }

  if (unlikely(!conn)) {
    if (!tcp->syn || tcp->ack) {
      send_ctrl_packet(&conn_key, TCP_FLAG_RST, ntohl(tcp->ack_seq), 0, 0);
      return XDP_DROP;
    }
    struct connection conn_value = conn_init(settings, tstamp);
    bpf_map_update_elem(&mimic_conns, &conn_key, &conn_value, BPF_NOEXIST);
    conn = try_p_drop(bpf_map_lookup_elem(&mimic_conns, &conn_key));
  }

  bool ack_advanced;
  bool refresh_stale = true, will_send_ctrl_packet = true, will_drop = true, newly_estab = false;

  __be32 flags = 0;
  __u32 seq = 0, ack_seq = 0, cooldown = 0, padding = 0, window;
  __u32 random = bpf_get_prandom_u32();

  struct rb_item *ctrl_item = NULL, *pktbuf_item = NULL;
  bool have_ctrl_item = false, have_pktbuf_item = false;
  if (conn->pktbuf) {
    // The handshake ACK must reach userspace before buffered packets are sent.
    ctrl_item = bpf_ringbuf_reserve(&mimic_rb, sizeof(*ctrl_item), 0);
    have_ctrl_item = ringbuf_reserved(ctrl_item);
    if (have_ctrl_item) {
      pktbuf_item = bpf_ringbuf_reserve(&mimic_rb, sizeof(*pktbuf_item), 0);
      have_pktbuf_item = ringbuf_reserved(pktbuf_item);
      if (!have_pktbuf_item) {
        bpf_ringbuf_discard(ctrl_item, 0);
        have_ctrl_item = false;
      }
    }
  }
  bpf_spin_lock(&conn->lock);
  // Recheck under the lock: userspace may have installed a buffer after the
  // reservation check. Leave it attached until a release event can be queued.
  if (unlikely(conn->retiring || (conn->pktbuf && !have_pktbuf_item))) {
    bpf_spin_unlock(&conn->lock);
    if (have_ctrl_item) bpf_ringbuf_discard(ctrl_item, 0);
    if (have_pktbuf_item) bpf_ringbuf_discard(pktbuf_item, 0);
    return XDP_DROP;
  }

  if (unlikely(tcp->syn && conn->state == CONN_ESTABLISHED)) {
    if (ntohl(tcp->seq) != conn->peer_isn ||
        (tcp->ack && (!conn->initiator || ntohl(tcp->ack_seq) != conn->local_isn + 1)))
      goto fsm_error;
    // The handshake already completed. Only the initiator needs to repeat its ACK.
    will_send_ctrl_packet = conn->initiator;
    flags = TCP_FLAG_ACK | conn_max_window(conn);
    seq = conn->seq;
    ack_seq = conn->ack_seq;
    goto unlock;
  }

  // Incoming traffic == activity
  conn->retry_tstamp = conn->reset_tstamp = tstamp;

  // Update peer window against newest segment
  if (conn->ack_seq == 0 || (__s32)(ntohl(tcp->seq) - conn->ack_seq) >= 0) {
    // SYN and SYN-ACK always advertise an unscaled window (RFC 7323 §2.2).
    conn->peer_window = ntohs(tcp->window) << (tcp->syn ? 0 : conn->peer_wscale);
    conn->wprobe_tstamp = 0;
  }

  if (conn->state == CONN_IDLE && tcp->syn && !tcp->ack) conn->settings = *settings;
  flags |= conn_max_window(conn);
  switch (conn->state) {
    case CONN_IDLE:
      if (likely(tcp->syn && !tcp->ack)) {
        conn->state = CONN_SYN_RECV;
        conn->initiator = false;
        flags |= TCP_FLAG_SYN | TCP_FLAG_ACK;
        seq = conn->local_isn = random;
        conn->seq = seq + 1;
        conn->peer_isn = ntohl(tcp->seq);
        ack_seq = conn->ack_seq = next_ack_seq(tcp, payload_len);
        conn->peer_mss = opt.mss;
        conn->peer_wscale = opt.wscale;
      } else {
        goto fsm_error;
      }
      break;

    case CONN_SYN_RECV:
      if (likely(tcp->syn && !tcp->ack)) {
        __u32 new_ack_seq = next_ack_seq(tcp, payload_len);
        if (unlikely(new_ack_seq != conn->ack_seq)) goto fsm_error;
        flags |= TCP_FLAG_SYN | TCP_FLAG_ACK;
        seq = conn->seq - 1;
        ack_seq = new_ack_seq;
        conn->peer_mss = opt.mss;
        conn->peer_wscale = opt.wscale;
      } else if (likely(!tcp->syn && tcp->ack)) {
        will_send_ctrl_packet = false;
        conn->state = CONN_ESTABLISHED;
        conn->ack_seq = next_ack_seq(tcp, payload_len);
        conn->cooldown_mul = 0;
        newly_estab = true;
        swap(pktbuf, conn->pktbuf);
      } else {
        goto fsm_error;
      }
      break;

    case CONN_SYN_SENT:
      if (likely(tcp->syn)) {
        conn->local_isn = conn->seq - 1;
        conn->peer_isn = ntohl(tcp->seq);
        flags |= TCP_FLAG_ACK;
        if (likely(tcp->ack)) {
          // 3-way handshake
          conn->state = CONN_ESTABLISHED;
          conn->cooldown_mul = 0;
          newly_estab = true;
          swap(pktbuf, conn->pktbuf);
        } else {
          // Simultaneous open a.k.a. 4-way handshake
          conn->state = CONN_SYN_RECV;
        }
        seq = conn->seq;
        ack_seq = conn->ack_seq = next_ack_seq(tcp, payload_len);
        conn->peer_mss = opt.mss;
        conn->peer_wscale = opt.wscale;
        conn->window = DEFAULT_WINDOW;
      } else {
        goto fsm_error;
      }
      break;

    br_likely case CONN_ESTABLISHED:
      ack_advanced = advance_peer_ack(conn, tcp);
      if (!tcp->psh && payload_len < 2 && (__s32)(ntohl(tcp->seq) - conn->ack_seq) < 0) {
        // Received keepalive (including one overtaken by newer data) or a retransmitted window
        // probe; reply with ACK.
        //
        // XXX: There's a trivial edge case where the last transmitted data packet from peer is lost
        // and `conn->ack_seq` is not updated. In this case keepalive packets are indistinguishable
        // and connection will simply reset after peer's maximum keepalive tries reached. I guess
        // it's fine.
        flags |= TCP_FLAG_ACK;
        refresh_stale = false;
        seq = conn->seq;
        ack_seq = conn->ack_seq;
      } else if (conn->keepalive_sent && !tcp->psh && payload_len == 0) {
        // An empty UDP datagram carries PSH even while a keepalive is pending.
        will_send_ctrl_packet = false;
        refresh_stale = ack_advanced;
        conn->keepalive_sent = false;
      } else if (!tcp->psh && payload_len == 1) {
        // Received window probe; send window update
        advance_ack_seq(conn, tcp, 1);
        ack_seq = conn->ack_seq;
        flags |= TCP_FLAG_ACK;
        seq = conn->seq;
        conn->window = DEFAULT_WINDOW;
      } else if (!tcp->psh && payload_len == 0) {
        // Empty segment without PSH will be treated as control packet (window update)
        will_send_ctrl_packet = false;
      } else br_likely {
        padding = conn_padding(conn, ntohl(tcp->seq), ntohl(tcp->ack_seq));
        if (unlikely(payload_len < padding)) {
          will_send_ctrl_packet = false;
          refresh_stale = false;
          break;
        }
        will_send_ctrl_packet = will_drop = false;
        advance_ack_seq(conn, tcp, payload_len);
        __u32 upper_bound = DEFAULT_WINDOW / 2;
        __u32 lower_bound = DEFAULT_WINDOW / 4;
        if (random % (upper_bound - lower_bound) + lower_bound >= conn->window) {
          will_send_ctrl_packet = true;
          flags |= TCP_FLAG_ACK;
          seq = conn->seq;
          ack_seq = conn->ack_seq;
          conn->window = DEFAULT_WINDOW;
        }
        conn->window -= payload_len;
      }
      break;

    br_unlikely default:
    fsm_error:
      flags = TCP_FLAG_RST;
      // An idle tuple has no live sequence, just like a missing map entry.
      seq = conn->state == CONN_IDLE && tcp->ack ? ntohl(tcp->ack_seq) : conn->seq;
      swap(pktbuf, conn->pktbuf);
      conn_reset(conn, tstamp);
      cooldown = conn_cooldown_display(conn);
      break;
  }
  if (newly_estab) conn->peer_ack_seq = conn->seq;
  if (refresh_stale) conn->stale_tstamp = tstamp;

unlock:
  window = conn->window;
  bpf_spin_unlock(&conn->lock);

  if (flags & TCP_FLAG_SYN && flags & TCP_FLAG_ACK) log_conn(LOG_CONN_ACCEPT, &conn_key);
  if (will_send_ctrl_packet) {
    if (flags & TCP_FLAG_RST) window = 0;
    if (have_ctrl_item) {
      ctrl_item->type = RB_ITEM_SEND_OPTIONS;
      ctrl_item->send_options = (struct send_options){
        .conn = conn_key, .flags = flags, .seq = seq, .ack_seq = ack_seq, .window = window};
      bpf_ringbuf_submit(ctrl_item, 0);
    } else {
      send_ctrl_packet(&conn_key, flags, seq, ack_seq, window);
    }
  } else if (have_ctrl_item) {
    bpf_ringbuf_discard(ctrl_item, 0);
  }
  if (unlikely(flags & TCP_FLAG_RST)) {
    log_destroy(&conn_key, DESTROY_INVALID, cooldown);
  } else if (newly_estab) {
    log_conn(LOG_CONN_ESTABLISH, &conn_key);
  }
  if (have_pktbuf_item)
    use_pktbuf(pktbuf_item, newly_estab ? RB_ITEM_CONSUME_PKTBUF : RB_ITEM_FREE_PKTBUF, pktbuf);
  if (will_drop) return XDP_DROP;

  size_t reserve_len = TCP_UDP_HEADER_DIFF + padding;
  if (ipv4) {
    __be16 old_len = ipv4->tot_len;
    __be16 new_len = htons(ntohs(old_len) - reserve_len);
    ipv4->tot_len = new_len;
    ipv4->protocol = IPPROTO_UDP;

    __u32 ipv4_csum = (__u16)~ntohs(ipv4->check);
    // Subtract in one's complement so a borrow wraps at 16 bits.
    ipv4_csum += (__u16)~reserve_len;
    ipv4_csum += IPPROTO_UDP - IPPROTO_TCP;
    ipv4->check = htons(csum_fold(ipv4_csum));
  } else if (ipv6) {
    ipv6->payload_len = htons(ntohs(ipv6->payload_len) - reserve_len);
    *ipv6_proto = IPPROTO_UDP;
  }

  struct tcphdr old_tcp = *tcp;
  old_tcp.check = 0;
  __u32 csum = (__u16)~ntohs(tcp->check);

  __be32 csum_diff = 0;
  try_xdp(restore_data(xdp, ip_end + sizeof(*tcp), ip_end + transport_len, &csum_diff, padding));
  decl_drop(struct udphdr, udp, ip_end, xdp);
  csum += u32_fold(ntohl(csum_diff));

  __u16 udp_len = transport_len - reserve_len;
  udp->len = htons(udp_len);

  udp->check = 0;
  csum_diff = bpf_csum_diff((__be32*)&old_tcp, sizeof(old_tcp), (__be32*)udp, sizeof(*udp), 0);
  csum += u32_fold(ntohl(csum_diff));

  __be16 oldlen = htons(transport_len);
  struct ph_part old_ph = {.protocol = IPPROTO_TCP, .len = oldlen};
  struct ph_part new_ph = {.protocol = IPPROTO_UDP, .len = udp->len};
  csum_diff = bpf_csum_diff((__be32*)&old_ph, sizeof(old_ph), (__be32*)&new_ph, sizeof(new_ph), 0);
  csum += u32_fold(ntohl(csum_diff));

  udp->check = htons(csum_fold(csum));
  if (udp->check == 0) udp->check = 0xffff;

  return XDP_PASS;
}
