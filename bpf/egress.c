#include "vmlinux.h"

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "common/checksum.h"
#include "common/defs.h"
#include "common/try.h"
#include "main.h"

// Extend socket buffer and move n bytes from front to back.
static inline int mangle_data(struct __sk_buff* skb, __u32 offset, __u32 padding_len) {
  __u32 data_len = skb->len - offset;
  size_t reserve_len = TCP_UDP_HEADER_DIFF + padding_len;
  try_shot(bpf_skb_change_tail(skb, skb->len + reserve_len, 0));
  __u32 buf[(MAX_RESERVE_LEN + 3) / 4] = {};
  __u32 copy_len = min(data_len, reserve_len);

  if (likely(valid_copy_len(copy_len))) {
    copy_len = nonzero_len(copy_len);
    try_shot(bpf_skb_load_bytes(skb, offset, buf, copy_len));
    try_shot(bpf_skb_store_bytes(skb, skb->len - copy_len, buf, copy_len, 0));
  }

  if (padding_len > 0) {
    padding_len = nonzero_len(padding_len);
    padding_len = min(padding_len, (__u32)MAX_PADDING_LEN);

    for (size_t i = 0; i < (padding_len + 3) / 4; i++) buf[i] = bpf_get_prandom_u32();
    try_shot(bpf_skb_store_bytes(skb, offset + TCP_UDP_HEADER_DIFF, buf, padding_len, 0));
  }

  return TC_ACT_OK;
}

static inline void update_tcp_header(struct tcphdr* tcp, __u16 tcp_payload_len, __u32 seq,
                                     __u32 ack_seq, __u16 window) {
  tcp->seq = htonl(seq);
  tcp->ack_seq = htonl(ack_seq);
  tcp_flag_word(tcp) = 0;
  tcp->doff = 5;
  tcp->window = htons(window);
  tcp->ack = true;
  tcp->psh = tcp_payload_len < 2;
  tcp->urg_ptr = 0;
}

SEC("action")
int egress_handler(struct __sk_buff* skb) {
  struct iphdr* ipv4 = NULL;
  struct ipv6hdr* ipv6 = NULL;
  __u8* ipv6_proto = NULL;
  __u32 l2_end, ip_end, ip_len = 0, transport_len = 0, ip_proto = 0;

  switch (link_type) {
    case LINK_ETH:
      l2_end = ETH_HLEN;
      decl_continue(struct ethhdr, eth, 0, skb);
      __u16 eth_proto = ntohs(eth->h_proto);
      switch (eth_proto) {
        case ETH_P_IP: redecl_shot(struct iphdr, ipv4, l2_end, skb); break;
        case ETH_P_IPV6: redecl_shot(struct ipv6hdr, ipv6, l2_end, skb); break;
        default: return MIMIC_TC_CONTINUE;
      }
      break;
    case LINK_NONE:
      l2_end = 0;
      redecl_continue(struct iphdr, ipv4, l2_end, skb);
      switch (ipv4->version) {
        case 4: break;
        case 6:
          ipv4 = NULL;
          redecl_continue(struct ipv6hdr, ipv6, 0, skb);
          break;
        default: return MIMIC_TC_CONTINUE;
      }
      break;
    default: return TC_ACT_SHOT;
  }

  if (ipv4) {
    if (ipv4_is_fragment(ipv4)) return MIMIC_TC_CONTINUE;
    __u32 ip_hdr_len = ipv4->ihl << 2;
    __u32 tot_len = ntohs(ipv4->tot_len);
    if (ip_hdr_len < sizeof(*ipv4) || tot_len < ip_hdr_len) return TC_ACT_SHOT;
    ip_end = l2_end + ip_hdr_len;
    ip_len = tot_len;
    transport_len = tot_len - ip_hdr_len;
    ip_proto = ipv4->protocol;
  } else if (ipv6) {
    __u32 ext_len;
    ipv6_proto = ipv6_transport_proto(ipv6, skb_data_end(skb), &ext_len, true);
    if (!ipv6_proto) return TC_ACT_SHOT;
    ip_proto = *ipv6_proto;
    ip_end = l2_end + sizeof(*ipv6) + ext_len;
    ip_len = ntohs(ipv6->payload_len);
    transport_len = ip_len - ext_len;
  }

  if (ip_proto != IPPROTO_UDP) return MIMIC_TC_CONTINUE;
  decl_continue(struct udphdr, udp, ip_end, skb);

  __u64 tstamp = bpf_ktime_get_boot_ns();

  struct filter_settings* settings = matches_whitelist(QUARTET_UDP);
  if (!settings) return MIMIC_TC_CONTINUE;
  __u16 udp_len = ntohs(udp->len);
  if (udp_len < sizeof(*udp) || udp_len > transport_len || ip_end + udp_len > skb->len)
    return TC_ACT_SHOT;
  struct conn_tuple conn_key = gen_conn_key(QUARTET_UDP);
  struct connection* conn = bpf_map_lookup_elem(&mimic_conns, &conn_key);
  if (unlikely(!conn)) {
    if (settings->handshake.interval == 0) return TC_ACT_UNSPEC;  // passive mode
    struct connection conn_value = conn_init(settings, tstamp);
    // Another CPU may already have created the connection.
    bpf_map_update_elem(&mimic_conns, &conn_key, &conn_value, BPF_NOEXIST);
    conn = try_p_shot(bpf_map_lookup_elem(&mimic_conns, &conn_key));
  }

  __u16 payload_len = udp_len - sizeof(*udp);
  __u32 seq = 0, ack_seq = 0, padding;
  __u32 random = bpf_get_prandom_u32();

  bpf_spin_lock(&conn->lock);
  if (unlikely(conn->retiring)) {
    bpf_spin_unlock(&conn->lock);
    return TC_ACT_SHOT;
  }
  if (likely(conn->state == CONN_ESTABLISHED)) {
    padding = conn_padding(conn, conn->seq, conn->ack_seq);
    if (unlikely(ip_len + TCP_UDP_HEADER_DIFF + padding > 0xffff)) {
      bpf_spin_unlock(&conn->lock);
      return TC_ACT_SHOT;
    }
    if (conn->peer_window < DEFAULT_WINDOW / 2) {
      // Peer window (lower bound) reaches threshold, sending window probe every 10ms.
      // In extreme cases, drop packets before the window complete fills up.
      if (time_diff(MILISECOND, tstamp, conn->wprobe_tstamp) >= 10) {
        bool critical = conn->peer_window < payload_len + padding;
        __be32 flags = TCP_FLAG_ACK | TCP_GARBAGE_BYTE | conn_max_window(conn);
        seq = conn->seq;
        ack_seq = conn->ack_seq;
        if (critical && conn->wprobe_tstamp)
          seq -= 1;
        else
          conn->seq += 1;
        conn->wprobe_tstamp = tstamp;
        bpf_spin_unlock(&conn->lock);
        // TODO: send control packet directly by mangling current packet when "critical". Wonder if
        // this would have any effect though.
        send_ctrl_packet(&conn_key, flags, seq, ack_seq, conn->window);
        if (critical) return TC_ACT_UNSPEC;
        bpf_spin_lock(&conn->lock);
        if (unlikely(conn->retiring || conn->state != CONN_ESTABLISHED)) {
          bpf_spin_unlock(&conn->lock);
          return TC_ACT_SHOT;
        }
        // The probe advanced seq, and ack_seq may have changed while unlocked.
        padding = conn_padding(conn, conn->seq, conn->ack_seq);
        if (unlikely(ip_len + TCP_UDP_HEADER_DIFF + padding > 0xffff)) {
          bpf_spin_unlock(&conn->lock);
          return TC_ACT_SHOT;
        }
      }
      if (conn->peer_window < payload_len + padding) {
        bpf_spin_unlock(&conn->lock);
        return TC_ACT_UNSPEC;
      }
    }
    conn->peer_window -= payload_len + padding;
    seq = conn->seq;
    ack_seq = conn->ack_seq;
    conn->seq += payload_len + padding;
  } else {
    if (conn->state == CONN_IDLE) {
      __u32 cooldown = conn_cooldown(conn);
      if (cooldown && time_diff(SECOND, tstamp, conn->retry_tstamp) < cooldown) {
        bpf_spin_unlock(&conn->lock);
        return TC_ACT_UNSPEC;
      }
      // An idle connection may have outlived its original filter settings.
      if (settings->handshake.interval == 0) {
        bpf_spin_unlock(&conn->lock);
        return TC_ACT_UNSPEC;
      }
      conn->settings = *settings;
      conn->state = CONN_SYN_SENT;
      seq = conn->seq = random;
      conn->seq += 1;
      ack_seq = conn->ack_seq = 0;
      conn->retry_tstamp = conn->reset_tstamp = tstamp;
      conn->initiator = true;
      __u32 window = conn->window;
      bpf_spin_unlock(&conn->lock);
      log_conn(LOG_CONN_INIT, &conn_key);
      send_ctrl_packet(&conn_key, TCP_FLAG_SYN | (conn->settings.max_window ? TCP_MAX_WINDOW : 0),
                       seq, ack_seq, window);
    } else {
      bpf_spin_unlock(&conn->lock);
    }

    // Seed the UDP checksum for userspace to finish before replaying the packet.
    __u32 pseudo = IPPROTO_UDP + udp_len;
    if (ipv4) {
      pseudo += u32_fold(ntohl(ipv4->saddr));
      pseudo += u32_fold(ntohl(ipv4->daddr));
    } else if (ipv6) {
      for (int i = 0; i < 8; i++) {
        pseudo += ntohs(ipv6->saddr.in6_u.u6_addr16[i]);
        pseudo += ntohs(ipv6->daddr.in6_u.u6_addr16[i]);
      }
    }
    udp->check = htons(~csum_fold(pseudo));
    return store_packet(skb, ip_end, &conn_key);
  }
  // Actual window field in TCP header
  __u16 window = conn->settings.max_window ? 0xffff : (conn->window >> WINDOW_SCALE);
  bpf_spin_unlock(&conn->lock);

  size_t reserve_len = TCP_UDP_HEADER_DIFF + padding;
  if (ipv4) {
    __be16 old_len = ipv4->tot_len;
    __be16 new_len = htons(ntohs(old_len) + reserve_len);
    ipv4->tot_len = new_len;
    ipv4->protocol = IPPROTO_TCP;

    int off = l2_end + IPV4_CSUM_OFF;
    try_shot(bpf_l3_csum_replace(skb, off, old_len, new_len, 2));
    try_shot(bpf_l3_csum_replace(skb, off, htons(IPPROTO_UDP), htons(IPPROTO_TCP), 2));
  } else if (ipv6) {
    ipv6->payload_len = htons(ntohs(ipv6->payload_len) + reserve_len);
    *ipv6_proto = IPPROTO_TCP;
  }

  try_tc(mangle_data(skb, ip_end + sizeof(*udp), padding));
  decl_shot(struct tcphdr, tcp, ip_end, skb);
  update_tcp_header(tcp, payload_len, seq, ack_seq, window);

  log_tcp(false, &conn_key, tcp, payload_len);

  tcp->check = 0;
  // Only converted packets continue to the TCP checksum action.
  return TC_ACT_PIPE;
}
