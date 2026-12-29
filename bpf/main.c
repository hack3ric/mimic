#include "vmlinux.h"

#include <bpf/bpf_helpers.h>

#include "common/conn_update.h"
#include "common/defs.h"
#include "common/try.h"
#include "main.h"

int log_verbosity;
enum link_type link_type;
__aligned_u64 icmp_last_tstamp;

struct mimic_filters_map mimic_filters SEC(".maps");
struct mimic_conns_map mimic_conns SEC(".maps");
struct mimic_rb_map mimic_rb SEC(".maps");

// Invoked only through BPF_PROG_RUN, never attached to an interface.
SEC("tc")
int update_conn(struct __sk_buff* skb) {
  struct conn_update update;
  if (bpf_skb_load_bytes(skb, 0, &update, sizeof(update))) return 0;
  struct connection* conn = bpf_map_lookup_elem(&mimic_conns, &update.key);
  if (!conn) return 0;
  bpf_spin_lock(&conn->lock);
  bool applied = conn_apply_update(conn, &update);
  bpf_spin_unlock(&conn->lock);
  return applied;
}

int send_ctrl_packet(struct conn_tuple* conn, __be32 flags, __u32 seq, __u32 ack_seq,
                     __u32 window) {
  if (!conn) return -1;
  struct rb_item* item = bpf_ringbuf_reserve(&mimic_rb, sizeof(*item), 0);
  if (!item) return -1;
  item->type = RB_ITEM_SEND_OPTIONS;
  item->send_options = (struct send_options){
    .conn = *conn,
    .flags = flags,
    .seq = seq,
    .ack_seq = ack_seq,
    .window = window,
  };
  bpf_ringbuf_submit(item, 0);
  return 0;
}

__hidden int store_packet(struct __sk_buff* skb, __u32 pkt_off, struct conn_tuple* key) {
  int retcode;
  __u32 data_len = skb->len - pkt_off;
  if (unlikely(!key || data_len > MAX_PACKET_SIZE)) return TC_ACT_SHOT;

  bool has_remainder = data_len % SEGMENT_SIZE;
  __u32 segments = data_len / SEGMENT_SIZE + has_remainder;
  __u32 alloc_size = sizeof(struct rb_item) + segments * SEGMENT_SIZE;
  struct bpf_dynptr ptr = {};
  if (unlikely(bpf_ringbuf_reserve_dynptr(&mimic_rb, alloc_size, 0, &ptr) < 0))
    cleanup(TC_ACT_SHOT);

  struct rb_item* item = bpf_dynptr_data(&ptr, 0, sizeof(*item));
  if (unlikely(!item)) cleanup(TC_ACT_SHOT);
  item->type = RB_ITEM_STORE_PACKET;
  item->store_packet.conn_key = *key;
  item->store_packet.len = data_len;

  char* packet = NULL;
  __u32 offset = 0, i = 0;
  for (; i < segments - has_remainder; i++) {
    if (i > MAX_PACKET_SIZE / SEGMENT_SIZE + 1) break;
    offset = i * SEGMENT_SIZE;
    packet = bpf_dynptr_data(&ptr, sizeof(*item) + offset, SEGMENT_SIZE);
    if (!packet) cleanup(TC_ACT_SHOT);
    if (bpf_skb_load_bytes(skb, pkt_off + offset, packet, SEGMENT_SIZE) < 0) cleanup(TC_ACT_SHOT);
  }
  if (has_remainder) {
    offset = i * SEGMENT_SIZE;
    __u32 copy_len = data_len % SEGMENT_SIZE;
    if (copy_len > 0) {
      // Keep the upper-bound check and nonzero clamp separate. Clang 20+
      // otherwise folds them into a range check Linux 6.1 cannot propagate.
      barrier_var(copy_len);
      if (copy_len < SEGMENT_SIZE) {
        copy_len = nonzero_len(copy_len);
        packet = bpf_dynptr_data(&ptr, sizeof(*item) + offset, SEGMENT_SIZE);
        if (!packet) cleanup(TC_ACT_SHOT);
        if (bpf_skb_load_bytes(skb, pkt_off + offset, packet, copy_len) < 0) cleanup(TC_ACT_SHOT);
      }
    }
  }
  bpf_ringbuf_submit_dynptr(&ptr, 0);
  return TC_ACT_UNSPEC;
cleanup:
  bpf_ringbuf_discard_dynptr(&ptr, 0);
  return retcode;
}

__hidden int send_icmp_unreach(struct xdp_md* xdp, __u32 pkt_off, __u32 quote_len,
                               struct conn_tuple* key) {
  int retcode;
  if (unlikely(!key || quote_len > ICMPV6_MAX_QUOTE)) return -1;
  barrier_var(quote_len);
  if (unlikely(quote_len == 0)) return -1;

  bool has_remainder = quote_len % SEGMENT_SIZE;
  __u32 segments = quote_len / SEGMENT_SIZE + has_remainder;
  __u32 alloc_size = sizeof(struct rb_item) + segments * SEGMENT_SIZE;
  struct bpf_dynptr ptr = {};
  if (unlikely(bpf_ringbuf_reserve_dynptr(&mimic_rb, alloc_size, 0, &ptr) < 0)) cleanup(-1);

  struct rb_item* item = bpf_dynptr_data(&ptr, 0, sizeof(*item));
  if (unlikely(!item)) cleanup(-1);
  item->type = RB_ITEM_SEND_ICMP_UNREACH;
  item->icmp_unreach.conn_key = *key;
  item->icmp_unreach.len = quote_len;

  char* packet = NULL;
  __u32 offset = 0, i = 0;
  for (; i < segments - has_remainder; i++) {
    if (i > ICMPV6_MAX_QUOTE / SEGMENT_SIZE + 1) break;
    offset = i * SEGMENT_SIZE;
    packet = bpf_dynptr_data(&ptr, sizeof(*item) + offset, SEGMENT_SIZE);
    if (!packet) cleanup(-1);
    if (bpf_xdp_load_bytes(xdp, pkt_off + offset, packet, SEGMENT_SIZE) < 0) cleanup(-1);
  }
  if (has_remainder) {
    offset = i * SEGMENT_SIZE;
    __u32 copy_len = quote_len % SEGMENT_SIZE;
    if (copy_len > 0) {
      // Keep the upper-bound check and nonzero clamp separate. Clang 20+
      // otherwise folds them into a range check Linux 6.1 cannot propagate.
      barrier_var(copy_len);
      if (copy_len < SEGMENT_SIZE) {
        copy_len = nonzero_len(copy_len);
        packet = bpf_dynptr_data(&ptr, sizeof(*item) + offset, SEGMENT_SIZE);
        if (!packet) cleanup(-1);
        if (bpf_xdp_load_bytes(xdp, pkt_off + offset, packet, copy_len) < 0) cleanup(-1);
      }
    }
  }
  bpf_ringbuf_submit_dynptr(&ptr, 0);
  return 0;
cleanup:
  bpf_ringbuf_discard_dynptr(&ptr, 0);
  return retcode;
}

char _license[] SEC("license") = "GPL";
