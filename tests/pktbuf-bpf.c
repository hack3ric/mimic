#include <arpa/inet.h>
#include <assert.h>
#include <bpf/bpf.h>
#include <linux/if_ether.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <netinet/ip.h>
#include <stdio.h>
#include <stdlib.h>

#include "common/checksum.h"
#include "common/defs.h"
#include "src/bpf_skel.h"
#include "src/conn_update.h"
#include "src/whitelist.h"

#define TEST_PKTBUF 1234

static void check_tcp_segment(__u16* segment, size_t len, __u32 addrs) {
  __u32 pseudo = addrs + IPPROTO_TCP + len;
  // BPF_PROG_TEST_RUN stops before act_csum. Complete the segment for the XDP round trip.
  __u16* check = &segment[offsetof(struct tcphdr, check) / sizeof(*segment)];
  assert(*check == 0);
  *check = htons(csum_fold(pseudo + calc_csum(segment, len)));
  assert(csum_fold(pseudo + calc_csum(segment, len)) == 0);
}

static unsigned int releases;
static unsigned int control_packets;
static struct send_options last_control;
static bool expect_control;
static enum rb_item_type release_type;

static int handle_event(void* ctx, void* data, size_t len) {
  UNUSED(ctx);
  assert(len >= sizeof(struct rb_item));
  struct rb_item* item = data;
  if (item->type == RB_ITEM_SEND_OPTIONS) {
    control_packets++;
    last_control = item->send_options;
  }
  if (item->type == RB_ITEM_CONSUME_PKTBUF || item->type == RB_ITEM_FREE_PKTBUF) {
    if (expect_control) assert(control_packets > 0);
    assert(item->pktbuf == TEST_PKTBUF);
    releases++;
    release_type = item->type;
  }
  return 0;
}

static void test_length_bounds(struct mimic_bpf* skel, const struct conn_tuple* key) {
  int fd = bpf_map__fd(skel->maps.mimic_conns);
  int ingress = bpf_program__fd(skel->progs.ingress_handler);
  int egress = bpf_program__fd(skel->progs.egress_handler);

  struct connection base = conn_init(&DEFAULT_SETTINGS, 0), got;
  base.state = CONN_ESTABLISHED;
  base.seq = 10;
  base.ack_seq = 100;
  base.window = DEFAULT_WINDOW;
  base.peer_window = DEFAULT_WINDOW;
  base.settings.padding = 8;

  struct {
    struct ethhdr eth;
    struct iphdr ip;
    struct tcphdr tcp;
    __u8 data[10];
  } __attribute__((packed)) rx = {
    .eth.h_proto = htons(ETH_P_IP),
    .ip = {.version = 4,
           .ihl = 5,
           .protocol = IPPROTO_TCP,
           .saddr = key->remote.s6_addr32[3],
           .daddr = key->local.s6_addr32[3]},
    .tcp = {.source = htons(key->remote_port),
            .dest = htons(key->local_port),
            .doff = 5,
            .seq = htonl(100),
            .ack_seq = htonl(10),
            .ack = 1,
            .psh = 1},
  };
  struct {
    struct ethhdr eth;
    struct iphdr ip;
    struct udphdr udp;
    __u8 data[20];
  } __attribute__((packed)) out;

  // Ingress: ihl < 5, tot_len < ihl * 4, truncated buffer, and payload_len < padding.
  const struct {
    __u8 ihl;
    __u16 tot_len;
    __u32 size_in;
  } bad_rx[] = {
    {4, 40, sizeof(rx)}, {5, 16, sizeof(rx)}, {5, 60, offsetof(typeof(rx), data)},
    {5, 44, sizeof(rx)},  // payload_len = 4 < padding = 8, with trailing frame bytes.
    {5, 40, sizeof(rx)},  // payload_len = 0 < padding = 8 with PSH set.
  };
  for (size_t i = 0; i < sizeof_array(bad_rx); i++) {
    rx.ip.ihl = bad_rx[i].ihl;
    rx.ip.tot_len = htons(bad_rx[i].tot_len);
    assert(bpf_map_update_elem(fd, key, &base, BPF_ANY) == 0);
    LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &rx, .data_size_in = bad_rx[i].size_in,
                .data_out = &out, .data_size_out = sizeof(out));
    assert(bpf_prog_test_run_opts(ingress, &opts) == 0 && opts.retval == XDP_DROP);
    assert(bpf_map_lookup_elem_flags(fd, key, &got, BPF_F_LOCK) == 0);
    assert(got.ack_seq == base.ack_seq && got.window == base.window && got.stale_tstamp == 0);
  }

  // Empty control packet (PSH=0) is still accepted when padding > 0.
  rx.ip.ihl = 5;
  rx.ip.tot_len = htons(40);
  rx.tcp.psh = 0;
  assert(bpf_map_update_elem(fd, key, &base, BPF_ANY) == 0);
  LIBBPF_OPTS(bpf_test_run_opts, ctrl_opts, .data_in = &rx,
              .data_size_in = offsetof(typeof(rx), data));
  assert(bpf_prog_test_run_opts(ingress, &ctrl_opts) == 0 && ctrl_opts.retval == XDP_DROP);
  assert(bpf_map_lookup_elem_flags(fd, key, &got, BPF_F_LOCK) == 0 && got.stale_tstamp != 0);

  // Empty UDP datagram carrying exact padding restores cleanly.
  rx.ip.tot_len = htons(48);
  rx.tcp.psh = 1;
  assert(bpf_map_update_elem(fd, key, &base, BPF_ANY) == 0);
  LIBBPF_OPTS(bpf_test_run_opts, ok_opts, .data_in = &rx,
              .data_size_in = offsetof(typeof(rx), data) + 8, .data_out = &out,
              .data_size_out = sizeof(out));
  assert(bpf_prog_test_run_opts(ingress, &ok_opts) == 0 && ok_opts.retval == XDP_PASS);
  assert(ok_opts.data_size_out == offsetof(typeof(out), data) && out.ip.protocol == IPPROTO_UDP);
  assert(ntohs(out.ip.tot_len) == 28 && ntohs(out.udp.len) == sizeof(out.udp));

  // Egress: ihl < 5, tot_len < ihl * 4, udp.len < 8, udp.len > transport_len, truncated skb.
  struct {
    struct ethhdr eth;
    struct iphdr ip;
    struct udphdr udp;
    __u8 data[20];
  } __attribute__((packed)) tx = {
    .eth.h_proto = htons(ETH_P_IP),
    .ip = {.version = 4,
           .ihl = 5,
           .protocol = IPPROTO_UDP,
           .saddr = key->local.s6_addr32[3],
           .daddr = key->remote.s6_addr32[3]},
    .udp = {.source = htons(key->local_port), .dest = htons(key->remote_port)},
  };
  base.settings.padding = 0;
  const struct {
    __u8 ihl;
    __u16 tot_len, udp_len;
    __u32 size_in;
  } bad_tx[] = {
    {4, 28, 8, sizeof(tx)},
    {5, 16, 8, sizeof(tx)},
    {5, 28, 4, sizeof(tx)},
    {5, 28, 20, sizeof(tx)},
    {5, 48, 28, offsetof(typeof(tx), data)},
  };
  for (size_t i = 0; i < sizeof_array(bad_tx); i++) {
    tx.ip.ihl = bad_tx[i].ihl;
    tx.ip.tot_len = htons(bad_tx[i].tot_len);
    tx.udp.len = htons(bad_tx[i].udp_len);
    assert(bpf_map_update_elem(fd, key, &base, BPF_ANY) == 0);
    LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &tx, .data_size_in = bad_tx[i].size_in);
    assert(bpf_prog_test_run_opts(egress, &opts) == 0 && opts.retval == TC_ACT_SHOT);
    assert(bpf_map_lookup_elem_flags(fd, key, &got, BPF_F_LOCK) == 0 && got.seq == base.seq);
  }

  // Egress: drop datagrams whose expanded IPv4 tot_len would wrap past 65535.
  __u8* big = calloc(1, sizeof(struct ethhdr) + 65535);
  assert(big);
  const struct {
    __u16 tot_len;
    __s16 padding;
  } wraps[] = {{65524, 0}, {65520, 4}};
  for (size_t i = 0; i < sizeof_array(wraps); i++) {
    tx.ip.ihl = 5;
    tx.ip.tot_len = htons(wraps[i].tot_len);
    tx.udp.len = htons(wraps[i].tot_len - sizeof(tx.ip));
    memcpy(big, &tx, offsetof(typeof(tx), data));
    base.settings.padding = wraps[i].padding;
    assert(bpf_map_update_elem(fd, key, &base, BPF_ANY) == 0);
    LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = big,
                .data_size_in = sizeof(struct ethhdr) + wraps[i].tot_len);
    assert(bpf_prog_test_run_opts(egress, &opts) == 0 && opts.retval == TC_ACT_SHOT);
    assert(bpf_map_lookup_elem_flags(fd, key, &got, BPF_F_LOCK) == 0);
    assert(got.seq == base.seq && got.peer_window == base.peer_window);
  }
  free(big);
}

static void test_ipv4_fragments(struct mimic_bpf* skel, const struct conn_tuple* key,
                                bool ingress) {
  int fd = bpf_map__fd(skel->maps.mimic_conns);
  struct connection conn = conn_init(&DEFAULT_SETTINGS, 0);
  conn.state = CONN_ESTABLISHED;
  conn.peer_window = DEFAULT_WINDOW;
  assert(bpf_map_update_elem(fd, key, &conn, BPF_ANY) == 0);

  // Even the later fragment starts with bytes that look like a matching transport header.
  struct {
    struct ethhdr eth;
    struct iphdr ip;
    union {
      __u8 payload[24];
      struct udphdr udp;
      struct tcphdr tcp;
    };
  } __attribute__((packed)) pkt = {
    .eth.h_proto = htons(ETH_P_IP),
    .ip = {.version = 4, .ihl = 5, .tot_len = htons(sizeof(pkt.ip) + sizeof(pkt.payload))},
  };
  if (ingress) {
    pkt.ip.protocol = IPPROTO_TCP;
    pkt.ip.saddr = key->remote.s6_addr32[3];
    pkt.ip.daddr = key->local.s6_addr32[3];
    pkt.tcp = (struct tcphdr){
      .source = htons(key->remote_port), .dest = htons(key->local_port), .doff = 5, .ack = 1};
  } else {
    pkt.ip.protocol = IPPROTO_UDP;
    pkt.ip.saddr = key->local.s6_addr32[3];
    pkt.ip.daddr = key->remote.s6_addr32[3];
    pkt.udp = (struct udphdr){.source = htons(key->local_port),
                              .dest = htons(key->remote_port),
                              .len = htons(2 * sizeof(pkt.payload))};
  }

  int prog = bpf_program__fd(ingress ? skel->progs.ingress_handler : skel->progs.egress_handler);
  __u8 output[sizeof(pkt) + sizeof(struct tcphdr) - sizeof(struct udphdr)];
  // First fragment, final fragment (offset in eight-byte units), and an intact DF packet.
  const __u16 frag_off[] = {IP_MF, sizeof(pkt.payload) / 8, IP_DF};
  for (size_t i = 0; i < sizeof_array(frag_off); i++) {
    pkt.ip.frag_off = htons(frag_off[i]);
    if (frag_off[i] == IP_DF && !ingress) pkt.udp.len = htons(sizeof(pkt.payload));
    LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &pkt, .data_size_in = sizeof(pkt),
                .data_out = output, .data_size_out = sizeof(output));
    assert(bpf_prog_test_run_opts(prog, &opts) == 0);
    if (frag_off[i] == IP_DF) {
      assert(opts.retval == (ingress ? XDP_PASS : TC_ACT_PIPE));
      assert(output[offsetof(typeof(pkt), ip.protocol)] == (ingress ? IPPROTO_UDP : IPPROTO_TCP));
      continue;
    }
    assert(opts.retval == (ingress ? XDP_PASS : (__u32)MIMIC_TC_CONTINUE));
    assert(opts.data_size_out == sizeof(pkt) && !memcmp(output, &pkt, sizeof(pkt)));
    assert(bpf_map_lookup_elem_flags(fd, key, &conn, BPF_F_LOCK) == 0);
    assert(conn.seq == 0 && conn.ack_seq == 0 && conn.retry_tstamp == 0);
  }
}

// Take the packed header by value so calc_csum reads aligned words.
static __u16 ipv4_checksum(struct iphdr ip) { return csum_fold(calc_csum(&ip, sizeof(ip))); }

static void test_ipv4_ingress_checksum(struct mimic_bpf* skel, const struct conn_tuple* key) {
  struct connection conn = conn_init(&DEFAULT_SETTINGS, 0);
  conn.state = CONN_ESTABLISHED;
  conn.settings.padding = 8;
  int fd = bpf_map__fd(skel->maps.mimic_conns);
  struct {
    struct ethhdr eth;
    struct iphdr ip;
    struct tcphdr tcp;
    __u8 data[20];
  } __attribute__((packed, aligned(2))) pkt = {
    .eth.h_proto = htons(ETH_P_IP),
    .ip = {.version = 4,
           .ihl = 5,
           .ttl = 64,
           .tot_len = htons(sizeof(pkt) - sizeof(pkt.eth)),
           .protocol = IPPROTO_TCP,
           .saddr = key->remote.s6_addr32[3],
           .daddr = key->local.s6_addr32[3]},
    .tcp = {.source = htons(key->remote_port), .dest = htons(key->local_port), .doff = 5, .ack = 1},
  };
  typeof(pkt) output;
  // Removing 20 bytes and changing the protocol reduces the header sum by 9.
  // Vary the IP ID to exercise a borrow, exact cancellation and a positive result.
  __u16 base_id = ipv4_checksum(pkt.ip);
  const __u16 sums[] = {1, 9, 10};
  for (size_t i = 0; i < sizeof_array(sums); i++) {
    pkt.ip.id = htons(base_id + sums[i]);
    pkt.ip.check = htons(~sums[i]);
    assert(ipv4_checksum(pkt.ip) == 0);
    assert(bpf_map_update_elem(fd, key, &conn, BPF_ANY) == 0);
    LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &pkt, .data_size_in = sizeof(pkt),
                .data_out = &output, .data_size_out = sizeof(output));
    assert(bpf_prog_test_run_opts(bpf_program__fd(skel->progs.ingress_handler), &opts) == 0);
    assert(opts.retval == XDP_PASS && output.ip.protocol == IPPROTO_UDP);
    __be16 check = output.ip.check;
    output.ip.check = 0;
    assert(ntohs(check) == ipv4_checksum(output.ip));
  }
}

static void test_ipv4_disabled_checksum(struct mimic_bpf* skel, const struct conn_tuple* key) {
  struct {
    struct ethhdr eth;
    struct iphdr ip;
    struct udphdr udp;
    __u8 data[1025];
  } __attribute__((packed)) pkt = {
    .eth.h_proto = htons(ETH_P_IP),
    .ip = {.version = 4,
           .ihl = 5,
           .protocol = IPPROTO_UDP,
           .saddr = key->local.s6_addr32[3],
           .daddr = key->remote.s6_addr32[3]},
    .udp = {.source = htons(key->local_port), .dest = htons(key->remote_port), .check = 0},
  };
  for (size_t i = 0; i < sizeof(pkt.data); i++) pkt.data[i] = i + 1;

  int fd = bpf_map__fd(skel->maps.mimic_conns);
  struct connection conn = conn_init(&DEFAULT_SETTINGS, 0);
  conn.state = CONN_ESTABLISHED;
  conn.peer_window = DEFAULT_WINDOW;
  // Keep the TCP segment aligned for calc_csum.
  struct {
    __u8 headers[offsetof(typeof(pkt), udp)];
    __u16 segment[(sizeof(struct tcphdr) + sizeof(pkt.data) + MAX_PADDING_LEN + 1) / 2];
  } output;
  size_t ip_end = sizeof(output.headers);
  __u32 addrs = u32_fold(ntohl(pkt.ip.saddr)) + u32_fold(ntohl(pkt.ip.daddr));
  const struct {
    size_t payload_len, padding;
  } cases[] = {{0, 0}, {2, 7}, {44, 0}, {sizeof(pkt.data), 0}};
  for (size_t i = 0; i < sizeof_array(cases); i++) {
    conn.settings.padding = cases[i].padding;
    assert(bpf_map_update_elem(fd, key, &conn, BPF_ANY) == 0);
    size_t udp_len = sizeof(pkt.udp) + cases[i].payload_len;
    size_t tcp_len = sizeof(struct tcphdr) + cases[i].payload_len + cases[i].padding;
    pkt.ip.tot_len = htons(sizeof(pkt.ip) + udp_len);
    pkt.udp.len = htons(udp_len);
    LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &pkt, .data_size_in = ip_end + udp_len,
                .data_out = &output, .data_size_out = sizeof(output));
    assert(bpf_prog_test_run_opts(bpf_program__fd(skel->progs.egress_handler), &opts) == 0);
    assert(opts.retval == TC_ACT_PIPE && opts.data_size_out == ip_end + tcp_len);
    assert(output.headers[offsetof(typeof(pkt), ip.protocol)] == IPPROTO_TCP);
    check_tcp_segment(output.segment, tcp_len, addrs);
  }
}

static void test_ipv6_extensions(struct mimic_bpf* skel, int whitelist_fd, size_t payload_len,
                                 __s16 padding, bool probe) {
  struct conn_tuple key = {.local_port = 12001, .remote_port = 12002};
  assert(inet_pton(AF_INET6, "2001:db8::1", &key.local) == 1);
  assert(inet_pton(AF_INET6, "2001:db8::2", &key.remote) == 1);
  struct filter_info info = {.settings = DEFAULT_SETTINGS};
  struct filter f = {.origin = O_LOCAL, .ip = key.local, .port = key.local_port};
  assert(bpf_map_update_elem(whitelist_fd, &f, &info, BPF_ANY) == 0);
  f.origin = O_REMOTE;
  assert(bpf_map_update_elem(whitelist_fd, &f, &info, BPF_ANY) == 0);

  struct headers {
    struct ethhdr eth;
    struct ipv6hdr ip;
    __u8 hop[8], dest[16];
  } __attribute__((packed));
  struct {
    struct headers hdr;
    struct udphdr udp;
    __u8 data[16];
  } __attribute__((packed)) input = {
    .hdr.eth.h_proto = htons(ETH_P_IPV6),
    .hdr.ip = {.version = 6, .nexthdr = IPPROTO_HOPOPTS, .saddr = key.local, .daddr = key.remote},
    .hdr.hop = {IPPROTO_DSTOPTS, 0},
    .hdr.dest = {IPPROTO_UDP, 1},
    .udp = {.source = htons(key.local_port), .dest = htons(key.remote_port)},
    .data = "IPv6 extensions",
  };
  typeof(input) output;
  struct {
    struct headers hdr;
    struct tcphdr tcp;
    __u8 data[sizeof(input.data) + MAX_PADDING_LEN];
  } __attribute__((packed)) wire;
  size_t ext_len = sizeof(input.hdr.hop) + sizeof(input.hdr.dest);
  assert(payload_len <= sizeof(input.data));
  size_t udp_len = sizeof(input.udp) + payload_len;
  size_t input_len = sizeof(input.hdr) + udp_len;
  input.hdr.ip.payload_len = htons(ext_len + udp_len);
  input.udp.len = htons(udp_len);
  __u32 addrs =
    calc_csum(&key.local, sizeof(key.local)) + calc_csum(&key.remote, sizeof(key.remote));
  // calc_csum reads 16-bit words, but the packed frames only guarantee byte alignment.
  __u16 segment[(sizeof(wire.tcp) + sizeof(wire.data) + 1) / 2];
  memcpy(segment, (__u8*)&input + sizeof(input.hdr), udp_len);
  input.udp.check = htons(csum_fold(addrs + IPPROTO_UDP + udp_len + calc_csum(segment, udp_len)));

  int fd = bpf_map__fd(skel->maps.mimic_conns);
  struct connection conn = conn_init(&DEFAULT_SETTINGS, 0);
  conn.state = CONN_ESTABLISHED;
  conn.seq = 100;
  conn.peer_window = DEFAULT_WINDOW;
  conn.settings.padding = padding;
  // The probe consumes sequence 100, changing the padding from one byte to two.
  __u32 data_seq = conn.seq + probe;
  size_t data_len = payload_len + conn_padding(&conn, data_seq, conn.ack_seq);
  size_t tcp_len = sizeof(wire.tcp) + data_len;
  LIBBPF_OPTS(bpf_test_run_opts, tx, .data_in = &input, .data_size_in = input_len,
              .data_out = &wire, .data_size_out = sizeof(wire));
  struct connection sent;
  if (probe) {
    // A window that fit before the probe must not underflow after padding grows.
    conn.peer_window = data_len - 1;
    assert(bpf_map_update_elem(fd, &key, &conn, BPF_ANY) == 0);
    assert(bpf_prog_test_run_opts(bpf_program__fd(skel->progs.egress_handler), &tx) == 0);
    assert(tx.retval == (__u32)TC_ACT_UNSPEC);
    assert(bpf_map_lookup_elem_flags(fd, &key, &sent, BPF_F_LOCK) == 0);
    assert(sent.seq == data_seq && sent.peer_window == conn.peer_window);
    conn.peer_window = INIT_WINDOW;
    tx.data_size_out = sizeof(wire);
  }

  assert(bpf_map_update_elem(fd, &key, &conn, BPF_ANY) == 0);
  assert(bpf_prog_test_run_opts(bpf_program__fd(skel->progs.egress_handler), &tx) == 0);
  assert(tx.retval == TC_ACT_PIPE && tx.data_size_out == sizeof(wire.hdr) + tcp_len);
  assert(ntohl(wire.tcp.seq) == data_seq);
  assert(bpf_map_lookup_elem_flags(fd, &key, &sent, BPF_F_LOCK) == 0);
  assert(sent.seq == data_seq + data_len && sent.peer_window == conn.peer_window - data_len);
  assert(wire.hdr.ip.nexthdr == IPPROTO_HOPOPTS && wire.hdr.hop[0] == IPPROTO_DSTOPTS);
  assert(wire.hdr.dest[0] == IPPROTO_TCP && ntohs(wire.hdr.ip.payload_len) == ext_len + tcp_len);
  memcpy(segment, (__u8*)&wire + sizeof(wire.hdr), tcp_len);
  check_tcp_segment(segment, tcp_len, addrs);
  memcpy((__u8*)&wire + sizeof(wire.hdr), segment, tcp_len);

  // Feed the TC output to XDP on the receiving side of the same connection.
  swap(key.local, key.remote);
  swap(key.local_port, key.remote_port);
  assert(bpf_map_update_elem(fd, &key, &conn, BPF_ANY) == 0);
  LIBBPF_OPTS(bpf_test_run_opts, rx, .data_in = &wire, .data_size_in = tx.data_size_out,
              .data_out = &output, .data_size_out = sizeof(output));
  assert(bpf_prog_test_run_opts(bpf_program__fd(skel->progs.ingress_handler), &rx) == 0);
  assert(rx.retval == XDP_PASS && rx.data_size_out == input_len);
  assert(memcmp(&input, &output, input_len) == 0);
  assert(bpf_map_lookup_elem_flags(fd, &key, &conn, BPF_F_LOCK) == 0);
  assert(conn.ack_seq == data_seq + data_len);
  if (padding) return;

  // act_csum skips atomic fragments and mobility headers, even with a complete UDP payload.
  const __u8 skipped[] = {IPPROTO_FRAGMENT, IPPROTO_MH};
  for (size_t i = 0; i < sizeof_array(skipped); i++) {
    input.hdr.ip.nexthdr = skipped[i];
    tx.data_size_out = sizeof(wire);
    assert(bpf_prog_test_run_opts(bpf_program__fd(skel->progs.egress_handler), &tx) == 0);
    assert(tx.retval == (__u32)MIMIC_TC_CONTINUE && tx.data_size_out == input_len);
    assert(memcmp(&input, &wire, input_len) == 0);
  }
  // A fragment with more data to come cannot be translated in isolation.
  input.hdr.ip.nexthdr = IPPROTO_FRAGMENT;
  input.hdr.hop[3] = 1;
  tx.data_size_out = sizeof(wire);
  assert(bpf_prog_test_run_opts(bpf_program__fd(skel->progs.egress_handler), &tx) == 0);
  assert(tx.retval == (__u32)MIMIC_TC_CONTINUE && tx.data_size_out == input_len);
  assert(memcmp(&input, &wire, input_len) == 0);
}

int main(void) {
  // An invalid CO-RE target makes NO_CORE tests fail if relocations remain.
  const char* btf_path = getenv("MIMIC_TEST_BTF");
  // Older libbpf runtimes can reject a larger options struct from newer
  // headers. Advertise only the fields this test uses.
  struct bpf_object_open_opts open_opts = {
    .sz =
      offsetof(struct bpf_object_open_opts, btf_custom_path) + sizeof(open_opts.btf_custom_path),
    .btf_custom_path = btf_path && *btf_path ? btf_path : NULL,
  };
  struct mimic_bpf* skel = mimic_bpf__open_opts(&open_opts);
  assert(skel);
  skel->bss->link_type = LINK_ETH;
  skel->bss->log_verbosity = -1;
  assert(bpf_map__set_max_entries(skel->maps.mimic_rb, 4096) == 0);
  assert(mimic_bpf__load(skel) == 0);
  struct ring_buffer* rb =
    ring_buffer__new(bpf_map__fd(skel->maps.mimic_rb), handle_event, NULL, NULL);
  assert(rb);

  struct {
    struct ethhdr eth;
    struct iphdr ip;
    struct tcphdr tcp;
    __u8 options[40];
  } __attribute__((packed)) pkt = {
    .eth.h_proto = htons(ETH_P_IP),
    .ip = {.ihl = 5,
           .version = 4,
           .tot_len = htons(40),
           .protocol = IPPROTO_TCP,
           .saddr = inet_addr("192.0.2.2"),
           .daddr = inet_addr("192.0.2.1")},
    .tcp = {.source = htons(12002),
            .dest = htons(12001),
            .doff = 5,
            .seq = htonl(100),
            .ack_seq = htonl(200)},
  };
  struct conn_tuple key = {.local = ipv4_mapped(pkt.ip.daddr),
                           .remote = ipv4_mapped(pkt.ip.saddr),
                           .local_port = 12001,
                           .remote_port = 12002};
  struct filter f = {.origin = O_LOCAL, .ip = key.local, .port = key.local_port};
  struct filter_info info = {.settings = DEFAULT_SETTINGS};
  int conns_fd = bpf_map__fd(skel->maps.mimic_conns);
  int prog_fd = bpf_program__fd(skel->progs.ingress_handler);
  int whitelist_fd = whitelist_create();
  assert(whitelist_fd >= 0);
  assert(bpf_map_update_elem(whitelist_fd, &f, &info, BPF_ANY) == 0);
  assert(whitelist_activate(bpf_map__fd(skel->maps.mimic_filters), whitelist_fd) == 0);
  test_ipv4_fragments(skel, &key, false);
  test_ipv4_fragments(skel, &key, true);
  puts("BPF IPv4 fragment tests passed");
  test_length_bounds(skel, &key);
  puts("BPF packet length bounds tests passed");
  test_ipv4_ingress_checksum(skel, &key);
  puts("BPF IPv4 ingress checksum tests passed");
  test_ipv4_disabled_checksum(skel, &key);
  puts("BPF IPv4 disabled UDP checksum tests passed");
  test_ipv6_extensions(skel, whitelist_fd, 16, 0, false);
  test_ipv6_extensions(skel, whitelist_fd, 16, PADDING_RANDOM, true);
  // Odd padding longer than the payload must not affect the restored UDP checksum.
  test_ipv6_extensions(skel, whitelist_fd, 1, 3, false);
  test_ipv6_extensions(skel, whitelist_fd, 2, 7, false);
  test_ipv6_extensions(skel, whitelist_fd, 7, 15, false);
  puts("BPF IPv6 extension header and padding tests passed");
  close(whitelist_fd);
  LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &pkt,
              .data_size_in = offsetof(typeof(pkt), options));
  const struct {
    enum conn_state before, after;
    __be32 flags;
    enum rb_item_type event;
  } cases[] = {
    {CONN_SYN_SENT, CONN_ESTABLISHED, TCP_FLAG_SYN | TCP_FLAG_ACK, RB_ITEM_CONSUME_PKTBUF},
    {CONN_SYN_RECV, CONN_ESTABLISHED, TCP_FLAG_ACK, RB_ITEM_CONSUME_PKTBUF},
    {CONN_SYN_SENT, CONN_IDLE, TCP_FLAG_RST, RB_ITEM_FREE_PKTBUF},
    {CONN_SYN_RECV, CONN_IDLE, TCP_FLAG_FIN, RB_ITEM_FREE_PKTBUF},
    {CONN_IDLE, CONN_IDLE, TCP_FLAG_ACK, RB_ITEM_FREE_PKTBUF},
  };

  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
    // Access the flag word through an aligned header, then copy it into the packed packet.
    struct tcphdr tcp = pkt.tcp;
    struct connection conn = conn_init(&info.settings, 0);
    conn.state = CONN_SYN_SENT;
    conn.seq = 200;
    tcp_flag_word(&tcp) = TCP_FLAG_SYN | TCP_FLAG_ACK;
    tcp.doff = 5;
    pkt.tcp = tcp;
    // Fill the ring with control packet events, without consuming them.
    for (int i = 0; i < 100; i++) {
      assert(bpf_map_update_elem(conns_fd, &key, &conn, BPF_ANY) == 0);
      assert(bpf_prog_test_run_opts(prog_fd, &opts) == 0);
    }

    conn.state = cases[c].before;
    conn.pktbuf = TEST_PKTBUF;
    tcp_flag_word(&tcp) = cases[c].flags;
    tcp.doff = 5;
    pkt.tcp = tcp;
    assert(bpf_map_update_elem(conns_fd, &key, &conn, BPF_ANY) == 0);
    assert(bpf_prog_test_run_opts(prog_fd, &opts) == 0);
    assert(bpf_map_lookup_elem_flags(conns_fd, &key, &conn, BPF_F_LOCK) == 0);
    assert(conn.pktbuf == TEST_PKTBUF && conn.state == cases[c].before);
    assert(ring_buffer__consume(rb) >= 0);
    assert(releases == c);

    // After the consumer catches up, retrying must transfer ownership once.
    control_packets = 0;
    expect_control = cases[c].before == CONN_SYN_SENT && cases[c].after == CONN_ESTABLISHED;
    assert(bpf_prog_test_run_opts(prog_fd, &opts) == 0);
    assert(bpf_map_lookup_elem_flags(conns_fd, &key, &conn, BPF_F_LOCK) == 0);
    assert(conn.pktbuf == 0 && conn.state == cases[c].after);
    if (conn.state == CONN_ESTABLISHED) assert(conn.peer_ack_seq == 200);
    assert(ring_buffer__consume(rb) >= 0);
    assert(releases == c + 1 && release_type == cases[c].event);
  }
  puts("BPF packet buffer ownership tests passed");

  // The sender has crossed zero. Only a reply acknowledging newly sent
  // bytes should extend the stale deadline, even after a normal window update.
  struct connection sender = conn_init(&DEFAULT_SETTINGS, 0);
  sender.state = CONN_ESTABLISHED;
  sender.seq = 16;
  sender.peer_ack_seq = 0xfffffff0;
  sender.ack_seq = 100;
  const struct {
    __u32 ack, expected;
    bool keepalive, refresh;
  } acks[] = {
    {0xfffffff0, 0xfffffff0, true, false},  // Idle peer.
    {0, 0, true, true},                     // Wraparound.
    {0xffffffff, 0, true, false},           // Reordered reply.
    {8, 8, false, true},                    // Ordinary window update.
    {8, 8, true, false},                    // Already acknowledged.
    {17, 8, true, false},                   // Beyond the last byte sent.
    {16, 16, true, true},                   // All outstanding bytes acknowledged.
  };
  pkt.tcp.ack = 1;
  for (size_t i = 0; i < sizeof_array(acks); i++) {
    sender.keepalive_sent = acks[i].keepalive;
    sender.stale_tstamp = 0;
    pkt.tcp.ack_seq = htonl(acks[i].ack);
    assert(bpf_map_update_elem(conns_fd, &key, &sender, BPF_ANY) == 0);
    assert(bpf_prog_test_run_opts(prog_fd, &opts) == 0 && opts.retval == XDP_DROP);
    assert(bpf_map_lookup_elem_flags(conns_fd, &key, &sender, BPF_F_LOCK) == 0);
    assert(sender.state == CONN_ESTABLISHED && !sender.keepalive_sent);
    assert(sender.peer_ack_seq == acks[i].expected);
    assert((sender.stale_tstamp != 0) == acks[i].refresh);
  }
  puts("BPF keepalive ACK progress tests passed");

  // PSH distinguishes an empty UDP datagram from the pending keepalive reply.
  struct {
    struct ethhdr eth;
    struct iphdr ip;
    struct udphdr udp;
  } __attribute__((packed)) empty;
  sender.keepalive_sent = true;
  sender.window = DEFAULT_WINDOW;
  assert(bpf_map_update_elem(conns_fd, &key, &sender, BPF_ANY) == 0);
  pkt.tcp.psh = 1;
  LIBBPF_OPTS(bpf_test_run_opts, rx, .data_in = &pkt, .data_size_in = opts.data_size_in,
              .data_out = &empty, .data_size_out = sizeof(empty));
  assert(bpf_prog_test_run_opts(prog_fd, &rx) == 0 && rx.retval == XDP_PASS);
  assert(rx.data_size_out == sizeof(empty) && empty.ip.protocol == IPPROTO_UDP);
  assert(ntohs(empty.udp.len) == sizeof(empty.udp));
  assert(bpf_map_lookup_elem_flags(conns_fd, &key, &sender, BPF_F_LOCK) == 0);
  assert(sender.keepalive_sent);

  pkt.tcp.psh = 0;
  assert(bpf_prog_test_run_opts(prog_fd, &opts) == 0 && opts.retval == XDP_DROP);
  assert(bpf_map_lookup_elem_flags(conns_fd, &key, &sender, BPF_F_LOCK) == 0);
  assert(!sender.keepalive_sent);
  puts("BPF empty UDP during keepalive test passed");

  // Keepalives behind ack_seq (including after concurrent data overtakes them
  // across wraparound) elicit an ACK without extending stale_tstamp, while
  // reordered data must neither regress ack_seq nor be mistaken for keepalives.
  struct connection peer = conn_init(&DEFAULT_SETTINGS, 0);
  peer.state = CONN_ESTABLISHED;
  peer.seq = 50;
  peer.ack_seq = 16;
  peer.window = DEFAULT_WINDOW;
  struct {
    struct ethhdr eth;
    struct iphdr ip;
    struct tcphdr tcp;
    __u8 data[4];
  } __attribute__((packed)) seg = {
    .eth.h_proto = htons(ETH_P_IP),
    .ip = {.ihl = 5,
           .version = 4,
           .protocol = IPPROTO_TCP,
           .saddr = pkt.ip.saddr,
           .daddr = pkt.ip.daddr},
    .tcp = {.source = pkt.tcp.source, .dest = pkt.tcp.dest, .doff = 5, .ack = 1},
    .data = {'a', 'b', 'c', 'd'},
  };
  struct {
    struct ethhdr eth;
    struct iphdr ip;
    struct udphdr udp;
    __u8 data[4];
  } __attribute__((packed)) udp_out;

  // Overtaken keepalive across wraparound and repeated critical window probe.
  const struct {
    __u32 seq;
    __u16 len;
  } probes[] = {
    {15, 0},          // Ordinary keepalive (ack_seq - 1).
    {0xfffffff0, 0},  // Keepalive overtaken by newer data across wraparound.
    {15, 1},          // Retransmitted critical window probe.
  };
  for (size_t i = 0; i < sizeof_array(probes); i++) {
    peer.stale_tstamp = 0;
    seg.ip.tot_len = htons(sizeof(seg.ip) + sizeof(seg.tcp) + probes[i].len);
    seg.tcp.seq = htonl(probes[i].seq);
    seg.tcp.psh = 0;
    assert(bpf_map_update_elem(conns_fd, &key, &peer, BPF_ANY) == 0);
    LIBBPF_OPTS(bpf_test_run_opts, ka, .data_in = &seg,
                .data_size_in = offsetof(typeof(seg), data) + probes[i].len);
    control_packets = 0;
    assert(bpf_prog_test_run_opts(prog_fd, &ka) == 0 && ka.retval == XDP_DROP);
    assert(ring_buffer__consume(rb) == 1 && control_packets == 1);
    assert(last_control.flags == TCP_FLAG_ACK && last_control.seq == peer.seq &&
           last_control.ack_seq == peer.ack_seq);
    assert(bpf_map_lookup_elem_flags(conns_fd, &key, &peer, BPF_F_LOCK) == 0);
    assert(peer.ack_seq == 16 && peer.stale_tstamp == 0);
  }

  // Reordered 0-byte, 1-byte, and multi-byte UDP datagrams behind ack_seq must
  // still be restored as UDP and leave ack_seq at the highest byte seen.
  const struct {
    __u32 seq;
    __u16 len;
    bool psh;
  } reordered[] = {
    {15, 0, true},
    {15, 1, true},
    {0xfffffff8, 4, false},
  };
  for (size_t i = 0; i < sizeof_array(reordered); i++) {
    seg.ip.tot_len = htons(sizeof(seg.ip) + sizeof(seg.tcp) + reordered[i].len);
    seg.tcp.seq = htonl(reordered[i].seq);
    seg.tcp.psh = reordered[i].psh;
    assert(bpf_map_update_elem(conns_fd, &key, &peer, BPF_ANY) == 0);
    LIBBPF_OPTS(bpf_test_run_opts, ro, .data_in = &seg,
                .data_size_in = offsetof(typeof(seg), data) + reordered[i].len,
                .data_out = &udp_out, .data_size_out = sizeof(udp_out));
    control_packets = 0;
    assert(bpf_prog_test_run_opts(prog_fd, &ro) == 0 && ro.retval == XDP_PASS);
    assert(udp_out.ip.protocol == IPPROTO_UDP &&
           ntohs(udp_out.udp.len) == sizeof(udp_out.udp) + reordered[i].len);
    assert(ring_buffer__consume(rb) == 0 && control_packets == 0);
    assert(bpf_map_lookup_elem_flags(conns_fd, &key, &peer, BPF_F_LOCK) == 0);
    assert(peer.ack_seq == 16);
  }
  puts("BPF overtaken keepalive and reordered data tests passed");

  // Hold the timer's snapshot across the actual XDP program invocation.
  // Delay ring consumption until after the timeout has tried to commit.
  int update_fd = bpf_program__fd(skel->progs.update_conn);
  for (int timeout_first = 0; timeout_first <= 1; timeout_first++) {
    struct connection snapshot = conn_init(&DEFAULT_SETTINGS, 1), live;
    snapshot.state = CONN_SYN_RECV;
    assert(bpf_map_update_elem(conns_fd, &key, &snapshot, BPF_ANY) == 0);
    assert(update_conn(update_fd, &key, &snapshot, CONN_SET_PKTBUF, TEST_PKTBUF) == 1);
    assert(bpf_map_lookup_elem_flags(conns_fd, &key, &snapshot, BPF_F_LOCK) == 0);
    assert(snapshot.pktbuf == TEST_PKTBUF);
    pkt.tcp = (struct tcphdr){
      .source = htons(key.remote_port), .dest = htons(key.local_port), .doff = 5, .ack = 1};
    unsigned int before = releases;
    if (!timeout_first) assert(bpf_prog_test_run_opts(prog_fd, &opts) == 0);
    assert(update_conn(update_fd, &key, &snapshot, CONN_TIMEOUT, 2) == timeout_first);
    assert(update_conn(update_fd, &key, &snapshot, CONN_TIMEOUT, 2) == 0);
    if (timeout_first) assert(bpf_prog_test_run_opts(prog_fd, &opts) == 0);
    assert(bpf_map_lookup_elem_flags(conns_fd, &key, &live, BPF_F_LOCK) == 0);
    assert(live.state == (timeout_first ? CONN_IDLE : CONN_ESTABLISHED));
    assert(!live.pktbuf && ring_buffer__consume(rb) >= 0);
    assert(releases == before + !timeout_first);
    if (!timeout_first) assert(release_type == RB_ITEM_CONSUME_PKTBUF);
  }
  puts("BPF handshake timeout ownership tests passed");

  // A retransmitted SYN refreshes the deadline and reuses the original SYN-ACK,
  // even when the first SYN-ACK consumed sequence 0xffffffff.
  struct connection prior = conn_init(&DEFAULT_SETTINGS, 1), refreshed;
  prior.state = CONN_SYN_RECV;
  prior.seq = 0;
  prior.ack_seq = 101;
  pkt.tcp.syn = 1;
  pkt.tcp.ack = 0;
  pkt.tcp.seq = htonl(100);
  assert(bpf_map_update_elem(conns_fd, &key, &prior, BPF_ANY) == 0);
  assert(bpf_prog_test_run_opts(prog_fd, &opts) == 0);
  assert(update_conn(update_fd, &key, &prior, CONN_TIMEOUT, 2) == 0);
  assert(bpf_map_lookup_elem_flags(conns_fd, &key, &refreshed, BPF_F_LOCK) == 0);
  assert(refreshed.state == CONN_SYN_RECV && refreshed.retry_tstamp != prior.retry_tstamp);
  assert(refreshed.seq == prior.seq && refreshed.ack_seq == prior.ack_seq);
  assert(ring_buffer__consume(rb) == 1);
  assert(last_control.flags == (TCP_FLAG_SYN | TCP_FLAG_ACK));
  assert(last_control.seq == 0xffffffff && last_control.ack_seq == 101);

  // The first SYN-ACK releases the queue. A late copy must only repeat the ACK,
  // even after data has moved both sequence numbers past the handshake.
  prior = conn_init(&DEFAULT_SETTINGS, 1);
  prior.state = CONN_SYN_SENT;
  prior.initiator = true;
  prior.seq = 200;
  prior.pktbuf = TEST_PKTBUF;
  pkt.tcp.ack = 1;
  pkt.tcp.ack_seq = htonl(prior.seq);
  unsigned int before = releases;
  assert(bpf_map_update_elem(conns_fd, &key, &prior, BPF_ANY) == 0);
  assert(bpf_prog_test_run_opts(prog_fd, &opts) == 0 && opts.retval == XDP_DROP);
  assert(ring_buffer__consume(rb) == 2);
  assert(releases == before + 1 && release_type == RB_ITEM_CONSUME_PKTBUF);
  assert(bpf_map_lookup_elem_flags(conns_fd, &key, &prior, BPF_F_LOCK) == 0);
  assert(prior.state == CONN_ESTABLISHED && !prior.pktbuf);
  prior.seq += 50;
  prior.ack_seq += 10;
  prior.peer_ack_seq = prior.seq;
  prior.stale_tstamp = 1;
  assert(bpf_map_update_elem(conns_fd, &key, &prior, BPF_ANY) == 0);
  assert(bpf_prog_test_run_opts(prog_fd, &opts) == 0 && opts.retval == XDP_DROP);
  assert(bpf_map_lookup_elem_flags(conns_fd, &key, &refreshed, BPF_F_LOCK) == 0);
  assert(refreshed.state == CONN_ESTABLISHED && refreshed.stale_tstamp == prior.stale_tstamp);
  assert(refreshed.seq == prior.seq && refreshed.ack_seq == prior.ack_seq);
  assert(refreshed.peer_ack_seq == prior.peer_ack_seq);
  assert(ring_buffer__consume(rb) == 1 && releases == before + 1);
  assert(last_control.flags == TCP_FLAG_ACK);
  assert(last_control.seq == prior.seq && last_control.ack_seq == prior.ack_seq);

  // A SYN-ACK for a different handshake still follows the invalid-state path.
  pkt.tcp.ack_seq = htonl(201);
  assert(bpf_prog_test_run_opts(prog_fd, &opts) == 0 && opts.retval == XDP_DROP);
  assert(ring_buffer__consume(rb) == 1 && last_control.flags == TCP_FLAG_RST);
  assert(bpf_map_lookup_elem_flags(conns_fd, &key, &refreshed, BPF_F_LOCK) == 0);
  assert(refreshed.state == CONN_IDLE);
  pkt.tcp.ack = 0;
  pkt.tcp.ack_seq = 0;
  puts("BPF handshake retransmission tests passed");

  // A new SYN wins against a pending idle removal, but cannot revive an
  // entry that was already claimed for deletion.
  prior = conn_init(&DEFAULT_SETTINGS, 1);
  assert(bpf_map_update_elem(conns_fd, &key, &prior, BPF_ANY) == 0);
  assert(bpf_prog_test_run_opts(prog_fd, &opts) == 0);
  assert(update_conn(update_fd, &key, &prior, CONN_RETIRE, 2) == 0);
  assert(bpf_map_update_elem(conns_fd, &key, &prior, BPF_ANY) == 0);
  assert(update_conn(update_fd, &key, &prior, CONN_RETIRE, 2) == 1);
  assert(bpf_prog_test_run_opts(prog_fd, &opts) == 0);
  assert(bpf_map_lookup_elem_flags(conns_fd, &key, &refreshed, BPF_F_LOCK) == 0);
  assert(refreshed.state == CONN_IDLE && refreshed.retiring);
  assert(ring_buffer__consume(rb) >= 0);

  // A keepalive changes only its own fields, even if egress advanced seq
  // after the timer's lookup. Its new deadline invalidates the old timeout.
  prior.state = CONN_ESTABLISHED;
  refreshed = prior;
  refreshed.seq++;
  assert(bpf_map_update_elem(conns_fd, &key, &refreshed, BPF_ANY) == 0);
  assert(update_conn(update_fd, &key, &prior, CONN_KEEPALIVE, 2) == 1);
  assert(update_conn(update_fd, &key, &prior, CONN_TIMEOUT, 3) == 0);
  assert(bpf_map_lookup_elem_flags(conns_fd, &key, &refreshed, BPF_F_LOCK) == 0);
  assert(refreshed.keepalive_sent && refreshed.reset_tstamp == 2 && refreshed.seq == 1);

  const struct {
    __u8 len, bytes[40];
    __u16 mss;
    __u8 wscale;
    bool drop;
  } options[] = {
    {.len = 8, .bytes = {2, 4, 5, 180, 1, 3, 3, 7}, .mss = 1460, .wscale = 7},
    {.len = 8, .bytes = {30, 4, 0, 0, 2, 4, 5, 180}, .mss = 1460},
    {.len = 40, .bytes = {[0 ... 35] = 1, [36] = 2, 4, 5, 180}, .mss = 1460},
    {.len = 40, .bytes = {[0 ... 36] = 1, [37] = 3, 3, 14}, .wscale = 14},
    {.len = 40, .bytes = {[0 ... 39] = 1}},
    {.len = 4, .bytes = {0, 30, 0, 0}},  // Ignore padding after end-of-list.
    {.len = 4, .bytes = {2, 3, 0, 0}, .drop = true},
    {.len = 4, .bytes = {1, 2, 4, 5}, .drop = true},  // Truncated MSS.
    {.len = 4, .bytes = {1, 1, 3, 3}, .drop = true},  // Truncated window scale.
    {.len = 4, .bytes = {3, 3, 15, 0}, .drop = true},
    {.len = 4, .bytes = {30, 0, 0, 0}, .drop = true},
    {.len = 4, .bytes = {30, 5, 0, 0}, .drop = true},
    {.len = 40, .bytes = {[0 ... 38] = 1, [39] = 30}, .drop = true},
  };

  for (size_t c = 0; c < sizeof(options) / sizeof(options[0]); c++) {
    struct connection conn = conn_init(&info.settings, 0);
    conn.state = CONN_SYN_SENT;
    conn.seq = 200;
    assert(bpf_map_update_elem(conns_fd, &key, &conn, BPF_ANY) == 0);

    struct tcphdr tcp = pkt.tcp;
    tcp_flag_word(&tcp) = TCP_FLAG_SYN | TCP_FLAG_ACK;
    tcp.doff = 5 + options[c].len / 4;
    pkt.tcp = tcp;
    pkt.ip.tot_len = htons(40 + options[c].len);
    memcpy(pkt.options, options[c].bytes, sizeof(pkt.options));
    opts.data_size_in = offsetof(typeof(pkt), options) + options[c].len;
    opts.data_size_out = 0;
    assert(bpf_prog_test_run_opts(prog_fd, &opts) == 0);
    assert(opts.retval == XDP_DROP);
    assert(bpf_map_lookup_elem_flags(conns_fd, &key, &conn, BPF_F_LOCK) == 0);
    assert(conn.state == (options[c].drop ? CONN_SYN_SENT : CONN_ESTABLISHED));
    assert(conn.peer_mss == options[c].mss && conn.peer_wscale == options[c].wscale);
    assert(ring_buffer__consume(rb) >= 0);
  }
  puts("BPF TCP option parsing tests passed");

  // Start a new handshake on an idle tuple after replacing the filter map.
  // A handshake already in progress must keep its original settings.
  whitelist_fd = whitelist_create();
  assert(whitelist_fd >= 0);
  info.settings.padding = 5;
  assert(bpf_map_update_elem(whitelist_fd, &f, &info, BPF_ANY) == 0);
  assert(whitelist_activate(bpf_map__fd(skel->maps.mimic_filters), whitelist_fd) == 0);
  close(whitelist_fd);
  pkt.ip.tot_len = htons(40);
  pkt.tcp.doff = 5;
  opts.data_size_in = offsetof(typeof(pkt), options);
  for (int idle = 0; idle <= 1; idle++) {
    struct connection conn = conn_init(&DEFAULT_SETTINGS, 0);
    conn.state = idle ? CONN_IDLE : CONN_SYN_SENT;
    conn.seq = 200;
    pkt.tcp.syn = 1;
    pkt.tcp.ack = !idle;
    assert(bpf_map_update_elem(conns_fd, &key, &conn, BPF_ANY) == 0);
    assert(bpf_prog_test_run_opts(prog_fd, &opts) == 0);
    assert(bpf_map_lookup_elem_flags(conns_fd, &key, &conn, BPF_F_LOCK) == 0);
    assert(conn.state == (idle ? CONN_SYN_RECV : CONN_ESTABLISHED));
    assert(conn.settings.padding == (idle ? 5 : 0));
    assert(ring_buffer__consume(rb) >= 0);
  }
  puts("BPF reload settings tests passed");

  ring_buffer__free(rb);
  mimic_bpf__destroy(skel);
  return 0;
}
