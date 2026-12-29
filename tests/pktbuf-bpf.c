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
static unsigned int icmp_events;
static struct conn_tuple last_icmp_conn;
static __u16 last_icmp_len;
static __u8 last_icmp_quote[ICMPV6_MAX_QUOTE];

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
  if (item->type == RB_ITEM_SEND_ICMP_UNREACH) {
    assert(len >= sizeof(struct rb_item) + item->icmp_unreach.len);
    assert(item->icmp_unreach.len <= sizeof(last_icmp_quote));
    icmp_events++;
    last_icmp_conn = item->icmp_unreach.conn_key;
    last_icmp_len = item->icmp_unreach.len;
    memcpy(last_icmp_quote, item + 1, item->icmp_unreach.len);
  }
  return 0;
}

struct tcp_packet {
  struct ethhdr eth;
  struct iphdr ip;
  struct tcphdr tcp;
  __u8 data[40];
} __attribute__((packed));

struct udp_packet {
  struct ethhdr eth;
  struct iphdr ip;
  struct udphdr udp;
  __u8 data[20];
} __attribute__((packed));

static struct tcp_packet incoming_tcp(const struct conn_tuple* key) {
  return (struct tcp_packet){
    .eth.h_proto = htons(ETH_P_IP),
    .ip = {.version = 4,
           .ihl = 5,
           .tot_len = htons(40),
           .protocol = IPPROTO_TCP,
           .saddr = key->remote.s6_addr32[3],
           .daddr = key->local.s6_addr32[3]},
    .tcp = {.source = htons(key->remote_port),
            .dest = htons(key->local_port),
            .doff = 5,
            .seq = htonl(100)},
  };
}

static struct connection run_packet(int fd, const struct conn_tuple* key,
                                    const struct connection* before, int prog,
                                    struct bpf_test_run_opts* opts) {
  struct connection after;
  assert(bpf_map_update_elem(fd, key, before, BPF_ANY) == 0);
  assert(bpf_prog_test_run_opts(prog, opts) == 0);
  assert(bpf_map_lookup_elem_flags(fd, key, &after, BPF_F_LOCK) == 0);
  return after;
}

static void assert_passthrough(int prog, const void* input, size_t len, __u32 action) {
  void* output = malloc(len);
  assert(output);
  LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = input, .data_size_in = len, .data_out = output,
              .data_size_out = len);
  assert(bpf_prog_test_run_opts(prog, &opts) == 0);
  assert(opts.retval == action);
  assert(opts.data_size_out == len && !memcmp(input, output, len));
  free(output);
}

static void test_unmatched(struct mimic_bpf* skel, const struct conn_tuple* key) {
  int ingress = bpf_program__fd(skel->progs.ingress_handler);
  int egress = bpf_program__fd(skel->progs.egress_handler);
  struct tcp_packet v4 = incoming_tcp(key);
  struct {
    struct ethhdr eth;
    struct ipv6hdr ip;
    __u8 hop[8];
    struct tcphdr tcp;
  } __attribute__((packed)) v6 = {
    .eth.h_proto = htons(ETH_P_IPV6),
    .ip = {.version = 6, .nexthdr = IPPROTO_HOPOPTS},
    .hop = {IPPROTO_TCP, 0, 0xc2, 4, 0, 1, 0, 8},
    .tcp = v4.tcp,
  };

  // BIG TCP uses zero IP lengths before segmentation. Include the IPv6 Jumbo Payload option.
  v4.ip.tot_len = 0;
  size_t len = sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(v6.hop) + 65536;
  __u8* big = calloc(1, len);
  assert(big);
  memcpy(big, &v4, sizeof(v4));
  assert_passthrough(egress, big, sizeof(struct ethhdr) + 65536, MIMIC_TC_CONTINUE);
  memcpy(big, &v6, sizeof(v6));
  assert_passthrough(egress, big, len, MIMIC_TC_CONTINUE);
  free(big);

  // Two 2048-byte options headers put the routing header beyond the linear
  // head on kernels with 4 KiB pages. The whole packet is still present.
  struct {
    struct ethhdr eth;
    struct ipv6hdr ip;
    __u8 hop[2048], dest[2048], routing[8], icmp[8];
  } __attribute__((packed)) chain = {
    .eth.h_proto = htons(ETH_P_IPV6),
    .ip = {.version = 6,
           .nexthdr = IPPROTO_HOPOPTS,
           .payload_len = htons(sizeof(chain) - offsetof(typeof(chain), hop))},
    .hop = {IPPROTO_DSTOPTS, 255},
    .dest = {IPPROTO_ROUTING, 255},
    .routing = {IPPROTO_ICMPV6, 0},
  };
  assert_passthrough(egress, &chain, sizeof(chain), MIMIC_TC_CONTINUE);
  assert_passthrough(ingress, &chain, sizeof(chain), XDP_PASS);

  // Even a candidate protocol with inconsistent lengths must match a filter before a drop.
  assert_passthrough(ingress, &v4, sizeof(v4), XDP_PASS);
  v4.ip.protocol = IPPROTO_UDP;
  assert_passthrough(ingress, &v4, sizeof(v4), XDP_PASS);
  assert_passthrough(egress, &v4, sizeof(v4), MIMIC_TC_CONTINUE);
  v6.ip.payload_len = htons(4);
  assert_passthrough(ingress, &v6, sizeof(v6), XDP_PASS);
  v6.hop[0] = IPPROTO_UDP;
  assert_passthrough(ingress, &v6, sizeof(v6), XDP_PASS);
  assert_passthrough(egress, &v6, sizeof(v6), MIMIC_TC_CONTINUE);

  // TC's test runner rejects truncated base IP headers before calling the program.
  assert_passthrough(ingress, &v4, offsetof(struct tcp_packet, tcp) - 1, XDP_PASS);
  assert_passthrough(ingress, &v6, offsetof(typeof(v6), hop) - 1, XDP_PASS);
  size_t short_ext = offsetof(typeof(v6), tcp) - 1;
  assert_passthrough(ingress, &v6, short_ext, XDP_PASS);
  assert_passthrough(egress, &v6, short_ext, MIMIC_TC_CONTINUE);
  struct conn_tuple next;
  assert(bpf_map_get_next_key(bpf_map__fd(skel->maps.mimic_conns), NULL, &next) == -ENOENT);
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

  struct tcp_packet rx = incoming_tcp(key);
  rx.tcp.ack_seq = htonl(base.seq);
  rx.tcp.ack = 1;
  rx.tcp.psh = 1;
  const __u32 headers = offsetof(struct tcp_packet, data);
  const __u32 frame = headers + 10;

  const struct {
    __u8 ihl;
    __u16 tot_len;
    __u32 size_in;
  } bad_rx[] = {
    {4, 40, frame},    // IHL below the IPv4 minimum.
    {5, 16, frame},    // Total length shorter than the IP header.
    {5, 60, headers},  // Truncated frame.
    {5, 44, frame},    // Only four of the eight padding bytes fit within tot_len.
    {5, 40, frame},    // Empty payload with PSH set and padding required.
  };
  for (size_t i = 0; i < sizeof_array(bad_rx); i++) {
    rx.ip.ihl = bad_rx[i].ihl;
    rx.ip.tot_len = htons(bad_rx[i].tot_len);
    LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &rx, .data_size_in = bad_rx[i].size_in);
    got = run_packet(fd, key, &base, ingress, &opts);
    assert(opts.retval == XDP_DROP);
    assert(got.ack_seq == base.ack_seq && got.window == base.window && got.stale_tstamp == 0);
  }

  // Empty control packet (PSH=0) is still accepted when padding > 0.
  rx.ip.ihl = 5;
  rx.ip.tot_len = htons(40);
  rx.tcp.psh = 0;
  LIBBPF_OPTS(bpf_test_run_opts, ctrl_opts, .data_in = &rx, .data_size_in = headers);
  got = run_packet(fd, key, &base, ingress, &ctrl_opts);
  assert(ctrl_opts.retval == XDP_DROP && got.stale_tstamp != 0);

  // Empty UDP datagram carrying exact padding restores cleanly.
  struct udp_packet out;
  rx.ip.tot_len = htons(48);
  rx.tcp.psh = 1;
  LIBBPF_OPTS(bpf_test_run_opts, ok_opts, .data_in = &rx, .data_size_in = headers + 8,
              .data_out = &out, .data_size_out = sizeof(out));
  run_packet(fd, key, &base, ingress, &ok_opts);
  assert(ok_opts.retval == XDP_PASS);
  assert(ok_opts.data_size_out == offsetof(struct udp_packet, data) &&
         out.ip.protocol == IPPROTO_UDP);
  assert(ntohs(out.ip.tot_len) == 28 && ntohs(out.udp.len) == sizeof(out.udp));

  // Egress: ihl < 5, tot_len < ihl * 4, udp.len < 8, udp.len > transport_len, truncated skb.
  struct udp_packet tx = {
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
    LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &tx, .data_size_in = bad_tx[i].size_in);
    got = run_packet(fd, key, &base, egress, &opts);
    assert(opts.retval == TC_ACT_SHOT);
    assert(got.seq == base.seq);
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
    LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = big,
                .data_size_in = sizeof(struct ethhdr) + wraps[i].tot_len);
    got = run_packet(fd, key, &base, egress, &opts);
    assert(opts.retval == TC_ACT_SHOT);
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

  // Once a filter matches, the extensions must fit the declared payload before conversion.
  wire.hdr.ip.payload_len = htons(ext_len - 1);
  rx.data_out = NULL;
  rx.data_size_out = 0;
  assert(bpf_prog_test_run_opts(bpf_program__fd(skel->progs.ingress_handler), &rx) == 0);
  assert(rx.retval == XDP_DROP);
  input.hdr.ip.payload_len = htons(ext_len - 1);
  assert(bpf_prog_test_run_opts(bpf_program__fd(skel->progs.egress_handler), &tx) == 0);
  assert(tx.retval == TC_ACT_SHOT);
  input.hdr.ip.payload_len = htons(ext_len + udp_len);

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

static void test_ingress_udp(struct mimic_bpf* skel, int whitelist_fd, const struct conn_tuple* key,
                             struct ring_buffer* rb) {
  int ingress = bpf_program__fd(skel->progs.ingress_handler);
  struct filter f_local = {.origin = O_LOCAL, .ip = key->local, .port = key->local_port};
  struct filter f_remote = {.origin = O_REMOTE, .ip = key->remote, .port = key->remote_port};
  struct filter_info info = {.settings = DEFAULT_SETTINGS};

  struct {
    struct ethhdr eth;
    struct iphdr ip;
    struct udphdr udp;
    __u8 data[700];
  } __attribute__((packed)) v4 = {
    .eth.h_proto = htons(ETH_P_IP),
    .ip = {.version = 4,
           .ihl = 5,
           .tot_len = htons(sizeof(struct iphdr) + sizeof(struct udphdr) + 20),
           .protocol = IPPROTO_UDP,
           .saddr = key->remote.s6_addr32[3],
           .daddr = key->local.s6_addr32[3]},
    .udp = {.source = htons(key->remote_port),
            .dest = htons(key->local_port),
            .len = htons(sizeof(struct udphdr) + 20)},
  };
  for (size_t i = 0; i < sizeof(v4.data); i++) v4.data[i] = i + 1;
  size_t small_v4 = sizeof(v4.eth) + sizeof(v4.ip) + sizeof(v4.udp) + 20;

  // Default policy drops matching incoming UDP silently without touching conntrack.
  icmp_events = 0;
  LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &v4, .data_size_in = small_v4);
  assert(bpf_prog_test_run_opts(ingress, &opts) == 0);
  assert(opts.retval == XDP_DROP && ring_buffer__consume(rb) == 0 && icmp_events == 0);

  // Explicit pass leaves the UDP datagram untouched.
  info.settings.ingress_udp = INGRESS_UDP_PASS;
  assert(bpf_map_update_elem(whitelist_fd, &f_local, &info, BPF_ANY) == 0);
  assert_passthrough(ingress, &v4, small_v4, XDP_PASS);
  assert(ring_buffer__consume(rb) == 0 && icmp_events == 0);

  // Explicit icmp drops the datagram, quotes the original IPv4 packet, and rate-limits to 1/s.
  info.settings.ingress_udp = INGRESS_UDP_ICMP;
  assert(bpf_map_update_elem(whitelist_fd, &f_local, &info, BPF_ANY) == 0);
  skel->bss->icmp_last_tstamp = 0;
  assert(bpf_prog_test_run_opts(ingress, &opts) == 0);
  assert(opts.retval == XDP_DROP && ring_buffer__consume(rb) == 1 && icmp_events == 1);
  assert(memcmp(&last_icmp_conn, key, sizeof(*key)) == 0);
  assert(last_icmp_len == sizeof(v4.ip) + sizeof(v4.udp) + 20);
  assert(memcmp(last_icmp_quote, &v4.ip, last_icmp_len) == 0);
  assert(skel->bss->icmp_last_tstamp != 0);

  // A second probe within one second is dropped without queueing another ICMP reply.
  assert(bpf_prog_test_run_opts(ingress, &opts) == 0);
  assert(opts.retval == XDP_DROP && ring_buffer__consume(rb) == 0 && icmp_events == 1);

  // Once a second elapses, another probe is quoted and truncated at ICMPV4_MAX_QUOTE.
  skel->bss->icmp_last_tstamp -= 2 * SECOND;
  v4.ip.tot_len = htons(sizeof(v4.ip) + sizeof(v4.udp) + sizeof(v4.data));
  v4.udp.len = htons(sizeof(v4.udp) + sizeof(v4.data));
  opts.data_size_in = sizeof(v4);
  assert(bpf_prog_test_run_opts(ingress, &opts) == 0);
  assert(opts.retval == XDP_DROP && ring_buffer__consume(rb) == 1 && icmp_events == 2);
  assert(last_icmp_len == ICMPV4_MAX_QUOTE);
  assert(memcmp(last_icmp_quote, &v4.ip, ICMPV4_MAX_QUOTE) == 0);

  // Restore normal size and verify malformed packets and fragments never queue ICMP.
  v4.ip.tot_len = htons(sizeof(v4.ip) + sizeof(v4.udp) + 20);
  v4.udp.len = htons(sizeof(v4.udp) + 20);
  opts.data_size_in = small_v4;

  const struct {
    __u8 ihl;
    __u16 tot_len, udp_len, frag_off;
    __u32 size_in;
    __u32 expected;
  } v4_edge[] = {
    {4, 48, 28, 0, small_v4, XDP_DROP},       // Short IHL.
    {5, 16, 28, 0, small_v4, XDP_DROP},       // tot_len < hdr_len.
    {5, 48, 4, 0, small_v4, XDP_DROP},        // udp.len < 8.
    {5, 48, 40, 0, small_v4, XDP_DROP},       // udp.len > transport_len.
    {5, 80, 60, 0, small_v4, XDP_DROP},       // Truncated frame.
    {5, 48, 28, IP_MF, small_v4, XDP_DROP},   // First fragment: hidden, no ICMP.
    {5, 48, 28, 24 / 8, small_v4, XDP_PASS},  // Non-initial fragment: no UDP header.
  };
  for (size_t i = 0; i < sizeof_array(v4_edge); i++) {
    skel->bss->icmp_last_tstamp = 0;
    v4.ip.ihl = v4_edge[i].ihl;
    v4.ip.tot_len = htons(v4_edge[i].tot_len);
    v4.udp.len = htons(v4_edge[i].udp_len);
    v4.ip.frag_off = htons(v4_edge[i].frag_off);
    opts.data_size_in = v4_edge[i].size_in;
    assert(bpf_prog_test_run_opts(ingress, &opts) == 0);
    assert(opts.retval == v4_edge[i].expected && ring_buffer__consume(rb) == 0 && icmp_events == 2);
  }
  v4.ip.ihl = 5;
  v4.ip.tot_len = htons(sizeof(v4.ip) + sizeof(v4.udp) + 20);
  v4.udp.len = htons(sizeof(v4.udp) + 20);
  v4.ip.frag_off = 0;
  opts.data_size_in = small_v4;

  // RFC 1122 address guards: drop silently for L2 multicast/broadcast and non-unicast IPs.
  assert(bpf_map_update_elem(whitelist_fd, &f_remote, &info, BPF_ANY) == 0);
  v4.eth.h_dest[0] = 0xff;
  skel->bss->icmp_last_tstamp = 0;
  assert(bpf_prog_test_run_opts(ingress, &opts) == 0);
  assert(opts.retval == XDP_DROP && ring_buffer__consume(rb) == 0 && icmp_events == 2);
  v4.eth.h_dest[0] = 0x00;

  const __be32 bad_dsts[] = {inet_addr("224.0.0.1"), inet_addr("255.255.255.255")};
  for (size_t i = 0; i < sizeof_array(bad_dsts); i++) {
    v4.ip.daddr = bad_dsts[i];
    skel->bss->icmp_last_tstamp = 0;
    assert(bpf_prog_test_run_opts(ingress, &opts) == 0);
    assert(opts.retval == XDP_DROP && ring_buffer__consume(rb) == 0 && icmp_events == 2);
  }
  v4.ip.daddr = key->local.s6_addr32[3];
  const __be32 bad_srcs[] = {inet_addr("0.0.0.0"), inet_addr("224.0.0.1")};
  for (size_t i = 0; i < sizeof_array(bad_srcs); i++) {
    v4.ip.saddr = bad_srcs[i];
    skel->bss->icmp_last_tstamp = 0;
    assert(bpf_prog_test_run_opts(ingress, &opts) == 0);
    assert(opts.retval == XDP_DROP && ring_buffer__consume(rb) == 0 && icmp_events == 2);
  }
  assert(bpf_map_delete_elem(whitelist_fd, &f_remote) == 0);

  // IPv6 incoming UDP: pass, drop, ICMP quote cap, fragments, and multicast/unspecified guards.
  struct conn_tuple key6 = {.local_port = 12001, .remote_port = 12002};
  assert(inet_pton(AF_INET6, "2001:db8::1", &key6.local) == 1);
  assert(inet_pton(AF_INET6, "2001:db8::2", &key6.remote) == 1);
  struct filter f6_local = {.origin = O_LOCAL, .ip = key6.local, .port = key6.local_port};
  struct filter f6_remote = {.origin = O_REMOTE, .ip = key6.remote, .port = key6.remote_port};
  assert(bpf_map_update_elem(whitelist_fd, &f6_local, &info, BPF_ANY) == 0);

  struct {
    struct ethhdr eth;
    struct ipv6hdr ip;
    struct udphdr udp;
    __u8 data[1400];
  } __attribute__((packed)) v6 = {
    .eth.h_proto = htons(ETH_P_IPV6),
    .ip = {.version = 6,
           .payload_len = htons(sizeof(struct udphdr) + 1400),
           .nexthdr = IPPROTO_UDP,
           .saddr = key6.remote,
           .daddr = key6.local},
    .udp = {.source = htons(key6.remote_port),
            .dest = htons(key6.local_port),
            .len = htons(sizeof(struct udphdr) + 1400)},
  };
  for (size_t i = 0; i < sizeof(v6.data); i++) v6.data[i] = (i * 3) & 0xff;
  LIBBPF_OPTS(bpf_test_run_opts, opts6, .data_in = &v6, .data_size_in = sizeof(v6));
  skel->bss->icmp_last_tstamp = 0;
  assert(bpf_prog_test_run_opts(ingress, &opts6) == 0);
  assert(opts6.retval == XDP_DROP && ring_buffer__consume(rb) == 1 && icmp_events == 3);
  assert(memcmp(&last_icmp_conn, &key6, sizeof(key6)) == 0);
  assert(last_icmp_len == ICMPV6_MAX_QUOTE);
  assert(memcmp(last_icmp_quote, &v6.ip, ICMPV6_MAX_QUOTE) == 0);

  // IPv6 offset-0 fragment with UDP is dropped silently; non-initial fragment passes.
  struct {
    struct ethhdr eth;
    struct ipv6hdr ip;
    __u8 frag[8];
    struct udphdr udp;
    __u8 data[16];
  } __attribute__((packed)) v6_frag = {
    .eth.h_proto = htons(ETH_P_IPV6),
    .ip = {.version = 6,
           .payload_len = htons(sizeof(v6_frag.frag) + sizeof(v6_frag.udp) + sizeof(v6_frag.data)),
           .nexthdr = IPPROTO_FRAGMENT,
           .saddr = key6.remote,
           .daddr = key6.local},
    .frag = {IPPROTO_UDP, 0, 0, 1, 0, 0, 0, 1},  // offset=0, M=1
    .udp = {.source = htons(key6.remote_port),
            .dest = htons(key6.local_port),
            .len = htons(sizeof(v6_frag.udp) + sizeof(v6_frag.data))},
  };
  LIBBPF_OPTS(bpf_test_run_opts, frag6_opts, .data_in = &v6_frag, .data_size_in = sizeof(v6_frag));
  skel->bss->icmp_last_tstamp = 0;
  assert(bpf_prog_test_run_opts(ingress, &frag6_opts) == 0);
  assert(frag6_opts.retval == XDP_DROP && ring_buffer__consume(rb) == 0 && icmp_events == 3);
  v6_frag.frag[3] = 8;  // offset=1 (8 bytes), M=0
  assert(bpf_prog_test_run_opts(ingress, &frag6_opts) == 0);
  assert(frag6_opts.retval == XDP_PASS && ring_buffer__consume(rb) == 0 && icmp_events == 3);

  // RFC 4443 address guards: multicast dst and unspecified src drop silently.
  assert(bpf_map_update_elem(whitelist_fd, &f6_remote, &info, BPF_ANY) == 0);
  assert(inet_pton(AF_INET6, "ff02::1", &v6.ip.daddr) == 1);
  skel->bss->icmp_last_tstamp = 0;
  assert(bpf_prog_test_run_opts(ingress, &opts6) == 0);
  assert(opts6.retval == XDP_DROP && ring_buffer__consume(rb) == 0 && icmp_events == 3);
  v6.ip.daddr = key6.local;
  v6.ip.saddr = (struct in6_addr){};
  skel->bss->icmp_last_tstamp = 0;
  assert(bpf_prog_test_run_opts(ingress, &opts6) == 0);
  assert(opts6.retval == XDP_DROP && ring_buffer__consume(rb) == 0 && icmp_events == 3);

  // Restore original filter settings for subsequent tests.
  assert(bpf_map_delete_elem(whitelist_fd, &f6_remote) == 0);
  info.settings = DEFAULT_SETTINGS;
  assert(bpf_map_update_elem(whitelist_fd, &f_local, &info, BPF_ANY) == 0);
  assert(bpf_map_update_elem(whitelist_fd, &f6_local, &info, BPF_ANY) == 0);
  skel->bss->icmp_last_tstamp = 0;
}

static void test_keepalive_acks(struct mimic_bpf* skel, const struct conn_tuple* key) {
  int fd = bpf_map__fd(skel->maps.mimic_conns);
  int ingress = bpf_program__fd(skel->progs.ingress_handler);
  struct tcp_packet pkt = incoming_tcp(key);
  LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &pkt,
              .data_size_in = offsetof(struct tcp_packet, data));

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
    sender = run_packet(fd, key, &sender, ingress, &opts);
    assert(opts.retval == XDP_DROP);
    assert(sender.state == CONN_ESTABLISHED && !sender.keepalive_sent);
    assert(sender.peer_ack_seq == acks[i].expected);
    assert((sender.stale_tstamp != 0) == acks[i].refresh);
  }
  puts("BPF keepalive ACK progress tests passed");

  // PSH distinguishes an empty UDP datagram from the pending keepalive reply.
  struct udp_packet empty;
  sender.keepalive_sent = true;
  sender.window = DEFAULT_WINDOW;
  pkt.tcp.psh = 1;
  LIBBPF_OPTS(bpf_test_run_opts, rx, .data_in = &pkt, .data_size_in = opts.data_size_in,
              .data_out = &empty, .data_size_out = sizeof(empty));
  sender = run_packet(fd, key, &sender, ingress, &rx);
  assert(rx.retval == XDP_PASS);
  assert(rx.data_size_out == offsetof(struct udp_packet, data) && empty.ip.protocol == IPPROTO_UDP);
  assert(ntohs(empty.udp.len) == sizeof(empty.udp));
  assert(sender.keepalive_sent);

  pkt.tcp.psh = 0;
  assert(bpf_prog_test_run_opts(ingress, &opts) == 0 && opts.retval == XDP_DROP);
  assert(bpf_map_lookup_elem_flags(fd, key, &sender, BPF_F_LOCK) == 0);
  assert(!sender.keepalive_sent);
  puts("BPF empty UDP during keepalive test passed");
}

static void test_reordered_segments(struct mimic_bpf* skel, const struct conn_tuple* key,
                                    struct ring_buffer* rb) {
  int fd = bpf_map__fd(skel->maps.mimic_conns);
  int ingress = bpf_program__fd(skel->progs.ingress_handler);
  struct tcp_packet pkt = incoming_tcp(key);
  pkt.tcp.ack = 1;
  memcpy(pkt.data, "abcd", 4);
  struct udp_packet out;
  struct connection peer = conn_init(&DEFAULT_SETTINGS, 0);
  peer.state = CONN_ESTABLISHED;
  peer.seq = 50;
  peer.ack_seq = 16;
  peer.window = DEFAULT_WINDOW;

  // Behind ack_seq, PSH distinguishes short datagrams from probes.
  const struct {
    __u32 seq;
    __u16 len;
    bool psh;
    __u32 action;
  } cases[] = {
    {15, 0, false, XDP_DROP},          // Ordinary keepalive.
    {0xfffffff0, 0, false, XDP_DROP},  // Overtaken keepalive across wraparound.
    {15, 1, false, XDP_DROP},          // Retransmitted critical window probe.
    {15, 0, true, XDP_PASS},           // Empty datagram.
    {15, 1, true, XDP_PASS},           // One-byte datagram.
    {0xfffffff8, 4, false, XDP_PASS},  // Reordered data across wraparound.
  };
  for (size_t i = 0; i < sizeof_array(cases); i++) {
    pkt.ip.tot_len = htons(sizeof(pkt.ip) + sizeof(pkt.tcp) + cases[i].len);
    pkt.tcp.seq = htonl(cases[i].seq);
    pkt.tcp.psh = cases[i].psh;
    LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &pkt,
                .data_size_in = offsetof(struct tcp_packet, data) + cases[i].len, .data_out = &out,
                .data_size_out = sizeof(out));
    control_packets = 0;
    struct connection got = run_packet(fd, key, &peer, ingress, &opts);
    assert(opts.retval == cases[i].action);
    assert(got.ack_seq == peer.ack_seq);
    if (cases[i].action == XDP_DROP) {
      assert(got.stale_tstamp == 0);
      assert(ring_buffer__consume(rb) == 1 && control_packets == 1);
      assert(last_control.flags == TCP_FLAG_ACK && last_control.seq == peer.seq &&
             last_control.ack_seq == peer.ack_seq);
    } else {
      assert(opts.data_size_out == offsetof(struct udp_packet, data) + cases[i].len);
      assert(out.ip.protocol == IPPROTO_UDP &&
             ntohs(out.udp.len) == sizeof(out.udp) + cases[i].len);
      assert(ring_buffer__consume(rb) == 0 && control_packets == 0);
    }
  }
}

static void test_handshake_retries(struct mimic_bpf* skel, const struct conn_tuple* key,
                                   struct ring_buffer* rb) {
  int fd = bpf_map__fd(skel->maps.mimic_conns);
  int ingress = bpf_program__fd(skel->progs.ingress_handler);
  int update_fd = bpf_program__fd(skel->progs.update_conn);
  struct tcp_packet pkt = incoming_tcp(key);
  LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &pkt,
              .data_size_in = offsetof(struct tcp_packet, data));

  // A retransmitted SYN refreshes the deadline and reuses the original SYN-ACK,
  // even when the first SYN-ACK consumed sequence 0xffffffff.
  struct connection prior = conn_init(&DEFAULT_SETTINGS, 1), refreshed;
  prior.state = CONN_SYN_RECV;
  prior.seq = 0;
  prior.ack_seq = 101;
  pkt.tcp.syn = 1;
  assert(bpf_map_update_elem(fd, key, &prior, BPF_ANY) == 0);
  assert(bpf_prog_test_run_opts(ingress, &opts) == 0);
  assert(update_conn(update_fd, key, &prior, CONN_TIMEOUT, 2) == 0);
  assert(bpf_map_lookup_elem_flags(fd, key, &refreshed, BPF_F_LOCK) == 0);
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
  prior.peer_wscale = WINDOW_SCALE;
  prior.pktbuf = TEST_PKTBUF;
  pkt.tcp.ack = 1;
  pkt.tcp.window = htons(INIT_WINDOW);
  pkt.tcp.ack_seq = htonl(prior.seq);
  unsigned int before = releases;
  prior = run_packet(fd, key, &prior, ingress, &opts);
  assert(opts.retval == XDP_DROP);
  assert(ring_buffer__consume(rb) == 2);
  assert(releases == before + 1 && release_type == RB_ITEM_CONSUME_PKTBUF);
  assert(prior.state == CONN_ESTABLISHED && !prior.pktbuf);
  assert(prior.peer_window == INIT_WINDOW && prior.peer_wscale == 0);
  prior.seq += 50;
  prior.ack_seq += 10;
  prior.peer_ack_seq = prior.seq;
  prior.stale_tstamp = 1;
  refreshed = run_packet(fd, key, &prior, ingress, &opts);
  assert(opts.retval == XDP_DROP);
  assert(refreshed.state == CONN_ESTABLISHED && refreshed.stale_tstamp == prior.stale_tstamp);
  assert(refreshed.seq == prior.seq && refreshed.ack_seq == prior.ack_seq);
  assert(refreshed.peer_ack_seq == prior.peer_ack_seq);
  assert(ring_buffer__consume(rb) == 1 && releases == before + 1);
  assert(last_control.flags == TCP_FLAG_ACK);
  assert(last_control.seq == prior.seq && last_control.ack_seq == prior.ack_seq);

  // A SYN-ACK for a different handshake still follows the invalid-state path.
  pkt.tcp.ack_seq = htonl(201);
  assert(bpf_prog_test_run_opts(ingress, &opts) == 0 && opts.retval == XDP_DROP);
  assert(ring_buffer__consume(rb) == 1 && last_control.flags == TCP_FLAG_RST);
  assert(last_control.seq == prior.seq && last_control.window == 0);
  assert(bpf_map_lookup_elem_flags(fd, key, &refreshed, BPF_F_LOCK) == 0);
  assert(refreshed.state == CONN_IDLE);
}

static void test_reset_handshake(struct mimic_bpf* skel, const struct conn_tuple* key,
                                 struct ring_buffer* rb) {
  int fd = bpf_map__fd(skel->maps.mimic_conns);
  int ingress = bpf_program__fd(skel->progs.ingress_handler);
  struct tcp_packet pkt = incoming_tcp(key);
  LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &pkt,
              .data_size_in = offsetof(struct tcp_packet, data));

  // A conflicting SYN during the handshake must reset with the live
  // sequence number, without carrying the maximum-window override.
  struct connection prior = conn_init(&DEFAULT_SETTINGS, 1);
  prior.state = CONN_SYN_RECV;
  prior.seq = 250;
  prior.ack_seq = 111;
  prior.peer_wscale = MAX_WINDOW_SCALE;
  prior.settings.max_window = true;
  pkt.tcp.syn = 1;
  struct connection refreshed = run_packet(fd, key, &prior, ingress, &opts);
  assert(refreshed.state == CONN_IDLE && refreshed.peer_wscale == 0);
  assert(ring_buffer__consume(rb) == 1 && last_control.flags == TCP_FLAG_RST);
  assert(last_control.seq == prior.seq && last_control.window == 0);

  // An ACK arriving after reset gets the same reply as on a missing tuple.
  pkt.tcp.syn = 0;
  pkt.tcp.ack = 1;
  pkt.tcp.ack_seq = htonl(321);
  refreshed = run_packet(fd, key, &refreshed, ingress, &opts);
  assert(ring_buffer__consume(rb) == 1 && last_control.flags == TCP_FLAG_RST);
  assert(last_control.seq == 321 && last_control.window == 0);

  // Reuse the reset tuple as a responder. Scale only the final ACK.
  pkt = incoming_tcp(key);
  pkt.tcp.syn = 1;
  pkt.tcp.window = htons(INIT_WINDOW);
  pkt.tcp.doff = 6;
  pkt.ip.tot_len = htons(44);
  memcpy(pkt.data, (__u8[]){1, 3, 3, 7}, 4);
  opts.data_size_in += 4;
  opts.data_size_out = 0;
  refreshed = run_packet(fd, key, &refreshed, ingress, &opts);
  assert(refreshed.state == CONN_SYN_RECV && refreshed.peer_window == INIT_WINDOW);
  assert(refreshed.peer_wscale == 7 && ring_buffer__consume(rb) == 1);
  pkt = incoming_tcp(key);
  pkt.tcp.ack = 1;
  pkt.tcp.seq = htonl(refreshed.ack_seq);
  pkt.tcp.ack_seq = htonl(refreshed.seq);
  pkt.tcp.window = htons(123);
  opts.data_size_in -= 4;
  refreshed = run_packet(fd, key, &refreshed, ingress, &opts);
  assert(refreshed.state == CONN_ESTABLISHED && refreshed.peer_window == (123u << 7));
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

  struct conn_tuple key = {.local = ipv4_mapped(inet_addr("192.0.2.1")),
                           .remote = ipv4_mapped(inet_addr("192.0.2.2")),
                           .local_port = 12001,
                           .remote_port = 12002};
  struct tcp_packet pkt = incoming_tcp(&key);
  pkt.tcp.ack_seq = htonl(200);
  struct filter f = {.origin = O_LOCAL, .ip = key.local, .port = key.local_port};
  struct filter_info info = {.settings = DEFAULT_SETTINGS};
  int conns_fd = bpf_map__fd(skel->maps.mimic_conns);
  int prog_fd = bpf_program__fd(skel->progs.ingress_handler);
  int whitelist_fd = whitelist_create();
  assert(whitelist_fd >= 0);
  assert(whitelist_activate(bpf_map__fd(skel->maps.mimic_filters), whitelist_fd) == 0);
  test_unmatched(skel, &key);
  assert(ring_buffer__consume(rb) == 0);
  puts("BPF unmatched packet tests passed");
  assert(bpf_map_update_elem(whitelist_fd, &f, &info, BPF_ANY) == 0);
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
  test_ingress_udp(skel, whitelist_fd, &key, rb);
  puts("BPF incoming UDP handling tests passed");
  close(whitelist_fd);
  LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &pkt,
              .data_size_in = offsetof(struct tcp_packet, data));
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

  test_keepalive_acks(skel, &key);
  test_reordered_segments(skel, &key, rb);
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

  test_handshake_retries(skel, &key, rb);
  puts("BPF handshake retransmission tests passed");
  test_reset_handshake(skel, &key, rb);
  puts("BPF reset sequence and handshake window tests passed");

  // A new SYN wins against a pending idle removal, but cannot revive an
  // entry that was already claimed for deletion.
  struct connection prior = conn_init(&DEFAULT_SETTINGS, 1), refreshed;
  pkt = incoming_tcp(&key);
  pkt.tcp.syn = 1;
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
    memcpy(pkt.data, options[c].bytes, sizeof(pkt.data));
    opts.data_size_in = offsetof(struct tcp_packet, data) + options[c].len;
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
  opts.data_size_in = offsetof(struct tcp_packet, data);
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
