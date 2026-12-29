// Exercise allocation failures and connection maintenance without loading BPF programs.
#include <assert.h>
#include <linux/udp.h>

#include "src/run.c"
#define main mimic_main
#include "src/main.c"
#undef main

static const struct interface loopback = {.name = "lo", .index = 1};
static int fail_after = -1;
static size_t allocations;

void* __real_malloc(size_t size);
void* __real_calloc(size_t count, size_t size);
void __real_free(void* ptr);

static bool fail_alloc(void) {
  if (fail_after < 0) return false;
  if (fail_after-- > 0) return false;
  errno = ENOMEM;
  return true;
}

void* __wrap_malloc(size_t size) {
  if (fail_alloc()) return NULL;
  void* ptr = __real_malloc(size);
  if (ptr) allocations++;
  return ptr;
}

void* __wrap_calloc(size_t count, size_t size) {
  if (fail_alloc()) return NULL;
  void* ptr = __real_calloc(count, size);
  if (ptr) allocations++;
  return ptr;
}

void __wrap_free(void* ptr) {
  if (ptr) {
    assert(allocations > 0);
    allocations--;
  }
  __real_free(ptr);
}

static struct connection map_conns[2];
static bool present[2];
static int update_error;
static unsigned int updates;
static const char packet[sizeof(struct udphdr)] = {};

int __wrap_bpf_map__lookup_elem(const struct bpf_map* map, const void* key, size_t key_sz,
                                void* value, size_t value_sz, __u64 flags) {
  UNUSED(map);
  assert(key_sz == sizeof(struct conn_tuple));
  assert(value_sz == sizeof(struct connection));
  assert(flags == BPF_F_LOCK);
  unsigned int i = ((const struct conn_tuple*)key)->local_port - 1;
  if (i >= 2 || !present[i]) return -ENOENT;
  memcpy(value, &map_conns[i], value_sz);
  return 0;
}

static bool ack_before_update;
static unsigned int sends;
static struct tcphdr* capture_rst;
static struct {
  bool active;
  int domain, protocol, tos;
  bool freebind;
  struct sockaddr_storage bound, dest;
  __u8 buf[sizeof(struct icmp6_hdr) + ICMPV6_MAX_QUOTE];
  size_t len;
} capture_icmp;

int __wrap_socket(int domain, int type, int protocol) {
  UNUSED(type);
  if (capture_icmp.active) {
    assert(protocol == IPPROTO_ICMP || protocol == IPPROTO_ICMPV6);
    capture_icmp.domain = domain;
    capture_icmp.protocol = protocol;
    sends++;
    return dup(STDERR_FILENO);
  }
  assert(protocol == IPPROTO_TCP);
  sends++;
  if (capture_rst) return dup(STDERR_FILENO);
  errno = EPERM;
  return -1;
}

int __wrap_setsockopt(int fd, int level, int opt, const void* value, socklen_t len) {
  UNUSED(fd);
  if (capture_icmp.active) {
    assert(len == sizeof(int));
    if ((level == SOL_IP && opt == IP_FREEBIND) || (level == SOL_IPV6 && opt == IPV6_FREEBIND))
      capture_icmp.freebind = *(const int*)value != 0;
    else if (level == SOL_IP && opt == IP_TOS)
      capture_icmp.tos = *(const int*)value;
  }
  return 0;
}

int __wrap_bind(int fd, const struct sockaddr* addr, socklen_t len) {
  UNUSED(fd);
  if (capture_icmp.active) {
    assert(len <= sizeof(capture_icmp.bound));
    memcpy(&capture_icmp.bound, addr, len);
  }
  return 0;
}

ssize_t __wrap_sendto(int fd, const void* buf, size_t len, int flags, const struct sockaddr* addr,
                      socklen_t addr_len) {
  UNUSED(fd);
  UNUSED(flags);
  if (capture_icmp.active) {
    assert(len <= sizeof(capture_icmp.buf) && addr_len <= sizeof(capture_icmp.dest));
    memcpy(capture_icmp.buf, buf, len);
    capture_icmp.len = len;
    memcpy(&capture_icmp.dest, addr, addr_len);
    capture_icmp.active = false;
    return len;
  }
  assert(capture_rst && len == sizeof(*capture_rst));
  memcpy(capture_rst, buf, len);
  capture_rst = NULL;
  return len;
}

int __wrap_bpf_prog_test_run_opts(int fd, struct bpf_test_run_opts* opts) {
  UNUSED(fd);
  const struct conn_update* update = opts->data_in;
  assert(opts->data_size_in == sizeof(*update));
  updates++;
  if (update_error) return update_error;
  unsigned int i = update->key.local_port - 1;
  assert(i < 2 && present[i]);
  if (ack_before_update) {
    // XDP won the lock after userspace looked up the handshake.
    map_conns[i].pktbuf = 0;
    map_conns[i].state = CONN_ESTABLISHED;
    ack_before_update = false;
  }
  opts->retval = conn_apply_update(&map_conns[i], update);
  return 0;
}

int __wrap_bpf_map_get_next_key(int fd, const void* key, void* next_key) {
  UNUSED(fd);
  unsigned int i = key ? ((const struct conn_tuple*)key)->local_port : 0;
  for (; i < 2; i++) {
    if (present[i]) {
      *(struct conn_tuple*)next_key =
        (struct conn_tuple){.local_port = i + 1, .remote_port = i == 1 ? 42 : 0};
      return 0;
    }
  }
  return -ENOENT;
}

int __wrap_bpf_map_lookup_elem_flags(int fd, const void* key, void* value, __u64 flags) {
  UNUSED(fd);
  return __wrap_bpf_map__lookup_elem(NULL, key, sizeof(struct conn_tuple), value,
                                     sizeof(struct connection), flags);
}

int __wrap_bpf_map_delete_elem(int fd, const void* key) {
  UNUSED(fd);
  unsigned int i = ((const struct conn_tuple*)key)->local_port - 1;
  assert(i < 2 && present[i]);
  present[i] = false;
  return 0;
}

static int lookup_error;

int __wrap_bpf_map_lookup_elem(int fd, const void* key, void* value) {
  UNUSED(fd);
  UNUSED(value);
  const struct filter* f = key;
  if (lookup_error) return lookup_error;
  return f->origin == O_REMOTE && f->port == 42 ? 0 : -ENOENT;
}

int __wrap_bpf_map_lookup_and_delete_elem_flags(int fd, const void* key, void* value, __u64 flags) {
  int err = __wrap_bpf_map_lookup_elem_flags(fd, key, value, flags);
  return err ?: __wrap_bpf_map_delete_elem(fd, key);
}

static void test_retire_unmatched(void) {
  struct whitelist active = WHITELIST_INIT;
  struct handle_rb_event_ctx ctx = {.active = &active};
  struct conn_tuple key = {.local_port = 1};
  struct packet_buf* buf = packet_buf_new(&key);
  assert(buf && packet_buf_push(buf, packet, sizeof(packet)) == 0);
  map_conns[0] = (struct connection){.state = CONN_SYN_RECV, .pktbuf = (__u64)(uintptr_t)buf};
  map_conns[1] = (struct connection){.state = CONN_ESTABLISHED};
  present[0] = present[1] = true;
  lookup_error = -EIO;
  assert(retire_unmatched(0, 0, 0, loopback) == -EIO && present[0] && present[1]);
  lookup_error = 0;
  assert(retire_unmatched(0, 0, 0, loopback) == 0);
  assert(!present[0] && map_conns[0].retiring && present[1] && allocations == 0);
  present[1] = false;

  // A queued consume event owns a detached buffer after the map entry is gone.
  buf = packet_buf_new(&key);
  assert(buf && packet_buf_push(buf, packet, sizeof(packet)) == 0);
  struct rb_item item = {.type = RB_ITEM_CONSUME_PKTBUF, .pktbuf = (__u64)(uintptr_t)buf};
  map_conns[0] = (struct connection){.state = CONN_SYN_RECV, .pktbuf = item.pktbuf};
  present[0] = true;
  ack_before_update = true;
  assert(retire_unmatched(0, 0, 0, loopback) == -EAGAIN);
  assert(present[0] && !map_conns[0].retiring && !map_conns[0].pktbuf);
  assert(retire_unmatched(0, 0, 0, loopback) == 0 && !present[0] && allocations > 0);
  assert(handle_rb_event(&ctx, &item, sizeof(item)) == 0 && allocations == 0);
  item = (struct rb_item){.type = RB_ITEM_SEND_OPTIONS, .send_options.conn = key};
  assert(discard_rb_event(&ctx, &item));
  item.send_options.conn.remote_port = 42;
  assert(!discard_rb_event(&ctx, &item));
}

static void test_packet_allocations(void) {
  struct conn_tuple key = {};
  struct packet_buf* buf = packet_buf_new(&key);
  assert(buf);
  assert(packet_buf_push(buf, packet, sizeof(packet) - 1) == -EINVAL);
  // Fail the packet, payload, and queue node allocations in turn.
  for (int i = 0; i < 3; i++) {
    fail_after = i;
    assert(packet_buf_push(buf, packet, sizeof(packet)) == -ENOMEM);
    assert(buf->size == 0 && buf->queue.len == 0);
    assert(allocations == 1);
  }
  assert(packet_buf_push(buf, packet, sizeof(packet)) == 0);
  assert(buf->size == sizeof(packet) && buf->queue.len == 1);
  struct packet* queued = buf->queue.head->data;
  assert(csum_fold(calc_csum(queued->data, queued->len)) == 0);
  packet_buf_free(buf);
  assert(allocations == 0);
}

static void test_packet_limits(size_t len) {
  static const char data[MAX_PACKET_SIZE] = {};
  assert(len < sizeof(data));
  size_t per_conn = min(PACKET_BUF_MAX_PACKETS, PACKET_BUF_MAX_BYTES / len);
  size_t total = min(PACKET_BUF_TOTAL_PACKETS, PACKET_BUF_TOTAL_BYTES / len);
  struct packet_buf* bufs[(total + per_conn - 1) / per_conn];
  struct conn_tuple key = {};

  for (size_t i = 0; i < sizeof_array(bufs); i++) {
    key.local_port = i + 2;
    struct packet_buf* buf = bufs[i] = packet_buf_new(&key);
    assert(buf);
    size_t count = min(per_conn, total - i * per_conn);
    for (size_t j = 0; j < count; j++) {
      // With one datagram's worth of space left, reject a one-byte overrun
      // and then accept an exact fit.
      if (buf->size + len == PACKET_BUF_MAX_BYTES)
        assert(packet_buf_push(buf, data, len + 1) == -ENOBUFS);
      assert(packet_buf_push(buf, data, len) == 0);
    }

    // Reject before allocation and keep the existing queue intact.
    struct queue_node* head = buf->queue.head;
    fail_after = 0;
    assert(packet_buf_push(buf, packet, sizeof(packet)) == -ENOBUFS);
    assert(fail_after == 0 && buf->queue.head == head);
    fail_after = -1;
    assert(buf->queue.len == count && buf->size == count * len);
  }

  // The process limit must also reject the first packet of another handshake.
  key.local_port = 1;
  present[0] = true;
  map_conns[0] = (struct connection){.state = CONN_SYN_SENT};
  size_t before = allocations;
  fail_after = 0;
  assert(store_packet(NULL, 0, &key, packet, sizeof(packet)) == -ENOBUFS);
  assert(fail_after == 0 && !map_conns[0].pktbuf && allocations == before);
  fail_after = -1;
  packet_buf_drain(bufs[0]);
  assert(store_packet(NULL, 0, &key, data, len) == 0);
  packet_buf_free((struct packet_buf*)(uintptr_t)map_conns[0].pktbuf);
  map_conns[0].pktbuf = 0;
  present[0] = false;
  for (size_t i = 0; i < sizeof_array(bufs); i++) packet_buf_free(bufs[i]);
  assert(allocations == 0);
}

static void test_store_packet(void) {
  struct conn_tuple key = {.local_port = 1};
  present[0] = true;
  map_conns[0] = (struct connection){.state = CONN_SYN_SENT};
  // Include allocation of a new buffer and failure to publish it to the map.
  for (int i = 0; i < 4; i++) {
    fail_after = i;
    assert(store_packet(NULL, 0, &key, packet, sizeof(packet)) == -ENOMEM);
    assert(!map_conns[0].pktbuf && allocations == 0);
  }
  update_error = -EIO;
  assert(store_packet(NULL, 0, &key, packet, sizeof(packet)) == -EIO);
  assert(!map_conns[0].pktbuf && allocations == 0);
  update_error = -ENOENT;
  assert(store_packet(NULL, 0, &key, packet, sizeof(packet)) == 0);
  assert(!map_conns[0].pktbuf && allocations == 0);
  update_error = 0;
  assert(store_packet(NULL, 0, &key, packet, sizeof(packet)) == 0);
  struct packet_buf* buf = (void*)(uintptr_t)map_conns[0].pktbuf;
  unsigned int prior_updates = updates;
  for (int i = 0; i < 3; i++) {
    fail_after = i;
    assert(store_packet(NULL, 0, &key, packet, sizeof(packet)) == -ENOMEM);
    assert((void*)(uintptr_t)map_conns[0].pktbuf == buf);
    assert(buf->queue.len == 1 && buf->size == sizeof(packet));
    assert(allocations == 4);
  }
  assert(store_packet(NULL, 0, &key, packet, sizeof(packet)) == 0);
  assert(buf->queue.len == 2 && updates == prior_updates);
  packet_buf_free(buf);
  map_conns[0].pktbuf = 0;
  present[0] = false;
  assert(allocations == 0);
}

static void test_time_diff(void) {
  const __u64 start = 5 * SECOND;
  assert(time_diff(SECOND, start - 1, start) == 0);
  assert(time_diff(SECOND, start, start) == 0);
  assert(time_diff(SECOND, start + SECOND / 2, start) == 0);
  assert(time_diff(SECOND, start + SECOND - 1, start) == 0);
  assert(time_diff(SECOND, start + SECOND, start) == 1);
  assert(time_diff(SECOND, start + SECOND + 1, start) == 1);
  assert(time_diff(MILISECOND, start + 9 * MILISECOND, start) == 9);
  assert(time_diff(MILISECOND, start + 10 * MILISECOND, start) == 10);
  assert(time_diff(MILISECOND, (1ULL << 32) * MILISECOND, 0) == (1ULL << 32));
}

static void test_timeout_ownership(void) {
  struct conn_tuple key = {.local_port = 1};
  struct handle_rb_event_ctx ctx = {.stopping = true};
  present[0] = true;
  map_conns[0] = (struct connection){.state = CONN_SYN_SENT};

  // An ACK during first-buffer publication must not restore SYN_SENT.
  ack_before_update = true;
  assert(store_packet(NULL, 0, &key, packet, sizeof(packet)) == 0);
  assert(map_conns[0].state == CONN_ESTABLISHED && !map_conns[0].pktbuf && allocations == 0);

  map_conns[0].state = CONN_SYN_SENT;
  assert(store_packet(NULL, 0, &key, packet, sizeof(packet)) == 0);
  struct rb_item pending = {.type = RB_ITEM_CONSUME_PKTBUF, .pktbuf = map_conns[0].pktbuf};
  update_error = -EIO;
  assert(do_routine(0, 0, loopback, SECOND) == -EIO);
  assert(map_conns[0].pktbuf == pending.pktbuf && allocations == 4 && sends == 0);
  update_error = 0;

  // The ACK transfers ownership to the pending event. The stale timeout
  // must neither free the buffer nor send a reset.
  ack_before_update = true;
  assert(do_routine(0, 0, loopback, SECOND) == 0);
  assert(map_conns[0].state == CONN_ESTABLISHED && !map_conns[0].pktbuf);
  assert(allocations == 4 && sends == 0);
  assert(handle_rb_event(&ctx, &pending, sizeof(pending)) == 0 && allocations == 0);

  // An uncontested timeout releases the buffer and resets exactly once.
  map_conns[0].state = CONN_SYN_SENT;
  assert(store_packet(NULL, 0, &key, packet, sizeof(packet)) == 0);
  assert(do_routine(0, 0, loopback, SECOND) == 0);
  assert(map_conns[0].state == CONN_IDLE && !map_conns[0].pktbuf);
  assert(allocations == 0 && sends == 1);

  // Deleting one idle entry must not skip its successor.
  map_conns[1] = (struct connection){.state = CONN_IDLE};
  present[1] = true;
  assert(do_routine(0, 0, loopback, SECOND) == 0);
  assert(!present[0] && !present[1] && sends == 1);
}

static void test_timer_deadlines(void) {
  const __u64 start = 5 * SECOND;
  struct connection* conn = &map_conns[0];
  present[0] = true;
  sends = 0;

  *conn = conn_init(&DEFAULT_SETTINGS, start);
  conn->state = CONN_SYN_SENT;
  conn->settings.handshake = (struct filter_handshake){.interval = 2, .retry = 1};
  assert(do_routine(0, 0, loopback, start + SECOND) == 0 && sends == 0);
  assert(do_routine(0, 0, loopback, start + 2 * SECOND) == 0 && sends == 1);
  assert(do_routine(0, 0, loopback, start + 3 * SECOND) == 0 && sends == 1);
  assert(conn->state == CONN_SYN_SENT);
  assert(do_routine(0, 0, loopback, start + 4 * SECOND) == 0 && sends == 2);
  assert(conn->state == CONN_IDLE);

  // Zero retries still allows a full interval for the first probe's reply.
  *conn = conn_init(&DEFAULT_SETTINGS, start);
  conn->state = CONN_ESTABLISHED;
  conn->settings.keepalive = (struct filter_keepalive){.time = 2, .interval = 10, .retry = 0};
  sends = 0;
  assert(do_routine(0, 0, loopback, start + 2 * SECOND) == 0 && sends == 1);
  assert(do_routine(0, 0, loopback, start + 3 * SECOND) == 0 && sends == 1);
  assert(do_routine(0, 0, loopback, start + 12 * SECOND - 1) == 0 && sends == 1);
  assert(conn->state == CONN_ESTABLISHED);
  assert(do_routine(0, 0, loopback, start + 12 * SECOND) == 0 && sends == 2);
  assert(conn->state == CONN_IDLE);

  // Probe at two seconds, retry at four and six, then reset at eight.
  *conn = conn_init(&DEFAULT_SETTINGS, start);
  conn->state = CONN_ESTABLISHED;
  conn->settings.keepalive = (struct filter_keepalive){.time = 2, .interval = 2, .retry = 2};
  sends = 0;
  assert(do_routine(0, 0, loopback, start + SECOND) == 0 && sends == 0);
  assert(do_routine(0, 0, loopback, start + 2 * SECOND) == 0 && sends == 1);
  assert(do_routine(0, 0, loopback, start + 3 * SECOND - 1) == 0 && sends == 1);
  assert(do_routine(0, 0, loopback, start + 4 * SECOND) == 0 && sends == 2);
  assert(do_routine(0, 0, loopback, start + 5 * SECOND) == 0 && sends == 2);
  assert(conn->state == CONN_ESTABLISHED);
  assert(do_routine(0, 0, loopback, start + 6 * SECOND) == 0 && sends == 3);
  assert(do_routine(0, 0, loopback, start + 8 * SECOND - 1) == 0 && sends == 3);
  assert(conn->state == CONN_ESTABLISHED);
  assert(do_routine(0, 0, loopback, start + 8 * SECOND) == 0 && sends == 4);
  assert(conn->state == CONN_IDLE);
  present[0] = false;
}

static void test_reset_sequence(void) {
  struct connection* conn = &map_conns[0];
  present[0] = true;
  *conn = conn_init(&DEFAULT_SETTINGS, 0);
  conn->state = CONN_ESTABLISHED;
  conn->settings.keepalive = (struct filter_keepalive){.time = 1};
  conn->seq = 0x12345678;
  struct tcphdr tcp = {};
  capture_rst = &tcp;
  assert(terminate_all_conns(0, loopback) == 0);
  assert(!capture_rst && tcp.rst && ntohl(tcp.seq) == conn->seq && !tcp.window);

  conn->seq++;
  capture_rst = &tcp;
  assert(do_routine(0, 0, loopback, SECOND) == 0);
  assert(conn->state == CONN_IDLE && !conn->seq);
  assert(!capture_rst && tcp.rst && ntohl(tcp.seq) == 0x12345679 && !tcp.window);
  present[0] = false;
}

static void test_ring_buffer_events(void) {
  struct whitelist active = WHITELIST_INIT;
  struct handle_rb_event_ctx ctx = {.active = &active};
  struct {
    struct rb_item item;
    char payload[sizeof(packet)];
  } event = {
    .item.type = RB_ITEM_STORE_PACKET,
    .item.store_packet = {.conn_key = {.local_port = 1, .remote_port = 42}, .len = sizeof(packet)},
  };
  present[0] = true;
  map_conns[0] = (struct connection){.state = CONN_SYN_SENT};
  assert(handle_rb_event(&ctx, &event, sizeof(event)) == 0);
  struct packet_buf* buf = (void*)(uintptr_t)map_conns[0].pktbuf;
  assert(buf && buf->queue.len == 1);

  // Shutdown ignores new packets and releases buffers handed off by the map.
  ctx.stopping = true;
  assert(handle_rb_event(&ctx, &event, sizeof(event)) == 0);
  assert(buf->queue.len == 1);
  struct rb_item pending = {.type = RB_ITEM_CONSUME_PKTBUF, .pktbuf = map_conns[0].pktbuf};
  map_conns[0].pktbuf = 0;
  present[0] = false;
  assert(handle_rb_event(&ctx, &pending, sizeof(pending)) == 0);
  assert(allocations == 0);

  buf = packet_buf_new(&event.item.store_packet.conn_key);
  assert(buf);
  pending = (struct rb_item){.type = RB_ITEM_FREE_PKTBUF, .pktbuf = (__u64)(uintptr_t)buf};
  assert(handle_rb_event(&ctx, &pending, sizeof(pending)) == 0);
  assert(allocations == 0);
}

static void test_send_icmp_unreach(void) {
  struct whitelist active = WHITELIST_INIT;
  struct handle_rb_event_ctx ctx = {.iface = loopback, .active = &active};
  struct {
    struct rb_item item;
    __u8 quote[ICMPV6_MAX_QUOTE];
  } event = {.item.type = RB_ITEM_SEND_ICMP_UNREACH};

  // IPv4 ICMP Port Unreachable with odd quoted length exercises checksum folding and IP_TOS.
  struct conn_tuple v4 = {
    .local = ipv4_mapped(inet_addr("192.0.2.1")),
    .remote = ipv4_mapped(inet_addr("192.0.2.2")),
    .local_port = 1234,
    .remote_port = 42,
  };
  event.item.icmp_unreach.conn_key = v4;
  event.item.icmp_unreach.len = 29;
  for (size_t i = 0; i < 29; i++) event.quote[i] = i + 1;

  sends = 0;
  memset(&capture_icmp, 0, sizeof(capture_icmp));
  capture_icmp.active = true;
  assert(handle_rb_event(&ctx, &event, sizeof(event.item) + 29) == 0);
  assert(!capture_icmp.active && sends == 1);
  assert(capture_icmp.domain == AF_INET && capture_icmp.protocol == IPPROTO_ICMP);
  assert(capture_icmp.freebind && capture_icmp.tos == IPTOS_PREC_INTERNETCONTROL);
  assert(((struct sockaddr_in*)&capture_icmp.bound)->sin_addr.s_addr == v4.local.s6_addr32[3]);
  assert(((struct sockaddr_in*)&capture_icmp.dest)->sin_addr.s_addr == v4.remote.s6_addr32[3]);
  assert(capture_icmp.len == sizeof(struct icmphdr) + 29);
  struct icmphdr* icmp = (struct icmphdr*)capture_icmp.buf;
  assert(icmp->type == ICMP_DEST_UNREACH && icmp->code == ICMP_PORT_UNREACH && !icmp->un.gateway);
  assert(csum_fold(calc_csum(capture_icmp.buf, capture_icmp.len)) == 0);
  assert(memcmp(capture_icmp.buf + sizeof(*icmp), event.quote, 29) == 0);

  // IPv6 link-local ICMPv6 Port Unreachable preserves scope ID and leaves checksum to the kernel.
  struct conn_tuple v6 = {.local_port = 1234, .remote_port = 42};
  assert(inet_pton(AF_INET6, "fe80::1", &v6.local) == 1);
  assert(inet_pton(AF_INET6, "fe80::2", &v6.remote) == 1);
  event.item.icmp_unreach.conn_key = v6;
  event.item.icmp_unreach.len = 48;
  for (size_t i = 0; i < 48; i++) event.quote[i] = 0xa0 + i;

  memset(&capture_icmp, 0, sizeof(capture_icmp));
  capture_icmp.active = true;
  assert(handle_rb_event(&ctx, &event, sizeof(event.item) + 48) == 0);
  assert(!capture_icmp.active && sends == 2);
  assert(capture_icmp.domain == AF_INET6 && capture_icmp.protocol == IPPROTO_ICMPV6);
  assert(capture_icmp.freebind && capture_icmp.tos == 0);
  struct sockaddr_in6* sa6 = (struct sockaddr_in6*)&capture_icmp.bound;
  struct sockaddr_in6* da6 = (struct sockaddr_in6*)&capture_icmp.dest;
  assert(memcmp(&sa6->sin6_addr, &v6.local, sizeof(v6.local)) == 0 &&
         sa6->sin6_scope_id == (unsigned int)loopback.index);
  assert(memcmp(&da6->sin6_addr, &v6.remote, sizeof(v6.remote)) == 0 &&
         da6->sin6_scope_id == (unsigned int)loopback.index);
  assert(capture_icmp.len == sizeof(struct icmp6_hdr) + 48);
  struct icmp6_hdr* icmp6 = (struct icmp6_hdr*)capture_icmp.buf;
  assert(icmp6->icmp6_type == ICMP6_DST_UNREACH && icmp6->icmp6_code == ICMP6_DST_UNREACH_NOPORT &&
         icmp6->icmp6_cksum == 0 && icmp6->icmp6_data32[0] == 0);
  assert(memcmp(capture_icmp.buf + sizeof(*icmp6), event.quote, 48) == 0);

  // Reject invalid quote lengths, truncated ring items, unmatched filters, and shutdown.
  assert(handle_send_icmp_unreach(&v4, event.quote, 0, loopback) == -EINVAL);
  assert(handle_send_icmp_unreach(&v4, event.quote, ICMPV4_MAX_QUOTE + 1, loopback) == -EINVAL);
  assert(handle_send_icmp_unreach(&v6, event.quote, ICMPV6_MAX_QUOTE + 1, loopback) == -EINVAL);
  assert(handle_rb_event(&ctx, &event, sizeof(event.item) + 47) == 0 && sends == 2);
  event.item.icmp_unreach.conn_key.remote_port = 99;
  assert(discard_rb_event(&ctx, &event.item));
  assert(handle_rb_event(&ctx, &event, sizeof(event.item) + 48) == 0 && sends == 2);
  event.item.icmp_unreach.conn_key.remote_port = 42;
  ctx.stopping = true;
  assert(discard_rb_event(&ctx, &event.item));
  assert(handle_rb_event(&ctx, &event, sizeof(event.item) + 48) == 0 && sends == 2);
}

int main(void) {
  log_set_verbosity(-1);
  test_packet_allocations();
  test_store_packet();
  test_time_diff();
  test_timeout_ownership();
  test_timer_deadlines();
  test_reset_sequence();
  test_ring_buffer_events();
  test_send_icmp_unreach();
  test_retire_unmatched();
  test_packet_limits(sizeof(packet));  // Packet count limits
  test_packet_limits(8192);            // Byte limits
  puts("memory and connection maintenance tests passed");
  return 0;
}
