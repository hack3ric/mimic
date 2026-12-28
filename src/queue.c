#include <arpa/inet.h>
#include <errno.h>
#include <linux/types.h>
#include <linux/udp.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "common/checksum.h"
#include "common/defs.h"
#include "common/try.h"
#include "log.h"
#include "main.h"

int queue_push(struct queue* q, void* data, void (*data_free)(void*)) {
  struct queue_node* node = malloc(sizeof(*node));
  if (!node) return -errno;
  node->next = NULL;
  node->data = data;
  node->data_free = data_free;
  if (q->head) {
    q->tail->next = node;
    q->tail = node;
  } else {
    q->head = q->tail = node;
  }
  q->len++;
  return 0;
}

struct queue_node* queue_pop(struct queue* q) {
  if (!q || !q->head) return NULL;
  struct queue_node* result = q->head;
  q->head = q->head->next;
  result->next = NULL;
  if (!q->head) q->tail = NULL;
  q->len--;
  return result;
}

void queue_node_free(struct queue_node* node) {
  if (!node) return;
  node->data_free(node->data);
  free(node);
}

void queue_free(struct queue* q) {
  struct queue_node* node;
  while ((node = queue_pop(q))) queue_node_free(node);
  q->head = q->tail = NULL;
}

static inline struct packet* packet_new(const char* data, size_t len) {
  struct packet* result = malloc(sizeof(*result));
  if (!result) return NULL;
  result->data = malloc(len);
  if (!result->data) {
    free(result);
    return NULL;
  }
  result->len = len;
  memcpy(result->data, data, len);
  __u32 csum = calc_csum(result->data, len);
  *(__be16*)(result->data + offsetof(struct udphdr, check)) = htons(csum_fold(csum));
  return result;
}

static inline void packet_free(struct packet* p) {
  free(p->data);
  free(p);
}

// The event loop owns all queues, including buffers awaiting a release event.
static size_t buffered_packets, buffered_bytes;

bool packet_buf_budget_available(size_t len) {
  return buffered_packets < PACKET_BUF_TOTAL_PACKETS &&
         len <= PACKET_BUF_TOTAL_BYTES - buffered_bytes;
}

static void queued_packet_free(void* data) {
  struct packet* pkt = data;
  buffered_packets--;
  buffered_bytes -= pkt->len;
  packet_free(pkt);
}

struct packet_buf* packet_buf_new(struct conn_tuple* conn) {
  struct packet_buf* result = calloc(1, sizeof(*result));
  if (!result) return NULL;
  result->conn = *conn;
  return result;
}

int packet_buf_push(struct packet_buf* buf, const char* data, size_t len) {
  if (len < sizeof(struct udphdr)) return -EINVAL;
  if (buf->queue.len >= PACKET_BUF_MAX_PACKETS || len > PACKET_BUF_MAX_BYTES - buf->size ||
      !packet_buf_budget_available(len))
    return -ENOBUFS;

  struct packet* pkt = try_p(packet_new(data, len));
  int ret = queue_push(&buf->queue, pkt, queued_packet_free);
  if (ret < 0) {
    packet_free(pkt);
    return ret;
  }
  buf->size += len;
  buffered_packets++;
  buffered_bytes += len;
  return 0;
}

int packet_buf_consume(struct packet_buf* buf, int ifindex, bool* consumed) {
  if (!buf) {
    *consumed = true;
    return 0;
  } else if (!buf->queue.head) {
    *consumed = true;
    free(buf);
    return 0;
  }

  int proto = ip_proto(&buf->conn.local);
  int sk raii(closep) = try_e(socket(proto, SOCK_RAW | SOCK_NONBLOCK, IPPROTO_UDP));

  int level = SOL_IP, opt = IP_FREEBIND, yes = 1;
  if (proto == AF_INET6) {
    level = SOL_IPV6;
    opt = IPV6_FREEBIND;
  }
  try_e(setsockopt(sk, level, opt, &yes, sizeof(yes)));

  struct sockaddr_storage saddr, daddr;
  conn_tuple_to_addrs(&buf->conn, ifindex, &saddr, &daddr);

  if (log_enabled(LOG_DEBUG)) {
    char ip_str[INET6_ADDRSTRLEN];
    inet_ntop(proto, ip_buf(&buf->conn.local), ip_str, sizeof(ip_str));
    log_conn(LOG_DEBUG, &buf->conn, _("pktbuf_consume: trying to bind %s"), ip_str);
  }
  try_e(bind(sk, (struct sockaddr*)&saddr, sizeof(saddr)));

  int ret = 0;
  struct queue_node* pn;
  while ((pn = queue_pop(&buf->queue))) {
    struct packet* p = pn->data;
    if (sendto(sk, p->data, p->len, 0, (struct sockaddr*)&daddr, sizeof(daddr)) < 0) ret = -errno;
    queue_node_free(pn);
  }

  *consumed = true;
  free(buf);
  return ret;
}

void packet_buf_drain(struct packet_buf* buf) {
  if (!buf) return;
  queue_free(&buf->queue);
  buf->size = 0;
}

void packet_buf_free(struct packet_buf* buf) {
  if (!buf) return;
  packet_buf_drain(buf);
  free(buf);
}
