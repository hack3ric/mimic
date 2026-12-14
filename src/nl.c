#include <arpa/inet.h>
#include <bpf/libbpf.h>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/socket.h>

#include "common/defs.h"
#include "common/try.h"
#include "main.h"
#include "nl.h"

int ip_delta_list_add(struct ip_delta_list** list, bool removed, struct in6_addr ip) {
  if (!list) return -EINVAL;
  struct ip_delta_list* new = try_p(calloc(1, sizeof(*new)));
  new->removed = removed;
  new->ip = ip;
  new->next = *list;
  *list = new;
  return 0;
}

void ip_delta_list_destroy(struct ip_delta_list** list) {
  if (!list) return;
  struct ip_delta_list *prev = NULL, *i;
  for (i = *list; i; i = i->next) {
    free(prev);
    prev = i;
  }
  free(prev);
  *list = NULL;
}

// Returns value refer to linux/if_arp.h
int get_l2_kind(const char* ifname) {
  char path[128];
  snprintf(path, sizeof(path), "/sys/class/net/%s/type", ifname);
  FILE* f raii(fclosep) = try_p(fopen(path, "r"), _("failed to open %s: %s"), path, strret);
  int type = 0;
  if (try_e(fscanf(f, "%d", &type), _("failed to read %s: %s"), path, strret) != 1) {
    log_error(_("failed to read %s"), path);
    return -EIO;
  }
  return type;
}

int rtnl_create_socket() {
  int retcode = 0;
  int sock = try_e(socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE),
                   _("failed to create rtnetlink socket: %s"), strret);
  struct sockaddr_nl addr = {
    .nl_family = AF_NETLINK,
    .nl_groups = RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR,
  };
  try2_e(bind(sock, (struct sockaddr*)&addr, sizeof(addr)),
         _("failed to bind rtnetlink socket: %s"), strret);

  return sock;
cleanup:
  close(sock);
  return retcode;
}

static bool rtnl_local_addr(const struct nlmsghdr* nlh, unsigned int ifindex, struct in6_addr* ip) {
  if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifaddrmsg))) return false;
  const struct ifaddrmsg* ifa = NLMSG_DATA(nlh);
  if (ifa->ifa_index != ifindex || (ifa->ifa_family != AF_INET && ifa->ifa_family != AF_INET6))
    return false;

  // IFA_ADDRESS is the peer on point-to-point links. Use it only when IFA_LOCAL is absent.
  struct rtattr* addr = NULL;
  int len = IFA_PAYLOAD(nlh);
  for (struct rtattr* rta = IFA_RTA(ifa); RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) {
    if (rta->rta_type == IFA_LOCAL) {
      addr = rta;
      break;
    }
    if (rta->rta_type == IFA_ADDRESS) addr = rta;
  }
  size_t size = ifa->ifa_family == AF_INET ? sizeof(struct in_addr) : sizeof(struct in6_addr);
  if (!addr || RTA_PAYLOAD(addr) != size) return false;
  *ip = ip_from_buf(ifa->ifa_family, RTA_DATA(addr));
  return !ip_is_wildcard(ip);
}

int rtnl_get_addrs(unsigned int ifindex, struct ip_delta_list** ips) {
  int retcode = 0;
  int sock raii(closep) = try_e(socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE),
                                _("failed to create rtnetlink socket: %s"), strret);
  struct sockaddr_nl addr = {.nl_family = AF_NETLINK, .nl_groups = 0};
  try_e(bind(sock, (struct sockaddr*)&addr, sizeof(addr)), _("failed to bind rtnetlink socket: %s"),
        strret);
  int opt = 1;
  try_e(setsockopt(sock, SOL_NETLINK, NETLINK_GET_STRICT_CHK, &opt, sizeof(opt)),
        _("failed to setsockopt rtnetlink socket: %s"), strret);

  struct {
    struct nlmsghdr nlh;
    struct ifaddrmsg ifa;
  } req = {
    .nlh.nlmsg_len = sizeof(req),
    .nlh.nlmsg_type = RTM_GETADDR,
    .nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
    .ifa.ifa_family = AF_UNSPEC,
    .ifa.ifa_index = ifindex,
  };
  try_e(send(sock, &req, sizeof(req), 0), _("failed to send rtnetlink request: %s"), strret);

  char buf[8192];
  ssize_t len;
  while ((len = try2_e(recv(sock, buf, sizeof(buf), 0),
                       _("failed to recv from rtnetlink socket: %s"), strret)) > 0) {
    for (struct nlmsghdr* nlh = (typeof(nlh))buf; NLMSG_OK(nlh, len); nlh = NLMSG_NEXT(nlh, len)) {
      if (nlh->nlmsg_flags & NLM_F_DUMP_INTR) cleanup(-EINTR, _("address dump interrupted"));
      if (nlh->nlmsg_type == NLMSG_DONE) {
        int status;
        if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(status)))
          cleanup(-EBADMSG, _("missing address dump status"));
        memcpy(&status, NLMSG_DATA(nlh), sizeof(status));
        if (status != 0) cleanup(status < 0 ? status : -EBADMSG);
        return 0;
      }
      if (nlh->nlmsg_type == NLMSG_ERROR) {
        struct nlmsgerr* e = NLMSG_DATA(nlh);
        cleanup(-abs(e->error), _("received netlink error: %s"), strerror(abs(e->error)));
      }

      struct in6_addr ip;
      if (nlh->nlmsg_type != RTM_NEWADDR || !rtnl_local_addr(nlh, ifindex, &ip)) continue;
      if (ips) try2(ip_delta_list_add(ips, false, ip));
      if (log_enabled(LOG_DEBUG)) {
        const struct ifaddrmsg* ifa = NLMSG_DATA(nlh);
        char ip_buf[INET6_ADDRSTRLEN];
        ip_fmt(&ip, ip_buf);
        log_debug("interface IPv%d address: %s/%d", ifa->ifa_family == AF_INET ? 4 : 6, ip_buf,
                  ifa->ifa_prefixlen);
      }
    }
  }
  cleanup(-EIO, _("incomplete address dump"));
cleanup:
  ip_delta_list_destroy(ips);
  return retcode;
}

int rtnl_recv_addr_change(int sock, unsigned int ifindex, struct ip_delta_list** ips) {
  int retcode = 0;
  char buf[8192];
  ssize_t len =
    try_e(recv(sock, buf, sizeof(buf), 0), _("failed to recv from rtnetlink socket: %s"), strret);

  for (struct nlmsghdr* nlh = (typeof(nlh))buf; NLMSG_OK(nlh, len); nlh = NLMSG_NEXT(nlh, len)) {
    if (nlh->nlmsg_type == NLMSG_DONE) break;
    if (nlh->nlmsg_type == NLMSG_ERROR) {
      struct nlmsgerr* e = NLMSG_DATA(nlh);
      cleanup(-abs(e->error), _("received netlink error: %s"), strerror(abs(e->error)));
    }
    if (nlh->nlmsg_type == RTM_NEWADDR || nlh->nlmsg_type == RTM_DELADDR) {
      struct in6_addr ip;
      if (!rtnl_local_addr(nlh, ifindex, &ip)) continue;
      if (ips) try2(ip_delta_list_add(ips, nlh->nlmsg_type == RTM_DELADDR, ip));
      if (log_enabled(LOG_DEBUG)) {
        char ip_buf[INET6_ADDRSTRLEN];
        ip_fmt(&ip, ip_buf);
        if (nlh->nlmsg_type == RTM_NEWADDR)
          log_debug("interface has new IP address %s", ip_buf);
        else
          log_debug("interface lost IP address %s", ip_buf);
      }
    }
  }
  return 0;
cleanup:
  ip_delta_list_destroy(ips);
  return retcode;
}
