#include <sys/epoll.h>

#include "nl.h"
#include "whitelist.h"

void whitelist_destroy(struct whitelist* list) {
  closep(&list->rtnl);
  closep(&list->fd);
  filter_list_destroy(&list->wildcards);
  *list = WHITELIST_INIT;
}

int whitelist_populate(int fd, const struct run_args* config) {
  struct filter_info defaults = {.settings = config->gsettings};
  try(bpf_map_update_elem(fd, &settings_key, &defaults, BPF_NOEXIST));
  for (const struct filter_node* i = config->filters.head; i; i = i->next) {
    int err = bpf_map_update_elem(fd, &i->filter, &i->info, BPF_NOEXIST);
    if (err) {
      char fmt[FILTER_FMT_MAX_LEN];
      filter_fmt(&i->filter, fmt);
      ret(err, _("failed to add filter `%s`: %s"), fmt, strerror(-err));
    }
  }
  return 0;
}

// Explicit filters take precedence over addresses derived from a wildcard.
// Address dumps and queued notifications can describe the same address.
static int apply_addrs(struct whitelist* list, struct ip_delta_list* ips) {
  for (struct ip_delta_list* ip = ips; ip; ip = ip->next) {
    for (struct filter_node* i = list->wildcards.head; i; i = i->next) {
      if (ip_proto(&i->filter.ip) != ip_proto(&ip->ip)) continue;
      struct filter f = {.origin = O_LOCAL, .ip = ip->ip, .port = i->filter.port};
      struct filter_info info;
      if (ip->removed) {
        int err = bpf_map_lookup_elem(list->fd, &f, &info);
        if (err == -ENOENT) continue;
        try(err);
        if (info.from_wildcard) try(bpf_map_delete_elem(list->fd, &f));
      } else {
        info = i->info;
        info.from_wildcard = true;
        int err = bpf_map_update_elem(list->fd, &f, &info, BPF_NOEXIST);
        if (err != -EEXIST) try(err);
      }
    }
  }
  return 0;
}

int whitelist_update_addrs(struct whitelist* list, int ifindex) {
  struct ip_delta_list* ips raii(ip_delta_list_destroy) = NULL;
  try(rtnl_recv_addr_change(list->rtnl, ifindex, &ips));
  return apply_addrs(list, ips);
}

static int prepare_wildcards(struct whitelist* list, int epfd, int ifindex) {
  // Reconstruct the wildcard list from the candidate hash. The parser and
  // its filter nodes may belong to a separate process.
  struct filter f;
  struct bpf_map_iter iter = {.map_fd = list->fd, .map_name = "mimic_whitelist"};
  while (try(bpf_map_iter_next(&iter, &f))) {
    if (f.origin != O_LOCAL || !ip_is_wildcard(&f.ip)) continue;
    struct filter_node* node = try_p(filter_list_add(&list->wildcards));
    node->filter = f;
    try(bpf_map_lookup_elem(list->fd, &f, &node->info));
  }

  // Subscribe before the dump to avoid missing changes during expansion.
  list->rtnl = try(rtnl_create_socket());
  struct epoll_event ev = {.events = EPOLLIN, .data.fd = list->rtnl};
  try_e(epoll_ctl(epfd, EPOLL_CTL_ADD, list->rtnl, &ev));
  struct ip_delta_list* ips raii(ip_delta_list_destroy) = NULL;
  try(rtnl_get_addrs(ifindex, &ips));
  return apply_addrs(list, ips);
}

int whitelist_install(struct whitelist* list, int outer_fd, int epfd, int ifindex,
                      bool has_wildcards) {
  if (has_wildcards)
    try(prepare_wildcards(list, epfd, ifindex), _("failed to prepare wildcard filters: %s"),
        strret);
  return try(whitelist_activate(outer_fd, list->fd), _("failed to activate whitelist: %s"), strret);
}
