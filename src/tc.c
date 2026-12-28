#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/rtnetlink.h>
#include <linux/tc_act/tc_bpf.h>
#include <linux/tc_act/tc_csum.h>

#include "common/try.h"
#include "nl.h"

// libbpf attaches a direct-action classifier. We need a single matchall filter
// with two ordered actions, so both are installed and removed together.
struct tc_request {
  struct nlmsghdr hdr;
  struct tcmsg msg;
  char attrs[512];
};

static struct rtattr* put_attr(struct tc_request* req, int type, const void* data, size_t size) {
  size_t offset = NLMSG_ALIGN(req->hdr.nlmsg_len);
  if (offset + RTA_SPACE(size) > sizeof(*req)) return NULL;
  struct rtattr* attr = (void*)((char*)req + offset);
  attr->rta_type = type;
  attr->rta_len = RTA_LENGTH(size);
  if (size) memcpy(RTA_DATA(attr), data, size);
  req->hdr.nlmsg_len = offset + RTA_SPACE(size);
  return attr;
}

static void end_nest(struct tc_request* req, struct rtattr* nest) {
  nest->rta_len = (char*)req + req->hdr.nlmsg_len - (char*)nest;
}

static int add_actions(struct tc_request* req, int fd) {
  __u32 flags = TCA_CLS_FLAGS_SKIP_HW;
  struct tc_act_bpf bpf = {.action = TC_ACT_STOLEN};
  struct tc_csum csum = {.action = TC_ACT_UNSPEC, .update_flags = TCA_CSUM_UPDATE_FLAG_TCP};
  struct rtattr* options = put_attr(req, TCA_OPTIONS, NULL, 0);
  if (!options || !put_attr(req, TCA_MATCHALL_FLAGS, &flags, sizeof(flags))) return -EMSGSIZE;
  struct rtattr* actions = put_attr(req, TCA_MATCHALL_ACT, NULL, 0);
  struct rtattr* first = put_attr(req, 1, NULL, 0);
  if (!actions || !first || !put_attr(req, TCA_ACT_KIND, "bpf", sizeof("bpf"))) return -EMSGSIZE;
  struct rtattr* params = put_attr(req, TCA_ACT_OPTIONS, NULL, 0);
  if (!params || !put_attr(req, TCA_ACT_BPF_PARMS, &bpf, sizeof(bpf)) ||
      !put_attr(req, TCA_ACT_BPF_FD, &fd, sizeof(fd)) ||
      !put_attr(req, TCA_ACT_BPF_NAME, "egress_handler", sizeof("egress_handler")))
    return -EMSGSIZE;
  end_nest(req, params);
  end_nest(req, first);

  struct rtattr* second = put_attr(req, 2, NULL, 0);
  if (!second || !put_attr(req, TCA_ACT_KIND, "csum", sizeof("csum"))) return -EMSGSIZE;
  params = put_attr(req, TCA_ACT_OPTIONS, NULL, 0);
  if (!params || !put_attr(req, TCA_CSUM_PARMS, &csum, sizeof(csum))) return -EMSGSIZE;
  end_nest(req, params);
  end_nest(req, second);
  end_nest(req, actions);
  end_nest(req, options);
  return 0;
}

static struct rtattr* find_attr(struct rtattr* attr, int len, int type) {
  for (; RTA_OK(attr, len); attr = RTA_NEXT(attr, len))
    if ((attr->rta_type & NLA_TYPE_MASK) == type) return attr;
  return NULL;
}

static struct rtattr* nested_attr(struct rtattr* parent, int type) {
  return parent ? find_attr(RTA_DATA(parent), RTA_PAYLOAD(parent), type) : NULL;
}

static bool has_kind(struct rtattr* name, const char* kind) {
  return name && RTA_PAYLOAD(name) == strlen(kind) + 1 &&
         !memcmp(RTA_DATA(name), kind, RTA_PAYLOAD(name));
}

static bool owns_filter(struct nlmsghdr* hdr, __u32 prog_id) {
  if (hdr->nlmsg_len < NLMSG_LENGTH(sizeof(struct tcmsg))) return false;
  struct tcmsg* msg = NLMSG_DATA(hdr);
  struct rtattr* attrs = TCA_RTA(msg);
  int len = TCA_PAYLOAD(hdr);
  if (!has_kind(find_attr(attrs, len, TCA_KIND), "matchall")) return false;

  struct rtattr* options = find_attr(attrs, len, TCA_OPTIONS);
  struct rtattr* actions = nested_attr(options, TCA_MATCHALL_ACT);
  struct rtattr* first = nested_attr(actions, 1);
  if (!has_kind(nested_attr(first, TCA_ACT_KIND), "bpf")) return false;
  struct rtattr* params = nested_attr(first, TCA_ACT_OPTIONS);
  struct rtattr* id = nested_attr(params, TCA_ACT_BPF_ID);
  return id && RTA_PAYLOAD(id) == sizeof(prog_id) &&
         !memcmp(RTA_DATA(id), &prog_id, sizeof(prog_id));
}

// Each request uses a fresh socket. NEW and DEL return an acknowledgement,
// GET returns one filter and reports whether its first action is still ours.
static int tc_filter(int cmd, int ifindex, const struct bpf_tc_opts* opts) {
  struct tc_request req = {
    .hdr = {.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg)),
            .nlmsg_type = cmd,
            .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK},
    .msg = {.tcm_ifindex = ifindex,
            .tcm_parent = TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_EGRESS),
            .tcm_handle = opts->handle,
            .tcm_info = TC_H_MAKE(opts->priority << 16, htons(ETH_P_ALL))},
  };
  if (cmd != RTM_GETTFILTER && !put_attr(&req, TCA_KIND, "matchall", sizeof("matchall")))
    return -EMSGSIZE;
  if (cmd == RTM_NEWTFILTER) {
    req.hdr.nlmsg_flags |= NLM_F_CREATE | NLM_F_EXCL;
    try(add_actions(&req, opts->prog_fd));
  }

  int sock raii(closep) = try_e(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE));
  try_e(send(sock, &req, req.hdr.nlmsg_len, 0));
  union {
    struct nlmsghdr hdr;
    char buf[8192];
  } reply;
  ssize_t n;
  do {
    n = recv(sock, &reply, sizeof(reply), 0);
  } while (n < 0 && errno == EINTR);
  if (n < 0) return -errno;
  if (!NLMSG_OK(&reply.hdr, n)) return -EBADMSG;
  if (reply.hdr.nlmsg_type == NLMSG_ERROR) {
    if (reply.hdr.nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr))) return -EBADMSG;
    struct nlmsgerr* err = NLMSG_DATA(&reply.hdr);
    return err->error;
  }
  if (cmd != RTM_GETTFILTER || reply.hdr.nlmsg_type != RTM_NEWTFILTER) return -EBADMSG;
  return owns_filter(&reply.hdr, opts->prog_id);
}

int tc_csum_attach(int ifindex, struct bpf_tc_opts* opts) {
  struct bpf_prog_info info = {};
  __u32 size = sizeof(info);
  try(bpf_obj_get_info_by_fd(opts->prog_fd, &info, &size));
  opts->prog_id = info.id;
  return tc_filter(RTM_NEWTFILTER, ifindex, opts);
}

int tc_csum_detach_owned(int ifindex, const struct bpf_tc_opts* opts) {
  int owned = tc_filter(RTM_GETTFILTER, ifindex, opts);
  if (!owned || owned == -ENOENT || owned == -EINVAL) return 0;
  try(owned);
  try(tc_filter(RTM_DELTFILTER, ifindex, opts));
  return 1;
}
