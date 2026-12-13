#include "common/defs.h"

// Independent programs for checking that Mimic preserves other attachments.
SEC("xdp")
int pass_xdp(struct xdp_md* ctx) {
  UNUSED(ctx);
  return XDP_PASS;
}

SEC("tc")
int pass_tc(struct __sk_buff* skb) {
  UNUSED(skb);
  return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
