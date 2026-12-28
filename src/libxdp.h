#ifndef MIMIC_LIBXDP_H
#define MIMIC_LIBXDP_H

#include <xdp/libxdp.h>

struct libxdp {
  void* dl;
  typeof(libxdp_set_print)* libxdp_set_print;
  typeof(xdp_program__from_bpf_obj)* xdp_program__from_bpf_obj;
  typeof(xdp_program__from_id)* xdp_program__from_id;
  typeof(xdp_program__attach)* xdp_program__attach;
  typeof(xdp_program__detach)* xdp_program__detach;
  typeof(xdp_program__close)* xdp_program__close;
};

int libxdp_open(struct libxdp* lib);
void libxdp_close(struct libxdp* lib);

#endif  // MIMIC_LIBXDP_H
