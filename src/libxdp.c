// Part of this file is derived from systemd, which is licensed under LGPL-2.1-or-later.
//
// Copyright (c) 2020-2024 systemd developers

#ifdef MIMIC_USE_LIBXDP

#include <dlfcn.h>
#include <errno.h>  // IWYU pragma: keep
#include <stdint.h>

#include "common/log.h"
#include "libxdp.h"

#define LIBXDP_SONAME "libxdp.so.1"
#define LIBXDP_NOTE                                                                   \
  "[{\"feature\":\"libxdp\",\"description\":\"Use libxdp for loading XDP programs\"," \
  "\"priority\":\"suggested\",\"soname\":[\"" LIBXDP_SONAME "\"]}]"

void libxdp_close(struct libxdp* lib) {
  if (lib->dl) dlclose(lib->dl);
  *lib = (struct libxdp){};
}

int libxdp_open(struct libxdp* lib) {
  // Advertise the optional dependency to package managers via .note.dlopen.
  __attribute__((used, section(".note.dlopen"))) _Alignas(uint32_t) static const struct {
    uint32_t namesz, descsz, type;
    char name[sizeof("FDO")];
    char desc[sizeof(LIBXDP_NOTE)];
  } note = {
    .namesz = sizeof("FDO"),
    .descsz = sizeof(LIBXDP_NOTE),
    .type = UINT32_C(0x407c0c0a),
    .name = "FDO",
    .desc = LIBXDP_NOTE,
  };

  if (lib->dl) return 0;
  lib->dl = dlopen(LIBXDP_SONAME, RTLD_NOW);
  if (!lib->dl) {
    log_warn(_("%s is not installed: %s"), LIBXDP_SONAME, dlerror());
    return -EOPNOTSUPP;
  }

#define LOAD_SYMBOL(symbol)                                           \
  do {                                                                \
    lib->symbol = dlsym(lib->dl, #symbol);                            \
    if (!lib->symbol) {                                               \
      log_warn(_("cannot find symbol '%s': %s"), #symbol, dlerror()); \
      libxdp_close(lib);                                              \
      return -ELIBBAD;                                                \
    }                                                                 \
  } while (0)

  LOAD_SYMBOL(libxdp_set_print);
  LOAD_SYMBOL(xdp_program__from_bpf_obj);
  LOAD_SYMBOL(xdp_program__from_id);
  LOAD_SYMBOL(xdp_program__attach);
  LOAD_SYMBOL(xdp_program__detach);
  LOAD_SYMBOL(xdp_program__close);
#undef LOAD_SYMBOL

  log_debug("loaded '%s' via dlopen()", LIBXDP_SONAME);
  return 0;
}

#endif  // MIMIC_USE_LIBXDP
