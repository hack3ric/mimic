mimic_common_headers := $(wildcard common/*.h)

mimic_bpf_src := $(wildcard bpf/*.c)
mimic_bpf_obj := $(mimic_bpf_src:.c=.o)
mimic_bpf_headers := $(wildcard bpf/*.h) $(mimic_common_headers)

mimic_src := $(wildcard src/*.c)
mimic_obj := $(mimic_src:.c=.o) common/log.o
mimic_headers := src/bpf_skel.h $(wildcard src/*.h) $(mimic_common_headers)
mimic_link_libs := -lbpf

# Compile options

BPF_CC ?= clang
BPFTOOL ?= /usr/sbin/bpftool

# Disable CO-RE relocations for kernels without BTF. Keep the program's own
# BTF and .BTF.ext function info, which bpf_loop callbacks require.
# STRIP_BTF_EXT is a legacy alias; stripping the whole section breaks callbacks.
STRIP_BTF_EXT ?=
NO_CORE ?= $(STRIP_BTF_EXT)
ifneq ($(NO_CORE),)
BPF_CFLAGS += -DBPF_NO_PRESERVE_ACCESS_INDEX
endif

ifneq ($(filter bpf%-gcc,$(notdir $(BPF_CC))),)
BPF_CFLAGS += -mcpu=v3 -gbtf $(if $(NO_CORE),-mno-co-re,-mco-re) -isystem /usr/include
# The unused arena kfunc prototypes use Clang's address_space attribute.
BPF_CFLAGS += -DBPF_NO_KFUNC_PROTOTYPES
ifeq ($(shell $(BPF_CC) -dumpversion | cut -d. -f1),14)
# Avoid partial inlining without function BTF and 32-bit length checks.
BPF_CFLAGS += -O1 -mno-jmp32 -Wno-attributes
else
# Keep scalar loop counters and explicit loop bounds visible to the verifier.
BPF_CFLAGS += -O2 -fno-ivopts -fno-unroll-loops -fno-unroll-all-loops
# GCC 16 can turn a connection key field into a partial packet pointer spill.
BPF_CFLAGS += -fno-tree-sra
endif
else
# Clang needs -g to generate BTF.
BPF_TARGET ?= bpf
BPF_CFLAGS += --target=$(BPF_TARGET) -mcpu=v3 -g -O2
endif

BPF_CFLAGS += -iquote. -Wall -Wextra -std=gnu99
CFLAGS += -iquote. -Wall -Wextra -std=gnu99

# Specify compiler option presets
MODE ?=
ifeq ($(MODE), debug)
CFLAGS += -O0 -g
else ifeq ($(MODE), release)
CFLAGS += -O2
endif

ifeq ($(USE_LIBXDP),)
ifeq ($(shell pkg-config --exists 'libxdp >= 1' 'libxdp < 2' >/dev/null 2>&1; echo $$?),0)
USE_LIBXDP := 1
endif
endif
ifeq ($(USE_LIBXDP),1)
BPF_CFLAGS += -DMIMIC_USE_LIBXDP
CFLAGS += -DMIMIC_USE_LIBXDP
# mimic_link_libs += -lxdp
endif

# Whether to use argp-standalone
#
# If host glibc is not detected, the option is automatically enabled. This
# behaviour can be overriden.
ifeq ($(ARGP_STANDALONE),)
ifeq ($(filter "gnu libc" "glibc" "free software foundation",$(shell ldd --version 2>&1 | tr '[A-Z]' '[a-z]')),)
ARGP_STANDALONE := 1
endif
endif
ifeq ($(ARGP_STANDALONE),1)
mimic_link_libs += -largp
endif

# Whether to link CLI statically
ifneq ($(STATIC)$(STATIC_EXCEPT_LIBC),)
mimic_link_libs += -lelf -lzstd -lz
endif

ifneq ($(STATIC_EXCEPT_LIBC),)
LDFLAGS += -Wl,-Bstatic
endif

LDFLAGS += $(mimic_link_libs)

ifneq ($(STATIC_EXCEPT_LIBC),)
LDFLAGS += -Wl,-Bdynamic
endif
ifneq ($(STATIC),)
LDFLAGS += -static
endif

# Specify path of vmlinux for generating bpf/vmlinux/system.h
ifeq ($(KERNEL_VMLINUX),)
ifeq ($(KERNEL_UNAME),)
KERNEL_VMLINUX := /sys/kernel/btf/vmlinux
else ifeq ($(KERNEL_UNAME),$(shell uname -r))
KERNEL_VMLINUX := /sys/kernel/btf/vmlinux
else ifneq ($(wildcard /usr/lib/debug/lib/modules/$(KERNEL_UNAME)/vmlinux),)
KERNEL_VMLINUX := /usr/lib/debug/lib/modules/$(KERNEL_UNAME)/vmlinux
else ifneq ($(wildcard /lib/modules/$(KERNEL_UNAME)/build/vmlinux),)
KERNEL_VMLINUX := /lib/modules/$(KERNEL_UNAME)/build/vmlinux
endif  # KERNEL_UNAME
endif  # KERNEL_VMLINUX

# Specify whether to use system vmlinux
ifneq ($(BPF_USE_SYSTEM_VMLINUX),)
BPF_CFLAGS += -DMIMIC_BPF_USE_SYSTEM_VMLINUX
mimic_bpf_headers += bpf/vmlinux/system.h
else
mimic_bpf_headers += $(filter-out bpf/vmlinux/system.h,$(wildcard bpf/vmlinux/*.h))
BPF_CFLAGS += -DMIMIC_BPF_TARGET_ARCH_$(shell $(CC) -dumpmachine | sed 's/-.*//')
endif  # BPF_USE_SYSTEM_VMLINUX

# Mimic runtime directory, where the lock files are stored
RUNTIME_DIR ?= /run/mimic
CFLAGS += -DMIMIC_RUNTIME_DIR="\"$(RUNTIME_DIR)\""

# Rules

mkdir_p = mkdir -p $(@D)
check_options := out/.options.$(shell echo $(BPF_CC) $(CC) $(BPFTOOL) $(BPF_CFLAGS) $(CFLAGS) $(LDFLAGS) $(if $(BPF_USE_SYSTEM_VMLINUX),$(KERNEL_VMLINUX)) | sha256sum | awk '{ print $$1 }')

out/.options.%:
	$(mkdir_p)
	rm -f out/.options.*
	touch $@

all: build

.PHONY: all build build-cli
build: build-cli
build-cli: out/mimic

.PHONY: generate-skel generate-manpage generate-pot generate-compile-commands
generate-skel: src/bpf_skel.h
generate-manpage: out/mimic.1.gz
generate-pot: out/mimic.pot
generate-compile-commands: compile_commands.json

.PHONY: test test-helpers
test-helpers: out/test-config out/test-memory out/test-pktbuf-bpf out/test-epoll-failure out/test-pass.bpf.o

test: build-cli test-helpers
	MIMIC_TEST_RUNTIME_DIR="$(RUNTIME_DIR)" \
	  MIMIC_TEST_BTF="$(if $(NO_CORE),/dev/null)" bats tests

out/test-config: tests/config.c $(mimic_obj) $(mimic_headers)
	$(mkdir_p)
	$(CC) $(CFLAGS) $< $(filter-out src/main.o,$(mimic_obj)) -o $@ $(LDFLAGS)

out/test-memory: tests/memory.c $(mimic_obj) $(mimic_headers)
	$(mkdir_p)
	$(CC) $(CFLAGS) $< $(filter-out src/main.o src/run.o,$(mimic_obj)) -o $@ $(LDFLAGS) \
		-Wl,--wrap=malloc,--wrap=calloc,--wrap=free \
		-Wl,--wrap=bpf_map__lookup_elem,--wrap=bpf_prog_test_run_opts,--wrap=socket \
		-Wl,--wrap=bpf_map_lookup_elem,--wrap=bpf_map_lookup_and_delete_elem_flags \
		-Wl,--wrap=bpf_map_get_next_key,--wrap=bpf_map_lookup_elem_flags,--wrap=bpf_map_delete_elem

out/test-pktbuf-bpf: tests/pktbuf-bpf.c $(mimic_headers) $(check_options)
	$(mkdir_p)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

out/test-epoll-failure: tests/epoll-failure.c $(mimic_obj)
	$(mkdir_p)
	$(CC) $(CFLAGS) $< $(mimic_obj) -o $@ $(LDFLAGS) -Wl,--wrap=epoll_create1

out/test-pass.bpf.o: tests/pass.bpf.c $(mimic_bpf_headers) $(check_options)
	$(mkdir_p)
	$(BPF_CC) $(BPF_CFLAGS) -DMIMIC_BPF -c -o $@ $<

.PHONY: bench
bench: build-cli
	tests/bench.sh

.PHONY: clean
clean:
	rm -rf out/
	rm -f bpf/*.o src/*.o common/*.o
	rm -f src/bpf_skel.h
	rm -f bpf/vmlinux/system.h

bpf/vmlinux/system.h: tools/vendor-vmlinux-h $(check_options) $(wildcard $(KERNEL_VMLINUX))
ifneq ($(KERNEL_VMLINUX),)
	BPFTOOL="$(BPFTOOL)" tools/vendor-vmlinux-h --dump "$(KERNEL_VMLINUX)" >$@.tmp && mv $@.tmp $@
else
	@echo vmlinux file not found and KERNEL_VMLINUX not specified >&2
	@exit 1
endif

$(mimic_bpf_obj): bpf/%.o: bpf/%.c $(mimic_bpf_headers) $(check_options)
	$(BPF_CC) $(BPF_CFLAGS) -DMIMIC_BPF -c -o $@ $<

out/mimic.bpf.o: $(mimic_bpf_obj)
	$(mkdir_p)
	$(BPFTOOL) gen object $@ $(mimic_bpf_obj)

src/bpf_skel.h: out/mimic.bpf.o
	$(BPFTOOL) gen skeleton out/mimic.bpf.o >$@

common/log.o: $(mimic_common_headers) $(check_options)

$(filter src/%.o, $(mimic_obj)): src/%.o: $(mimic_headers) $(check_options)

out/mimic: $(mimic_obj)
	$(mkdir_p)
	$(CC) $(CFLAGS) $(mimic_obj) -o $@ $(LDFLAGS)

out/mimic.1.gz: docs/mimic.1.md
	$(mkdir_p)
	ronn -r --pipe $< | gzip -c >$@

out/mimic.pot:
	$(mkdir_p)
	find src -type f -regex '.*\.[ch]' | xargs xgettext -k_ -kN_ -o $@ --

compile_commands.json: clean
	intercept-build $(MAKE)
