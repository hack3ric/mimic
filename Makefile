mimic_common_headers := $(wildcard common/*.h)

mimic_bpf_src := $(wildcard bpf/*.c)
mimic_bpf_obj := $(mimic_bpf_src:.c=.o)
mimic_bpf_headers := bpf/vmlinux.h $(wildcard bpf/*.h) $(mimic_common_headers)

mimic_headers := src/bpf_skel.h $(wildcard src/*.h) $(mimic_common_headers)
mimic_link_libs := -lbpf

mimic_tools := $(patsubst tools/%.c,%,$(wildcard tools/*.c))

# Compile options

BPF_CC ?= clang
BPFTOOL ?= /usr/sbin/bpftool

# -g is required (by Clang) to generate BTF
# for bpf-gcc, use -mcpu=v3 -gbtf -mco-re -O2
BPF_TARGET ?= bpf
BPF_CFLAGS += --target=$(BPF_TARGET) -mcpu=v3 -g -O2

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
use_system_vmlinux_req := bpf/vmlinux/system.h
else
BPF_CFLAGS += -DMIMIC_BPF_TARGET_ARCH_$(shell $(CC) -dumpmachine | sed 's/-.*//')
endif  # BPF_USE_SYSTEM_VMLINUX

# Mimic runtime directory, where the lock files are stored
RUNTIME_DIR ?= /run/mimic
CFLAGS += -DMIMIC_RUNTIME_DIR="\"$(RUNTIME_DIR)\""

# Select packet checksum hack method
#
# When transport header changes from UDP to TCP in TC, skb->csum_offset still
# points to UDP's checksum position. Some network drivers may use the value to
# do checksum offload, causing packet corruption. The module updates the offset.
# The tc backend uses the stock TC checksum action to finish it in software.
#
# Selecting kfunc requires CONFIG_DEBUG_INFO_BTF=y, and running the compiled
# Mimic requires loading the corresponding kernel module.
#
# Using kprobe requires CONFIG_KRETPROBES=y and CONFIG_KALLSYMS=y, and making
# the kernel module optional. The hack simply goes out of effect if the module
# is not loaded.
CHECKSUM_HACK ?= kfunc
ifeq ($(filter kfunc kprobe tc,$(CHECKSUM_HACK)),)
$(error unknown checksum hack '$(CHECKSUM_HACK)')
endif
BPF_CFLAGS += -DMIMIC_CHECKSUM_HACK_$(CHECKSUM_HACK)
CFLAGS += -DMIMIC_CHECKSUM_HACK_$(CHECKSUM_HACK)

mimic_src := $(wildcard src/*.c)
ifneq ($(CHECKSUM_HACK),tc)
mimic_src := $(filter-out src/tc.c,$(mimic_src))
mimic_bpf_headers += kmod/csum-hack.h
endif
mimic_obj := $(mimic_src:.c=.o) common/log.o

# Disable CO-RE relocations for kernels without BTF. Keep the program's own
# BTF and .BTF.ext function info, which bpf_loop callbacks require.
# STRIP_BTF_EXT is a legacy alias; stripping the whole section breaks callbacks.
STRIP_BTF_EXT ?=
NO_CORE ?= $(STRIP_BTF_EXT)
ifneq ($(NO_CORE),)
BPF_CFLAGS += -DBPF_NO_PRESERVE_ACCESS_INDEX
endif

# Rules

mkdir_p = mkdir -p $(@D)
check_options := out/.options.$(shell echo $(BPF_CC) $(CC) $(BPFTOOL) $(BPF_CFLAGS) $(CFLAGS) $(LDFLAGS) | sha256sum | awk '{ print $$1 }')

out/.options.%:
	$(mkdir_p)
	rm -f out/.options.*
	touch $@

.PHONY: .FORCE
.FORCE:

all: build

.PHONY: build build-cli build-tools
build: build-cli
build-cli: out/mimic
build-tools: $(patsubst %,out/%,$(mimic_tools))

.PHONY: generate-skel generate-manpage generate-pot generate-compile-commands
generate-skel: src/bpf_skel.h
generate-manpage: out/mimic.1.gz
generate-pot: out/mimic.pot
generate-compile-commands: compile_commands.json

.PHONY: build-kmod generate-dkms generate-akms
ifneq ($(CHECKSUM_HACK),tc)
build: build-kmod
build-kmod: out/mimic.ko

out/mimic.ko: .FORCE build-tools
	$(mkdir_p)
	$(MAKE) -C kmod
	cp kmod/mimic.ko $@

generate-dkms:
	$(MAKE) -C kmod dkms.conf
generate-akms:
	$(MAKE) -C kmod AKMBUILD
endif

.PHONY: test
test: build-cli out/test-config out/test-memory out/test-pktbuf-bpf out/test-epoll-failure out/test-pass.bpf.o
	MIMIC_TEST_CHECKSUM_HACK="$(CHECKSUM_HACK)" MIMIC_TEST_RUNTIME_DIR="$(RUNTIME_DIR)" \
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

out/test-pass.bpf.o: tests/pass.bpf.c $(mimic_bpf_headers) $(use_system_vmlinux_req) $(check_options)
	$(mkdir_p)
	$(BPF_CC) $(BPF_CFLAGS) -DMIMIC_BPF -c -o $@ $<

.PHONY: bench
bench: build-cli
	tests/bench.bash

.PHONY: clean
clean:
ifneq ($(CHECKSUM_HACK),tc)
	$(MAKE) -C kmod $@
	rm -f kmod/dkms.conf kmod/AKMBUILD
endif
	rm -rf out/
	rm -f bpf/*.o src/*.o common/*.o
	rm -f src/bpf_skel.h
	rm -f bpf/vmlinux/system.h

bpf/vmlinux/system.h:
ifneq ($(KERNEL_VMLINUX),)
	$(BPFTOOL) btf dump file $(KERNEL_VMLINUX) format c >$@
else
	@echo vmlinux file not found and KERNEL_VMLINUX not specified >&2
	@exit 1
endif

$(mimic_bpf_obj): bpf/%.o: bpf/%.c $(mimic_bpf_headers) $(use_system_vmlinux_req) $(check_options)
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

define generate_tool_rule
out/$(1): tools/$(1).c common/log.o $(mimic_common_headers) $(check_options)
	$$(mkdir_p)
	$(CC) $(CFLAGS) $$< common/log.o -o $$@ $(LDFLAGS)
endef
$(foreach _tool,$(mimic_tools),$(eval $(call generate_tool_rule,$(_tool))))

out/mimic.1.gz: docs/mimic.1.md
	$(mkdir_p)
	ronn -r --pipe $< | gzip -c >$@

out/mimic.pot:
	$(mkdir_p)
	find src -type f -regex '.*\.[ch]' | xargs xgettext -k_ -kN_ -o $@ --

compile_commands.json: clean
	intercept-build $(MAKE)
