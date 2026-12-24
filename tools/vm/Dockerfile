ARG LVH_VERSION=v0.0.30
FROM quay.io/lvh-images/lvh:${LVH_VERSION} AS lvh
FROM docker.io/library/ubuntu:24.04

ARG BPFTOOL_VERSION=v7.7.0
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg \
      autoconf bc bison build-essential cpio flex gawk git jq kmod \
      libbpf-dev libelf-dev libiberty-dev libncurses-dev \
      libpci-dev libssl-dev libudev-dev libxdp-dev lz4 pahole pkg-config \
      libgmp-dev libmpc-dev libmpfr-dev texinfo python3 rsync xz-utils zstd && \
    rm -rf /var/lib/apt/lists/*
RUN cd /tmp && \
    archive="bpftool-${BPFTOOL_VERSION}-amd64.tar.gz" && \
    base="https://github.com/libbpf/bpftool/releases/download/${BPFTOOL_VERSION}" && \
    curl -fL --retry 3 -O "${base}/${archive}" -O "${base}/${archive}.sha256sum" && \
    sha256sum --check "${archive}.sha256sum" && \
    tar -xzf "$archive" && install -m 0755 bpftool /usr/local/bin/bpftool && \
    rm -f bpftool "$archive" "${archive}.sha256sum"
COPY --from=lvh /usr/bin/lvh /usr/local/bin/lvh
RUN apt-get update && apt-get install -y --no-install-recommends \
      qemu-system-x86 qemu-utils && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /work

# Keep the common VM layers reusable across compiler selections. LLVM's
# versioned Noble repositories start at 17. Ubuntu supplies older releases.
ARG CLANG_VERSIONS
RUN set -e; \
    [ -n "$CLANG_VERSIONS" ] || exit 0; \
    set --; \
    for version in $CLANG_VERSIONS; do \
      if [ "$version" -ge 17 ]; then \
        echo "deb [signed-by=/usr/share/keyrings/llvm.gpg] https://apt.llvm.org/noble/ llvm-toolchain-noble-$version main" \
          >> /etc/apt/sources.list.d/llvm.list; \
      fi; \
      set -- "$@" "clang-$version" "llvm-$version"; \
    done; \
    if [ -s /etc/apt/sources.list.d/llvm.list ]; then \
      curl -fsSL https://apt.llvm.org/llvm-snapshot.gpg.key | \
        gpg --dearmor -o /usr/share/keyrings/llvm.gpg; \
    fi; \
    apt-get update; \
    apt-get install -y --no-install-recommends "$@"; \
    rm -rf /var/lib/apt/lists/*
