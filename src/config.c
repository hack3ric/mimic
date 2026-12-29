#include <argp.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/if_link.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "common/defs.h"
#include "common/log.h"
#include "common/try.h"
#include "main.h"

static inline bool is_whitespace(char c) {
  switch (c) {
    case '\t' ... '\r':
    case ' ': return true;
    default: return false;
  }
}

static char* trim(char* str) {
  if (!str) return NULL;
  while (is_whitespace(*str)) str++;
  size_t len = strlen(str);
  while (len > 0 && is_whitespace(str[len - 1])) str[--len] = '\0';
  return str;
}

static int parse_kv(char* kv, char** k, char** v) {
  if (!kv || !k || !v) return -EINVAL;
  char* delim_pos = strchr(kv, '=');
  if (delim_pos == NULL || delim_pos == kv) ret(-EINVAL, _("expected key-value pair: '%s'"), kv);
  *delim_pos = 0;
  *k = trim(kv);
  *v = trim(delim_pos + 1);
  return 0;
}

static int parse_host_port(char* str, char** host, __u16* port) {
  char* port_str = strrchr(str, ':');
  if (!port_str) ret(-EINVAL, _("no port number specified: %s"), str);
  *port_str = '\0';
  port_str++;
  char* endptr;
  long _port = strtol(port_str, &endptr, 10);
  if (_port <= 0 || _port > 65535 || *endptr != '\0')
    ret(-EINVAL, _("invalid port number: '%s'"), port_str);
  *port = _port;

  if (!*str) ret(-EINVAL, _("missing host"));
  if (strchr(str, ':') && (*str != '[' || port_str[-2] != ']'))
    ret(-EINVAL, _("forgot square brackets around an IPv6 address?"));
  else if (*str == '[' && port_str[-2] != ']')
    ret(-EINVAL, _("missing ']': '%s'"), str);
  else if (*str != '[' && port_str[-2] == ']')
    ret(-EINVAL, _("missing '[': '%s'"), str);
  if (*str == '[' && port_str[-2] == ']') {
    str++;
    port_str[-2] = '\0';
  }
  *host = str;
  return 0;
}

static int parse_int(const char* str, int* dest, int min, int max) {
  if (min > max) return -EINVAL;
  char* endptr;
  errno = 0;
  long parsed = strtol(str, &endptr, 10);
  if (*str == '\0' || *endptr != '\0') ret(-EINVAL, _("invalid integer: '%s'"), str);
  if (errno == ERANGE || parsed < min || parsed > max)
    ret(-E2BIG, _("integer out of range: '%s'"), str);
  *dest = parsed;
  return 0;
}

static inline int parse_int_any(const char* str, int* dest) {
  return parse_int(str, dest, INT_MIN, INT_MAX);
}

static inline int parse_int_non_neg(const char* str, int min, int max) {
  if (min < 0) return -EINVAL;
  int parsed;
  try(parse_int(str, &parsed, min, max));
  return parsed;
}

static ssize_t parse_int_seq(char* str, int* nums, size_t len) {
  size_t str_len = strlen(str);
  char* head = str;
  size_t nums_idx = 0;
  for (size_t i = 0; i < str_len + 1; i++) {
    if (str[i] == ':' || str[i] == '\0') {
      char orig_char = str[i];
      if (nums_idx >= len) ret(-EINVAL, _("sequence length out of range: '%s'"), str);
      str[i] = '\0';
      nums[nums_idx++] = *head == '\0' ? -1 : try(parse_int_non_neg(head, 0, INT16_MAX));
      head = str + i + 1;
      str[i] = orig_char;
    }
  }
  if (nums_idx != len)
    ret(-EINVAL, _("expected %zu integers, got only %zu: '%s'"), len, nums_idx, str);
  return nums_idx;
}

static int parse_bool(const char* str, __s16* result) {
  if (strcmp("true", str) == 0 || strcmp("1", str) == 0)
    *result = 1;
  else if (strcmp("false", str) == 0 || strcmp("0", str) == 0)
    *result = 0;
  else
    ret(-EINVAL, _("invalid boolean value: '%s'"), str);
  return 0;
}

int parse_link_type(const char* str, enum link_type* link) {
  if (strcmp("eth", str) == 0)
    *link = LINK_ETH;
  else if (strcmp("none", str) == 0)
    *link = LINK_NONE;
  else
    ret(-EINVAL, "unknown link type: '%s'", str);
  return 0;
}

int parse_handshake(char* str, struct filter_handshake* h) {
  if (!str || !h) return -EINVAL;
  int nums[2];
  try(parse_int_seq(str, nums, 2));
  for (int i = 0; i < 2; i++)
    if (nums[i] != -1) h->array[i] = nums[i];
  return 0;
}

int parse_keepalive(char* str, struct filter_keepalive* k) {
  if (!str || !k) return -EINVAL;
  int nums[4];
  try(parse_int_seq(str, nums, 4));
  for (int i = 0; i < 4; i++)
    if (nums[i] != -1) k->array[i] = nums[i];
  return 0;
}

int parse_padding(const char* str, __s16* padding) {
  if (strcmp(str, "random") == 0)
    *padding = PADDING_RANDOM;
  else
    *padding = try(parse_int_non_neg(str, 0, MAX_PADDING_LEN));
  return 0;
}

int parse_ingress_udp(const char* str, __s16* action) {
  if (strcmp(str, "pass") == 0)
    *action = INGRESS_UDP_PASS;
  else if (strcmp(str, "drop") == 0)
    *action = INGRESS_UDP_DROP;
  else if (strcmp(str, "icmp") == 0)
    *action = INGRESS_UDP_ICMP;
  else
    ret(-EINVAL, _("invalid ingress UDP action: '%s'"), str);
  return 0;
}

static int parse_setting(const char* k, char* v, struct filter_settings* settings) {
  if (strcmp("handshake", k) == 0)
    try(parse_handshake(v, &settings->handshake));
  else if (strcmp("keepalive", k) == 0)
    try(parse_keepalive(v, &settings->keepalive));
  else if (strcmp("padding", k) == 0)
    try(parse_padding(v, &settings->padding));
  else if (strcmp("max_window", k) == 0)
    try(parse_bool(v, &settings->max_window));
  else if (strcmp("ingress_udp", k) == 0)
    try(parse_ingress_udp(v, &settings->ingress_udp));
  else
    return 0;
  return 1;
}

int parse_filter(char* filter_str, struct filter_list* list, unsigned int* wildcard_count) {
  int ret;

  char* delim = strchr(filter_str, ',');
  if (delim) *delim = '\0';

  int origin;
  char *k, *v;
  try(parse_kv(filter_str, &k, &v));
  if (strcmp("local", k) == 0)
    origin = O_LOCAL;
  else if (strcmp("remote", k) == 0)
    origin = O_REMOTE;
  else
    ret(-EINVAL, _("unsupported filter type: '%s'"), k);

  char* host;
  __u16 port;
  try(parse_host_port(v, &host, &port));
  if (strlen(host) >= sizeof(((struct filter_info*)0)->host))
    ret(-ENAMETOOLONG, _("filter host too long"));
  struct addrinfo* ai_list;
  struct addrinfo hint = {
    .ai_flags = AI_V4MAPPED | AI_ALL,
    .ai_family = AF_INET6,
    .ai_socktype = SOCK_DGRAM,
    .ai_protocol = IPPROTO_UDP,
  };
  if ((ret = getaddrinfo(host, 0, &hint, &ai_list)) != 0)
    ret(-EINVAL, _("cannot get address information: %s"), gai_strerror(ret));

  int i = 0;
  bool resolved = false;
  struct filter_node* start = list->tail;
  for (struct addrinfo* ai = ai_list; ai; ai = ai->ai_next, i++) {
    struct sockaddr_in6* addr = (typeof(addr))ai->ai_addr;
    char ip_str[INET6_ADDRSTRLEN];
    ip_fmt(&addr->sin6_addr, ip_str);
    resolved = resolved || strcmp(host, ip_str) != 0;
    struct filter_node* f = filter_list_add(list);
    if (!f) {
      freeaddrinfo(ai_list);
      return -ENOMEM;
    }
    f->filter.origin = origin;
    f->filter.ip = addr->sin6_addr;
    f->filter.port = port;
    if (ip_is_wildcard(&f->filter.ip) && origin == O_LOCAL) (*wildcard_count)++;
  }

  freeaddrinfo(ai_list);
  if (i <= 0) return 0;
  start = start ? start->next : list->head;

  if (resolved) strcpy(start->info.host, host);
  start->info.settings = FALLBACK_SETTINGS;
  if (delim) {
    char* next_delim = delim;
    while (true) {
      delim = next_delim + 1;
      next_delim = strchr(delim, ',');
      if (next_delim) *next_delim = '\0';
      try(parse_kv(delim, &k, &v));
      if (!try(parse_setting(k, v, &start->info.settings)))
        ret(-EINVAL, _("unsupported option type: '%s'"), k);
      if (!next_delim) break;
    }
  }
  for (struct filter_node* j = start; j; j = j->next)
    memcpy(&j->info, &start->info, sizeof(start->info));
  return i;
}

int parse_xdp_mode(const char* mode) {
  if (strcmp(mode, "skb") == 0)
    return XDP_FLAGS_SKB_MODE;
  else if (strcmp(mode, "native") == 0)
    return XDP_FLAGS_DRV_MODE;
  ret(-EINVAL, _("invalid XDP attach mode: '%s'"), mode);
}

static int parse_config_file(FILE* file, struct run_args* args) {
  char* line raii(freestrp) = NULL;
  size_t len = 0;
  ssize_t read;

  errno = 0;
  while ((read = getline(&line, &len, file)) != -1) {
    char* trimmed = trim(line);
    if (*trimmed == '\0' || *trimmed == '#') continue;
    char *k, *v, *endptr = NULL;
    try(parse_kv(trimmed, &k, &v));

    if (strcmp(k, "log.verbosity") == 0) {
      long parsed = strtol(v, &endptr, 10);
      if (endptr == v || *endptr) {
        if (strcmp(v, "error") == 0)
          parsed = LOG_ERROR;
        else if (strcmp(v, "warn") == 0)
          parsed = LOG_WARN;
        else if (strcmp(v, "info") == 0)
          parsed = LOG_INFO;
        else if (strcmp(v, "debug") == 0)
          parsed = LOG_DEBUG;
        else if (strcmp(v, "trace") == 0)
          parsed = LOG_TRACE;
        else
          ret(-EINVAL, _("invalid integer: '%s'"), v);
      } else {
        if (parsed < LOG_ERROR) parsed = LOG_ERROR;
        if (parsed > LOG_TRACE) parsed = LOG_TRACE;
      }
      args->verbosity = parsed;

    } else if (strcmp(k, "link_type") == 0) {
      try(parse_link_type(v, &args->link_type));

    } else if (strcmp(k, "filter") == 0) {
      try(parse_filter(v, &args->filters, &args->wildcard_count));

    } else if (strcmp(k, "xdp_mode") == 0) {
      args->xdp_mode = try(parse_xdp_mode(v));

#ifdef MIMIC_USE_LIBXDP
    } else if (strcmp(k, "use_libxdp") == 0) {
      __s16 result = 0;
      try(parse_bool(v, &result));
      args->use_libxdp = result;
#endif

    } else if (!try(parse_setting(k, v, &args->gsettings))) {
      ret(-EINVAL, _("unknown key '%s'"), k);
    }
  }

  if (!feof(file) || ferror(file)) {
    int err = errno ?: EIO;
    ret(-err, _("failed to read line: %s"), strerror(err));
  }
  return 0;
}

// The caller owns config, including partially built lists on error. Never
// resolve inherited settings in the CLI baseline itself.
int load_config(const struct run_args* base, struct run_args* config, bool startup) {
  *config = *base;
  config->filters = (struct filter_list){};
  for (const struct filter_node* i = base->filters.head; i; i = i->next) {
    struct filter_node* node = try_p(filter_list_add(&config->filters));
    node->filter = i->filter;
    node->info = i->info;
  }

  if (config->file) {
    FILE* conf raii(fclosep) = fopen(config->file, "r");
    if (conf) {
      try(parse_config_file(conf, config), _("failed to read configuration file"));
    } else if (startup && errno == ENOENT) {
      log_warn(_("configuration file %s does not exist"), config->file);
    } else {
      int err = errno;
      ret(-err, _("failed to open configuration file at %s: %s"), config->file, strerror(err));
    }
  }
  for (struct filter_node* i = config->filters.head; i; i = i->next)
    filter_settings_apply(&i->info.settings, &config->gsettings);
  return 0;
}

// Releases prior to 0.8.0 write pid right after version without taking flock.
// Read just the header so an interrupted write need not parse as a full lock file.
static int check_lock_pid(int fd) {
  char header[128];
  ssize_t len = try_e(pread(fd, header, sizeof(header) - 1, 0));
  header[len] = '\0';
  if (strncmp(header, "version=0.", 10) != 0 || header[10] < '0' || header[10] > '7' ||
      header[11] != '.')
    return 0;
  char* nl = strchr(header + 12, '\n');
  if (!nl || strncmp(nl + 1, "pid=", 4) != 0 || nl[5] < '1' || nl[5] > '9') return 0;
  char* end;
  errno = 0;
  long pid = strtol(nl + 5, &end, 10);
  if (errno == 0 && pid <= INT_MAX && *end == '\n' && (kill(pid, 0) == 0 || errno == EPERM))
    return -EWOULDBLOCK;
  return 0;
}

// The kernel releases the lock even if startup stops before write_lock_file().
// Existing metadata is parsed into prev and kept on disk until the caller
// clears it after verifying and detaching orphaned BPF attachments.
int acquire_lock_file(const char* path, struct lock_content* prev) {
  while (true) {
    int fd = try_e(open(path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0644));
    int retcode;
    struct stat st;
    try2_e(flock(fd, LOCK_EX | LOCK_NB));
    try2_e(fstat(fd, &st));
    // Shutdown may have unlinked this inode between open() and flock().
    if (!st.st_nlink) {
      close(fd);
      continue;
    }
    if (!S_ISREG(st.st_mode) || st.st_nlink != 1) cleanup(-EINVAL);
    if (prev) *prev = (struct lock_content){};
    if (st.st_size) {
      try2(check_lock_pid(fd));
      if (prev) {
        int dup_fd = try2_e(dup(fd));
        FILE* file raii(fclosep) = fdopen(dup_fd, "r");
        if (!file) {
          close(dup_fd);
          cleanup(-errno);
        }
        if (parse_lock_file(file, prev) < 0) *prev = (struct lock_content){};
      }
    }
    return fd;
  cleanup:
    close(fd);
    return retcode;
  }
}

int parse_lock_file(FILE* file, struct lock_content* c) {
  char* line raii(freestrp) = NULL;
  size_t len = 0;
  ssize_t read;

  bool version_checked = false;
  *c = (struct lock_content){.settings = DEFAULT_SETTINGS};
  errno = 0;

  while ((read = getline(&line, &len, file)) != -1) {
    char* trimmed = trim(line);
    if (*trimmed == '\0' || *trimmed == '#') continue;
    char *k, *v;
    try(parse_kv(trimmed, &k, &v));

    if (strcmp(k, "version") == 0) {
      if (strcmp(v, argp_program_version) != 0)
        log_warn(_("current Mimic version is %s, but lock file's is '%s'"), argp_program_version,
                 v);
      version_checked = true;
    } else if (strcmp(k, "pid") == 0)
      try(parse_int_any(v, &c->pid));
    else if (strcmp(k, "link_type") == 0)
      try(parse_link_type(v, &c->link_type));
    else if (strcmp(k, "egress_id") == 0)
      try(parse_int_any(v, &c->egress_id));
    else if (strcmp(k, "ingress_id") == 0)
      try(parse_int_any(v, &c->ingress_id));
    else if (strcmp(k, "filters_id") == 0)
      try(parse_int_any(v, &c->filters_id));
    else if (strcmp(k, "whitelist_id") == 0)
      try(parse_int_any(v, &c->whitelist_id));
    else if (strcmp(k, "conns_id") == 0)
      try(parse_int_any(v, &c->conns_id));
    else if (strcmp(k, "xdp_mode") == 0)
      c->xdp_mode = try(parse_xdp_mode(v));
    else if (strcmp(k, "use_libxdp") == 0) {
      __s16 result = 0;
      try(parse_bool(v, &result));
      c->use_libxdp = result;
    } else if (!try(parse_setting(k, v, &c->settings)))
      ret(-EINVAL, _("unknown key '%s'"), k);
  }
  if (!feof(file) || ferror(file)) {
    int err = errno ?: EIO;
    ret(-err, _("failed to read line: %s"), strerror(err));
  }
  if (!version_checked) log_warn(_("no version found in lock file"));
  return 0;
}

int write_lock_file(int fd, const struct lock_content* c) {
  try_e(dprintf(fd, "version=%s\n", argp_program_version));
  try_e(dprintf(fd, "pid=%d\n", c->pid));
  try_e(dprintf(fd, "link_type=%s\n", link_type_str(c->link_type)));
  try_e(dprintf(fd, "egress_id=%d\n", c->egress_id));
  try_e(dprintf(fd, "ingress_id=%d\n", c->ingress_id));
  try_e(dprintf(fd, "filters_id=%d\n", c->filters_id));
  try_e(dprintf(fd, "conns_id=%d\n", c->conns_id));
  if (c->xdp_mode == XDP_FLAGS_SKB_MODE)
    try_e(dprintf(fd, "xdp_mode=skb\n"));
  else if (c->xdp_mode == XDP_FLAGS_DRV_MODE)
    try_e(dprintf(fd, "xdp_mode=native\n"));
  if (c->use_libxdp) try_e(dprintf(fd, "use_libxdp=true\n"));
  return 0;
}
