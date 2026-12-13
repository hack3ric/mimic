#include <stdarg.h>
#include <stdio.h>

#include "log.h"

static int verbosity = LOG_INFO;

void log_set_verbosity(int level) { verbosity = level; }

int log_get_verbosity(void) { return verbosity; }

bool log_enabled(enum log_level level) { return (int)level <= verbosity; }

int log_print_prefix(enum log_level level) {
  static const char* const prefixes[][2] = {
    [LOG_ERROR] = {BOLD RED, N_("Error")},  [LOG_WARN] = {BOLD YELLOW, N_(" Warn")},
    [LOG_INFO] = {BOLD GREEN, N_(" Info")}, [LOG_DEBUG] = {BOLD BLUE, N_("Debug")},
    [LOG_TRACE] = {BOLD GRAY, N_("Trace")},
  };
  return fprintf(stderr, "%s%s " RESET "%s", prefixes[level][0], gettext(prefixes[level][1]),
                 level == LOG_TRACE ? GRAY : "");
}

void log_any(enum log_level level, const char* fmt, ...) {
  if (!log_enabled(level)) return;

  log_print_prefix(level);
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  if (level == LOG_TRACE) fputs(RESET, stderr);
  fputc('\n', stderr);
}
