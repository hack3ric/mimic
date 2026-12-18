#include <argp.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "common/defs.h"
#include "log.h"
#include "main.h"

const char* argp_program_version = "0.7.2";
const char* argp_program_bug_address = "https://github.com/hack3ric/mimic/issues";

/* mimic (global options) */

static const struct argp_option options[] = {{}};
static const char doc[] = N_(
  "\n"
  "Commands:\n"
  "\n"
  "      run                    Run Mimic on an network interface\n"
  "      show                   Show overview of a currently running instance\n"
  "\n"
  "Options:"
  "\v"
  "See mimic(1) for detailed usage.");

static inline error_t argp_parse_cmd(struct argp_state* state, const char* cmdname,
                                     const struct argp* cmd_argp, void* args) {
  int argc = state->argc - state->next + 1;
  char** argv = &state->argv[state->next - 1];
  char* argv0 = argv[0];

  size_t len = strlen(state->name) + (1 + strlen(cmdname)) + 1;
  char new_argv0[len];
  new_argv0[0] = 0;
  strncat(new_argv0, state->name, len);
  strncat(new_argv0, " ", len);
  strncat(new_argv0, cmdname, len);
  argv[0] = new_argv0;
  int result = argp_parse(cmd_argp, argc, argv, ARGP_IN_ORDER, &argc, args);
  argv[0] = argv0;
  state->next += argc - 1;
  return result;
}

static inline error_t args_parse_opt(int key, char* arg, struct argp_state* state) {
  struct args* args = (typeof(args))state->input;
  if (args->cmd != CMD_NULL) return ARGP_ERR_UNKNOWN;

  switch (key) {
    case ARGP_KEY_ARG:
      if (strcmp(arg, "run") == 0) {
        args->cmd = CMD_RUN;
        args->run.gsettings = DEFAULT_SETTINGS;
        args->run.verbosity = log_get_verbosity();
        return argp_parse_cmd(state, "run", &run_argp, &args->run);
      } else if (strcmp(arg, "show") == 0) {
        args->cmd = CMD_SHOW;
        return argp_parse_cmd(state, "show", &show_argp, &args->show);
      };
      log_error(_("unknown command '%s'"), arg);
      exit(1);
      break;
    case ARGP_KEY_NO_ARGS: argp_usage(state); break;
    default: return ARGP_ERR_UNKNOWN;
  }
  return 0;
}

const struct argp argp = {
  .options = options,
  .parser = args_parse_opt,
  .args_doc = N_("COMMAND [OPTION...]"),
  .doc = doc,
};

struct filter_node* filter_list_add(struct filter_list* list) {
  struct filter_node* result = calloc(1, sizeof(*result));
  if (!result) return NULL;
  if (!list->head) {
    list->head = list->tail = result;
  } else {
    list->tail->next = result;
    list->tail = result;
  }
  return result;
}

void filter_list_destroy(struct filter_list* list) {
  struct filter_node *prev = NULL, *i;
  for (i = list->head; i; i = i->next) {
    free(prev);
    prev = i;
  }
  free(prev);
}

void run_args_destroy(struct run_args* args) {
  filter_list_destroy(&args->filters);
  *args = (struct run_args){};
}

void args_destroy(struct args* args) {
  switch (args->cmd) {
    case CMD_NULL:
    case CMD_SHOW: break;
    case CMD_RUN: run_args_destroy(&args->run); break;
  }
}
