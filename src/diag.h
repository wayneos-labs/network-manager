#pragma once
#include <glib.h>

/* network diagnostics, each run asynchronously with its output collected */
typedef enum { D_PING, D_MTR, D_DNS, D_PORT, D_CONN, D_PUBIP, D_COUNT } DiagTool;
typedef enum { DS_IDLE, DS_RUNNING, DS_OK, DS_FAIL } DiagState;

typedef struct {
  const char *name;
  const char *prompt;     /* target question; NULL = no target */
  const char *def_target;
  char *target;
  GString *out;
  char *summary;          /* one line for the list */
  GArray *values;         /* ping: reply times in ms (double), -1 = lost */
  DiagState state;
} DiagRun;

const DiagRun *diag_get(DiagTool t);
void diag_run(DiagTool t, const char *target); /* restarts if running */
void diag_stop(DiagTool t);
