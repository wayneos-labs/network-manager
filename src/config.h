#pragma once
#include <glib.h>

typedef struct {
  gboolean show_all;
  gboolean wg_sudo;
} Config;

typedef struct {
  const char *key;
  const char *label;
  gboolean *value;
  gboolean def;
} ConfigOpt;

extern Config cfg;
extern const ConfigOpt config_opts[];
extern const int config_nopts;

void config_load(void);
void config_save(void);
