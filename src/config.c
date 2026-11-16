#include "config.h"
#include "app.h"

Config cfg;

const ConfigOpt config_opts[] = {
  {"show_all", "Show unmanaged and loopback devices", &cfg.show_all, FALSE},
  {"wg_sudo", "WireGuard handshakes via sudo -n wg (needs a sudoers rule)", &cfg.wg_sudo, FALSE},
};
const int config_nopts = G_N_ELEMENTS(config_opts);

static char *config_path(void) {
  return g_build_filename(g_get_user_config_dir(), "network-manager", "config.ini", NULL);
}

void config_load(void) {
  g_autofree char *path = config_path();
  g_autoptr(GKeyFile) kf = g_key_file_new();
  gboolean have = g_key_file_load_from_file(kf, path, G_KEY_FILE_NONE, NULL);

  for (int i = 0; i < config_nopts; i++) {
    const ConfigOpt *o = &config_opts[i];
    g_autoptr(GError) err = NULL;
    gboolean v = have ? g_key_file_get_boolean(kf, "settings", o->key, &err) : o->def;
    *o->value = err ? o->def : v;
  }
}

void config_save(void) {
  g_autofree char *path = config_path();
  g_autofree char *dir = g_path_get_dirname(path);
  g_autoptr(GKeyFile) kf = g_key_file_new();

  for (int i = 0; i < config_nopts; i++)
    g_key_file_set_boolean(kf, "settings", config_opts[i].key, *config_opts[i].value);

  g_autoptr(GError) err = NULL;
  if (g_mkdir_with_parents(dir, 0700) != 0 || !g_key_file_save_to_file(kf, path, &err))
    app_log(LOG_ERR, "Saving config failed: %s", err ? err->message : dir);
}
