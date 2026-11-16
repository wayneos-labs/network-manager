#include "vpn.h"
#include "app.h"
#include "nm.h"
#include "wg.h"
#include <NetworkManager.h>
#include <string.h>

typedef struct {
  NMVpnPluginInfo *info;
  NMVpnEditorPlugin *plugin; /* NULL: failed to load or can't import */
} Plugin;

static GSList *infos; /* NMVpnPluginInfo* */
static GPtrArray *plugins; /* Plugin* */

/* loaded once; the libraries stay in the process anyway */
static GPtrArray *importers(void) {
  if (plugins)
    return plugins;
  plugins = g_ptr_array_new();
  infos = nm_vpn_plugin_info_list_load();
  for (GSList *l = infos; l; l = l->next) {
    g_autoptr(GError) err = NULL;
    NMVpnEditorPlugin *p = nm_vpn_plugin_info_load_editor_plugin(l->data, &err);
    if (!p || !(nm_vpn_editor_plugin_get_capabilities(p) & NM_VPN_EDITOR_PLUGIN_CAPABILITY_IMPORT))
      continue;
    Plugin *pl = g_new0(Plugin, 1);
    pl->info = l->data;
    pl->plugin = p;
    g_ptr_array_add(plugins, pl);
  }
  return plugins;
}

char *vpn_plugin_names(void) {
  GPtrArray *ps = importers();
  GString *s = g_string_new(NULL);
  for (guint i = 0; i < ps->len; i++)
    g_string_append_printf(s, "%s%s", i ? ", " : "", nm_vpn_plugin_info_get_name(((Plugin *)ps->pdata[i])->info));
  return g_string_free(s, FALSE);
}

static gboolean is_wireguard(const char *path) {
  g_autofree char *text = NULL;
  if (!g_file_get_contents(path, &text, NULL, NULL))
    return FALSE;
  return strstr(text, "[Interface]") && strstr(text, "PrivateKey");
}

static void added_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  g_autofree char *what = ud;
  g_autoptr(GError) err = NULL;
  g_autoptr(NMRemoteConnection) rc = nm_client_add_connection_finish(NM_CLIENT(src), res, &err);
  if (rc)
    app_log(LOG_OK, "Imported %s (c activates it)", what);
  else
    app_log(LOG_ERR, "Importing failed: %s", err->message);
}

void vpn_import(const char *path) {
  g_autofree char *p = g_str_has_prefix(path, "~/") ? g_build_filename(g_get_home_dir(), path + 2, NULL)
                                                     : g_strdup(path);
  if (!g_file_test(p, G_FILE_TEST_IS_REGULAR)) {
    app_log(LOG_ERR, "Import failed: %s is not a file", p);
    return;
  }
  if (is_wireguard(p)) {
    wg_import(p);
    return;
  }
  GPtrArray *ps = importers();
  GString *why = g_string_new(NULL);
  for (guint i = 0; i < ps->len; i++) {
    Plugin *pl = ps->pdata[i];
    g_autoptr(GError) err = NULL;
    g_autoptr(NMConnection) c = nm_vpn_editor_plugin_import(pl->plugin, p, &err);
    if (!c) {
      g_string_append_printf(why, "%s%s: %s", why->len ? " · " : "", nm_vpn_plugin_info_get_name(pl->info),
                             err ? err->message : "?");
      continue;
    }
    const char *id = nm_connection_get_id(c);
    const GPtrArray *all = nm_client_get_connections(net_client());
    for (guint j = 0; all && j < all->len; j++)
      if (g_strcmp0(nm_connection_get_id(all->pdata[j]), id) == 0) {
        app_log(LOG_WARN, "Not imported: a connection named “%s” already exists — delete or rename it first", id);
        g_string_free(why, TRUE);
        return;
      }
    /* plugins fill in the VPN part; NetworkManager wants a complete profile */
    NMSettingConnection *sc = nm_connection_get_setting_connection(c);
    if (!nm_setting_connection_get_uuid(sc)) {
      g_autofree char *uuid = nm_utils_uuid_generate();
      g_object_set(sc, NM_SETTING_CONNECTION_UUID, uuid, NULL);
    }
    g_object_set(sc, NM_SETTING_CONNECTION_AUTOCONNECT, FALSE, NULL);
    g_autoptr(GError) verr = NULL;
    if (!nm_connection_normalize(c, NULL, NULL, &verr)) {
      app_log(LOG_ERR, "Import failed: %s", verr->message);
      g_string_free(why, TRUE);
      return;
    }
    g_autofree char *what = g_strdup_printf("%s connection %s", nm_vpn_plugin_info_get_name(pl->info), id);
    nm_client_add_connection_async(net_client(), c, TRUE, NULL, added_cb, g_steal_pointer(&what));
    g_string_free(why, TRUE);
    return;
  }
  app_log(LOG_ERR, "Import failed — no VPN plugin accepted %s%s%s", p, why->len ? ": " : "", why->str);
  g_string_free(why, TRUE);
}
