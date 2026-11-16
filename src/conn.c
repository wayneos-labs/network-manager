#include "conn.h"
#include "app.h"
#include "nm.h"
#include <string.h>
#include <sys/socket.h>

/* ---------- list ---------- */

NMActiveConnection *conn_active(NMConnection *c) {
  NMClient *cl = net_client();
  const GPtrArray *acs = cl ? nm_client_get_active_connections(cl) : NULL;
  for (guint i = 0; acs && i < acs->len; i++)
    if (g_strcmp0(nm_active_connection_get_uuid(acs->pdata[i]), nm_connection_get_uuid(c)) == 0)
      return acs->pdata[i];
  return NULL;
}

const char *conn_type_label(NMConnection *c) {
  static const struct { const char *type, *label; } types[] = {
    {NM_SETTING_WIRED_SETTING_NAME, "Ethernet"},   {NM_SETTING_WIRELESS_SETTING_NAME, "Wi-Fi"},
    {NM_SETTING_WIREGUARD_SETTING_NAME, "WireGuard"}, {NM_SETTING_BRIDGE_SETTING_NAME, "Bridge"},
    {NM_SETTING_BOND_SETTING_NAME, "Bond"},        {NM_SETTING_VLAN_SETTING_NAME, "VLAN"},
    {NM_SETTING_LOOPBACK_SETTING_NAME, "Loopback"}, {NM_SETTING_TUN_SETTING_NAME, "Tun"},
    {NM_SETTING_DUMMY_SETTING_NAME, "Dummy"},      {NM_SETTING_GSM_SETTING_NAME, "Mobile"},
    {NM_SETTING_BLUETOOTH_SETTING_NAME, "Bluetooth"},
  };
  const char *t = nm_connection_get_connection_type(c);
  if (g_strcmp0(t, NM_SETTING_VPN_SETTING_NAME) == 0) {
    /* "org.freedesktop.NetworkManager.openvpn" → "VPN (openvpn)", interned: stays valid */
    NMSettingVpn *v = nm_connection_get_setting_vpn(c);
    const char *svc = v ? nm_setting_vpn_get_service_type(v) : NULL;
    const char *dot = svc ? strrchr(svc, '.') : NULL;
    g_autofree char *label = g_strdup_printf("VPN (%s)", dot ? dot + 1 : svc ? svc : "?");
    return g_intern_string(label);
  }
  for (guint i = 0; i < G_N_ELEMENTS(types); i++)
    if (g_strcmp0(t, types[i].type) == 0)
      return types[i].label;
  return t ? t : "?";
}

/* ud: set of active UUIDs, collected once per sort */
static gint conn_cmp(gconstpointer pa, gconstpointer pb, gpointer ud) {
  NMConnection *a = *(NMConnection **)pa, *b = *(NMConnection **)pb;
  gboolean aa = g_hash_table_contains(ud, nm_connection_get_uuid(a));
  gboolean ab = g_hash_table_contains(ud, nm_connection_get_uuid(b));
  if (aa != ab)
    return aa ? -1 : 1;
  int t = g_strcmp0(conn_type_label(a), conn_type_label(b));
  return t ? t : g_utf8_collate(nm_connection_get_id(a), nm_connection_get_id(b));
}

GPtrArray *conn_list(void) {
  GPtrArray *out = g_ptr_array_new();
  NMClient *c = net_client();
  const GPtrArray *all = c ? nm_client_get_connections(c) : NULL;
  const GPtrArray *acs = c ? nm_client_get_active_connections(c) : NULL;
  g_autoptr(GHashTable) active = g_hash_table_new(g_str_hash, g_str_equal);
  for (guint i = 0; acs && i < acs->len; i++)
    g_hash_table_add(active, (gpointer)nm_active_connection_get_uuid(acs->pdata[i]));
  for (guint i = 0; all && i < all->len; i++)
    g_ptr_array_add(out, all->pdata[i]);
  g_ptr_array_sort_with_data(out, conn_cmp, active);
  return out;
}

NMRemoteConnection *conn_find(const char *uuid) {
  NMClient *c = net_client();
  return c && uuid ? nm_client_get_connection_by_uuid(c, uuid) : NULL;
}

/* ---------- actions ---------- */

static void activated_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  g_autofree char *id = ud;
  g_autoptr(GError) err = NULL;
  g_autoptr(NMActiveConnection) ac = nm_client_activate_connection_finish(NM_CLIENT(src), res, &err);
  if (!ac)
    app_log(LOG_ERR, "%s: activation failed: %s", id, err->message);
}

void conn_activate(NMRemoteConnection *rc) {
  const char *id = nm_connection_get_id(NM_CONNECTION(rc));
  app_log(LOG_INFO, "Activating %s…", id);
  nm_client_activate_connection_async(net_client(), NM_CONNECTION(rc), NULL, NULL, NULL, activated_cb, g_strdup(id));
}

static void deactivated_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  g_autofree char *id = ud;
  g_autoptr(GError) err = NULL;
  if (!nm_client_deactivate_connection_finish(NM_CLIENT(src), res, &err))
    app_log(LOG_ERR, "%s: deactivation failed: %s", id, err->message);
}

void conn_deactivate(NMRemoteConnection *rc) {
  NMActiveConnection *ac = conn_active(NM_CONNECTION(rc));
  if (!ac)
    return;
  const char *id = nm_connection_get_id(NM_CONNECTION(rc));
  app_log(LOG_INFO, "Deactivating %s…", id);
  nm_client_deactivate_connection_async(net_client(), ac, NULL, deactivated_cb, g_strdup(id));
}

static void deleted_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  g_autofree char *id = ud;
  g_autoptr(GError) err = NULL;
  if (nm_remote_connection_delete_finish(NM_REMOTE_CONNECTION(src), res, &err))
    app_log(LOG_OK, "Deleted %s", id);
  else
    app_log(LOG_ERR, "Deleting %s failed: %s", id, err->message);
}

void conn_delete(NMRemoteConnection *rc) {
  nm_remote_connection_delete_async(rc, NULL, deleted_cb, g_strdup(nm_connection_get_id(NM_CONNECTION(rc))));
}

/* ---------- editing ---------- */

NMSettingIPConfig *conn_ip(NMConnection *c, int family) {
  NMSettingIPConfig *s = family == AF_INET ? nm_connection_get_setting_ip4_config(c)
                                           : nm_connection_get_setting_ip6_config(c);
  if (!s) { /* with a method: a setting without one fails verification */
    s = NM_SETTING_IP_CONFIG(family == AF_INET ? nm_setting_ip4_config_new() : nm_setting_ip6_config_new());
    g_object_set(s, NM_SETTING_IP_CONFIG_METHOD, "auto", NULL);
    nm_connection_add_setting(c, NM_SETTING(s));
  }
  return s;
}

const char *const *conn_methods(int family) {
  static const char *const v4[] = {"auto", "manual", "link-local", "shared", "disabled", NULL};
  static const char *const v6[] = {"auto", "dhcp", "manual", "link-local", "ignore", "disabled", NULL};
  return family == AF_INET ? v4 : v6;
}

char *conn_addresses_str(NMSettingIPConfig *s) {
  GString *out = g_string_new(NULL);
  for (guint i = 0; i < nm_setting_ip_config_get_num_addresses(s); i++) {
    NMIPAddress *a = nm_setting_ip_config_get_address(s, i);
    g_string_append_printf(out, "%s%s/%u", i ? ", " : "", nm_ip_address_get_address(a), nm_ip_address_get_prefix(a));
  }
  return g_string_free(out, FALSE);
}

char *conn_dns_str(NMSettingIPConfig *s) {
  GString *out = g_string_new(NULL);
  for (guint i = 0; i < nm_setting_ip_config_get_num_dns(s); i++)
    g_string_append_printf(out, "%s%s", i ? ", " : "", nm_setting_ip_config_get_dns(s, i));
  return g_string_free(out, FALSE);
}

char *conn_search_str(NMSettingIPConfig *s) {
  GString *out = g_string_new(NULL);
  for (guint i = 0; i < nm_setting_ip_config_get_num_dns_searches(s); i++)
    g_string_append_printf(out, "%s%s", i ? ", " : "", nm_setting_ip_config_get_dns_search(s, i));
  return g_string_free(out, FALSE);
}

static char **split(const char *list) {
  g_auto(GStrv) parts = g_regex_split_simple("[,\\s]+", list ? list : "", 0, 0);
  GPtrArray *out = g_ptr_array_new();
  for (char **p = parts; *p; p++)
    if (**p)
      g_ptr_array_add(out, g_strdup(*p));
  g_ptr_array_add(out, NULL);
  return (char **)g_ptr_array_free(out, FALSE);
}

static gboolean bad(GError **err, const char *what, const char *value) {
  g_set_error(err, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Invalid %s: %s", what, value);
  return FALSE;
}

void conn_set_method(NMConnection *c, int family, const char *method) {
  g_object_set(conn_ip(c, family), NM_SETTING_IP_CONFIG_METHOD, method, NULL);
}

/* "192.168.1.5/24"; without a prefix /24 (IPv4) or /64 (IPv6) */
gboolean conn_set_addresses(NMConnection *c, int family, const char *list, GError **err) {
  g_auto(GStrv) items = split(list);
  g_autoptr(GPtrArray) addrs = g_ptr_array_new_with_free_func((GDestroyNotify)nm_ip_address_unref);
  for (char **p = items; *p; p++) {
    g_auto(GStrv) ap = g_strsplit(*p, "/", 2);
    guint64 prefix = family == AF_INET ? 24 : 64;
    if (ap[1] && !g_ascii_string_to_unsigned(ap[1], 10, 0, family == AF_INET ? 32 : 128, &prefix, NULL))
      return bad(err, "prefix", *p);
    NMIPAddress *a = nm_ip_address_new(family, ap[0], (guint)prefix, NULL);
    if (!a)
      return bad(err, "address", *p);
    g_ptr_array_add(addrs, a);
  }
  NMSettingIPConfig *s = conn_ip(c, family);
  nm_setting_ip_config_clear_addresses(s);
  for (guint i = 0; i < addrs->len; i++)
    nm_setting_ip_config_add_address(s, addrs->pdata[i]);
  return TRUE;
}

gboolean conn_set_gateway(NMConnection *c, int family, const char *gw, GError **err) {
  g_autofree char *g = g_strstrip(g_strdup(gw ? gw : ""));
  if (*g && !nm_utils_ipaddr_valid(family, g))
    return bad(err, "gateway", g);
  g_object_set(conn_ip(c, family), NM_SETTING_IP_CONFIG_GATEWAY, *g ? g : NULL, NULL);
  return TRUE;
}

gboolean conn_set_dns(NMConnection *c, int family, const char *list, GError **err) {
  g_auto(GStrv) items = split(list);
  for (char **p = items; *p; p++)
    if (!nm_utils_ipaddr_valid(family, *p))
      return bad(err, "DNS server", *p);
  NMSettingIPConfig *s = conn_ip(c, family);
  nm_setting_ip_config_clear_dns(s);
  for (char **p = items; *p; p++)
    nm_setting_ip_config_add_dns(s, *p);
  return TRUE;
}

gboolean conn_set_search(NMConnection *c, int family, const char *list, GError **err) {
  g_auto(GStrv) items = split(list);
  for (char **p = items; *p; p++)
    if (!g_regex_match_simple("^~?[A-Za-z0-9._-]+$", *p, 0, 0))
      return bad(err, "search domain", *p);
  NMSettingIPConfig *s = conn_ip(c, family);
  nm_setting_ip_config_clear_dns_searches(s);
  for (char **p = items; *p; p++)
    nm_setting_ip_config_add_dns_search(s, *p);
  return TRUE;
}

void conn_set_ignore_auto_dns(NMConnection *c, int family, gboolean ignore) {
  g_object_set(conn_ip(c, family), NM_SETTING_IP_CONFIG_IGNORE_AUTO_DNS, ignore, NULL);
}

static void reapplied_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  (void)ud;
  g_autoptr(GError) err = NULL;
  const char *iface = nm_device_get_iface(NM_DEVICE(src));
  if (nm_device_reapply_finish(NM_DEVICE(src), res, &err))
    app_log(LOG_OK, "%s: new settings applied", iface);
  else
    app_log(LOG_WARN, "%s: applying failed (%s) — reconnect to use the new settings", iface, err->message);
}

/* ud: GINT_TO_POINTER(apply) */
static void saved_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  gboolean apply = GPOINTER_TO_INT(ud);
  g_autoptr(GError) err = NULL;
  g_autoptr(GVariant) v = nm_remote_connection_update2_finish(NM_REMOTE_CONNECTION(src), res, &err);
  NMConnection *c = NM_CONNECTION(src);
  if (!v) {
    app_log(LOG_ERR, "%s: saving failed: %s", nm_connection_get_id(c), err->message);
  } else {
    app_log(LOG_OK, "%s: saved", nm_connection_get_id(c));
    NMActiveConnection *ac = apply ? conn_active(c) : NULL;
    const GPtrArray *devs = ac ? nm_active_connection_get_devices(ac) : NULL;
    /* NULL connection: reapply the saved profile */
    for (guint i = 0; devs && i < devs->len; i++)
      nm_device_reapply_async(devs->pdata[i], NULL, 0, 0, NULL, reapplied_cb, NULL);
  }
}

gboolean conn_save(NMRemoteConnection *rc, NMConnection *edited, gboolean apply, GError **err) {
  if (!nm_connection_verify(edited, err))
    return FALSE;
  /* editor copies have no secrets and NetworkManager keeps the stored ones; peer
   * changes (wg.c) put the secrets in first, see there */
  nm_remote_connection_update2(rc, nm_connection_to_dbus(edited, NM_CONNECTION_SERIALIZE_ALL),
                               NM_SETTINGS_UPDATE2_FLAG_TO_DISK, NULL, NULL, saved_cb, GINT_TO_POINTER(apply));
  return TRUE;
}

/* ---------- routes ---------- */

char *conn_routes_str(NMSettingIPConfig *s) {
  GString *out = g_string_new(NULL);
  for (guint i = 0; i < nm_setting_ip_config_get_num_routes(s); i++) {
    NMIPRoute *r = nm_setting_ip_config_get_route(s, i);
    g_string_append_printf(out, "%s%s/%u", i ? ", " : "", nm_ip_route_get_dest(r), nm_ip_route_get_prefix(r));
    if (nm_ip_route_get_next_hop(r))
      g_string_append_printf(out, " via %s", nm_ip_route_get_next_hop(r));
    if (nm_ip_route_get_metric(r) >= 0)
      g_string_append_printf(out, " metric %lld", (long long)nm_ip_route_get_metric(r));
  }
  return g_string_free(out, FALSE);
}

/* "10.0.0.0/8 via 192.168.1.1 metric 100, 172.16.0.0/12"; prefix defaults to a host route */
gboolean conn_set_routes(NMConnection *c, int family, const char *list, GError **err) {
  g_auto(GStrv) items = g_strsplit(list ? list : "", ",", -1);
  g_autoptr(GPtrArray) routes = g_ptr_array_new_with_free_func((GDestroyNotify)nm_ip_route_unref);
  for (char **p = items; *p; p++) {
    g_auto(GStrv) tok = g_regex_split_simple("\\s+", g_strstrip(*p), 0, 0);
    if (!tok[0] || !*tok[0])
      continue;
    g_auto(GStrv) dp = g_strsplit(tok[0], "/", 2);
    guint64 prefix = family == AF_INET ? 32 : 128;
    if (dp[1] && !g_ascii_string_to_unsigned(dp[1], 10, 0, family == AF_INET ? 32 : 128, &prefix, NULL))
      return bad(err, "route prefix", *p);
    const char *via = NULL;
    gint64 metric = -1;
    for (int i = 1; tok[i]; i += 2) {
      if (!tok[i + 1])
        return bad(err, "route (expected: dest/prefix [via gateway] [metric n])", *p);
      guint64 m;
      if (g_str_equal(tok[i], "via") && nm_utils_ipaddr_valid(family, tok[i + 1]))
        via = tok[i + 1];
      else if (g_str_equal(tok[i], "metric") && g_ascii_string_to_unsigned(tok[i + 1], 10, 0, G_MAXUINT32, &m, NULL))
        metric = (gint64)m;
      else
        return bad(err, "route", *p);
    }
    NMIPRoute *r = nm_ip_route_new(family, dp[0], (guint)prefix, via, metric, NULL);
    if (!r)
      return bad(err, "route destination", *p);
    g_ptr_array_add(routes, r);
  }
  NMSettingIPConfig *s = conn_ip(c, family);
  nm_setting_ip_config_clear_routes(s);
  for (guint i = 0; i < routes->len; i++)
    nm_setting_ip_config_add_route(s, routes->pdata[i]);
  return TRUE;
}

/* ---------- connection-wide ---------- */

/* the type setting that carries "mtu", if the type has one */
static NMSetting *mtu_setting(NMConnection *c) {
  NMSetting *s = NM_SETTING(nm_connection_get_setting_wired(c));
  if (!s)
    s = NM_SETTING(nm_connection_get_setting_wireless(c));
  if (!s)
    s = nm_connection_get_setting(c, NM_TYPE_SETTING_WIREGUARD);
  return s;
}

gboolean conn_has_mtu(NMConnection *c) { return mtu_setting(c) != NULL; }

guint32 conn_mtu(NMConnection *c) {
  NMSetting *s = mtu_setting(c);
  guint32 mtu = 0;
  if (s)
    g_object_get(s, "mtu", &mtu, NULL);
  return mtu;
}

/* "" or "auto" = 0 (automatic) */
gboolean conn_set_mtu(NMConnection *c, const char *text, GError **err) {
  NMSetting *s = mtu_setting(c);
  g_autofree char *t = g_strstrip(g_strdup(text ? text : ""));
  guint64 mtu = 0;
  if (!s) {
    g_set_error(err, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED, "This connection type has no MTU setting");
    return FALSE;
  }
  if (*t && !g_str_equal(t, "auto") && !g_ascii_string_to_unsigned(t, 10, 576, 65535, &mtu, NULL))
    return bad(err, "MTU (576–65535, or auto)", t);
  g_object_set(s, "mtu", (guint32)mtu, NULL);
  return TRUE;
}

static NMSettingConnection *sc(NMConnection *c) { return nm_connection_get_setting_connection(c); }

void conn_set_metered(NMConnection *c, NMMetered m) {
  g_object_set(sc(c), NM_SETTING_CONNECTION_METERED, m, NULL);
}

void conn_set_autoconnect(NMConnection *c, gboolean on) {
  g_object_set(sc(c), NM_SETTING_CONNECTION_AUTOCONNECT, on, NULL);
}

gboolean conn_set_priority(NMConnection *c, const char *text, GError **err) {
  gint64 prio;
  g_autofree char *t = g_strstrip(g_strdup(text ? text : ""));
  if (!g_ascii_string_to_signed(t, 10, NM_SETTING_CONNECTION_AUTOCONNECT_PRIORITY_MIN,
                                NM_SETTING_CONNECTION_AUTOCONNECT_PRIORITY_MAX, &prio, NULL))
    return bad(err, "priority (-999–999)", t);
  g_object_set(sc(c), NM_SETTING_CONNECTION_AUTOCONNECT_PRIORITY, (int)prio, NULL);
  return TRUE;
}

const char *conn_metered_str(NMMetered m) {
  return m == NM_METERED_YES || m == NM_METERED_GUESS_YES ? "yes"
       : m == NM_METERED_NO || m == NM_METERED_GUESS_NO   ? "no" : "automatic";
}
