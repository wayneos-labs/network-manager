#include "wifi.h"
#include "app.h"
#include "nm.h"
#include <string.h>
#include <sys/random.h>

static char *ssid_str(GBytes *b) {
  return b ? nm_utils_ssid_to_utf8(g_bytes_get_data(b, NULL), g_bytes_get_size(b)) : NULL;
}

void wifi_ap_free(NetAp *a) {
  if (!a)
    return;
  g_free(a->ssid);
  g_object_unref(a->ap);
  g_object_unref(a->dev);
  g_clear_object(&a->saved);
  g_free(a);
}

/* SSID a device is connected to, or NULL */
static char *active_ssid(NMDeviceWifi *d) {
  if (nm_device_get_state(NM_DEVICE(d)) != NM_DEVICE_STATE_ACTIVATED)
    return NULL;
  NMAccessPoint *ap = nm_device_wifi_get_active_access_point(d);
  return ap ? ssid_str(nm_access_point_get_ssid(ap)) : NULL;
}

static gint ap_cmp(gconstpointer pa, gconstpointer pb) {
  const NetAp *a = *(NetAp **)pa, *b = *(NetAp **)pb;
  if (a->active != b->active)
    return a->active ? -1 : 1;
  int sa = nm_access_point_get_strength(a->ap), sb = nm_access_point_get_strength(b->ap);
  return sa != sb ? sb - sa : g_utf8_collate(a->ssid, b->ssid);
}

GPtrArray *wifi_list(void) {
  GPtrArray *out = g_ptr_array_new_with_free_func((GDestroyNotify)wifi_ap_free);
  const GPtrArray *devs = net_devices();
  if (!devs)
    return out;
  g_autoptr(GHashTable) by_ssid = g_hash_table_new(g_str_hash, g_str_equal); /* → NetAp*, borrowed */
  g_autoptr(GHashTable) active = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
  for (guint i = 0; i < devs->len; i++) {
    if (!NM_IS_DEVICE_WIFI(devs->pdata[i]))
      continue;
    NMDeviceWifi *d = devs->pdata[i];
    char *act = active_ssid(d);
    if (act)
      g_hash_table_add(active, act);
    const GPtrArray *aps = nm_device_wifi_get_access_points(d);
    for (guint j = 0; j < aps->len; j++) {
      NMAccessPoint *ap = aps->pdata[j];
      g_autofree char *ssid = ssid_str(nm_access_point_get_ssid(ap));
      if (!ssid || !*ssid)
        continue; /* hidden network */
      NetAp *a = g_hash_table_lookup(by_ssid, ssid);
      if (!a) {
        a = g_new0(NetAp, 1);
        a->ssid = g_steal_pointer(&ssid);
        g_ptr_array_add(out, a);
        g_hash_table_insert(by_ssid, a->ssid, a);
      } else if (nm_access_point_get_strength(ap) <= nm_access_point_get_strength(a->ap)) {
        a->nbss++;
        continue;
      } else {
        g_object_unref(a->ap);
        g_object_unref(a->dev);
      }
      a->nbss++;
      a->ap = g_object_ref(ap);
      a->dev = g_object_ref(d);
    }
  }
  const GPtrArray *conns = nm_client_get_connections(net_client());
  for (guint i = 0; i < out->len; i++) {
    NetAp *a = out->pdata[i];
    a->active = g_hash_table_contains(active, a->ssid);
    g_autoptr(GPtrArray) ok = nm_access_point_filter_connections(a->ap, conns);
    if (ok->len)
      a->saved = g_object_ref(ok->pdata[0]);
  }
  g_ptr_array_sort(out, ap_cmp);
  return out;
}

NetAp *wifi_find(const char *ssid) {
  g_autoptr(GPtrArray) l = wifi_list();
  for (guint i = 0; ssid && i < l->len; i++)
    if (g_str_equal(((NetAp *)l->pdata[i])->ssid, ssid))
      return g_ptr_array_steal_index(l, i);
  return NULL;
}

gboolean wifi_have_device(void) {
  const GPtrArray *devs = net_devices();
  for (guint i = 0; devs && i < devs->len; i++)
    if (NM_IS_DEVICE_WIFI(devs->pdata[i]))
      return TRUE;
  return FALSE;
}

gboolean wifi_enabled(void) {
  return net_client() && nm_client_wireless_get_enabled(net_client());
}

gint64 wifi_scan_age(void) {
  gint64 newest = -1;
  const GPtrArray *devs = net_devices();
  for (guint i = 0; devs && i < devs->len; i++)
    if (NM_IS_DEVICE_WIFI(devs->pdata[i]))
      newest = MAX(newest, nm_device_wifi_get_last_scan(devs->pdata[i]));
  /* last_scan is CLOCK_BOOTTIME in ms, like nm_utils_get_timestamp_msec() */
  return newest < 0 ? -1 : (nm_utils_get_timestamp_msec() - newest) / 1000;
}

/* ---------- access point info ---------- */

NetSec wifi_sec(NMAccessPoint *ap) {
  guint32 all = nm_access_point_get_wpa_flags(ap) | nm_access_point_get_rsn_flags(ap);
  if (all & (NM_802_11_AP_SEC_KEY_MGMT_802_1X | NM_802_11_AP_SEC_KEY_MGMT_EAP_SUITE_B_192))
    return SEC_EAP;
  if (all & NM_802_11_AP_SEC_KEY_MGMT_PSK)
    return SEC_PSK; /* also WPA2/WPA3 transition mode */
  if (all & NM_802_11_AP_SEC_KEY_MGMT_SAE)
    return SEC_SAE;
  if (all & (NM_802_11_AP_SEC_KEY_MGMT_OWE | NM_802_11_AP_SEC_KEY_MGMT_OWE_TM))
    return SEC_OWE;
  if (nm_access_point_get_flags(ap) & NM_802_11_AP_FLAGS_PRIVACY)
    return SEC_WEP;
  return SEC_OPEN;
}

const char *wifi_sec_str(NMAccessPoint *ap) {
  guint32 wpa = nm_access_point_get_wpa_flags(ap), rsn = nm_access_point_get_rsn_flags(ap);
  switch (wifi_sec(ap)) {
  case SEC_EAP: return "Enterprise";
  case SEC_PSK:
    if (rsn & NM_802_11_AP_SEC_KEY_MGMT_SAE)
      return "WPA2/WPA3";
    if (rsn & NM_802_11_AP_SEC_KEY_MGMT_PSK)
      return wpa & NM_802_11_AP_SEC_KEY_MGMT_PSK ? "WPA/WPA2" : "WPA2";
    return "WPA";
  case SEC_SAE: return "WPA3";
  case SEC_OWE: return "OWE";
  case SEC_WEP: return "WEP";
  default:      return "open";
  }
}

const char *wifi_bars(guint8 s) {
  return s >= 80 ? "▂▄▆█" : s >= 55 ? "▂▄▆ " : s >= 30 ? "▂▄  " : s >= 5 ? "▂   " : "    ";
}

/* ---------- actions ---------- */

static void set_enabled_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  (void)ud;
  g_autoptr(GError) err = NULL;
  if (!nm_client_dbus_set_property_finish(NM_CLIENT(src), res, &err))
    app_log(LOG_ERR, "Switching Wi-Fi failed: %s", err->message);
}

void wifi_set_enabled(gboolean on) {
  NMClient *c = net_client();
  if (!c)
    return;
  if (on && !nm_client_wireless_hardware_get_enabled(c))
    app_log(LOG_WARN, "Wi-Fi is blocked by a hardware switch");
  app_log(LOG_INFO, "Turning Wi-Fi %s", on ? "on" : "off");
  nm_client_dbus_set_property(c, NM_DBUS_PATH, NM_DBUS_INTERFACE, "WirelessEnabled", g_variant_new_boolean(on),
                              -1, NULL, set_enabled_cb, NULL);
}

static void scan_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  (void)ud;
  g_autoptr(GError) err = NULL;
  if (!nm_device_wifi_request_scan_finish(NM_DEVICE_WIFI(src), res, &err))
    app_log(LOG_WARN, "%s: scan failed: %s", nm_device_get_iface(NM_DEVICE(src)), err->message);
}

void wifi_scan(void) {
  const GPtrArray *devs = net_devices();
  for (guint i = 0; devs && i < devs->len; i++) {
    NMDevice *d = devs->pdata[i];
    if (NM_IS_DEVICE_WIFI(d) && nm_device_get_state(d) > NM_DEVICE_STATE_UNAVAILABLE)
      nm_device_wifi_request_scan_async(NM_DEVICE_WIFI(d), NULL, scan_cb, NULL);
  }
}

static void activated_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  g_autofree char *ssid = ud;
  g_autoptr(GError) err = NULL;
  g_autoptr(NMActiveConnection) ac = nm_client_activate_connection_finish(NM_CLIENT(src), res, &err);
  if (!ac)
    app_log(LOG_ERR, "%s: connect failed: %s", ssid, err->message);
}

static void added_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  g_autofree char *ssid = ud;
  g_autoptr(GError) err = NULL;
  g_autoptr(NMActiveConnection) ac = nm_client_add_and_activate_connection_finish(NM_CLIENT(src), res, &err);
  if (!ac)
    app_log(LOG_ERR, "%s: connect failed: %s", ssid, err->message);
}

void wifi_connect(const NetAp *a, const char *password) {
  NMClient *c = net_client();
  const char *ap_path = nm_object_get_path(NM_OBJECT(a->ap));
  if (a->saved) {
    app_log(LOG_INFO, "Connecting to %s…", a->ssid);
    nm_client_activate_connection_async(c, NM_CONNECTION(a->saved), NM_DEVICE(a->dev), ap_path, NULL,
                                        activated_cb, g_strdup(a->ssid));
    return;
  }
  const char *key_mgmt = NULL;
  switch (wifi_sec(a->ap)) {
  case SEC_OPEN: break;
  case SEC_OWE:  key_mgmt = "owe"; break;
  case SEC_PSK:  key_mgmt = "wpa-psk"; break;
  case SEC_SAE:  key_mgmt = "sae"; break;
  default:
    app_log(LOG_WARN, "%s: %s networks are not supported yet", a->ssid, wifi_sec_str(a->ap));
    return;
  }
  /* NetworkManager completes the rest (SSID, mode, name) from the access point */
  g_autoptr(NMConnection) partial = NULL;
  if (key_mgmt) {
    partial = nm_simple_connection_new();
    NMSetting *s = nm_setting_wireless_security_new();
    g_object_set(s, NM_SETTING_WIRELESS_SECURITY_KEY_MGMT, key_mgmt, NULL);
    if (password)
      g_object_set(s, NM_SETTING_WIRELESS_SECURITY_PSK, password, NULL);
    nm_connection_add_setting(partial, s);
  }
  app_log(LOG_INFO, "Connecting to %s…", a->ssid);
  nm_client_add_and_activate_connection_async(c, partial, NM_DEVICE(a->dev), ap_path, NULL, added_cb,
                                              g_strdup(a->ssid));
}

void wifi_disconnect(const NetAp *a) {
  const GPtrArray *devs = net_devices();
  for (guint i = 0; devs && i < devs->len; i++) {
    if (!NM_IS_DEVICE_WIFI(devs->pdata[i]))
      continue;
    g_autofree char *act = active_ssid(devs->pdata[i]);
    if (g_strcmp0(act, a->ssid) == 0)
      net_disconnect(devs->pdata[i]);
  }
}

static void deleted_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  (void)ud;
  g_autoptr(GError) err = NULL;
  const char *id = nm_connection_get_id(NM_CONNECTION(src));
  if (nm_remote_connection_delete_finish(NM_REMOTE_CONNECTION(src), res, &err))
    app_log(LOG_OK, "Forgot %s", id);
  else
    app_log(LOG_ERR, "Forgetting %s failed: %s", id, err->message);
}

/* every saved Wi-Fi connection for the SSID, compatible with the current access point or not */
void wifi_forget(const char *ssid) {
  NMClient *c = net_client();
  const GPtrArray *conns = c ? nm_client_get_connections(c) : NULL;
  int n = 0;
  for (guint i = 0; conns && i < conns->len; i++) {
    NMSettingWireless *w = nm_connection_get_setting_wireless(conns->pdata[i]);
    g_autofree char *s = w ? ssid_str(nm_setting_wireless_get_ssid(w)) : NULL;
    if (g_strcmp0(s, ssid) == 0) {
      nm_remote_connection_delete_async(conns->pdata[i], NULL, deleted_cb, NULL);
      n++;
    }
  }
  if (!n)
    app_log(LOG_INFO, "%s is not saved", ssid);
}

/* ---------- hidden networks ---------- */

/* first Wi-Fi device that can connect */
static NMDevice *usable_device(guint32 need_caps) {
  const GPtrArray *devs = net_devices();
  for (guint i = 0; devs && i < devs->len; i++) {
    NMDevice *d = devs->pdata[i];
    if (NM_IS_DEVICE_WIFI(d) && nm_device_get_state(d) > NM_DEVICE_STATE_UNAVAILABLE &&
        (nm_device_wifi_get_capabilities(NM_DEVICE_WIFI(d)) & need_caps) == need_caps)
      return d;
  }
  return NULL;
}

static NMSetting *security_setting(const char *key_mgmt, const char *password) {
  NMSetting *s = nm_setting_wireless_security_new();
  g_object_set(s, NM_SETTING_WIRELESS_SECURITY_KEY_MGMT, key_mgmt, NULL);
  if (password)
    g_object_set(s, NM_SETTING_WIRELESS_SECURITY_PSK, password, NULL);
  return s;
}

void wifi_connect_hidden(const char *ssid, NetSec sec, const char *password) {
  NMDevice *d = usable_device(0);
  if (!d) {
    app_log(LOG_WARN, "No usable Wi-Fi device");
    return;
  }
  g_autoptr(GBytes) ssid_b = g_bytes_new(ssid, strlen(ssid));
  g_autoptr(NMConnection) c = nm_simple_connection_new();
  NMSetting *w = nm_setting_wireless_new();
  g_object_set(w, NM_SETTING_WIRELESS_SSID, ssid_b, NM_SETTING_WIRELESS_HIDDEN, TRUE, NULL);
  nm_connection_add_setting(c, w);
  if (sec == SEC_PSK || sec == SEC_SAE)
    nm_connection_add_setting(c, security_setting(sec == SEC_SAE ? "sae" : "wpa-psk", password));
  app_log(LOG_INFO, "Connecting to hidden network %s…", ssid);
  nm_client_add_and_activate_connection_async(net_client(), c, d, NULL, NULL, added_cb, g_strdup(ssid));
}

/* ---------- hotspot ---------- */

#define HOTSPOT_ID "Hotspot" /* same name as GNOME Settings and nmcli use, so all reuse it */

static gboolean is_ap(NMConnection *c) {
  NMSettingWireless *w = nm_connection_get_setting_wireless(c);
  return w && g_strcmp0(nm_setting_wireless_get_mode(w), NM_SETTING_WIRELESS_MODE_AP) == 0;
}

NMActiveConnection *wifi_hotspot_active(void) {
  NMClient *c = net_client();
  const GPtrArray *acs = c ? nm_client_get_active_connections(c) : NULL;
  for (guint i = 0; acs && i < acs->len; i++) {
    NMRemoteConnection *rc = nm_active_connection_get_connection(acs->pdata[i]);
    if (rc && is_ap(NM_CONNECTION(rc)))
      return acs->pdata[i];
  }
  return NULL;
}

/* saved hotspot connection to reuse, or NULL */
static NMRemoteConnection *hotspot_saved(void) {
  NMClient *c = net_client();
  const GPtrArray *conns = c ? nm_client_get_connections(c) : NULL;
  for (guint i = 0; conns && i < conns->len; i++)
    if (is_ap(conns->pdata[i]) && g_strcmp0(nm_connection_get_id(conns->pdata[i]), HOTSPOT_ID) == 0)
      return conns->pdata[i];
  return NULL;
}

char *wifi_hotspot_ssid(void) {
  NMActiveConnection *ac = wifi_hotspot_active();
  NMRemoteConnection *rc = ac ? nm_active_connection_get_connection(ac) : hotspot_saved();
  NMSettingWireless *w = rc ? nm_connection_get_setting_wireless(NM_CONNECTION(rc)) : NULL;
  return w ? ssid_str(nm_setting_wireless_get_ssid(w)) : NULL;
}

gboolean wifi_can_hotspot(void) {
  return usable_device(NM_WIFI_DEVICE_CAP_AP) != NULL;
}

/* WPA2 access point on 2.4 GHz (5 GHz AP mode is often not allowed by the
 * regulatory domain) that shares this machine's connection (NAT + DHCP) */
static NMConnection *hotspot_connection(const char *ssid, const char *password) {
  NMConnection *c = nm_simple_connection_new();
  NMSetting *s = nm_setting_connection_new();
  g_object_set(s, NM_SETTING_CONNECTION_ID, HOTSPOT_ID, NM_SETTING_CONNECTION_TYPE,
               NM_SETTING_WIRELESS_SETTING_NAME, NM_SETTING_CONNECTION_AUTOCONNECT, FALSE, NULL);
  nm_connection_add_setting(c, s);
  g_autoptr(GBytes) ssid_b = g_bytes_new(ssid, strlen(ssid));
  s = nm_setting_wireless_new();
  g_object_set(s, NM_SETTING_WIRELESS_SSID, ssid_b, NM_SETTING_WIRELESS_MODE, NM_SETTING_WIRELESS_MODE_AP,
               NM_SETTING_WIRELESS_BAND, "bg", NULL);
  nm_connection_add_setting(c, s);
  s = security_setting("wpa-psk", password);
  nm_setting_wireless_security_add_proto(NM_SETTING_WIRELESS_SECURITY(s), "rsn");
  nm_setting_wireless_security_add_pairwise(NM_SETTING_WIRELESS_SECURITY(s), "ccmp");
  nm_setting_wireless_security_add_group(NM_SETTING_WIRELESS_SECURITY(s), "ccmp");
  nm_connection_add_setting(c, s);
  s = nm_setting_ip4_config_new();
  g_object_set(s, NM_SETTING_IP_CONFIG_METHOD, NM_SETTING_IP4_CONFIG_METHOD_SHARED, NULL);
  nm_connection_add_setting(c, s);
  s = nm_setting_ip6_config_new();
  g_object_set(s, NM_SETTING_IP_CONFIG_METHOD, NM_SETTING_IP6_CONFIG_METHOD_IGNORE, NULL);
  nm_connection_add_setting(c, s);
  return c;
}

static void hotspot_updated_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  g_autofree char *ssid = ud;
  g_autoptr(GError) err = NULL;
  g_autoptr(GVariant) r = nm_remote_connection_update2_finish(NM_REMOTE_CONNECTION(src), res, &err);
  NMDevice *d = usable_device(NM_WIFI_DEVICE_CAP_AP);
  if (!r)
    app_log(LOG_ERR, "Hotspot: saving settings failed: %s", err->message);
  else if (!d)
    app_log(LOG_WARN, "Hotspot: no Wi-Fi device with access point support");
  else
    nm_client_activate_connection_async(net_client(), NM_CONNECTION(src), d, NULL, NULL, activated_cb,
                                        g_steal_pointer(&ssid));
}

void wifi_hotspot_start(const char *ssid, const char *password) {
  NMDevice *d = usable_device(NM_WIFI_DEVICE_CAP_AP);
  if (!d) {
    app_log(LOG_WARN, "Hotspot: no Wi-Fi device with access point support");
    return;
  }
  g_autoptr(NMConnection) c = hotspot_connection(ssid, password);
  app_log(LOG_INFO, "Starting hotspot %s on %s…", ssid, nm_device_get_iface(d));
  NMRemoteConnection *saved = hotspot_saved();
  if (saved) { /* keep its UUID: replace the settings, then activate */
    NMSettingConnection *sc = nm_connection_get_setting_connection(c);
    g_object_set(sc, NM_SETTING_CONNECTION_UUID, nm_connection_get_uuid(NM_CONNECTION(saved)), NULL);
    nm_remote_connection_update2(saved, nm_connection_to_dbus(c, NM_CONNECTION_SERIALIZE_ALL),
                                 NM_SETTINGS_UPDATE2_FLAG_TO_DISK, NULL, NULL, hotspot_updated_cb, g_strdup(ssid));
    return;
  }
  NMSettingConnection *sc = nm_connection_get_setting_connection(c);
  g_autofree char *uuid = nm_utils_uuid_generate();
  g_object_set(sc, NM_SETTING_CONNECTION_UUID, uuid, NULL);
  nm_client_add_and_activate_connection_async(net_client(), c, d, NULL, NULL, added_cb, g_strdup(ssid));
}

static void deactivated_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  (void)ud;
  g_autoptr(GError) err = NULL;
  if (nm_client_deactivate_connection_finish(NM_CLIENT(src), res, &err))
    app_log(LOG_OK, "Hotspot stopped");
  else
    app_log(LOG_ERR, "Stopping hotspot failed: %s", err->message);
}

void wifi_hotspot_stop(void) {
  NMActiveConnection *ac = wifi_hotspot_active();
  if (ac)
    nm_client_deactivate_connection_async(net_client(), ac, NULL, deactivated_cb, NULL);
}

typedef struct {
  WifiSecretCb cb;
  gpointer ud;
} SecretReq;

static void secrets_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  SecretReq *r = ud;
  g_autoptr(GError) err = NULL;
  g_autoptr(GVariant) v = nm_remote_connection_get_secrets_finish(NM_REMOTE_CONNECTION(src), res, &err);
  const char *psk = NULL;
  g_autoptr(GVariant) sec = v ? g_variant_lookup_value(v, NM_SETTING_WIRELESS_SECURITY_SETTING_NAME, NULL) : NULL;
  if (sec)
    g_variant_lookup(sec, NM_SETTING_WIRELESS_SECURITY_PSK, "&s", &psk);
  if (err)
    app_log(LOG_WARN, "Reading the saved password failed: %s", err->message);
  r->cb(psk, r->ud);
  g_free(r);
}

void wifi_saved_password(NMRemoteConnection *rc, WifiSecretCb cb, gpointer ud) {
  if (!rc) {
    cb(NULL, ud);
    return;
  }
  SecretReq *r = g_new0(SecretReq, 1);
  r->cb = cb;
  r->ud = ud;
  nm_remote_connection_get_secrets_async(rc, NM_SETTING_WIRELESS_SECURITY_SETTING_NAME, NULL, secrets_cb, r);
}

void wifi_hotspot_password(WifiSecretCb cb, gpointer ud) {
  NMActiveConnection *ac = wifi_hotspot_active();
  wifi_saved_password(ac ? nm_active_connection_get_connection(ac) : hotspot_saved(), cb, ud);
}

/* ---------- helpers ---------- */

/* 12 characters without look-alikes (0/O, 1/l/I) */
char *wifi_random_password(void) {
  static const char set[] = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  guint8 rnd[12];
  if (getrandom(rnd, sizeof rnd, 0) != sizeof rnd)
    return g_strdup("");
  char *pw = g_malloc(sizeof rnd + 1);
  for (gsize i = 0; i < sizeof rnd; i++)
    pw[i] = set[rnd[i] % (sizeof set - 1)];
  pw[sizeof rnd] = '\0';
  return pw;
}

/* tray: the saved hotspot as it is, or a new one named after the host */
void wifi_hotspot_resume(void) {
  NMRemoteConnection *saved = hotspot_saved();
  NMDevice *d = usable_device(NM_WIFI_DEVICE_CAP_AP);
  if (!d) {
    app_log(LOG_WARN, "Hotspot: no usable Wi-Fi device with access point support");
    return;
  }
  if (!saved) {
    g_autofree char *pw = wifi_random_password();
    wifi_hotspot_start(g_get_host_name(), pw);
    return;
  }
  app_log(LOG_INFO, "Starting hotspot…");
  nm_client_activate_connection_async(net_client(), NM_CONNECTION(saved), d, NULL, NULL, activated_cb,
                                      g_strdup(HOTSPOT_ID));
}
