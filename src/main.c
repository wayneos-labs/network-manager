#include "app.h"
#include "config.h"
#include "agent.h"
#include "conn.h"
#include "diag.h"
#include "lan.h"
#include "nm.h"
#include "qr.h"
#include "traffic.h"
#include "vpn.h"
#include "tray.h"
#include "wg.h"
#include "ui.h"
#include "wifi.h"
#include <gio/gio.h>
#include <glib-unix.h>
#include <glib/gstdio.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_LOG 300

static GMainLoop *loop;
static GQueue logs = G_QUEUE_INIT;
static gboolean dirty = TRUE;
static FILE *log_file;

/* events.log next to other user state; rotated once it exceeds 1 MiB */
static const char *log_tag = "";

void log_open(const char *mode) {
  if (g_str_equal(mode, "tray"))
    log_tag = "tray: ";
  g_autofree char *dir = g_build_filename(g_get_user_state_dir(), "network-manager", NULL);
  g_autofree char *path = g_build_filename(dir, "events.log", NULL);
  g_autofree char *old = g_strconcat(path, ".1", NULL);
  GStatBuf st;
  if (g_mkdir_with_parents(dir, 0700) != 0)
    return;
  if (g_stat(path, &st) == 0 && st.st_size > (1 << 20))
    g_rename(path, old);
  log_file = g_fopen(path, "a");
  if (log_file) {
    setvbuf(log_file, NULL, _IOLBF, 0);
    fprintf(log_file, "---- session start (pid %d, %s) ----\n", (int)getpid(), mode);
  }
}

/* ---------- app services ---------- */

void app_log(LogLevel level, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  LogEntry *e = g_new0(LogEntry, 1);
  e->time = g_get_real_time();
  e->level = level;
  e->msg = g_strdup_vprintf(fmt, ap);
  va_end(ap);
  if (log_file) {
    static const char *names[] = {"INFO", "OK", "WARN", "ERROR"};
    g_autoptr(GDateTime) t = g_date_time_new_from_unix_local(e->time / G_USEC_PER_SEC);
    g_autofree char *ts = g_date_time_format(t, "%F %T");
    fprintf(log_file, "%s %-5s %s%s\n", ts, names[level], log_tag, e->msg);
  }
  g_queue_push_tail(&logs, e);
  while (logs.length > MAX_LOG) {
    LogEntry *old = g_queue_pop_head(&logs);
    g_free(old->msg);
    g_free(old);
  }
  dirty = TRUE;
}

GQueue *app_logs(void) { return &logs; }
static void (*dirty_fn)(void);
void app_on_dirty(void (*fn)(void)) { dirty_fn = fn; }

void app_dirty(void) {
  dirty = TRUE;
  if (dirty_fn)
    dirty_fn();
}
void app_quit(void) { g_main_loop_quit(app_main_loop()); }

GMainLoop *app_main_loop(void) {
  if (!loop)
    loop = g_main_loop_new(NULL, FALSE);
  return loop;
}

/* ---------- device actions ---------- */

static void connect_dev(NMDevice *d) {
  if (nm_device_get_state(d) == NM_DEVICE_STATE_ACTIVATED)
    app_log(LOG_INFO, "%s is already connected", nm_device_get_iface(d));
  else if (nm_device_get_state(d) < NM_DEVICE_STATE_DISCONNECTED)
    app_log(LOG_WARN, "%s can't connect: %s", nm_device_get_iface(d), net_dev_state(d));
  else
    net_connect(d);
}

static void disconnect_dev(NMDevice *d) {
  if (net_dev_active(d))
    net_disconnect(d);
  else
    app_log(LOG_INFO, "%s is not connected", nm_device_get_iface(d));
}

/* ---------- Wi-Fi actions ---------- */

static void password_cb(const char *text, gpointer ud);

static void ask_password(const char *ssid, const char *note) {
  g_autoptr(NetAp) a = wifi_find(ssid);
  g_autofree char *msg = g_strdup_printf("%s%sPassword for “%s” (%s):", note ? note : "", note ? "\n" : "", ssid,
                                         a ? wifi_sec_str(a->ap) : "?");
  ui_secret("Connect", msg, NULL, password_cb, g_strdup(ssid), g_free);
}

static void password_cb(const char *text, gpointer ud) {
  const char *ssid = ud;
  if (!text)
    return;
  if (!nm_utils_wpa_psk_valid(text)) {
    ask_password(ssid, "Wi-Fi passwords have 8 to 63 bytes (accented letters count double) or 64 hex digits.");
    return;
  }
  g_autoptr(NetAp) a = wifi_find(ssid);
  if (a)
    wifi_connect(a, text);
  else
    app_log(LOG_WARN, "%s is out of range", ssid);
}

/* saved or open networks connect directly; new secured ones ask for the
 * password first (later requests, e.g. a changed password, come through
 * the secret agent) */
static void connect_ap(const NetAp *a) {
  if (a->active) {
    app_log(LOG_INFO, "Already connected to %s", a->ssid);
    return;
  }
  NetSec s = wifi_sec(a->ap);
  if (!a->saved && (s == SEC_PSK || s == SEC_SAE))
    ask_password(a->ssid, NULL);
  else
    wifi_connect(a, NULL);
}

/* ---------- hidden network: name → security → password ---------- */

typedef struct {
  char *ssid;
  NetSec sec;
} Hidden;

static void hidden_free(Hidden *h) {
  g_free(h->ssid);
  g_free(h);
}

static const struct { const char *label; NetSec sec; } hidden_secs[] = {
  {"WPA/WPA2 Personal", SEC_PSK},
  {"WPA3 Personal", SEC_SAE},
  {"Open (no password)", SEC_OPEN},
};

static void hidden_password(Hidden *h, const char *note);

static void hidden_password_cb(const char *text, gpointer ud) {
  Hidden *h = ud;
  if (!text)
    return;
  if (!nm_utils_wpa_psk_valid(text)) {
    Hidden *again = g_new0(Hidden, 1);
    again->ssid = g_strdup(h->ssid);
    again->sec = h->sec;
    hidden_password(again, "Wi-Fi passwords have 8 to 63 bytes (accented letters count double) or 64 hex digits.");
    return;
  }
  wifi_connect_hidden(h->ssid, h->sec, text);
}

/* takes h */
static void hidden_password(Hidden *h, const char *note) {
  g_autofree char *msg = g_strdup_printf("%s%sPassword for “%s”:", note ? note : "", note ? "\n" : "", h->ssid);
  ui_secret("Hidden network", msg, NULL, hidden_password_cb, h, (GDestroyNotify)hidden_free);
}

static void hidden_sec_cb(int idx, gpointer ud) {
  if (idx < 0)
    return;
  NetSec sec = hidden_secs[idx].sec;
  if (sec == SEC_OPEN) {
    wifi_connect_hidden(ud, sec, NULL);
    return;
  }
  Hidden *h = g_new0(Hidden, 1);
  h->ssid = g_strdup(ud);
  h->sec = sec;
  hidden_password(h, NULL);
}

static void hidden_ssid_cb(const char *text, gpointer ud) {
  (void)ud;
  if (!text || !*text)
    return;
  if (strlen(text) > 32) {
    app_log(LOG_WARN, "Network names have at most 32 bytes");
    return;
  }
  char *items[G_N_ELEMENTS(hidden_secs) + 1] = {NULL};
  for (guint i = 0; i < G_N_ELEMENTS(hidden_secs); i++)
    items[i] = (char *)hidden_secs[i].label;
  g_autofree char *msg = g_strdup_printf("Security of “%s”:", text);
  ui_menu("Hidden network", msg, items, 0, NULL, hidden_sec_cb, g_strdup(text), g_free);
}

static void hidden_connect(void) {
  ui_prompt("Hidden network", "Network name (SSID):", "", FALSE, NULL, hidden_ssid_cb, NULL, NULL);
}

/* ---------- share as QR code ---------- */

typedef struct {
  char *ssid;
  NetSec sec;
  gboolean hidden;
  char *title;
} Share;

static void share_free(Share *sh) {
  g_free(sh->ssid);
  g_free(sh->title);
  g_free(sh);
}

static void share_show(const char *psk, gpointer ud) {
  Share *sh = ud;
  gboolean open = sh->sec == SEC_OPEN || sh->sec == SEC_OWE;
  if (!open && !psk) {
    app_log(LOG_WARN, "%s: no saved password to share", sh->ssid);
    share_free(sh);
    return;
  }
  g_autofree char *text = qr_wifi_text(sh->ssid, sh->sec, psk, sh->hidden);
  Qr *qr = qr_encode(text);
  g_autofree char *msg = g_strdup_printf("Network: %s\nPassword: %s\nScan with a phone camera to join.", sh->ssid,
                                         open ? "(none)" : psk);
  if (qr)
    ui_info_qr(sh->title, msg, qr);
  else
    ui_info(sh->title, "The network name and password are too long for a QR code.", NULL);
  share_free(sh);
}

static void share_ap(const NetAp *a) {
  NetSec sec = wifi_sec(a->ap);
  if (sec == SEC_EAP || sec == SEC_WEP) {
    app_log(LOG_WARN, "%s: sharing %s networks is not supported", a->ssid, wifi_sec_str(a->ap));
    return;
  }
  Share *sh = g_new0(Share, 1);
  sh->ssid = g_strdup(a->ssid);
  sh->sec = sec;
  sh->title = g_strdup("Share Wi-Fi");
  if (sec == SEC_OPEN || sec == SEC_OWE) {
    share_show(NULL, sh);
  } else if (!a->saved) {
    app_log(LOG_INFO, "%s: connect once first — only saved passwords can be shared", a->ssid);
    share_free(sh);
  } else {
    NMSettingWireless *w = nm_connection_get_setting_wireless(NM_CONNECTION(a->saved));
    sh->hidden = w && nm_setting_wireless_get_hidden(w);
    wifi_saved_password(a->saved, share_show, sh);
  }
}

/* ---------- hotspot: name → password → start; or stop / show ---------- */

static void hotspot_password_cb(const char *text, gpointer ud) {
  const char *ssid = ud;
  if (!text)
    return;
  if (!nm_utils_wpa_psk_valid(text)) {
    app_log(LOG_WARN, "Wi-Fi passwords have 8 to 63 bytes (accented letters count double) or 64 hex digits.");
    return;
  }
  wifi_hotspot_start(ssid, text);
  g_autofree char *msg = g_strdup_printf("Network: %s\nPassword: %s\n\nThis machine's connection is shared with "
                                         "devices that join. Wi-Fi client connections stop while it runs.",
                                         ssid, text);
  ui_info("Hotspot", msg, NULL);
}

static void hotspot_ssid_cb(const char *text, gpointer ud) {
  (void)ud;
  if (!text || !*text)
    return;
  if (strlen(text) > 32) {
    app_log(LOG_WARN, "Network names have at most 32 bytes");
    return;
  }
  g_autofree char *pw = wifi_random_password();
  ui_prompt("Hotspot", "Password (8–63 characters, shown so you can share it):", pw, FALSE, NULL,
            hotspot_password_cb, g_strdup(text), g_free);
}

static void hotspot_share(void) {
  Share *sh = g_new0(Share, 1);
  sh->ssid = wifi_hotspot_ssid();
  sh->sec = SEC_PSK;
  sh->title = g_strdup("Hotspot");
  if (sh->ssid)
    wifi_hotspot_password(share_show, sh);
  else
    share_free(sh);
}

enum { H_STOP, H_SHOW };

static void hotspot_menu_cb(int idx, gpointer ud) {
  (void)ud;
  if (idx == H_STOP)
    wifi_hotspot_stop();
  else if (idx == H_SHOW)
    hotspot_share();
}

static void hotspot(void) {
  if (wifi_hotspot_active()) {
    g_autofree char *ssid = wifi_hotspot_ssid();
    g_autofree char *msg = g_strdup_printf("Hotspot “%s” is running.", ssid ? ssid : "?");
    char *items[] = {"Stop hotspot", "Show name, password and QR code", NULL};
    ui_menu("Hotspot", msg, items, 0, NULL, hotspot_menu_cb, NULL, NULL);
    return;
  }
  if (!wifi_can_hotspot()) {
    app_log(LOG_WARN, wifi_enabled() ? "Hotspot: no usable Wi-Fi device with access point support"
                                     : "Hotspot: Wi-Fi is off (w)");
    return;
  }
  g_autofree char *saved = wifi_hotspot_ssid();
  ui_prompt("Hotspot", "Network name (SSID) for the hotspot:", saved ? saved : g_get_host_name(), FALSE, NULL,
            hotspot_ssid_cb, NULL, NULL);
}

static void forget_cb(int idx, gpointer ud) {
  if (idx == 0)
    wifi_forget(ud);
}

static void forget_ap(const NetAp *a) {
  if (!a->saved) {
    app_log(LOG_INFO, "%s is not saved", a->ssid);
    return;
  }
  g_autofree char *msg = g_strdup_printf("Delete the saved connection and password for “%s”?", a->ssid);
  char *items[] = {"Forget", "Cancel", NULL};
  ui_menu("Forget network", msg, items, 1, NULL, forget_cb, g_strdup(a->ssid), g_free);
}

/* ---------- connection editor ----------
 * One menu: connection-wide settings, then IPv4 and IPv6. Every change goes
 * to a copy of the saved connection, which is written back on "Save".
 * Menu entries carry action ids; the menu reopens on the entry just changed. */

enum { G_AUTOCONNECT, G_PRIORITY, G_METERED, G_MTU, G_COUNT };
enum { F_METHOD, F_ADDR, F_GW, F_ROUTES, F_DNS, F_SEARCH, F_AUTODNS, F_COUNT };
#define FAM_ACT(fam, f) (G_COUNT + (fam) * F_COUNT + (f)) /* fam 0 = IPv4, 1 = IPv6 */
enum { E_SAVE_APPLY = G_COUNT + 2 * F_COUNT, E_SAVE, E_DISCARD, E_COUNT };

typedef struct {
  char *uuid;
  NMConnection *work; /* edited copy */
  gboolean dirty;
  int act;            /* entry being changed by an open prompt / submenu */
  int acts[E_COUNT];  /* action id per menu row */
} Edit;

static void edit_free(Edit *ed) {
  g_free(ed->uuid);
  g_object_unref(ed->work);
  g_free(ed);
}

static void edit_menu(Edit *ed, int sel_act);

static int act_family(int act) { return act < FAM_ACT(1, 0) ? AF_INET : AF_INET6; }
static int act_field(int act) { return (act - G_COUNT) % F_COUNT; }

static char *row_label(Edit *ed, int act) {
  NMSettingConnection *sc = nm_connection_get_setting_connection(ed->work);
  g_autofree char *v = NULL;
  const char *name;
  if (act < G_COUNT) {
    static const char *names[] = {"Autoconnect", "Priority", "Metered", "MTU"};
    name = names[act];
    switch (act) {
    case G_AUTOCONNECT: v = g_strdup(nm_setting_connection_get_autoconnect(sc) ? "yes" : "no"); break;
    case G_PRIORITY: v = g_strdup_printf("%d", nm_setting_connection_get_autoconnect_priority(sc)); break;
    case G_METERED: v = g_strdup(conn_metered_str(nm_setting_connection_get_metered(sc))); break;
    case G_MTU: v = conn_mtu(ed->work) ? g_strdup_printf("%u", conn_mtu(ed->work)) : g_strdup("auto"); break;
    }
    return g_strdup_printf("%-20s %s", name, v);
  }
  int family = act_family(act), f = act_field(act);
  NMSettingIPConfig *s = conn_ip(ed->work, family);
  static const char *names[] = {"method", "addresses", "gateway", "routes", "DNS servers", "search domains",
                                "automatic DNS"};
  switch (f) {
  case F_METHOD: v = g_strdup(nm_setting_ip_config_get_method(s) ? nm_setting_ip_config_get_method(s) : "auto"); break;
  case F_ADDR: v = conn_addresses_str(s); break;
  case F_GW: v = g_strdup(nm_setting_ip_config_get_gateway(s)); break;
  case F_ROUTES: v = conn_routes_str(s); break;
  case F_DNS: v = conn_dns_str(s); break;
  case F_SEARCH: v = conn_search_str(s); break;
  case F_AUTODNS: v = g_strdup(nm_setting_ip_config_get_ignore_auto_dns(s) ? "ignored" : "used"); break;
  }
  return g_strdup_printf("%s %-15s %s", family == AF_INET ? "IPv4" : "IPv6", names[f], v && *v ? v : "—");
}

static void edit_prompt_cb(const char *text, gpointer ud) {
  Edit *ed = ud;
  if (text) {
    g_autoptr(GError) err = NULL;
    int family = act_family(ed->act);
    gboolean ok;
    if (ed->act == G_PRIORITY)
      ok = conn_set_priority(ed->work, text, &err);
    else if (ed->act == G_MTU)
      ok = conn_set_mtu(ed->work, text, &err);
    else switch (act_field(ed->act)) {
    case F_ADDR: ok = conn_set_addresses(ed->work, family, text, &err); break;
    case F_GW: ok = conn_set_gateway(ed->work, family, text, &err); break;
    case F_ROUTES: ok = conn_set_routes(ed->work, family, text, &err); break;
    case F_DNS: ok = conn_set_dns(ed->work, family, text, &err); break;
    default: ok = conn_set_search(ed->work, family, text, &err); break;
    }
    if (ok)
      ed->dirty = TRUE;
    else
      app_log(LOG_WARN, "%s", err->message);
  }
  edit_menu(ed, ed->act);
}

static void edit_method_cb(int idx, gpointer ud) {
  Edit *ed = ud;
  if (idx >= 0) {
    conn_set_method(ed->work, act_family(ed->act), conn_methods(act_family(ed->act))[idx]);
    ed->dirty = TRUE;
  }
  edit_menu(ed, ed->act);
}

static const NMMetered metered_vals[] = {NM_METERED_UNKNOWN, NM_METERED_YES, NM_METERED_NO};

static void edit_metered_cb(int idx, gpointer ud) {
  Edit *ed = ud;
  if (idx >= 0) {
    conn_set_metered(ed->work, metered_vals[idx]);
    ed->dirty = TRUE;
  }
  edit_menu(ed, ed->act);
}

static void edit_prompt(Edit *ed, const char *title, const char *help, const char *cur) {
  ui_prompt(title, help, cur ? cur : "", FALSE, NULL, edit_prompt_cb, ed, NULL);
}

static void edit_general(Edit *ed, int act) {
  NMSettingConnection *sc = nm_connection_get_setting_connection(ed->work);
  if (act == G_AUTOCONNECT) {
    conn_set_autoconnect(ed->work, !nm_setting_connection_get_autoconnect(sc));
    ed->dirty = TRUE;
    edit_menu(ed, act);
  } else if (act == G_PRIORITY) {
    g_autofree char *cur = g_strdup_printf("%d", nm_setting_connection_get_autoconnect_priority(sc));
    edit_prompt(ed, "Autoconnect priority",
                "-999 to 999. When several connections could start on the same device, the highest wins.", cur);
  } else if (act == G_METERED) {
    char *items[] = {"automatic (NetworkManager guesses)", "yes — limit background traffic", "no", NULL};
    NMMetered m = nm_setting_connection_get_metered(sc);
    ui_menu("Metered", "Metered connections tell apps and updates to save data.", items,
            m == NM_METERED_YES ? 1 : m == NM_METERED_NO ? 2 : 0, NULL, edit_metered_cb, ed, NULL);
  } else {
    g_autofree char *cur = conn_mtu(ed->work) ? g_strdup_printf("%u", conn_mtu(ed->work)) : g_strdup("auto");
    edit_prompt(ed, "MTU", "Largest packet size in bytes (576–65535), or auto. Typical: 1500, WireGuard 1420.", cur);
  }
}

static void edit_field(Edit *ed, int act) {
  ed->act = act;
  if (act < G_COUNT) {
    edit_general(ed, act);
    return;
  }
  int family = act_family(act), f = act_field(act);
  NMSettingIPConfig *s = conn_ip(ed->work, family);
  gboolean v4 = family == AF_INET;
  if (f == F_METHOD) {
    const char *const *m = conn_methods(family);
    const char *cur = nm_setting_ip_config_get_method(s);
    int sel = 0;
    for (int i = 0; m[i]; i++)
      if (g_strcmp0(m[i], cur) == 0)
        sel = i;
    ui_menu(v4 ? "IPv4 method" : "IPv6 method",
            v4 ? "auto = DHCP · manual = fixed addresses · shared = share this connection with others"
               : "auto = SLAAC (+DHCPv6) · manual = fixed addresses · ignore = leave IPv6 alone",
            (char **)m, sel, NULL, edit_method_cb, ed, NULL);
    return;
  }
  if (f == F_AUTODNS) {
    conn_set_ignore_auto_dns(ed->work, family, !nm_setting_ip_config_get_ignore_auto_dns(s));
    ed->dirty = TRUE;
    edit_menu(ed, act);
    return;
  }
  g_autofree char *cur = f == F_ADDR ? conn_addresses_str(s) : f == F_GW ? g_strdup(nm_setting_ip_config_get_gateway(s))
                       : f == F_ROUTES ? conn_routes_str(s) : f == F_DNS ? conn_dns_str(s) : conn_search_str(s);
  const char *help =
      f == F_ADDR   ? (v4 ? "Comma separated, e.g. 192.168.1.10/24 (prefix defaults to /24). Empty = none."
                          : "Comma separated, e.g. fd00::10/64 (prefix defaults to /64). Empty = none.")
    : f == F_GW     ? (v4 ? "e.g. 192.168.1.1 — only used with manual addresses. Empty = none."
                          : "e.g. fe80::1 — only used with manual addresses. Empty = none.")
    : f == F_ROUTES ? (v4 ? "Comma separated: dest/prefix [via gateway] [metric n], e.g. 10.0.0.0/8 via 192.168.1.1"
                          : "Comma separated: dest/prefix [via gateway] [metric n], e.g. fd10::/48 via fe80::1")
    : f == F_DNS    ? (v4 ? "Comma separated, e.g. 1.1.1.1, 9.9.9.9. Empty = only automatic DNS."
                          : "Comma separated, e.g. 2606:4700:4700::1111. Empty = only automatic DNS.")
                    : "Comma separated, e.g. lan, example.com (~example.com = route only). Empty = none.";
  static const char *names[] = {NULL, "addresses", "gateway", "routes", "DNS servers", "search domains"};
  g_autofree char *title = g_strdup_printf("%s %s", v4 ? "IPv4" : "IPv6", names[f]);
  edit_prompt(ed, title, help, cur);
}

static void edit_discard_cb(int idx, gpointer ud) {
  Edit *ed = ud;
  if (idx == 0) {
    app_log(LOG_INFO, "Changes discarded");
    edit_free(ed);
  } else {
    edit_menu(ed, ed->act);
  }
}

static void edit_save(Edit *ed, gboolean apply) {
  NMRemoteConnection *rc = conn_find(ed->uuid);
  if (!rc) {
    app_log(LOG_WARN, "The connection was deleted meanwhile");
    edit_free(ed);
    return;
  }
  g_autoptr(GError) err = NULL;
  if (!conn_save(rc, ed->work, apply, &err)) {
    ui_info("Not saved", err->message, NULL);
    edit_menu(ed, ed->act);
    return;
  }
  edit_free(ed);
}

static void edit_cb(int idx, gpointer ud) {
  Edit *ed = ud;
  if (idx < 0) {
    if (!ed->dirty) {
      edit_free(ed);
      return;
    }
    char *items[] = {"Discard changes", "Keep editing", NULL};
    ui_menu("Unsaved changes", "Discard the changes to this connection?", items, 1, NULL, edit_discard_cb, ed, NULL);
    return;
  }
  int act = ed->acts[idx];
  if (act < E_SAVE_APPLY)
    edit_field(ed, act);
  else if (act == E_SAVE_APPLY || act == E_SAVE)
    edit_save(ed, act == E_SAVE_APPLY);
  else
    edit_cb(-1, ed);
}

static void edit_menu(Edit *ed, int sel_act) {
  NMRemoteConnection *rc = conn_find(ed->uuid);
  if (!rc) {
    app_log(LOG_WARN, "The connection was deleted meanwhile");
    edit_free(ed);
    return;
  }
  gboolean active = conn_active(NM_CONNECTION(rc)) != NULL;
  GPtrArray *labels = g_ptr_array_new_with_free_func(g_free);
  int n = 0, sel = 0;
  for (int act = 0; act < E_SAVE_APPLY; act++) {
    if (act == G_MTU && !conn_has_mtu(ed->work))
      continue;
    /* no IP rows for a family the profile doesn't have (bridge/bond ports may not);
     * reading them through conn_ip() would add an empty setting that fails to save */
    if (act >= G_COUNT && !(act_family(act) == AF_INET ? (void *)nm_connection_get_setting_ip4_config(ed->work)
                                                        : (void *)nm_connection_get_setting_ip6_config(ed->work)))
      continue;
    if (act == sel_act)
      sel = n;
    g_ptr_array_add(labels, row_label(ed, act));
    ed->acts[n++] = act;
  }
  if (active) {
    g_ptr_array_add(labels, g_strdup("Save and apply now"));
    ed->acts[n++] = E_SAVE_APPLY;
  }
  g_ptr_array_add(labels, g_strdup(active ? "Save (applies on next connect)" : "Save"));
  ed->acts[n++] = E_SAVE;
  g_ptr_array_add(labels, g_strdup("Discard"));
  ed->acts[n++] = E_DISCARD;
  g_ptr_array_add(labels, NULL);
  g_autofree char *title = g_strdup_printf("Edit %s", nm_connection_get_id(NM_CONNECTION(rc)));
  ui_menu(title, ed->dirty ? "● unsaved changes" : "⏎ change a value", (char **)labels->pdata, sel, NULL, edit_cb, ed,
          NULL);
  g_ptr_array_unref(labels);
}

static void edit_conn(NMRemoteConnection *rc) {
  Edit *ed = g_new0(Edit, 1);
  ed->uuid = g_strdup(nm_connection_get_uuid(NM_CONNECTION(rc)));
  ed->work = nm_simple_connection_new_clone(NM_CONNECTION(rc));
  edit_menu(ed, 0);
}

/* ---------- WireGuard peers: list → add / edit (4 prompts) / remove ---------- */

enum { PE_KEY, PE_ENDPOINT, PE_ALLOWED, PE_KEEPALIVE, PE_STEPS };

/* peers are referred to by public key: positions shift when peers change */
typedef struct {
  char *uuid;
  char *key; /* peer being edited; NULL = new */
  int step;
  char *v[PE_STEPS];
} PeerEdit;

static void peer_edit_free(PeerEdit *e) {
  g_free(e->uuid);
  g_free(e->key);
  for (int i = 0; i < PE_STEPS; i++)
    g_free(e->v[i]);
  g_free(e);
}

static NMSettingWireGuard *wg_of(NMRemoteConnection *rc) {
  return rc ? NM_SETTING_WIREGUARD(nm_connection_get_setting(NM_CONNECTION(rc), NM_TYPE_SETTING_WIREGUARD)) : NULL;
}

static NMWireGuardPeer *peer_by_key(NMSettingWireGuard *s, const char *key, int *pos) {
  for (guint i = 0; s && key && i < nm_setting_wireguard_get_peers_len(s); i++) {
    NMWireGuardPeer *p = nm_setting_wireguard_get_peer(s, i);
    if (g_strcmp0(nm_wireguard_peer_get_public_key(p), key) == 0) {
      if (pos)
        *pos = (int)i;
      return p;
    }
  }
  return NULL;
}

static void peers_menu(const char *uuid);
static void peer_ask(PeerEdit *e);

static void peer_prompt_cb(const char *text, gpointer ud) {
  PeerEdit *e = ud;
  if (!text) {
    peers_menu(e->uuid);
    peer_edit_free(e);
    return;
  }
  g_free(e->v[e->step]);
  e->v[e->step] = g_strstrip(g_strdup(text));
  if (++e->step < PE_STEPS) {
    peer_ask(e);
    return;
  }
  NMRemoteConnection *rc = conn_find(e->uuid);
  WgPeerSpec spec = {e->v[PE_KEY], e->v[PE_ENDPOINT], e->v[PE_ALLOWED], e->v[PE_KEEPALIVE]};
  g_autoptr(GError) err = NULL;
  if (!rc) {
    app_log(LOG_WARN, "The connection was deleted meanwhile");
  } else if (!wg_peer_set(rc, e->key, &spec, &err)) {
    app_log(LOG_WARN, "%s", err->message);
    e->step = g_str_has_prefix(err->message, "Invalid endpoint") ? PE_ENDPOINT
            : g_str_has_prefix(err->message, "Invalid allowed") ? PE_ALLOWED
            : g_str_has_prefix(err->message, "Invalid keepalive") ? PE_KEEPALIVE : PE_KEY;
    peer_ask(e);
    return;
  }
  peer_edit_free(e);
}

static void peer_ask(PeerEdit *e) {
  static const char *texts[] = {
    "Peer's public key (44 characters):",
    "Endpoint host:port, e.g. vpn.example.com:51820. Empty = the peer connects to us.",
    "Allowed IPs, comma separated. 0.0.0.0/0, ::/0 = all traffic through this peer.",
    "Persistent keepalive in seconds (25 behind NAT), 0 or empty = off:",
  };
  g_autofree char *title = g_strdup_printf("%s peer (%d/%d)", e->key ? "Edit" : "Add", e->step + 1, PE_STEPS);
  ui_prompt(title, texts[e->step], e->v[e->step] ? e->v[e->step] : "", FALSE, NULL, peer_prompt_cb, e, NULL);
}

/* key NULL = add a peer */
static void peer_edit(const char *uuid, const char *key) {
  NMWireGuardPeer *p = key ? peer_by_key(wg_of(conn_find(uuid)), key, NULL) : NULL;
  if (key && !p) {
    app_log(LOG_WARN, "That peer was changed or removed meanwhile");
    peers_menu(uuid);
    return;
  }
  PeerEdit *e = g_new0(PeerEdit, 1);
  e->uuid = g_strdup(uuid);
  e->key = g_strdup(key);
  if (p) { /* start from the current values */
    GString *ips = g_string_new(NULL);
    for (guint j = 0; j < nm_wireguard_peer_get_allowed_ips_len(p); j++)
      g_string_append_printf(ips, "%s%s", j ? ", " : "", nm_wireguard_peer_get_allowed_ip(p, j, NULL));
    e->v[PE_KEY] = g_strdup(nm_wireguard_peer_get_public_key(p));
    e->v[PE_ENDPOINT] = g_strdup(nm_wireguard_peer_get_endpoint(p));
    e->v[PE_ALLOWED] = g_string_free(ips, FALSE);
    e->v[PE_KEEPALIVE] = g_strdup_printf("%u", nm_wireguard_peer_get_persistent_keepalive(p));
  } else {
    e->v[PE_KEEPALIVE] = g_strdup("25");
  }
  peer_ask(e);
}

typedef struct {
  char *uuid;
  char *key;
} PeerRef;

static void peer_ref_free(PeerRef *r) {
  g_free(r->uuid);
  g_free(r->key);
  g_free(r);
}

static PeerRef *peer_ref(const char *uuid, const char *key) {
  PeerRef *r = g_new0(PeerRef, 1);
  r->uuid = g_strdup(uuid);
  r->key = g_strdup(key);
  return r;
}

static void peer_remove_cb(int idx, gpointer ud) {
  PeerRef *r = ud;
  NMRemoteConnection *rc = conn_find(r->uuid);
  g_autoptr(GError) err = NULL;
  if (idx == 0 && rc && !wg_peer_remove(rc, r->key, &err))
    app_log(LOG_WARN, "%s", err->message);
  peers_menu(r->uuid);
}

static void peer_cb(int idx, gpointer ud) {
  PeerRef *r = ud;
  if (idx == 0) {
    peer_edit(r->uuid, r->key);
  } else if (idx == 1) {
    g_autofree char *msg = g_strdup_printf("Remove the peer %.8s… from this connection? It is applied right away.",
                                           r->key);
    char *items[] = {"Remove", "Cancel", NULL};
    ui_menu("Remove peer", msg, items, 1, NULL, peer_remove_cb, peer_ref(r->uuid, r->key),
            (GDestroyNotify)peer_ref_free);
  } else {
    peers_menu(r->uuid);
  }
}

/* ud: GPtrArray of [uuid, key 1, key 2, …] in menu order; "Add peer…" is last */
static void peers_cb(int idx, gpointer ud) {
  GPtrArray *keys = ud;
  const char *uuid = keys->pdata[0];
  if (idx < 0)
    return;
  if ((guint)idx + 1 >= keys->len) {
    peer_edit(uuid, NULL);
    return;
  }
  const char *key = keys->pdata[idx + 1];
  int pos = 0;
  if (!peer_by_key(wg_of(conn_find(uuid)), key, &pos)) {
    app_log(LOG_WARN, "That peer was changed or removed meanwhile");
    peers_menu(uuid);
    return;
  }
  char *items[] = {"Edit…", "Remove…", NULL};
  g_autofree char *title = g_strdup_printf("Peer %d", pos + 1);
  ui_menu(title, key, items, 0, NULL, peer_cb, peer_ref(uuid, key), (GDestroyNotify)peer_ref_free);
}

static void peers_menu(const char *uuid) {
  NMRemoteConnection *rc = conn_find(uuid);
  NMSettingWireGuard *s = wg_of(rc);
  if (!s) {
    app_log(LOG_INFO, "Peers exist only on WireGuard connections");
    return;
  }
  GPtrArray *labels = g_ptr_array_new_with_free_func(g_free);
  GPtrArray *keys = g_ptr_array_new_with_free_func(g_free); /* uuid, then a key per row */
  g_ptr_array_add(keys, g_strdup(uuid));
  for (guint i = 0; i < nm_setting_wireguard_get_peers_len(s); i++) {
    NMWireGuardPeer *p = nm_setting_wireguard_get_peer(s, i);
    const char *ep = nm_wireguard_peer_get_endpoint(p);
    g_ptr_array_add(keys, g_strdup(nm_wireguard_peer_get_public_key(p)));
    g_ptr_array_add(labels, g_strdup_printf("Peer %u  %.8s…  %s", i + 1, nm_wireguard_peer_get_public_key(p),
                                            ep ? ep : "(no endpoint)"));
  }
  g_ptr_array_add(labels, g_strdup("Add peer…"));
  g_ptr_array_add(labels, NULL);
  g_autofree char *title = g_strdup_printf("Peers of %s", nm_connection_get_id(NM_CONNECTION(rc)));
  ui_menu(title, "Changes are saved and applied right away.", (char **)labels->pdata, 0, NULL, peers_cb, keys,
          (GDestroyNotify)g_ptr_array_unref);
  g_ptr_array_unref(labels);
}

/* ---------- connection actions ---------- */

static void delete_cb(int idx, gpointer ud) {
  NMRemoteConnection *rc = conn_find(ud);
  if (idx == 0 && rc)
    conn_delete(rc);
}

static void delete_conn(NMRemoteConnection *rc) {
  NMConnection *c = NM_CONNECTION(rc);
  g_autofree char *msg = g_strdup_printf("Delete the connection “%s” (%s)?%s", nm_connection_get_id(c),
                                         conn_type_label(c), conn_active(c) ? " It is active and will disconnect." : "");
  char *items[] = {"Delete", "Cancel", NULL};
  ui_menu("Delete connection", msg, items, 1, NULL, delete_cb, g_strdup(nm_connection_get_uuid(c)), g_free);
}

/* ---------- item menu (device or network) ---------- */

enum { A_CONNECT, A_DISCONNECT, A_FORGET, A_SHARE, A_EDIT, A_DELETE, A_PEERS };

typedef struct {
  int view;
  char *key; /* interface or SSID */
  int acts[5];
} ActMenu;

static void act_menu_free(ActMenu *m) {
  g_free(m->key);
  g_free(m);
}

static void act_menu_cb(int idx, gpointer ud) {
  ActMenu *m = ud;
  if (idx < 0)
    return;
  if (m->view == V_CONNECTIONS) {
    NMRemoteConnection *rc = conn_find(m->key);
    if (!rc)
      return;
    switch (m->acts[idx]) {
    case A_CONNECT: conn_activate(rc); break;
    case A_DISCONNECT: conn_deactivate(rc); break;
    case A_EDIT: edit_conn(rc); break;
    case A_DELETE: delete_conn(rc); break;
    case A_PEERS: peers_menu(m->key); break;
    }
    return;
  }
  if (m->view == V_DEVICES || m->view == V_TRAFFIC) { /* Traffic lists devices too */
    NMDevice *d = net_device(m->key);
    if (d && m->acts[idx] == A_CONNECT)
      connect_dev(d);
    else if (d && m->acts[idx] == A_DISCONNECT)
      disconnect_dev(d);
    return;
  }
  g_autoptr(NetAp) a = wifi_find(m->key);
  if (!a) {
    app_log(LOG_WARN, "%s is out of range", m->key);
    return;
  }
  switch (m->acts[idx]) {
  case A_CONNECT: connect_ap(a); break;
  case A_DISCONNECT: wifi_disconnect(a); break;
  case A_FORGET: forget_ap(a); break;
  case A_SHARE: share_ap(a); break;
  }
}

static void item_menu(const char *key) {
  ActMenu *m = g_new0(ActMenu, 1);
  m->view = ui_view();
  m->key = g_strdup(key);
  char *items[6] = {NULL};
  int n = 0;
  const char *text = NULL;
  g_autoptr(NetAp) a = NULL;
  if (m->view == V_CONNECTIONS) {
    NMRemoteConnection *rc = conn_find(key);
    NMActiveConnection *ac = rc ? conn_active(NM_CONNECTION(rc)) : NULL;
    text = rc ? conn_type_label(NM_CONNECTION(rc)) : NULL;
    if (rc) {
      items[n] = ac ? "Deactivate" : "Activate";
      m->acts[n++] = ac ? A_DISCONNECT : A_CONNECT;
      items[n] = "Edit…";
      m->acts[n++] = A_EDIT;
      if (wg_of(rc)) {
        items[n] = "Peers…";
        m->acts[n++] = A_PEERS;
      }
      items[n] = "Delete…";
      m->acts[n++] = A_DELETE;
    }
  } else if (m->view == V_DEVICES || m->view == V_TRAFFIC) {
    NMDevice *d = net_device(key);
    NMDeviceState s = d ? nm_device_get_state(d) : NM_DEVICE_STATE_UNKNOWN;
    text = d ? net_dev_state(d) : NULL;
    if (s >= NM_DEVICE_STATE_DISCONNECTED && s != NM_DEVICE_STATE_ACTIVATED) {
      items[n] = "Connect";
      m->acts[n++] = A_CONNECT;
    }
    if (d && net_dev_active(d)) {
      items[n] = "Disconnect";
      m->acts[n++] = A_DISCONNECT;
    }
  } else if ((a = wifi_find(key))) {
    text = a->active ? "connected" : a->saved ? "saved" : wifi_sec_str(a->ap);
    if (!a->active) {
      items[n] = "Connect";
      m->acts[n++] = A_CONNECT;
    } else {
      items[n] = "Disconnect";
      m->acts[n++] = A_DISCONNECT;
    }
    if (a->saved) {
      items[n] = "Forget…";
      m->acts[n++] = A_FORGET;
    }
    if (a->saved || wifi_sec(a->ap) == SEC_OPEN || wifi_sec(a->ap) == SEC_OWE) {
      items[n] = "Share (QR code)";
      m->acts[n++] = A_SHARE;
    }
  }
  if (!n) {
    g_autofree char *t = g_strdup_printf("%s is %s: nothing to do.", key, text ? text : "gone");
    ui_info(key, t, NULL);
    act_menu_free(m);
    return;
  }
  NMRemoteConnection *rc = m->view == V_CONNECTIONS ? conn_find(key) : NULL;
  const char *title = rc ? nm_connection_get_id(NM_CONNECTION(rc)) : key;
  ui_menu(title, text, items, 0, NULL, act_menu_cb, m, (GDestroyNotify)act_menu_free);
}

/* ---------- settings ---------- */

static void settings_menu(int sel);

static void settings_cb(int idx, gpointer ud) {
  (void)ud;
  if (idx < 0)
    return;
  *config_opts[idx].value = !*config_opts[idx].value;
  config_save();
  settings_menu(idx);
}

static void settings_menu(int sel) {
  GPtrArray *labels = g_ptr_array_new_with_free_func(g_free);
  for (int i = 0; i < config_nopts; i++)
    g_ptr_array_add(labels, g_strdup_printf("%s %s", *config_opts[i].value ? "☑" : "☐", config_opts[i].label));
  g_ptr_array_add(labels, NULL);
  ui_menu("Settings", "⏎ toggles an option", (char **)labels->pdata, sel, NULL, settings_cb, NULL, NULL);
  g_ptr_array_unref(labels);
}

static void search_cb(const char *text, gpointer ud) {
  (void)ud;
  if (text)
    ui_set_search(text);
}

static void show_help(void) {
  ui_info("Help",
          "⏎/␣  menu    c  connect    d  disconnect    (selected device or network)\n"
          "Wi-Fi view: s  scan    f  forget a saved network    new secured networks ask for\n"
          "the password; NetworkManager's later requests (wrong password) ask here too\n"
          "S  share the selected network as a QR code (saved or open networks)\n"
          "h  connect to a hidden network    H  hotspot: start (name, password) · stop / show\n"
          "Connections view: e  edit autoconnect, priority, metered, MTU, IPv4/IPv6 addresses,\n"
          "gateway, routes, DNS (save, or save and apply live)\n"
          "c/d  activate / deactivate    X  delete    I  import a VPN (WireGuard, OpenVPN, L2TP, …)\n"
          "W  new WireGuard connection (generates the key pair, shows this side's public key)\n"
          "p  WireGuard peers: add, edit, remove (saved and applied right away)\n"
          "WireGuard handshakes need root: allow `/usr/bin/wg show` in sudoers (NOPASSWD), then enable in o\n"
          "Traffic: live download/upload per interface, last 2 min graph, session and since-up totals\n"
          "Diagnostics: ⏎ run  r  again  x  stop — ping (latency graph), mtr, DNS, port, captive portal, public IP\n"
          "LAN: s  scan (UDP probe + ARP table, no root)  i  interface  n  ports of a host (nmap -F)\n"
          "w  Wi-Fi on/off    1-6  jump to a view    ⇥ / Shift+⇥  next / previous view\n"
          "↑↓/jk  select        PgUp/PgDn  page       g/G  first/last\n"
          "/  search    Esc  clear search    o  settings    q  quit\n"
          "J/K  scroll the details · mouse wheel scrolls details and events · scrollbars can be dragged\n"
          "Mouse: click selects, right-click opens the menu. Header and footer are clickable.\n"
          "Shift+drag selects text.",
          NULL);
}

/* ---------- input & loop ---------- */

/* new WireGuard connection: interface → addresses → peer key → endpoint →
 * allowed IPs; an empty peer key creates it without a peer */
enum { WG_IFNAME, WG_ADDR, WG_PEER, WG_ENDPOINT, WG_ALLOWED, WG_STEPS };

typedef struct {
  int step;
  char *v[WG_STEPS];
} WgWizard;

static void wizard_free(WgWizard *z) {
  for (int i = 0; i < WG_STEPS; i++)
    g_free(z->v[i]);
  g_free(z);
}

static void wizard_ask(WgWizard *z);

static void wg_created(const char *ifname, const char *pub) {
  app_log(LOG_INFO, "%s: public key %s", ifname, pub);
  g_autofree char *msg = g_strdup_printf("Public key of this side (put it into the peer's config):\n\n%s\n\n"
                                         "Autoconnect is off: select it and press c to connect.", pub);
  ui_info("WireGuard created", msg, NULL);
}

static void wizard_finish(WgWizard *z) {
  WgNew n = {z->v[WG_IFNAME], z->v[WG_ADDR], z->v[WG_PEER], z->v[WG_ENDPOINT], z->v[WG_ALLOWED]};
  g_autoptr(GError) err = NULL;
  if (!wg_create(&n, wg_created, &err)) {
    app_log(LOG_WARN, "%s", err->message);
    /* back to the step the error is about */
    z->step = g_str_has_prefix(err->message, "Invalid interface") ? WG_IFNAME
            : g_str_has_prefix(err->message, "Invalid peer") ? WG_PEER
            : g_str_has_prefix(err->message, "Invalid endpoint") ? WG_ENDPOINT
            : g_str_has_prefix(err->message, "Invalid allowed") ? WG_ALLOWED : WG_ADDR;
    wizard_ask(z);
    return;
  }
  wizard_free(z);
}

static void wizard_cb(const char *text, gpointer ud) {
  WgWizard *z = ud;
  if (!text) {
    wizard_free(z);
    return;
  }
  g_free(z->v[z->step]);
  z->v[z->step] = g_strstrip(g_strdup(text));
  if (z->step == WG_IFNAME && wg_ifname_owner(z->v[WG_IFNAME])) {
    app_log(LOG_WARN, "Interface %s is already used by “%s”", z->v[WG_IFNAME], wg_ifname_owner(z->v[WG_IFNAME]));
  } else if (z->step == WG_PEER && !*z->v[WG_PEER]) {
    wizard_finish(z); /* no peer: done */
    return;
  } else if (++z->step == WG_STEPS) {
    wizard_finish(z);
    return;
  }
  wizard_ask(z);
}

static void wizard_ask(WgWizard *z) {
  static const struct { const char *text, *def; } steps[] = {
    {"Interface name (also the connection name), e.g. wg0:", "wg0"},
    {"This side's addresses inside the tunnel, comma separated, e.g. 10.8.0.2/24, fd08::2/64:", ""},
    {"Peer's public key (44 characters). Empty = create without a peer.", ""},
    {"Peer's endpoint host:port, e.g. vpn.example.com:51820. Empty = the peer connects to us.", ""},
    {"Allowed IPs routed through the tunnel. 0.0.0.0/0, ::/0 = all traffic; e.g. 10.8.0.0/24 = only that net:",
     "0.0.0.0/0, ::/0"},
  };
  g_autofree char *title = g_strdup_printf("New WireGuard (%d/%d)", z->step + 1, WG_STEPS);
  const char *cur = z->v[z->step] ? z->v[z->step] : steps[z->step].def;
  ui_prompt(title, steps[z->step].text, cur, FALSE, NULL, wizard_cb, z, NULL);
}

/* ---------- diagnostics ---------- */

static int diag_tool(const char *name) {
  for (int t = 0; name && t < D_COUNT; t++)
    if (g_str_equal(diag_get(t)->name, name))
      return t;
  return -1;
}

static void diag_target_cb(const char *text, gpointer ud) {
  int t = GPOINTER_TO_INT(ud);
  if (text && *text)
    diag_run(t, text);
}

/* ask for the target (last one or a sensible default), or run right away */
static void diag_start(int t, gboolean ask) {
  const DiagRun *r = diag_get(t);
  if (!r->prompt) {
    diag_run(t, NULL);
  } else if (ask || !r->target) {
    ui_prompt(r->name, r->prompt, r->target ? r->target : r->def_target, FALSE, NULL, diag_target_cb,
              GINT_TO_POINTER(t), NULL);
  } else {
    diag_run(t, r->target);
  }
}

/* ---------- LAN ---------- */

static void lan_iface_cb(int idx, gpointer ud) {
  GPtrArray *names = ud;
  if (idx >= 0 && (guint)idx < names->len)
    lan_scan(names->pdata[idx]);
}

static void lan_iface_menu(void) {
  GPtrArray *names = lan_ifaces();
  if (!names->len) {
    app_log(LOG_INFO, "No interface with an IPv4 address");
    g_ptr_array_unref(names);
    return;
  }
  int sel = 0;
  for (guint i = 0; i < names->len; i++)
    if (g_strcmp0(names->pdata[i], lan_iface()) == 0)
      sel = i;
  g_ptr_array_add(names, NULL); /* NULL-terminated for the menu, still owned by names */
  ui_menu("Scan which network?", "Interfaces with an IPv4 address:", (char **)names->pdata, sel, NULL, lan_iface_cb,
          names, (GDestroyNotify)g_ptr_array_unref);
}

/* runs a diagnostic on a host and shows it */
static void diag_host(DiagTool t, const char *ip) {
  diag_run(t, ip);
  ui_set_view(V_DIAG);
  ui_select_key(V_DIAG, diag_get(t)->name);
}

enum { L_PORTS, L_PING, L_MTR };

static void lan_menu_cb(int idx, gpointer ud) {
  const char *ip = ud;
  if (idx == L_PORTS)
    lan_portscan(ip);
  else if (idx == L_PING)
    diag_host(D_PING, ip);
  else if (idx == L_MTR)
    diag_host(D_MTR, ip);
}

static void lan_menu(LanHost *h) {
  char *items[] = {lan_can_portscan() ? "Scan ports (nmap -F)" : "Scan ports (needs nmap)", "Ping", "Traceroute", NULL};
  ui_menu(h->ip, h->name ? h->name : h->vendor, items, 0, NULL, lan_menu_cb, g_strdup(h->ip), g_free);
}

static void import_cb(const char *text, gpointer ud) {
  (void)ud;
  if (text && *text)
    vpn_import(text);
}

static void set_view(int v) {
  ui_set_view(v);
  if (ui_view() == V_WIFI)
    wifi_scan(); /* fresh list when looking at it */
  else if (ui_view() == V_LAN && !lan_hosts() && !lan_scanning())
    lan_scan(NULL); /* first visit */
}

static void handle_key(const ncinput *ni) {
  uint32_t k = ni->id;
  if (ncinput_ctrl_p(ni) && (k == 'c' || k == 'C' || k == 'q' || k == 'Q')) {
    app_quit();
    return;
  }
  switch (k) {
  case 'q': app_quit(); return;
  case NCKEY_UP: case 'k': ui_move(-1); return;
  case NCKEY_DOWN: case 'j': ui_move(1); return;
  case NCKEY_PGUP: ui_move(-10); return;
  case NCKEY_PGDOWN: ui_move(10); return;
  case NCKEY_HOME: case 'g': ui_move(-100000); return;
  case NCKEY_END: case 'G': ui_move(100000); return;
  case 'J': ui_scroll_details(1); return;
  case 'K': ui_scroll_details(-1); return;
  case NCKEY_TAB: set_view(ui_view() + (ncinput_shift_p(ni) ? -1 : 1)); return;
  case '1': case '2': case '3': case '4': case '5': case '6': set_view(k - '1'); return;
  case 'o': settings_menu(0); return;
  case 'w': wifi_set_enabled(!wifi_enabled()); return;
  case 's':
    if (ui_view() == V_LAN)
      lan_scan(lan_iface());
    else
      wifi_scan();
    return;
  case 'h': hidden_connect(); return;
  case 'H': hotspot(); return;
  case '/': ui_prompt("Search", "Filter by name, type or connection:", "", FALSE, NULL, search_cb, NULL, NULL); return;
  case NCKEY_ESC: ui_set_search(NULL); return;
  case '?': show_help(); return;
  }

  if (k == 'W' && ui_view() == V_CONNECTIONS) {
    wizard_ask(g_new0(WgWizard, 1));
    return;
  }
  if (k == 'I' && ui_view() == V_CONNECTIONS) {
    g_autofree char *names = vpn_plugin_names();
    g_autofree char *msg = g_strdup_printf("Path of a VPN configuration: WireGuard .conf (its name becomes the "
                                           "interface name) or a file for %s (e.g. OpenVPN .ovpn):",
                                           *names ? names : "no installed VPN plugin");
    ui_prompt("Import VPN", msg, "~/", FALSE, NULL, import_cb, NULL, NULL);
    return;
  }
  if (k == 'i' && ui_view() == V_LAN) {
    lan_iface_menu();
    return;
  }
  const char *key = ui_selected_key();
  if (!key)
    return;
  if (ui_view() == V_LAN) {
    LanHost *h = lan_host(key);
    if (h && (k == NCKEY_ENTER || k == '\n' || k == '\r' || k == ' '))
      lan_menu(h);
    else if (h && k == 'n')
      lan_portscan(h->ip);
    return;
  }
  if (ui_view() == V_DIAG) {
    int t = diag_tool(key);
    if (t < 0)
      return;
    if (k == NCKEY_ENTER || k == '\n' || k == '\r' || k == ' ')
      diag_start(t, TRUE);
    else if (k == 'r')
      diag_start(t, FALSE);
    else if (k == 'x')
      diag_stop(t);
    return;
  }
  if (k == NCKEY_ENTER || k == '\n' || k == '\r' || k == ' ') {
    item_menu(key);
    return;
  }
  if (ui_view() == V_CONNECTIONS) {
    NMRemoteConnection *rc = conn_find(key);
    if (!rc)
      return;
    switch (k) {
    case 'c': conn_activate(rc); break;
    case 'd': conn_deactivate(rc); break;
    case 'e': edit_conn(rc); break;
    case 'X': delete_conn(rc); break;
    case 'p': peers_menu(key); break;
    }
    return;
  }
  if (ui_view() == V_DEVICES || ui_view() == V_TRAFFIC) {
    NMDevice *d = net_device(key);
    if (d && k == 'c')
      connect_dev(d);
    else if (d && k == 'd')
      disconnect_dev(d);
    return;
  }
  g_autoptr(NetAp) a = wifi_find(key);
  if (!a)
    return;
  switch (k) {
  case 'c': connect_ap(a); break;
  case 'd':
    if (a->active)
      wifi_disconnect(a);
    else
      app_log(LOG_INFO, "Not connected to %s", a->ssid);
    break;
  case 'f': forget_ap(a); break;
  case 'S': share_ap(a); break;
  }
}

static void dispatch(const ncinput *ni) {
  if (ui_modal_active())
    ui_modal_input(ni);
  else
    handle_key(ni);
}

static gboolean on_input(gint fd, GIOCondition cond, gpointer ud) {
  (void)fd; (void)cond; (void)ud;
  ncinput ni;
  int got;
  while ((got = ui_next_input(&ni)) > 0) {
    /* before the release filter: hover motion arrives as a "release" event */
    if (nckey_mouse_p(ni.id)) {
      uint32_t key = ui_mouse(&ni);
      if (key) {
        ncinput syn = {.id = key};
        dispatch(&syn);
      }
      continue;
    }
    if (ni.evtype == NCTYPE_RELEASE)
      continue;
    if (ni.id == NCKEY_EOF) { /* terminal went away */
      app_quit();
      break;
    }
    if (ni.id == NCKEY_RESIZE) {
      dirty = TRUE;
      continue;
    }
    /* notcurses 3.0.7 never delivers a lone Esc: it merges it into the next
     * key as Alt+key. Split it back into Esc followed by the key. */
    if (ni.alt && ni.id != NCKEY_ESC) {
      ncinput esc = {.id = NCKEY_ESC};
      dispatch(&esc);
      ni.alt = false;
    }
    dispatch(&ni);
  }
  if (got < 0) { /* the fd would stay readable: don't spin */
    app_log(LOG_ERR, "Reading terminal input failed");
    app_quit();
    return G_SOURCE_REMOVE;
  }
  if (dirty) {
    dirty = FALSE;
    ui_render();
  }
  return G_SOURCE_CONTINUE;
}

/* renders model changes; once a second regardless (clock, IP changes
 * libnm reports on nested objects) */
static gboolean on_tick(gpointer ud) {
  (void)ud;
  static int n;
  if (dirty || ++n % 10 == 0) {
    dirty = FALSE;
    ui_render();
  }
  return G_SOURCE_CONTINUE;
}

static gboolean on_signal(gpointer ud) {
  (void)ud;
  app_quit();
  return G_SOURCE_CONTINUE;
}

/* GLib log output (VPN plugins print g_message, libnm criticals) would
 * scribble over the terminal UI: send it to the event log instead */
static GLogWriterOutput log_writer(GLogLevelFlags level, const GLogField *fields, gsize n, gpointer ud) {
  (void)ud;
  if (level & G_LOG_LEVEL_DEBUG)
    return G_LOG_WRITER_HANDLED;
  const char *msg = NULL, *domain = NULL;
  for (gsize i = 0; i < n; i++) {
    if (g_str_equal(fields[i].key, "MESSAGE"))
      msg = fields[i].value;
    else if (g_str_equal(fields[i].key, "GLIB_DOMAIN"))
      domain = fields[i].value;
  }
  app_log(level & (G_LOG_LEVEL_ERROR | G_LOG_LEVEL_CRITICAL) ? LOG_ERR
          : level & G_LOG_LEVEL_WARNING ? LOG_WARN : LOG_INFO,
          "%s%s%s", domain ? domain : "", domain ? ": " : "", msg ? msg : "?");
  return G_LOG_WRITER_HANDLED;
}

/* ---------- sharing on request (tray menu, --share) ---------- */

/* ssid "" = the hotspot */
static void share_ssid(const char *ssid) {
  if (!*ssid) {
    hotspot_share();
    return;
  }
  g_autoptr(NetAp) a = wifi_find(ssid);
  if (a)
    share_ap(a);
  else
    app_log(LOG_WARN, "%s is out of range", ssid);
}

static char *pending_share; /* from the command line, run once NetworkManager is there */

static gboolean run_pending(gpointer ud) {
  (void)ud;
  static int tries;
  if (!net_running() && ++tries < 25)
    return G_SOURCE_CONTINUE;
  share_ssid(pending_share);
  g_clear_pointer(&pending_share, g_free);
  return G_SOURCE_REMOVE;
}

#define UI_PATH  "/io/github/network_manager/UI"
#define UI_IFACE "io.github.network_manager.UI"

static void ui_method(GDBusConnection *c, const char *sender, const char *path, const char *iface,
                      const char *method, GVariant *params, GDBusMethodInvocation *inv, gpointer ud) {
  (void)c; (void)sender; (void)path; (void)iface; (void)ud;
  g_dbus_method_invocation_return_value(inv, NULL);
  if (g_str_equal(method, "Share")) {
    const char *ssid;
    g_variant_get(params, "(&s)", &ssid);
    share_ssid(ssid);
  }
}

/* lets the tray show QR codes in this window */
static void ui_bus(GDBusConnection *c, const char *name, gpointer ud) {
  (void)name; (void)ud;
  static const char xml[] = "<node><interface name='" UI_IFACE "'>"
                            "<method name='Share'><arg type='s' direction='in'/></method>"
                            "</interface></node>";
  static const GDBusInterfaceVTable vt = {.method_call = ui_method};
  g_autoptr(GDBusNodeInfo) info = g_dbus_node_info_new_for_xml(xml, NULL);
  g_dbus_connection_register_object(c, UI_PATH, info->interfaces[0], &vt, NULL, NULL, NULL);
}

int main(int argc, char **argv) {
  if (argc > 1 && g_str_equal(argv[1], "--tray"))
    return tray_main();
  if (argc == 3 && g_str_equal(argv[1], "--share"))
    pending_share = g_strdup(argv[2]);
  else if (argc == 2 && g_str_equal(argv[1], "--share-hotspot"))
    pending_share = g_strdup("");
  else if (argc > 1) {
    printf("Usage: %s [--tray | --share SSID | --share-hotspot]\n\n"
           "Interactive network manager for NetworkManager. Press ? inside for help.\n"
           "  --tray           run in the background with a top-bar indicator\n"
           "  --share SSID     open with the QR code of a saved or open Wi-Fi network\n"
           "  --share-hotspot  open with the QR code of the hotspot\n"
           "Config: ~/.config/network-manager/config.ini\n", argv[0]);
    return g_str_equal(argv[1], "-h") || g_str_equal(argv[1], "--help") ? 0 : 2;
  }

  log_open("tui");
  config_load();

  /* OSC 0: terminal window title */
  fputs("\033]0;" APP_WINDOW_TITLE "\007", stdout);
  fflush(stdout);
  if (!ui_init()) {
    fprintf(stderr, "Failed to initialize the terminal (notcurses)\n");
    return 1;
  }
  g_log_set_writer_func(log_writer, NULL, NULL);
  app_log(LOG_INFO, "Network Manager started · press ? for help");
  net_init();
  agent_init();
  traffic_start();
  /* tells a running tray that the terminal UI is open */
  guint ui_name = g_bus_own_name(G_BUS_TYPE_SESSION, APP_UI_NAME, G_BUS_NAME_OWNER_FLAGS_NONE,
                                 ui_bus, NULL, NULL, NULL, NULL);
  if (pending_share)
    g_timeout_add(200, run_pending, NULL);

  app_main_loop();
  g_unix_fd_add(ui_input_fd(), G_IO_IN, on_input, NULL);
  g_timeout_add(100, on_tick, NULL);
  g_unix_signal_add(SIGTERM, on_signal, NULL);
  g_unix_signal_add(SIGHUP, on_signal, NULL);
  g_unix_signal_add(SIGINT, on_signal, NULL); /* else notcurses' handler exits without cleanup */
  ui_render();
  g_main_loop_run(loop);

  g_bus_unown_name(ui_name);
  agent_stop();
  net_stop();
  ui_stop();
  g_main_loop_unref(loop);
  if (log_file)
    fclose(log_file);
  return 0;
}
