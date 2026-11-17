#include "tray.h"
#include "app.h"
#include "config.h"
#include "conn.h"
#include "nm.h"
#include "wifi.h"
#include <gio/gio.h>
#include <glib-unix.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

/* The top-bar icon is drawn by our GNOME Shell extension
 * (gnome-shell-extension/), which talks to this interface. */
#define TRAY_PATH  "/io/github/network_manager/Tray"
#define TRAY_IFACE "io.github.network_manager.Tray"
#define MAX_MENU_NETWORKS 8
#define MAX_MENU_VPNS 10

enum { M_SEPARATOR = 1 << 0, M_DISABLED = 1 << 1, M_CHECK = 1 << 2, M_CHECKED = 1 << 3 };

static const char iface_xml[] =
  "<node><interface name='" TRAY_IFACE "'>"
  "<property name='IconName' type='s' access='read'/>"
  "<method name='Open'/>"
  "<method name='CloseUi'/>"
  "<method name='GetMenu'><arg type='a(usu)' direction='out'/></method>"
  "<method name='ActivateMenu'><arg type='u' direction='in'/></method>"
  "<signal name='RaiseUi'/>"
  "</interface></node>";

typedef void (*MenuCb)(gpointer ud);

typedef struct {
  char *label;
  unsigned flags;
  MenuCb cb;
  gpointer ud;
  GDestroyNotify free_ud;
} MenuItem;

static GDBusConnection *bus;
static GPtrArray *menu; /* MenuItem*, id = index */
static char *icon;
static gboolean started;
static gboolean ui_open;
static int exit_status;
static guint update_id;

static gboolean name_has_owner(GDBusConnection *c, const char *name) {
  g_autoptr(GVariant) r = g_dbus_connection_call_sync(
      c, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner",
      g_variant_new("(s)", name), G_VARIANT_TYPE("(b)"), G_DBUS_CALL_FLAGS_NONE, 2000, NULL, NULL);
  gboolean owned = FALSE;
  if (r)
    g_variant_get(r, "(b)", &owned);
  return owned;
}

static char *self_exe(void) {
  char *exe = g_file_read_link("/proc/self/exe", NULL);
  /* after a reinstall the running binary shows up as "<path> (deleted)" */
  if (exe && g_str_has_suffix(exe, " (deleted)"))
    exe[strlen(exe) - strlen(" (deleted)")] = '\0';
  return exe ? exe : g_strdup("network-manager");
}

/* arg1/arg2: extra arguments for the terminal UI, or NULL */
static void spawn_ui(const char *arg1, const char *arg2) {
  g_autofree char *exe = self_exe();
  g_autofree char *gt = g_find_program_in_path("gnome-terminal");
  const char *gt_argv[] = {"gnome-terminal", "--geometry=125x35", "--", exe, arg1, arg2, NULL};
  const char *x_argv[] = {"x-terminal-emulator", "-e", exe, arg1, arg2, NULL};
  g_autoptr(GError) err = NULL;
  if (!g_spawn_async(NULL, (char **)(gt ? gt_argv : x_argv), NULL, G_SPAWN_SEARCH_PATH, NULL, NULL, NULL, &err))
    app_log(LOG_ERR, "Opening terminal failed: %s", err->message);
}

static void open_ui(gpointer ud) {
  (void)ud;
  if (ui_open) {
    app_log(LOG_INFO, "Terminal UI is already open");
    return;
  }
  spawn_ui(NULL, NULL);
}

/* QR codes need a terminal: ask the open UI to show it (and the extension to
 * raise its window), or start one that shows it right away */
static void share_cb(gpointer ud) {
  const char *ssid = ud; /* "" = hotspot */
  if (!ui_open) {
    spawn_ui(*ssid ? "--share" : "--share-hotspot", *ssid ? ssid : NULL);
    return;
  }
  g_dbus_connection_call(bus, APP_UI_NAME, "/io/github/network_manager/UI", "io.github.network_manager.UI", "Share",
                         g_variant_new("(s)", ssid), NULL, G_DBUS_CALL_FLAGS_NONE, 2000, NULL, NULL, NULL);
  g_dbus_connection_emit_signal(bus, NULL, TRAY_PATH, TRAY_IFACE, "RaiseUi", NULL, NULL);
}

/* the terminal UI exits on SIGTERM and its terminal window closes with it */
static void close_ui(void) {
  g_autoptr(GVariant) r = g_dbus_connection_call_sync(
      bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
      "GetConnectionUnixProcessID", g_variant_new("(s)", APP_UI_NAME), G_VARIANT_TYPE("(u)"),
      G_DBUS_CALL_FLAGS_NONE, 2000, NULL, NULL);
  guint32 pid = 0;
  if (r)
    g_variant_get(r, "(u)", &pid);
  if (pid > 1)
    kill((pid_t)pid, SIGTERM);
}

/* ---------- icon & menu ---------- */

static void set_icon(const char *name) {
  if (g_strcmp0(icon, name) == 0)
    return;
  g_free(icon);
  icon = g_strdup(name);
  if (!bus)
    return;
  GVariantBuilder changed;
  g_variant_builder_init(&changed, G_VARIANT_TYPE("a{sv}"));
  g_variant_builder_add(&changed, "{sv}", "IconName", g_variant_new_string(icon));
  g_dbus_connection_emit_signal(bus, NULL, TRAY_PATH, "org.freedesktop.DBus.Properties", "PropertiesChanged",
                                g_variant_new("(sa{sv}as)", TRAY_IFACE, &changed, NULL), NULL);
}

/* our own icon (GNOME's network icon is already in the top bar);
 * dimmed while not online */
static void update_icon(void) {
  gboolean online = net_running() && nm_client_get_state(net_client()) == NM_STATE_CONNECTED_GLOBAL;
  set_icon(!online ? "network-manager-offline-symbolic"
           : ui_open ? "network-manager-open-symbolic" : "network-manager-symbolic");
}

static void menu_item_free(MenuItem *it) {
  if (it->free_ud)
    it->free_ud(it->ud);
  g_free(it->label);
  g_free(it);
}

static void menu_add(const char *label, unsigned flags, MenuCb cb, gpointer ud, GDestroyNotify free_ud) {
  MenuItem *it = g_new0(MenuItem, 1);
  it->label = g_strdup(label);
  it->flags = flags;
  it->cb = cb;
  it->ud = ud;
  it->free_ud = free_ud;
  g_ptr_array_add(menu, it);
}

static void open_cb(gpointer ud) { open_ui(ud); }

static void wifi_toggle_cb(gpointer ud) {
  (void)ud;
  wifi_set_enabled(!wifi_enabled());
}

/* secured networks without a saved password: NetworkManager asks a secret
 * agent (GNOME Shell's password dialog, or ours while the TUI is open) */
static void network_cb(gpointer ud) {
  g_autoptr(NetAp) a = wifi_find(ud);
  if (!a)
    app_log(LOG_WARN, "%s is out of range", (char *)ud);
  else if (!a->active)
    wifi_connect(a, NULL);
}

static void device_cb(gpointer ud) {
  NMDevice *d = net_device(ud);
  if (!d)
    return;
  if (net_dev_active(d))
    net_disconnect(d);
  else if (nm_device_get_state(d) >= NM_DEVICE_STATE_DISCONNECTED)
    net_connect(d);
}

static void hotspot_cb(gpointer ud) {
  (void)ud;
  if (wifi_hotspot_active())
    wifi_hotspot_stop();
  else
    wifi_hotspot_resume();
}

static void quit_cb(gpointer ud) {
  (void)ud;
  app_log(LOG_INFO, "Quit from indicator");
  app_quit();
}

static void wifi_section(void) {
  if (!wifi_have_device())
    return;
  menu_add("Wi-Fi", M_CHECK | (wifi_enabled() ? M_CHECKED : 0), wifi_toggle_cb, NULL, NULL);
  if (!wifi_enabled()) {
    menu_add(NULL, M_SEPARATOR, NULL, NULL, NULL);
    return;
  }
  /* hotspot: switch, plus its QR code while it runs */
  gboolean hs = wifi_hotspot_active() != NULL;
  g_autofree char *hs_ssid = hs ? wifi_hotspot_ssid() : NULL;
  g_autofree char *hs_label = hs_ssid ? g_strdup_printf("Hotspot  %s", hs_ssid) : g_strdup("Hotspot");
  menu_add(hs_label, M_CHECK | (hs ? M_CHECKED : 0) | (hs || wifi_can_hotspot() ? 0 : M_DISABLED), hotspot_cb, NULL,
           NULL);
  if (hs) {
    menu_add("Share hotspot (QR code)", 0, share_cb, g_strdup(""), g_free);
    menu_add(NULL, M_SEPARATOR, NULL, NULL, NULL);
    return; /* no client networks while the device is an access point */
  }
  g_autoptr(GPtrArray) aps = wifi_list();
  for (guint i = 0; i < aps->len && i < MAX_MENU_NETWORKS; i++) {
    NetAp *a = aps->pdata[i];
    NetSec s = wifi_sec(a->ap);
    g_autofree char *label = g_strdup_printf("%s %s  %u%%%s", a->active ? "●" : "○", a->ssid,
                                             nm_access_point_get_strength(a->ap),
                                             s == SEC_OPEN || s == SEC_OWE ? "" : "  🔒");
    /* enterprise networks need settings the menu can't ask for */
    menu_add(label, s == SEC_EAP || s == SEC_WEP ? M_DISABLED : 0, network_cb, g_strdup(a->ssid), g_free);
  }
  if (!aps->len)
    menu_add("No networks found", M_DISABLED, NULL, NULL, NULL);
  /* the network we are on, if its password is known */
  NetAp *cur = aps->len ? aps->pdata[0] : NULL; /* connected first */
  if (cur && cur->active && (cur->saved || wifi_sec(cur->ap) == SEC_OPEN)) {
    g_autofree char *label = g_strdup_printf("Share %s (QR code)", cur->ssid);
    menu_add(label, 0, share_cb, g_strdup(cur->ssid), g_free);
  }
  menu_add(NULL, M_SEPARATOR, NULL, NULL, NULL);
}

/* one switch per wired device */
static void wired_section(void) {
  const GPtrArray *devs = net_devices();
  int n = 0;
  for (guint i = 0; devs && i < devs->len; i++) {
    NMDevice *d = devs->pdata[i];
    if (nm_device_get_device_type(d) != NM_DEVICE_TYPE_ETHERNET || !nm_device_get_managed(d))
      continue;
    NMDeviceState s = nm_device_get_state(d);
    g_autofree char *label = g_strdup_printf("Wired %s%s", nm_device_get_iface(d),
                                             s <= NM_DEVICE_STATE_UNAVAILABLE ? "  (cable unplugged)" : "");
    menu_add(label, M_CHECK | (net_dev_active(d) ? M_CHECKED : 0) | (s <= NM_DEVICE_STATE_UNAVAILABLE ? M_DISABLED : 0),
             device_cb, g_strdup(nm_device_get_iface(d)), g_free);
    n++;
  }
  if (n)
    menu_add(NULL, M_SEPARATOR, NULL, NULL, NULL);
}

/* by UUID: the menu is rebuilt on every open, a VPN may be gone meanwhile */
static void vpn_cb(gpointer ud) {
  NMRemoteConnection *rc = conn_find(ud);
  if (!rc)
    app_log(LOG_WARN, "That VPN connection no longer exists");
  else if (conn_active(NM_CONNECTION(rc)))
    conn_deactivate(rc);
  else
    conn_activate(rc); /* passwords / one-time codes: GNOME's dialog, or the TUI's agent while it's open */
}

static gboolean is_vpn(NMConnection *c) {
  const char *t = nm_connection_get_connection_type(c);
  return g_strcmp0(t, NM_SETTING_VPN_SETTING_NAME) == 0 || g_strcmp0(t, NM_SETTING_WIREGUARD_SETTING_NAME) == 0;
}

/* a switch per saved VPN (plugin VPNs and WireGuard), active ones first */
static void vpn_section(void) {
  g_autoptr(GPtrArray) conns = conn_list();
  int n = 0;
  for (guint i = 0; i < conns->len && n < MAX_MENU_VPNS; i++) {
    NMConnection *c = conns->pdata[i];
    if (!is_vpn(c))
      continue;
    NMActiveConnection *ac = conn_active(c);
    gboolean up = ac && nm_active_connection_get_state(ac) == NM_ACTIVE_CONNECTION_STATE_ACTIVATED;
    g_autofree char *label = g_strdup_printf("VPN %s%s", nm_connection_get_id(c), ac && !up ? "  (connecting…)" : "");
    menu_add(label, M_CHECK | (ac ? M_CHECKED : 0), vpn_cb, g_strdup(nm_connection_get_uuid(c)), g_free);
    n++;
  }
  if (n)
    menu_add(NULL, M_SEPARATOR, NULL, NULL, NULL);
}

static void build_menu(void) {
  if (menu)
    g_ptr_array_unref(menu);
  menu = g_ptr_array_new_with_free_func((GDestroyNotify)menu_item_free);
  menu_add("Open Network Manager", ui_open ? M_DISABLED : 0, open_cb, NULL, NULL);
  menu_add(NULL, M_SEPARATOR, NULL, NULL, NULL);
  if (net_running()) {
    wifi_section();
    wired_section();
    vpn_section();
  } else {
    menu_add("NetworkManager is not running", M_DISABLED, NULL, NULL, NULL);
    menu_add(NULL, M_SEPARATOR, NULL, NULL, NULL);
  }
  menu_add("Quit", 0, quit_cb, NULL, NULL);
}

static gboolean update_now(gpointer ud) {
  (void)ud;
  update_id = 0;
  update_icon();
  return G_SOURCE_REMOVE;
}

static void schedule_update(void) {
  if (!update_id)
    update_id = g_timeout_add(200, update_now, NULL); /* coalesce bursts */
}

/* ---------- D-Bus interface for the shell extension ---------- */

static void method_call(GDBusConnection *c, const char *sender, const char *path, const char *iface,
                        const char *method, GVariant *params, GDBusMethodInvocation *inv, gpointer ud) {
  (void)c; (void)sender; (void)path; (void)iface; (void)ud;
  if (g_str_equal(method, "GetMenu")) {
    build_menu();
    GVariantBuilder b;
    g_variant_builder_init(&b, G_VARIANT_TYPE("a(usu)"));
    for (guint i = 0; i < menu->len; i++) {
      MenuItem *it = menu->pdata[i];
      g_variant_builder_add(&b, "(usu)", i, it->label ? it->label : "", it->flags);
    }
    g_dbus_method_invocation_return_value(inv, g_variant_new("(a(usu))", &b));
    return;
  }
  g_dbus_method_invocation_return_value(inv, NULL);
  if (g_str_equal(method, "Open")) {
    open_ui(NULL);
  } else if (g_str_equal(method, "CloseUi")) {
    close_ui();
  } else if (g_str_equal(method, "ActivateMenu")) {
    guint32 id;
    g_variant_get(params, "(u)", &id);
    MenuItem *it = menu && id < menu->len ? menu->pdata[id] : NULL;
    if (it && it->cb && !(it->flags & (M_DISABLED | M_SEPARATOR)))
      it->cb(it->ud);
  }
}

static GVariant *get_property(GDBusConnection *c, const char *sender, const char *path, const char *iface,
                              const char *prop, GError **err, gpointer ud) {
  (void)c; (void)sender; (void)path; (void)iface; (void)prop; (void)err; (void)ud;
  return g_variant_new_string(icon ? icon : "network-manager-offline-symbolic");
}

/* ---------- terminal UI presence ---------- */

static void ui_appeared(GDBusConnection *c, const char *name, const char *owner, gpointer ud) {
  (void)c; (void)name; (void)owner; (void)ud;
  if (ui_open)
    return;
  ui_open = TRUE;
  app_log(LOG_INFO, "Terminal UI opened");
  update_icon();
}

static void ui_vanished(GDBusConnection *c, const char *name, gpointer ud) {
  (void)c; (void)name; (void)ud;
  if (!ui_open)
    return;
  ui_open = FALSE;
  config_load(); /* pick up settings the terminal UI saved */
  app_log(LOG_INFO, "Terminal UI closed");
  update_icon();
}

/* ---------- lifecycle ---------- */

static void on_bus(GDBusConnection *c, const char *name, gpointer ud) {
  (void)name; (void)ud;
  static const GDBusInterfaceVTable vt = {.method_call = method_call, .get_property = get_property};
  g_autoptr(GDBusNodeInfo) info = g_dbus_node_info_new_for_xml(iface_xml, NULL);
  bus = c;
  g_dbus_connection_register_object(c, TRAY_PATH, info->interfaces[0], &vt, NULL, NULL, NULL);
}

static void on_acquired(GDBusConnection *c, const char *name, gpointer ud) {
  (void)c; (void)name; (void)ud;
  started = TRUE;
  log_open("tray");
  config_load();
  app_on_dirty(schedule_update);
  net_init();
  g_bus_watch_name(G_BUS_TYPE_SESSION, APP_UI_NAME, G_BUS_NAME_WATCHER_FLAGS_NONE, ui_appeared, ui_vanished,
                   NULL, NULL);
  app_log(LOG_OK, "Running in background (top-bar indicator)");
  update_now(NULL);
}

static void on_lost(GDBusConnection *c, const char *name, gpointer ud) {
  (void)name; (void)ud;
  if (!c) {
    fprintf(stderr, "No session bus — the indicator needs a desktop session\n");
    exit_status = 1;
  } else if (!started) {
    /* already running in the background: just bring up the terminal UI */
    ui_open = name_has_owner(c, APP_UI_NAME);
    open_ui(NULL);
  } else {
    app_log(LOG_ERR, "Lost bus name %s, exiting", APP_TRAY_NAME);
  }
  app_quit();
}

static gboolean on_signal(gpointer ud) {
  (void)ud;
  app_quit();
  return G_SOURCE_CONTINUE;
}

int tray_main(void) {
  g_unix_signal_add(SIGTERM, on_signal, NULL);
  g_unix_signal_add(SIGINT, on_signal, NULL);
  g_bus_own_name(G_BUS_TYPE_SESSION, APP_TRAY_NAME, G_BUS_NAME_OWNER_FLAGS_DO_NOT_QUEUE, on_bus, on_acquired,
                 on_lost, NULL, NULL);
  g_main_loop_run(app_main_loop());
  net_stop();
  return exit_status;
}
