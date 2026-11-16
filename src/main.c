#include "app.h"
#include "config.h"
#include "agent.h"
#include "nm.h"
#include "qr.h"
#include "tray.h"
#include "ui.h"
#include "wifi.h"
#include <gio/gio.h>
#include <glib-unix.h>
#include <glib/gstdio.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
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
  glong len = g_utf8_strlen(text, -1);
  if (len < 8 || len > 64) {
    ask_password(ssid, "Wi-Fi passwords have 8 to 63 characters (or 64 hex digits).");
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
  glong len = g_utf8_strlen(text, -1);
  if (len < 8 || len > 64) {
    Hidden *again = g_new0(Hidden, 1);
    again->ssid = g_strdup(h->ssid);
    again->sec = h->sec;
    hidden_password(again, "Wi-Fi passwords have 8 to 63 characters (or 64 hex digits).");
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

/* 12 characters without look-alikes (0/O, 1/l/I) */
static char *random_password(void) {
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

static void hotspot_password_cb(const char *text, gpointer ud) {
  const char *ssid = ud;
  if (!text)
    return;
  glong len = g_utf8_strlen(text, -1);
  if (len < 8 || len > 63) {
    app_log(LOG_WARN, "Hotspot passwords have 8 to 63 characters");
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
  g_autofree char *pw = random_password();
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

/* ---------- item menu (device or network) ---------- */

enum { A_CONNECT, A_DISCONNECT, A_FORGET, A_SHARE };

typedef struct {
  int view;
  char *key; /* interface or SSID */
  int acts[4];
} ActMenu;

static void act_menu_free(ActMenu *m) {
  g_free(m->key);
  g_free(m);
}

static void act_menu_cb(int idx, gpointer ud) {
  ActMenu *m = ud;
  if (idx < 0)
    return;
  if (m->view == V_DEVICES) {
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
  char *items[5] = {NULL};
  int n = 0;
  const char *text = NULL;
  g_autoptr(NetAp) a = NULL;
  if (m->view == V_DEVICES) {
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
  ui_menu(key, text, items, 0, NULL, act_menu_cb, m, (GDestroyNotify)act_menu_free);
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
          "w  Wi-Fi on/off    1-2  jump to a view    ⇥ / Shift+⇥  next / previous view\n"
          "↑↓/jk  select        PgUp/PgDn  page       g/G  first/last\n"
          "/  search    Esc  clear search    o  settings    q  quit\n"
          "Mouse: click selects, right-click opens the menu. Header and footer are clickable.\n"
          "Shift+drag selects text.",
          NULL);
}

/* ---------- input & loop ---------- */

static void set_view(int v) {
  ui_set_view(v);
  if (ui_view() == V_WIFI)
    wifi_scan(); /* fresh list when looking at it */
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
  case NCKEY_TAB: set_view(ui_view() + (ncinput_shift_p(ni) ? -1 : 1)); return;
  case '1': case '2': set_view(k - '1'); return;
  case 'o': settings_menu(0); return;
  case 'w': wifi_set_enabled(!wifi_enabled()); return;
  case 's': wifi_scan(); return;
  case 'h': hidden_connect(); return;
  case 'H': hotspot(); return;
  case '/': ui_prompt("Search", "Filter by name, type or connection:", "", FALSE, NULL, search_cb, NULL, NULL); return;
  case NCKEY_ESC: ui_set_search(NULL); return;
  case '?': show_help(); return;
  }

  const char *key = ui_selected_key();
  if (!key)
    return;
  if (k == NCKEY_ENTER || k == '\n' || k == '\r' || k == ' ') {
    item_menu(key);
    return;
  }
  if (ui_view() == V_DEVICES) {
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

int main(int argc, char **argv) {
  if (argc > 1 && g_str_equal(argv[1], "--tray"))
    return tray_main();
  if (argc > 1) {
    printf("Usage: %s [--tray]\n\nInteractive network manager for NetworkManager. Press ? inside for help.\n"
           "  --tray  run in the background with a top-bar indicator\n"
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
  app_log(LOG_INFO, "Network Manager started · press ? for help");
  net_init();
  agent_init();
  /* tells a running tray that the terminal UI is open */
  guint ui_name = g_bus_own_name(G_BUS_TYPE_SESSION, APP_UI_NAME, G_BUS_NAME_OWNER_FLAGS_NONE,
                                 NULL, NULL, NULL, NULL, NULL);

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
