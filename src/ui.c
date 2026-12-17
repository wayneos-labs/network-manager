#include "ui.h"
#include "app.h"
#include "config.h"
#include "conn.h"
#include "diag.h"
#include "lan.h"
#include "nm.h"
#include "qr.h"
#include "traffic.h"
#include "wg.h"
#include "wifi.h"
#include <stdarg.h>
#include <sys/socket.h>
#include <string.h>

/* Catppuccin Mocha; base shades tinted dark teal (network) */
#define C_BG     0x0e1c1f
#define C_SURF   0x1a2f33
#define C_SEL    0x2b4a4f
#define C_BORDER 0x46686d
#define C_TEXT   0xcdd6f4
#define C_SUB    0xa6adc8
#define C_DIM    0x6c7086
#define C_BLUE   0x89b4fa
#define C_GREEN  0xa6e3a1
#define C_YELLOW 0xf9e2af
#define C_RED    0xf38ba8
#define C_MAUVE  0xcba6f7
#define C_TEAL   0x94e2d5
#define C_PEACH  0xfab387
#define C_HOVER  0x223c40
#define C_QR_DARK  0x000000  /* QR codes: real black on white, never theme colors */
#define C_QR_LIGHT 0xffffff

static struct notcurses *nc;
static struct ncplane *P;

static const char *view_names[V_COUNT] = {"Devices", "Wi-Fi", "Connections", "Traffic", "Diagnostics", "LAN"};
static int view;
/* per view: selected item's key (interface / SSID), follows it across list changes */
static char *sel_key[V_COUNT];
static int sel_idx[V_COUNT];
static int scroll[V_COUNT];
static char *search;

typedef enum { M_MENU, M_PROMPT, M_INFO } ModalKind;

typedef struct {
  ModalKind kind;
  char *title, *text, *tag;
  GPtrArray *items;
  int sel;
  GString *input;
  gboolean numeric;
  gboolean secret; /* input shown as dots */
  MenuCb mcb;
  PromptCb pcb;
  gpointer ud;
  GDestroyNotify free_ud;
  Qr *qr; /* info modals: QR code below the text */
} Modal;

static GPtrArray *modals;

/* Mouse: clickable regions are registered while drawing each frame. */
typedef enum { HIT_KEY, HIT_ROW, HIT_ITEM, HIT_MODAL, HIT_SCROLL } HitKind;

typedef struct {
  int y, x, h, w;
  HitKind kind;
  int value; /* key code, row_keys index or menu item index */
} Hit;

static GArray *hits;
static GPtrArray *row_keys; /* item key per drawn row, for HIT_ROW */
static int mouse_y = -1, mouse_x = -1;
static gboolean mouse_inert; /* a modal covers the screen: no hover below it */
static Hit last_hover;
/* Scrollable panels: top = first visible content row, len = content rows,
 * view = visible rows starting at screen row y; x/w = panel, bar_x = scrollbar. */
typedef struct {
  int top, len, view;
  int y, x, w, bar_x;
  gboolean follow; /* stick to the end (event log, diagnostics output) */
} Scroll;
enum { SC_LIST, SC_DETAILS, SC_LOG, N_SC };
static Scroll scrolls[N_SC] = {[SC_LOG] = {.follow = TRUE}};
static Scroll *sb_drag; /* scrollbar being dragged */
/* details content is drawn with a row offset, clipped to the visible rows */
static int clip_top = G_MININT, clip_bot = G_MAXINT, y_shift;
static char *det_key; /* item and view the details scroll belongs to */
static int det_view = -1;
static gboolean have_hover;
static gboolean button_down;
static gint64 last_button; /* monotonic time of the last button event */

/* ---------- drawing primitives ---------- */

static int char_w(gunichar c) {
  if (g_unichar_iszerowidth(c))
    return 0;
  return g_unichar_iswide(c) ? 2 : 1;
}

static int text_w(const char *s) {
  int w = 0;
  for (const char *p = s; p && *p; p = g_utf8_next_char(p))
    w += char_w(g_utf8_get_char(p));
  return w;
}

/* bytes of s that fit into cols columns */
static int fit(const char *s, int cols, int *width) {
  int w = 0;
  const char *p = s;
  while (*p) {
    int cw = char_w(g_utf8_get_char(p));
    if (w + cw > cols)
      break;
    w += cw;
    p = g_utf8_next_char(p);
  }
  if (width)
    *width = w;
  return p - s;
}

static void hit_add(int y, int x, int h, int w, HitKind kind, int value) {
  Hit hit = {y, x, h, w, kind, value};
  g_array_append_val(hits, hit);
}

static gboolean hovered(int y, int x, int h, int w) {
  return !mouse_inert && mouse_y >= y && mouse_y < y + h && mouse_x >= x && mouse_x < x + w;
}

static const Hit *hit_at(int y, int x) {
  for (guint i = hits ? hits->len : 0; i > 0; i--) { /* topmost = registered last */
    const Hit *h = &g_array_index(hits, Hit, i - 1);
    if (y >= h->y && y < h->y + h->h && x >= h->x && x < h->x + h->w)
      return h;
  }
  return NULL;
}

static void bg(uint32_t c) { ncplane_set_bg_rgb(P, c); }
static void bold(gboolean on) { ncplane_set_styles(P, on ? NCSTYLE_BOLD : NCSTYLE_NONE); }

static int put(int y, int x, int maxw, uint32_t fg, const char *s) {
  if (!s || maxw <= 0)
    return 0;
  int w;
  int bytes = fit(s, maxw, &w);
  if (!bytes)
    return 0;
  y -= y_shift;
  if (y < clip_top || y >= clip_bot)
    return w;
  ncplane_set_fg_rgb(P, fg);
  ncplane_putnstr_yx(P, y, x, bytes, s);
  return w;
}

G_GNUC_PRINTF(5, 6)
static int putf(int y, int x, int maxw, uint32_t fg, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  g_autofree char *s = g_strdup_vprintf(fmt, ap);
  va_end(ap);
  return put(y, x, maxw, fg, s);
}

/* text that sends `key` when clicked; highlighted while hovered */
static int put_link(int y, int x, int maxw, uint32_t fg, uint32_t back, const char *s, uint32_t key) {
  int w = MIN(text_w(s), maxw);
  gboolean hov = hovered(y, x, 1, w);
  if (w > 0)
    hit_add(y, x, 1, w, HIT_KEY, key);
  bg(hov ? C_SEL : back);
  int n = put(y, x, maxw, hov ? C_TEXT : fg, s);
  bg(back);
  return n;
}

static void fill(int y, int x, int h, int w, uint32_t color) {
  bg(color);
  ncplane_set_fg_rgb(P, C_TEXT);
  for (int r = 0; r < h; r++)
    for (int c = 0; c < w; c++)
      ncplane_putchar_yx(P, y + r, x + c, ' ');
}

static void box(int y, int x, int h, int w, uint32_t fg, uint32_t back, const char *title, uint32_t tfg) {
  uint64_t ch = 0;
  ncchannels_set_fg_rgb(&ch, fg);
  ncchannels_set_bg_rgb(&ch, back);
  ncplane_cursor_move_yx(P, y, x);
  ncplane_rounded_box(P, 0, ch, y + h - 1, x + w - 1, 0);
  if (title) {
    bg(back);
    bold(TRUE);
    put(y, x + 2, w - 4, tfg, title);
    bold(FALSE);
  }
}

/* Braille graph like bluetooth-manager's sparkline: two samples per cell,
 * 4 dot rows per cell filled from the bottom, h cells high. Shows the last
 * 2*w of n values (newest right); zero leaves the cell empty. A negative
 * value (lost ping) is a full column and turns its cell lost_col. */
static void braille_graph(int y, int x, int h, int w, const double *v, int n, double max, uint32_t col,
                          uint32_t lost_col) {
  static const unsigned left[] = {0, 0x40, 0x44, 0x46, 0x47};  /* dots 7,3,2,1 */
  static const unsigned right[] = {0, 0x80, 0xa0, 0xb0, 0xb8}; /* dots 8,6,5,4 */
  int first = n - 2 * w; /* sample shown in the left half of cell 0 */
  for (int cx = 0; cx < w; cx++) {
    int lv[2] = {0, 0};
    gboolean lost = FALSE;
    for (int k = 0; k < 2; k++) {
      int i = first + 2 * cx + k;
      if (i < 0 || i >= n || v[i] == 0)
        continue;
      if (v[i] < 0)
        lost = TRUE;
      lv[k] = v[i] < 0 ? h * 4 : MAX(1, (int)(v[i] / max * h * 4 + 0.5)); /* something, however little */
    }
    for (int r = 0; r < h; r++) {
      int base = (h - 1 - r) * 4; /* dot levels below this row */
      unsigned bits = left[CLAMP(lv[0] - base, 0, 4)] | right[CLAMP(lv[1] - base, 0, 4)];
      if (!bits)
        continue;
      char buf[8];
      buf[g_unichar_to_utf8(0x2800 + bits, buf)] = 0;
      put(y + r, x + cx, 1, lost ? lost_col : col, buf);
    }
  }
}

static double series_max(const double *v, int n, int last, double floor) {
  double m = floor;
  for (int i = MAX(0, n - last); i < n; i++)
    m = MAX(m, v[i]);
  return m;
}

/* ---------- lists ---------- */

static const char *conn_id(NMDevice *d) {
  NMActiveConnection *ac = nm_device_get_active_connection(d);
  return ac ? nm_active_connection_get_id(ac) : NULL;
}

static uint32_t state_color(NMDevice *d) {
  NMDeviceState s = nm_device_get_state(d);
  if (s == NM_DEVICE_STATE_ACTIVATED)
    return C_GREEN;
  if (s == NM_DEVICE_STATE_FAILED)
    return C_RED;
  if (net_dev_active(d))
    return C_YELLOW;
  return s == NM_DEVICE_STATE_DISCONNECTED ? C_SUB : C_DIM;
}

/* signal strength like bluetooth-manager: four ━ cells, color by strength */
static uint32_t signal_color(guint8 s) {
  return s >= 60 ? C_GREEN : s >= 45 ? C_YELLOW : s >= 30 ? C_PEACH : C_RED;
}

static int signal_bars(int y, int x, guint8 s) {
  int level = s >= 75 ? 4 : s >= 55 ? 3 : s >= 30 ? 2 : s > 0 ? 1 : 0;
  for (int i = 0; i < 4; i++)
    put(y, x + i, 1, i < level ? signal_color(s) : C_BORDER, "━");
  return 4;
}

static const char *band(guint32 mhz) {
  return mhz < 3000 ? "2.4G" : mhz < 5925 ? "5G" : "6G";
}

static gboolean match(const char *s, const char *needle) {
  if (!s)
    return FALSE;
  g_autofree char *hay = g_utf8_casefold(s, -1);
  return strstr(hay, needle) != NULL;
}

static gboolean visible_dev(NMDevice *d, const char *needle) {
  if (!cfg.show_all &&
      (!nm_device_get_managed(d) || nm_device_get_device_type(d) == NM_DEVICE_TYPE_LOOPBACK))
    return FALSE;
  return !needle || match(nm_device_get_iface(d), needle) || match(nm_device_get_type_description(d), needle) ||
         match(conn_id(d), needle) || match(nm_device_get_description(d), needle);
}

/* connected first, then connecting, then the rest; by name within */
static int rank(NMDevice *d) {
  return nm_device_get_state(d) == NM_DEVICE_STATE_ACTIVATED ? 0 : net_dev_active(d) ? 1 : 2;
}

static gint dev_cmp(gconstpointer a, gconstpointer b) {
  NMDevice *x = *(NMDevice **)a, *y = *(NMDevice **)b;
  if (rank(x) != rank(y))
    return rank(x) - rank(y);
  return g_strcmp0(nm_device_get_iface(x), nm_device_get_iface(y));
}

/* items of the current view: NMDevice* / NMRemoteConnection* (borrowed) or NetAp* (owned) */
static GPtrArray *build_visible(void) {
  g_autofree char *needle = search ? g_utf8_casefold(search, -1) : NULL;
  if (view == V_LAN) {
    GPtrArray *out = g_ptr_array_new();
    const GPtrArray *hosts = lan_hosts();
    for (guint i = 0; hosts && i < hosts->len; i++) {
      LanHost *h = hosts->pdata[i];
      if (!needle || match(h->ip, needle) || match(h->name, needle) || match(h->vendor, needle) || match(h->mac, needle))
        g_ptr_array_add(out, h);
    }
    return out;
  }
  if (view == V_DIAG) {
    GPtrArray *tools = g_ptr_array_new();
    for (int t = 0; t < D_COUNT; t++)
      if (!needle || match(diag_get(t)->name, needle))
        g_ptr_array_add(tools, (gpointer)diag_get(t));
    return tools;
  }
  if (view == V_CONNECTIONS) {
    GPtrArray *conns = conn_list(); /* already sorted */
    for (guint i = conns->len; needle && i > 0; i--) {
      NMConnection *c = conns->pdata[i - 1];
      if (!match(nm_connection_get_id(c), needle) && !match(conn_type_label(c), needle) &&
          !match(nm_connection_get_interface_name(c), needle))
        g_ptr_array_remove_index(conns, i - 1);
    }
    return conns;
  }
  if (view == V_WIFI) {
    GPtrArray *aps = wifi_list(); /* already sorted */
    for (guint i = aps->len; needle && i > 0; i--)
      if (!match(((NetAp *)aps->pdata[i - 1])->ssid, needle))
        g_ptr_array_remove_index(aps, i - 1);
    return aps;
  }
  GPtrArray *out = g_ptr_array_new();
  const GPtrArray *all = net_devices();
  for (guint i = 0; all && i < all->len; i++)
    if (visible_dev(all->pdata[i], needle))
      g_ptr_array_add(out, all->pdata[i]);
  g_ptr_array_sort(out, dev_cmp);
  return out;
}

/* built once per frame: list, selection and details all need it, and the
 * Wi-Fi list (APs × saved connections) is not cheap */
static GPtrArray *frame_list;

static GPtrArray *visible(void) {
  return frame_list ? g_ptr_array_ref(frame_list) : build_visible();
}

static const char *item_key(gpointer item) {
  if (view == V_CONNECTIONS)
    return nm_connection_get_uuid(item);
  if (view == V_DIAG)
    return ((DiagRun *)item)->name;
  if (view == V_LAN)
    return ((LanHost *)item)->ip;
  return view == V_WIFI ? ((NetAp *)item)->ssid : nm_device_get_iface(item); /* Devices, Traffic */
}

static void select_idx(GPtrArray *list, int idx) {
  if (!list->len) {
    g_clear_pointer(&sel_key[view], g_free);
    sel_idx[view] = 0;
    return;
  }
  sel_idx[view] = CLAMP(idx, 0, (int)list->len - 1);
  g_free(sel_key[view]);
  sel_key[view] = g_strdup(item_key(list->pdata[sel_idx[view]]));
}

/* keeps the selection on the same item while the list changes */
static int sync_sel(GPtrArray *list) {
  for (guint i = 0; sel_key[view] && i < list->len; i++)
    if (g_strcmp0(item_key(list->pdata[i]), sel_key[view]) == 0) {
      sel_idx[view] = i;
      return i;
    }
  select_idx(list, sel_idx[view]); /* item vanished: keep position */
  return list->len ? sel_idx[view] : -1;
}

const char *ui_selected_key(void) {
  g_autoptr(GPtrArray) list = visible();
  return sync_sel(list) >= 0 ? sel_key[view] : NULL;
}

void ui_move(int delta) {
  g_autoptr(GPtrArray) list = visible();
  int i = sync_sel(list);
  if (i >= 0)
    select_idx(list, i + delta);
  app_dirty();
}

/* selects the item drawn in this row; FALSE if it is gone */
static gboolean select_row(int row) {
  const char *key = row < (int)row_keys->len ? row_keys->pdata[row] : NULL;
  g_autoptr(GPtrArray) list = visible();
  for (guint i = 0; key && i < list->len; i++)
    if (g_strcmp0(item_key(list->pdata[i]), key) == 0) {
      select_idx(list, i);
      app_dirty();
      return TRUE;
    }
  return FALSE;
}

/* ---------- scrolling ---------- */

static void scroll_set(Scroll *s, int top) {
  s->top = CLAMP(top, 0, MAX(0, s->len - s->view));
  s->follow = s->top >= s->len - s->view;
}

/* thumb on the panel's right border; its size and position follow the view */
static void scrollbar(int id) {
  Scroll *s = &scrolls[id];
  if (s->len <= s->view || s->view < 1)
    return;
  int th = MAX(1, s->view * s->view / s->len);
  int ty = (s->view - th) * s->top / (s->len - s->view);
  gboolean hov = sb_drag == s || (!sb_drag && hovered(s->y, s->bar_x, s->view, 1));
  bg(C_BG);
  for (int i = ty; i < ty + th; i++)
    put(s->y + i, s->bar_x, 1, hov ? C_BLUE : C_SUB, "┃");
  hit_add(s->y, s->bar_x, s->view, 1, HIT_SCROLL, id);
}

/* scrollbar click/drag: content position for a screen row */
static int scroll_pos(Scroll *s, int row) {
  int r = CLAMP(row - s->y, 0, s->view - 1);
  return s->view > 1 ? r * MAX(0, s->len - s->view) / (s->view - 1) : 0;
}

static Scroll *scroll_at(int y, int x) {
  for (int i = 0; i < N_SC; i++) {
    Scroll *s = &scrolls[i];
    if (y >= s->y && y < s->y + s->view && x >= s->x && x < s->x + s->w)
      return s;
  }
  return NULL;
}

void ui_scroll_details(int delta) {
  Scroll *s = &scrolls[SC_DETAILS];
  scroll_set(s, s->top + delta);
  app_dirty();
}

void ui_set_search(const char *s) {
  g_free(search);
  search = s && *s ? g_strdup(s) : NULL;
  app_dirty();
}

int ui_view(void) { return view; }

void ui_set_view(int v) {
  view = (v % V_COUNT + V_COUNT) % V_COUNT;
  app_dirty();
}

void ui_cycle_view(int dir) { ui_set_view(view + dir); }

void ui_select_key(int v, const char *key) {
  g_free(sel_key[v]);
  sel_key[v] = g_strdup(key);
  app_dirty();
}

#define STATE_W 36  /* device rows: state · connection column */
#define SIGNAL_W 28 /* network rows: bars, %, band, security */

/* row hits refer to the item key, not the list position: the list can
 * change between drawing and the click */
static void row_start(int y, int x, int w, const char *key, gboolean sel) {
  hit_add(y, x, 1, w, HIT_ROW, row_keys->len);
  g_ptr_array_add(row_keys, g_strdup(key));
  uint32_t back = sel ? C_SEL : hovered(y, x, 1, w) ? C_HOVER : C_BG;
  fill(y, x, 1, w, back);
  bg(back);
  if (sel)
    put(y, x, 1, C_BLUE, "▌");
}

static void draw_dev_row(int y, int x, int w, NMDevice *d, gboolean sel) {
  row_start(y, x, w, nm_device_get_iface(d), sel);
  gboolean up = nm_device_get_state(d) == NM_DEVICE_STATE_ACTIVATED;
  if (up)
    put(y, x + 2, 1, C_GREEN, "●");

  int right = MIN(w / 2, STATE_W);
  int nw = w - 4 - right - 1;
  bold(up);
  int n = put(y, x + 4, nw, C_TEXT, nm_device_get_iface(d));
  bold(FALSE);
  putf(y, x + 4 + n, nw - n, C_DIM, " · %s", nm_device_get_type_description(d));

  int rx = x + w - right;
  int sw = put(y, rx, right - 1, state_color(d), net_dev_state(d));
  if (conn_id(d))
    putf(y, rx + sw, right - 1 - sw, C_SUB, " · %s", conn_id(d));
}

static void draw_ap_row(int y, int x, int w, NetAp *a, gboolean sel) {
  row_start(y, x, w, a->ssid, sel);
  if (a->active)
    put(y, x + 2, 1, C_GREEN, "●");

  int right = MIN(w / 2, SIGNAL_W);
  int nw = w - 4 - right - 1;
  bold(a->active);
  int n = put(y, x + 4, nw, C_TEXT, a->ssid);
  bold(FALSE);
  if (a->saved)
    put(y, x + 4 + n, nw - n, C_DIM, " · saved");

  int rx = x + w - right;
  guint8 s = nm_access_point_get_strength(a->ap);
  signal_bars(y, rx, s);
  putf(y, rx + 5, right - 6, C_SUB, "%3u%%  %-4s  %s", s, band(nm_access_point_get_frequency(a->ap)),
       wifi_sec_str(a->ap));
}

/* a Wi-Fi device that can scan and connect */
static gboolean wifi_usable(void) {
  const GPtrArray *devs = net_devices();
  for (guint i = 0; devs && i < devs->len; i++)
    if (NM_IS_DEVICE_WIFI(devs->pdata[i]) && nm_device_get_state(devs->pdata[i]) > NM_DEVICE_STATE_UNAVAILABLE)
      return TRUE;
  return FALSE;
}

/* devices a connection is active on, "enp7s0, …" */
static char *conn_devices(NMActiveConnection *ac) {
  const GPtrArray *devs = ac ? nm_active_connection_get_devices(ac) : NULL;
  GString *s = g_string_new(NULL);
  for (guint i = 0; devs && i < devs->len; i++)
    g_string_append_printf(s, "%s%s", i ? ", " : "", nm_device_get_iface(devs->pdata[i]));
  return g_string_free(s, FALSE);
}

static void draw_conn_row(int y, int x, int w, NMConnection *c, gboolean sel) {
  row_start(y, x, w, nm_connection_get_uuid(c), sel);
  NMActiveConnection *ac = conn_active(c);
  gboolean up = ac && nm_active_connection_get_state(ac) == NM_ACTIVE_CONNECTION_STATE_ACTIVATED;
  if (ac)
    put(y, x + 2, 1, up ? C_GREEN : C_YELLOW, "●");

  int right = MIN(w / 2, STATE_W);
  int nw = w - 4 - right - 1;
  bold(up);
  int n = put(y, x + 4, nw, C_TEXT, nm_connection_get_id(c));
  bold(FALSE);
  putf(y, x + 4 + n, nw - n, C_DIM, " · %s", conn_type_label(c));

  int rx = x + w - right;
  NMSettingConnection *sc = nm_connection_get_setting_connection(c);
  if (ac) {
    g_autofree char *devs = conn_devices(ac);
    putf(y, rx, right - 1, up ? C_GREEN : C_YELLOW, "%s%s%s", up ? "active" : "activating", *devs ? " · " : "", devs);
  } else {
    put(y, rx, right - 1, C_DIM, sc && nm_setting_connection_get_autoconnect(sc) ? "auto-connect" : "manual");
  }
}

#define SPARK_W 12

/* the kernel's name for traffic: differs from the NM one for ppp, some VPNs */
static const char *traffic_iface(NMDevice *d) {
  return nm_device_get_ip_iface(d) ? nm_device_get_ip_iface(d) : nm_device_get_iface(d);
}

static void draw_traffic_row(int y, int x, int w, NMDevice *d, gboolean sel) {
  row_start(y, x, w, nm_device_get_iface(d), sel);
  const Traffic *t = traffic_get(traffic_iface(d));
  gboolean up = nm_device_get_state(d) == NM_DEVICE_STATE_ACTIVATED;
  if (up)
    put(y, x + 2, 1, C_GREEN, "●");
  int right = MIN(w * 2 / 3, 2 * 12 + 4 + SPARK_W + 1);
  int nw = w - 4 - right - 1;
  bold(up);
  int n = put(y, x + 4, nw, C_TEXT, nm_device_get_iface(d));
  bold(FALSE);
  putf(y, x + 4 + n, nw - n, C_DIM, " · %s", nm_device_get_type_description(d));
  if (!t || !t->n)
    return;
  int rx = x + w - right;
  double down = t->rx[TRAFFIC_SAMPLES - 1], upr = t->tx[TRAFFIC_SAMPLES - 1];
  g_autofree char *ds = traffic_rate(down), *us = traffic_rate(upr);
  putf(y, rx, 13, down > 0 ? C_GREEN : C_DIM, "↓ %s", ds);
  putf(y, rx + 13, 13, upr > 0 ? C_BLUE : C_DIM, "↑ %s", us);
  /* one-row sparkline of download + upload, scaled to its own window */
  double both[TRAFFIC_SAMPLES];
  for (int i = 0; i < TRAFFIC_SAMPLES; i++)
    both[i] = t->rx[i] + t->tx[i];
  braille_graph(y, x + w - SPARK_W - 1, 1, SPARK_W, both, TRAFFIC_SAMPLES,
                series_max(both, TRAFFIC_SAMPLES, 2 * SPARK_W, 1024), C_TEAL, C_TEAL);
}

static void draw_lan_row(int y, int x, int w, LanHost *h, gboolean sel) {
  row_start(y, x, w, h->ip, sel);
  if (h->self)
    put(y, x + 2, 1, C_GREEN, "●");
  else if (h->gateway)
    put(y, x + 2, 1, C_BLUE, "◆");
  int right = MIN(w / 2, STATE_W);
  int nw = w - 4 - right - 1;
  bold(h->self || h->gateway);
  int n = put(y, x + 4, nw, C_TEXT, h->ip);
  bold(FALSE);
  if (h->name)
    putf(y, x + 4 + n, nw - n, C_DIM, " · %s", h->name);
  int rx = x + w - right;
  int mw = put(y, rx, right - 1, C_SUB, h->mac);
  put(y, rx + mw + 1, right - 2 - mw, h->vendor ? C_TEXT : C_DIM, h->vendor ? h->vendor : "");
}

static uint32_t diag_color(const DiagRun *r) {
  return r->state == DS_RUNNING ? C_YELLOW : r->state == DS_OK ? C_GREEN : r->state == DS_FAIL ? C_RED : C_DIM;
}

static void draw_diag_row(int y, int x, int w, const DiagRun *r, gboolean sel) {
  row_start(y, x, w, r->name, sel);
  if (r->state == DS_RUNNING)
    put(y, x + 2, 1, C_YELLOW, "●");
  int right = MIN(w / 2, STATE_W);
  int nw = w - 4 - right - 1;
  bold(r->state == DS_RUNNING);
  int n = put(y, x + 4, nw, C_TEXT, r->name);
  bold(FALSE);
  if (r->target)
    putf(y, x + 4 + n, nw - n, C_DIM, " · %s", r->target);
  const char *sum = r->state == DS_RUNNING ? "running…" : r->summary ? r->summary : "⏎ run";
  put(y, x + w - right, right - 1, diag_color(r), sum);
}

static const char *empty_msg(void) {
  if (search)
    return "No matches — Esc: clear search";
  if (view == V_DIAG)
    return "";
  if (view == V_LAN)
    return lan_scanning() ? lan_status() : lan_status() ? lan_status() : "s: scan the local network";
  if (!net_client())
    return "Connecting to NetworkManager…";
  if (!net_running())
    return "NetworkManager is not running";
  if (view == V_DEVICES)
    return "No devices";
  if (view == V_CONNECTIONS)
    return "No saved connections";
  if (!wifi_have_device())
    return "No Wi-Fi device";
  if (!wifi_enabled())
    return "Wi-Fi is off — w: turn it on";
  if (!wifi_usable())
    return "Wi-Fi device unavailable (see Devices)";
  return "No networks found yet — s: scan";
}

static void draw_list(int y, int x, int h, int w) {
  g_autoptr(GPtrArray) list = visible();
  int n = list->len;
  GString *t = g_string_new(NULL);
  g_string_printf(t, " %s %d ", view_names[view], n);
  if (view == V_WIFI) {
    gint64 age = wifi_scan_age();
    g_autofree char *hs = wifi_hotspot_active() ? wifi_hotspot_ssid() : NULL;
    if (!wifi_enabled())
      g_string_append(t, "· off ");
    else if (hs)
      g_string_append_printf(t, "· hotspot %s on ", hs);
    else if (age >= 0)
      g_string_append_printf(t, age < 60 ? "· scanned %llds ago " : "· scanned %lld min ago ",
                             (long long)(age < 60 ? age : age / 60));
  }
  if (view == V_LAN && lan_status())
    g_string_printf(t, " LAN · %s ", lan_status());
  if (search)
    g_string_append_printf(t, "· /%s ", search);
  g_autofree char *title = g_string_free(t, FALSE);
  bg(C_BG);
  box(y, x, h, w, C_BORDER, C_BG, title, C_BLUE);

  int inner = h - 3;
  bg(C_BG);
  gboolean wifi = view == V_WIFI;
  put(y + 1, x + 2, w - 4, C_DIM, wifi ? "   Network" : view == V_CONNECTIONS ? "   Name"
                                   : view == V_DIAG ? "   Tool" : view == V_LAN ? "   Address" : "   Interface");
  if (view == V_TRAFFIC) {
    int right = MIN((w - 2) * 2 / 3, 2 * 12 + 4 + SPARK_W + 1);
    put(y + 1, x + w - 1 - right, right, C_DIM, "Download     Upload       Last 24 s");
  }
  if (view != V_TRAFFIC)
    put(y + 1, x + w - 1 - MIN((w - 2) / 2, wifi ? SIGNAL_W : STATE_W), STATE_W, C_DIM,
        wifi ? "Signal" : view == V_LAN ? "MAC · Vendor" : "State");

  if (!n) {
    const char *msg = empty_msg();
    put(y + h / 2, x + MAX(2, (w - text_w(msg)) / 2), w - 4, C_DIM, msg);
    scrolls[SC_LIST].view = 0;
    return;
  }
  int sel = sync_sel(list);
  int *sc = &scroll[view];
  if (sel < *sc)
    *sc = sel;
  if (sel >= *sc + inner)
    *sc = sel - inner + 1;
  *sc = CLAMP(*sc, 0, MAX(0, n - inner));
  for (int i = 0; i < inner && *sc + i < n; i++) {
    if (wifi)
      draw_ap_row(y + 2 + i, x + 1, w - 2, list->pdata[*sc + i], *sc + i == sel);
    else if (view == V_CONNECTIONS)
      draw_conn_row(y + 2 + i, x + 1, w - 2, list->pdata[*sc + i], *sc + i == sel);
    else if (view == V_DIAG)
      draw_diag_row(y + 2 + i, x + 1, w - 2, list->pdata[*sc + i], *sc + i == sel);
    else if (view == V_TRAFFIC)
      draw_traffic_row(y + 2 + i, x + 1, w - 2, list->pdata[*sc + i], *sc + i == sel);
    else if (view == V_LAN)
      draw_lan_row(y + 2 + i, x + 1, w - 2, list->pdata[*sc + i], *sc + i == sel);
    else
      draw_dev_row(y + 2 + i, x + 1, w - 2, list->pdata[*sc + i], *sc + i == sel);
  }
  /* the list scrolls with the selection; its bar only shows and sets it */
  Scroll *s = &scrolls[SC_LIST];
  *s = (Scroll){.top = *sc, .len = n, .view = inner, .y = y + 2, .x = x, .w = w, .bar_x = x + w - 1};
  scrollbar(SC_LIST);
  if (n > inner) {
    bg(C_BG);
    putf(y + h - 1, x + w - 12, 10, C_DIM, " %d/%d ", sel + 1, n);
  }
}

/* ---------- details ---------- */

typedef struct {
  int y, x, w, bottom;
} Cursor;

static gboolean row_ok(Cursor *c) { return c->y < c->bottom; }

static void section(Cursor *c, const char *title) {
  if (c->y > 0 && row_ok(c))
    c->y++;
  if (!row_ok(c))
    return;
  bold(TRUE);
  put(c->y++, c->x, c->w, C_MAUVE, title);
  bold(FALSE);
}

static void kv(Cursor *c, const char *l, uint32_t col, const char *v) {
  if (!row_ok(c) || !v || !*v)
    return;
  put(c->y, c->x + 1, 12, C_SUB, l);
  put(c->y++, c->x + 14, c->w - 14, col, v);
}

static char *join(const char *const *v) {
  return v && *v ? g_strjoinv(", ", (char **)v) : NULL;
}

static void ip_rows(Cursor *c, NMIPConfig *ip, const char *title) {
  if (!ip)
    return;
  section(c, title);
  GPtrArray *addrs = nm_ip_config_get_addresses(ip);
  for (guint i = 0; i < addrs->len; i++) {
    NMIPAddress *a = addrs->pdata[i];
    g_autofree char *s = g_strdup_printf("%s/%u", nm_ip_address_get_address(a), nm_ip_address_get_prefix(a));
    kv(c, i ? "" : "Address", C_TEXT, s);
  }
  kv(c, "Gateway", C_TEXT, nm_ip_config_get_gateway(ip));
  g_autofree char *dns = join(nm_ip_config_get_nameservers(ip));
  kv(c, "DNS", C_TEXT, dns);
  g_autofree char *search_dom = join(nm_ip_config_get_searches(ip));
  kv(c, "Search", C_SUB, search_dom);
}

static void wifi_rows(Cursor *c, NMDeviceWifi *w) {
  NMAccessPoint *ap = nm_device_wifi_get_active_access_point(w);
  if (!ap)
    return;
  GBytes *ssid = nm_access_point_get_ssid(ap);
  g_autofree char *name = ssid ? nm_utils_ssid_to_utf8(g_bytes_get_data(ssid, NULL), g_bytes_get_size(ssid))
                               : g_strdup("(hidden)");
  g_autofree char *sig = g_strdup_printf("%u%%  ·  %u MHz", nm_access_point_get_strength(ap),
                                         nm_access_point_get_frequency(ap));
  kv(c, "Network", C_TEXT, name);
  kv(c, "Signal", C_TEXT, sig);
}

static void dev_details(Cursor *c, NMDevice *d) {
  bold(TRUE);
  put(c->y++, c->x, c->w, C_TEXT, nm_device_get_iface(d));
  bold(FALSE);

  kv(c, "Type", C_TEXT, nm_device_get_type_description(d));
  kv(c, "State", state_color(d), net_dev_state(d));
  NMDeviceStateReason why = nm_device_get_state_reason(d);
  if (why != NM_DEVICE_STATE_REASON_NONE && nm_device_get_state(d) != NM_DEVICE_STATE_ACTIVATED)
    kv(c, "Reason", nm_device_get_state(d) == NM_DEVICE_STATE_FAILED ? C_RED : C_SUB, net_reason(why));
  kv(c, "Connection", C_TEXT, conn_id(d));
  kv(c, "Managed", nm_device_get_managed(d) ? C_TEXT : C_DIM, nm_device_get_managed(d) ? "yes" : "no");
  kv(c, "Autoconnect", nm_device_get_autoconnect(d) ? C_TEXT : C_DIM, nm_device_get_autoconnect(d) ? "yes" : "no");
  if (NM_IS_DEVICE_WIFI(d))
    wifi_rows(c, NM_DEVICE_WIFI(d));

  section(c, "Hardware");
  kv(c, "Vendor", C_SUB, nm_device_get_vendor(d));
  kv(c, "Product", C_SUB, nm_device_get_product(d));
  const char *drv = nm_device_get_driver(d), *ver = nm_device_get_driver_version(d);
  g_autofree char *driver = drv && ver && *ver ? g_strdup_printf("%s %s", drv, ver) : g_strdup(drv);
  kv(c, "Driver", C_SUB, driver);
  kv(c, "Firmware", C_SUB, nm_device_get_firmware_version(d));
  kv(c, "MAC", C_TEXT, nm_device_get_hw_address(d));
  g_autofree char *mtu = nm_device_get_mtu(d) ? g_strdup_printf("%u", nm_device_get_mtu(d)) : NULL;
  kv(c, "MTU", C_SUB, mtu);
  g_autofree char *speed = NULL;
  if (NM_IS_DEVICE_ETHERNET(d) && nm_device_ethernet_get_speed(NM_DEVICE_ETHERNET(d)))
    speed = g_strdup_printf("%u Mb/s", nm_device_ethernet_get_speed(NM_DEVICE_ETHERNET(d)));
  else if (NM_IS_DEVICE_WIFI(d) && nm_device_wifi_get_bitrate(NM_DEVICE_WIFI(d)))
    speed = g_strdup_printf("%u Mb/s", nm_device_wifi_get_bitrate(NM_DEVICE_WIFI(d)) / 1000);
  kv(c, "Speed", C_TEXT, speed);

  ip_rows(c, nm_device_get_ip4_config(d), "IPv4");
  ip_rows(c, nm_device_get_ip6_config(d), "IPv6");
}

static void ap_details(Cursor *c, NetAp *a) {
  NMAccessPoint *ap = a->ap;
  bold(TRUE);
  put(c->y++, c->x, c->w, C_TEXT, a->ssid);
  bold(FALSE);

  kv(c, "State", a->active ? C_GREEN : a->saved ? C_TEXT : C_DIM,
     a->active ? "● connected" : a->saved ? "saved" : "not saved");
  if (a->saved)
    kv(c, "Saved as", C_SUB, nm_connection_get_id(NM_CONNECTION(a->saved)));
  kv(c, "Security", wifi_sec(ap) == SEC_OPEN ? C_YELLOW : C_TEXT, wifi_sec_str(ap));
  guint8 s = nm_access_point_get_strength(ap);
  if (row_ok(c)) {
    put(c->y, c->x + 1, 12, C_SUB, "Signal");
    signal_bars(c->y, c->x + 14, s);
    putf(c->y++, c->x + 19, c->w - 19, C_TEXT, "%u%%", s);
  }

  section(c, "Access point");
  guint32 mhz = nm_access_point_get_frequency(ap);
  g_autofree char *freq = g_strdup_printf("%u MHz · channel %u · %s", mhz, nm_utils_wifi_freq_to_channel(mhz),
                                          mhz < 3000 ? "2.4 GHz" : mhz < 5925 ? "5 GHz" : "6 GHz");
  kv(c, "Frequency", C_TEXT, freq);
  kv(c, "BSSID", C_SUB, nm_access_point_get_bssid(ap));
  g_autofree char *rate = nm_access_point_get_max_bitrate(ap)
                              ? g_strdup_printf("%u Mb/s", nm_access_point_get_max_bitrate(ap) / 1000) : NULL;
  kv(c, "Max rate", C_SUB, rate);
  g_autofree char *nbss = a->nbss > 1 ? g_strdup_printf("%d (strongest shown)", a->nbss) : NULL;
  kv(c, "Same SSID", C_SUB, nbss);
  int seen = nm_access_point_get_last_seen(ap);
  g_autofree char *ago = seen >= 0 ? g_strdup_printf("%llds ago",
                                                     (long long)(nm_utils_get_timestamp_msec() / 1000 - seen)) : NULL;
  kv(c, "Last seen", C_SUB, ago);
  kv(c, "Device", C_SUB, nm_device_get_iface(NM_DEVICE(a->dev)));
}

static void ip_setting_rows(Cursor *c, NMSettingIPConfig *s, const char *title) {
  section(c, title);
  if (!s) {
    kv(c, "Method", C_DIM, "not set");
    return;
  }
  const char *m = nm_setting_ip_config_get_method(s);
  kv(c, "Method", C_TEXT, m ? m : "auto");
  g_autofree char *addrs = conn_addresses_str(s), *dns = conn_dns_str(s), *search_dom = conn_search_str(s);
  kv(c, "Addresses", C_TEXT, addrs);
  kv(c, "Gateway", C_TEXT, nm_setting_ip_config_get_gateway(s));
  g_autofree char *routes = conn_routes_str(s);
  kv(c, "Routes", C_TEXT, routes);
  kv(c, "DNS", C_TEXT, dns);
  kv(c, "Search", C_SUB, search_dom);
  if (nm_setting_ip_config_get_ignore_auto_dns(s))
    kv(c, "Auto DNS", C_YELLOW, "ignored (only the servers above)");
}

static char *ago(gint64 unix_time) {
  gint64 s = g_get_real_time() / G_USEC_PER_SEC - unix_time;
  return s < 120 ? g_strdup_printf("%llds ago", (long long)s) : s < 7200 ? g_strdup_printf("%lld min ago", (long long)s / 60)
                 : g_strdup_printf("%lld h ago", (long long)s / 3600);
}

static char *traffic(guint64 rx, guint64 tx) {
  g_autofree char *r = g_format_size_full(rx, G_FORMAT_SIZE_IEC_UNITS);
  g_autofree char *t = g_format_size_full(tx, G_FORMAT_SIZE_IEC_UNITS);
  return g_strdup_printf("↓ %s  ↑ %s", r, t);
}

/* configured peers from the settings; handshake and per-peer traffic from
 * the kernel (root only, see wg.c) while active */
static void wg_rows(Cursor *c, NMRemoteConnection *rc, gboolean active) {
  NMConnection *con = NM_CONNECTION(rc);
  NMSettingWireGuard *s = NM_SETTING_WIREGUARD(nm_connection_get_setting(con, NM_TYPE_SETTING_WIREGUARD));
  const char *iface = nm_connection_get_interface_name(con);
  if (!s)
    return;
  section(c, "WireGuard");
  const char *pub = wg_own_pubkey(rc);
  kv(c, "Public key", pub && *pub ? C_TEXT : C_DIM, !pub ? "…" : *pub ? pub : "not readable");
  g_autofree char *port = nm_setting_wireguard_get_listen_port(s)
                              ? g_strdup_printf("%u", nm_setting_wireguard_get_listen_port(s)) : g_strdup("random");
  kv(c, "Listen port", C_SUB, port);
  const Traffic *tr = active ? traffic_get(iface) : NULL; /* sampled every second anyway */
  if (tr) {
    g_autofree char *t = traffic(tr->rx_total, tr->tx_total);
    kv(c, "Transfer", C_TEXT, t);
  }
  if (active)
    wg_refresh(iface);
  for (guint i = 0; i < nm_setting_wireguard_get_peers_len(s); i++) {
    NMWireGuardPeer *p = nm_setting_wireguard_get_peer(s, i);
    g_autofree char *title = g_strdup_printf("Peer %u", i + 1);
    section(c, title);
    kv(c, "Public key", C_SUB, nm_wireguard_peer_get_public_key(p));
    kv(c, "Endpoint", C_TEXT, nm_wireguard_peer_get_endpoint(p));
    GString *ips = g_string_new(NULL);
    for (guint j = 0; j < nm_wireguard_peer_get_allowed_ips_len(p); j++)
      g_string_append_printf(ips, "%s%s", j ? ", " : "", nm_wireguard_peer_get_allowed_ip(p, j, NULL));
    g_autofree char *ips_s = g_string_free(ips, FALSE);
    kv(c, "Allowed IPs", C_TEXT, ips_s);
    if (nm_wireguard_peer_get_persistent_keepalive(p)) {
      g_autofree char *ka = g_strdup_printf("every %u s", nm_wireguard_peer_get_persistent_keepalive(p));
      kv(c, "Keepalive", C_SUB, ka);
    }
    if (!active)
      continue;
    const WgPeer *st = wg_peer(iface, nm_wireguard_peer_get_public_key(p));
    if (!st) {
      kv(c, "Handshake", C_DIM, wg_status() ? wg_status() : "…");
      continue;
    }
    /* WireGuard re-handshakes every 2 minutes while traffic flows */
    g_autofree char *hs = st->handshake ? ago(st->handshake) : g_strdup("never");
    gint64 age = g_get_real_time() / G_USEC_PER_SEC - st->handshake;
    kv(c, "Handshake", !st->handshake ? C_RED : age > 180 ? C_YELLOW : C_GREEN, hs);
    g_autofree char *t = traffic(st->rx, st->tx);
    kv(c, "Transfer", C_TEXT, t);
  }
}

static void conn_details(Cursor *c, NMRemoteConnection *rc) {
  NMConnection *con = NM_CONNECTION(rc);
  NMSettingConnection *sc = nm_connection_get_setting_connection(con);
  NMActiveConnection *ac = conn_active(con);
  bold(TRUE);
  put(c->y++, c->x, c->w, C_TEXT, nm_connection_get_id(con));
  bold(FALSE);
  kv(c, "Type", C_TEXT, conn_type_label(con));
  g_autofree char *devs = conn_devices(ac);
  g_autofree char *state = ac ? g_strdup_printf("%s%s%s",
                                                nm_active_connection_get_state(ac) == NM_ACTIVE_CONNECTION_STATE_ACTIVATED
                                                    ? "active" : "activating",
                                                *devs ? " on " : "", devs)
                              : g_strdup("inactive");
  kv(c, "State", ac ? C_GREEN : C_DIM, state);
  kv(c, "Interface", C_SUB, nm_connection_get_interface_name(con));
  if (sc) {
    g_autofree char *auto_s = g_strdup_printf("%s · priority %d", nm_setting_connection_get_autoconnect(sc) ? "yes" : "no",
                                              nm_setting_connection_get_autoconnect_priority(sc));
    kv(c, "Autoconnect", C_TEXT, auto_s);
    NMMetered m = nm_setting_connection_get_metered(sc);
    kv(c, "Metered", m == NM_METERED_YES ? C_YELLOW : C_SUB, conn_metered_str(m));
  }
  if (conn_has_mtu(con)) {
    g_autofree char *mtu = conn_mtu(con) ? g_strdup_printf("%u", conn_mtu(con)) : g_strdup("auto");
    kv(c, "MTU", C_SUB, mtu);
  }
  kv(c, "UUID", C_DIM, nm_connection_get_uuid(con));
  kv(c, "File", C_DIM, nm_remote_connection_get_filename(rc));
  wg_rows(c, rc, ac != NULL);
  ip_setting_rows(c, nm_connection_get_setting_ip4_config(con), "IPv4");
  ip_setting_rows(c, nm_connection_get_setting_ip6_config(con), "IPv6");
}

static void traffic_graph(Cursor *c, const char *title, const double *ring, int n, double peak, guint64 session,
                          guint64 total, uint32_t col) {
  section(c, title);
  if (!row_ok(c))
    return;
  g_autofree char *now = traffic_rate(ring[TRAFFIC_SAMPLES - 1]), *pk = traffic_rate(peak);
  g_autofree char *ses = g_format_size_full(session, G_FORMAT_SIZE_IEC_UNITS);
  g_autofree char *tot = g_format_size_full(total, G_FORMAT_SIZE_IEC_UNITS);
  putf(c->y++, c->x + 1, c->w - 1, C_SUB, "now %s · peak %s · session %s · since up %s", now, pk, ses, tot);
  int h = MIN(4, c->bottom - c->y);
  if (h <= 0)
    return;
  int w = MIN(c->w - 1, TRAFFIC_SAMPLES / 2); /* two seconds per cell */
  double max = series_max(ring, TRAFFIC_SAMPLES, 2 * w, 1024);
  g_autofree char *scale = traffic_rate(max);
  put(c->y, c->x + 1 + w - text_w(scale), text_w(scale), C_DIM, scale); /* top of the scale */
  braille_graph(c->y, c->x + 1, h, w, ring, n ? TRAFFIC_SAMPLES : 0, max, col, col);
  c->y += h;
}

static void traffic_details(Cursor *c, NMDevice *d) {
  bold(TRUE);
  put(c->y++, c->x, c->w, C_TEXT, nm_device_get_iface(d));
  bold(FALSE);
  kv(c, "State", state_color(d), net_dev_state(d));
  kv(c, "Connection", C_TEXT, conn_id(d));
  const Traffic *t = traffic_get(traffic_iface(d));
  if (!t) {
    kv(c, "Traffic", C_DIM, "no counters for this interface");
    return;
  }
  g_autofree char *win = g_strdup_printf("graph: last %d s, newest right", 2 * MIN(c->w - 1, TRAFFIC_SAMPLES / 2));
  kv(c, "", C_DIM, win);
  traffic_graph(c, "↓ Download", t->rx, t->n, t->rx_peak, t->rx_session, t->rx_total, C_GREEN);
  traffic_graph(c, "↑ Upload", t->tx, t->n, t->tx_peak, t->tx_session, t->tx_total, C_BLUE);
}

/* ping: braille, two replies per cell; a lost packet is a full red column */
static void ping_graph(Cursor *c, const DiagRun *r) {
  GArray *v = r->values;
  if (!v || !v->len)
    return;
  double min = 1e9, max = 0, sum = 0;
  int ok = 0, lost = 0;
  for (guint i = 0; i < v->len; i++) {
    double x = g_array_index(v, double, i);
    if (x < 0) {
      lost++;
      continue;
    }
    min = MIN(min, x);
    max = MAX(max, x);
    sum += x;
    ok++;
  }
  section(c, "Latency");
  if (row_ok(c)) {
    if (ok)
      putf(c->y++, c->x + 1, c->w - 1, C_SUB, "min %.1f · avg %.1f · max %.1f ms · %d lost of %u", min, sum / ok, max,
           lost, v->len);
    else
      putf(c->y++, c->x + 1, c->w - 1, C_RED, "%d lost of %u", lost, v->len);
  }
  int h = MIN(4, c->bottom - c->y - 1);
  if (h <= 0)
    return;
  g_autofree char *top = g_strdup_printf("%.0f ms", max);
  put(c->y, c->x + 1, 8, C_DIM, top);
  int w = MIN(c->w - 10, ((int)v->len + 1) / 2); /* two replies per cell */
  braille_graph(c->y, c->x + 9, h, w, (double *)v->data, v->len, max > 0 ? max : 1, C_TEAL, C_RED);
  c->y += h;
}

static void lan_details(Cursor *c, LanHost *h) {
  bold(TRUE);
  put(c->y++, c->x, c->w, C_TEXT, h->ip);
  bold(FALSE);
  kv(c, "Name", C_TEXT, h->name);
  kv(c, "Role", h->self ? C_GREEN : C_BLUE, h->self ? "this machine" : h->gateway ? "gateway (router)" : NULL);
  kv(c, "MAC", C_SUB, h->mac);
  kv(c, "Vendor", C_TEXT, h->vendor ? h->vendor : "unknown");
  kv(c, "Interface", C_SUB, lan_iface());
  section(c, "Ports");
  if (h->port_scanning) {
    kv(c, "", C_YELLOW, "scanning the 100 most common ports…");
  } else if (h->ports) {
    g_auto(GStrv) lines = g_strsplit(h->ports, "\n", -1);
    for (char **l = lines; *l && row_ok(c); l++)
      if (**l)
        put(c->y++, c->x + 1, c->w - 1, g_str_has_prefix(*l, "PORT") ? C_DIM : C_TEXT, *l);
  } else {
    kv(c, "", C_DIM, lan_can_portscan() ? "n: scan the 100 most common ports (nmap)" : "install nmap for port scans");
  }
}

/* output tail that fits; long lines are cut, not wrapped (mtr's table) */
static void diag_details(Cursor *c, const DiagRun *r) {
  bold(TRUE);
  put(c->y++, c->x, c->w, C_TEXT, r->name);
  bold(FALSE);
  kv(c, "Target", C_TEXT, r->target);
  static const char *states[] = {"not run yet", "running…", "done", "failed"};
  g_autofree char *st = r->summary && r->state != DS_RUNNING ? g_strdup_printf("%s — %s", states[r->state], r->summary)
                                                            : g_strdup(states[r->state]);
  kv(c, "Status", diag_color(r), st);
  if (r->state == DS_IDLE) {
    kv(c, "Keys", C_DIM, r->prompt ? "⏎ choose a target and run" : "⏎ run");
    return;
  }
  ping_graph(c, r);
  section(c, "Output");
  g_auto(GStrv) lines = g_strsplit(r->out ? r->out->str : "", "\n", -1);
  int n = g_strv_length(lines);
  while (n > 0 && !*lines[n - 1])
    n--;
  int room = c->bottom - c->y;
  for (int i = MAX(0, n - room); i < n && row_ok(c); i++)
    put(c->y++, c->x + 1, c->w - 1, C_SUB, lines[i]);
}

static void draw_details(int y, int x, int h, int w) {
  bg(C_BG);
  box(y, x, h, w, C_BORDER, C_BG, " Details ", C_BLUE);
  const char *key = ui_selected_key();
  NMDevice *d = view == V_DEVICES || view == V_TRAFFIC ? net_device(key) : NULL;
  g_autoptr(GPtrArray) list = visible();
  NetAp *a = NULL; /* borrowed from list */
  for (guint i = 0; view == V_WIFI && key && i < list->len; i++)
    if (g_str_equal(((NetAp *)list->pdata[i])->ssid, key))
      a = list->pdata[i];
  NMRemoteConnection *rc = view == V_CONNECTIONS ? conn_find(key) : NULL;
  LanHost *lh = view == V_LAN ? lan_host(key) : NULL;
  const DiagRun *dr = NULL;
  for (int t = 0; view == V_DIAG && key && t < D_COUNT; t++)
    if (g_str_equal(diag_get(t)->name, key))
      dr = diag_get(t);
  Scroll *s = &scrolls[SC_DETAILS];
  if (!key) {
    s->view = 0;
  } else {
    if (det_view != view || g_strcmp0(det_key, key) != 0) { /* new item or view starts at the top */
      g_free(det_key);
      det_key = g_strdup(key);
      det_view = view;
      s->top = s->len = 0;
      s->follow = TRUE;
    }
    s->y = y + 1, s->x = x, s->w = w, s->bar_x = x + w - 1, s->view = h - 2;
    /* len is from the last frame; diagnostics output follows its newest lines */
    scroll_set(s, view == V_DIAG && s->follow ? s->len : s->top);
    clip_top = y + 1, clip_bot = y + h - 1, y_shift = s->top;
  }
  Cursor c = {.y = y + 1, .x = x + 2, .w = w - 4, .bottom = G_MAXINT};
  bg(C_BG);
  if (d && view == V_TRAFFIC)
    traffic_details(&c, d);
  else if (d)
    dev_details(&c, d);
  else if (a)
    ap_details(&c, a);
  else if (rc)
    conn_details(&c, rc);
  else if (dr)
    diag_details(&c, dr);
  else if (lh)
    lan_details(&c, lh);
  else
    put(y + 2, x + 3, w - 6, C_DIM, view == V_WIFI ? "Select a network" : view == V_CONNECTIONS ? "Select a connection"
                                                                                           : "Select a device");
  clip_top = G_MININT, clip_bot = G_MAXINT, y_shift = 0;
  if (!key)
    return;
  int top = s->top;
  s->len = c.y - (y + 1);
  scroll_set(s, view == V_DIAG && s->follow ? s->len : s->top);
  if (s->top != top)
    app_dirty(); /* drawn with the last frame's length: redraw at the right offset */
  scrollbar(SC_DETAILS);
}

/* ---------- header, log, footer ---------- */

static void draw_header(int cols) {
  fill(0, 0, 1, cols, C_SURF);
  bg(C_SURF);
  bold(TRUE);
  int x = put(0, 1, cols, C_BLUE, " ⇅ Network Manager ") + 1;
  bold(FALSE);
  x += put(0, x, cols - x, C_DIM, "v" APP_VERSION " ");
  for (int i = 0; i < V_COUNT; i++) {
    g_autofree char *v = g_strdup_printf(" %s ", view_names[i]);
    if (i == view) {
      bold(TRUE);
      x += put(0, x, cols - x, C_MAUVE, v);
      bold(FALSE);
    } else {
      x += put_link(0, x, cols - x, C_SUB, C_SURF, v, '1' + i); /* keys 1-n pick a view */
    }
  }

  g_autoptr(GDateTime) now = g_date_time_new_now_local();
  g_autofree char *clock = g_date_time_format(now, "%H:%M:%S ");
  NMClient *cl = net_client();
  g_autofree char *status = NULL;
  g_autofree char *wifi = NULL; /* " Wi-Fi on " — clickable, toggles the radio */
  uint32_t col = C_RED;
  if (!cl) {
    status = g_strdup("○ connecting…   ");
    col = C_DIM;
  } else if (!net_running()) {
    status = g_strdup("○ NetworkManager not running   ");
  } else {
    NMState s = nm_client_get_state(cl);
    col = s == NM_STATE_CONNECTED_GLOBAL ? C_GREEN : s >= NM_STATE_CONNECTING ? C_YELLOW : C_RED;
    gboolean portal = nm_client_get_connectivity(cl) == NM_CONNECTIVITY_PORTAL;
    if (portal)
      col = C_YELLOW;
    if (wifi_have_device())
      wifi = g_strdup_printf(" Wi-Fi %s ", wifi_enabled() ? "on" : "off");
    status = g_strdup_printf("● %s%s%s", net_nm_state(s), portal ? " · captive portal" : "", wifi ? " ·" : "");
  }
  int sw = text_w(status), ww = wifi ? text_w(wifi) : 0, rw = text_w(clock), gap = 2;
  if (x + sw + ww + gap + rw < cols) {
    int sx = cols - rw - gap - ww - sw;
    put(0, sx, sw, col, status);
    if (wifi)
      put_link(0, sx + sw, ww, wifi_enabled() ? C_TEXT : C_DIM, C_SURF, wifi, 'w');
  }
  if (x + rw < cols)
    put(0, cols - rw, rw, C_SUB, clock);
}

static void draw_log(int y, int x, int h, int w) {
  bg(C_BG);
  box(y, x, h, w, C_BORDER, C_BG, " Events ", C_BLUE);
  GQueue *q = app_logs();
  int lines = h - 2;
  Scroll *s = &scrolls[SC_LOG];
  s->len = q->length, s->view = lines, s->y = y + 1, s->x = x, s->w = w, s->bar_x = x + w - 1;
  scroll_set(s, s->follow ? s->len : s->top); /* follow: newest at the bottom */
  GList *l = g_queue_peek_nth_link(q, s->top);
  static const char *glyph[] = {"·", "✔", "⚠", "✖"};
  static const uint32_t col[] = {C_SUB, C_GREEN, C_YELLOW, C_RED};
  for (int row = 0; l && row < lines; l = l->next, row++) {
    LogEntry *e = l->data;
    g_autoptr(GDateTime) t = g_date_time_new_from_unix_local(e->time / G_USEC_PER_SEC);
    g_autofree char *ts = g_date_time_format(t, "%H:%M:%S");
    int yy = y + 1 + row;
    put(yy, x + 2, 8, C_DIM, ts);
    put(yy, x + 11, 1, col[e->level], glyph[e->level]);
    put(yy, x + 13, w - 15, e->level == LOG_INFO ? C_TEXT : col[e->level], e->msg);
  }
  scrollbar(SC_LOG);
}

#define FOOTER_ROWS 2
#define FOOTER_COLS 9

typedef struct {
  const char *key, *label;
  uint32_t code;
} FooterKey;

/* all shortcuts of the view as a table: each column holds two related keys */
static const FooterKey footer_keys[V_COUNT][FOOTER_COLS][FOOTER_ROWS] = {
  [V_DEVICES] = {
    {{"⏎", "menu", NCKEY_ENTER},   {"↑↓", "select", 0}},
    {{"c", "connect", 'c'},        {"d", "disconnect", 'd'}},
    {{"w", "Wi-Fi on/off", 'w'},   {"⇥", "view", NCKEY_TAB}},
    {{"J", "details ↓", 'J'},      {"K", "details ↑", 'K'}},
    {{"/", "search", '/'},         {"o", "settings", 'o'}},
    {{"?", "help", '?'},           {"q", "quit", 'q'}},
  },
  [V_WIFI] = {
    {{"⏎", "menu", NCKEY_ENTER},   {"↑↓", "select", 0}},
    {{"c", "connect", 'c'},        {"d", "disconnect", 'd'}},
    {{"s", "scan", 's'},           {"f", "forget", 'f'}},
    {{"S", "share (QR)", 'S'},     {NULL, NULL, 0}},
    {{"h", "hidden", 'h'},         {"H", "hotspot", 'H'}},
    {{"w", "Wi-Fi on/off", 'w'},   {"⇥", "view", NCKEY_TAB}},
    {{"J", "details ↓", 'J'},      {"K", "details ↑", 'K'}},
    {{"/", "search", '/'},         {"o", "settings", 'o'}},
    {{"?", "help", '?'},           {"q", "quit", 'q'}},
  },
  [V_TRAFFIC] = {
    {{"⏎", "menu", NCKEY_ENTER},   {"↑↓", "select", 0}},
    {{"c", "connect", 'c'},        {"d", "disconnect", 'd'}},
    {{"⇥", "view", NCKEY_TAB},     {NULL, NULL, 0}},
    {{"J", "details ↓", 'J'},      {"K", "details ↑", 'K'}},
    {{"/", "search", '/'},         {"o", "settings", 'o'}},
    {{"?", "help", '?'},           {"q", "quit", 'q'}},
  },
  [V_LAN] = {
    {{"⏎", "menu", NCKEY_ENTER},   {"↑↓", "select", 0}},
    {{"s", "scan", 's'},           {"i", "interface", 'i'}},
    {{"n", "ports (nmap)", 'n'},   {"⇥", "view", NCKEY_TAB}},
    {{"J", "details ↓", 'J'},      {"K", "details ↑", 'K'}},
    {{"/", "search", '/'},         {"o", "settings", 'o'}},
    {{"?", "help", '?'},           {"q", "quit", 'q'}},
  },
  [V_DIAG] = {
    {{"⏎", "run", NCKEY_ENTER},    {"↑↓", "select", 0}},
    {{"r", "run again", 'r'},      {"x", "stop", 'x'}},
    {{"⇥", "view", NCKEY_TAB},     {NULL, NULL, 0}},
    {{"J", "details ↓", 'J'},      {"K", "details ↑", 'K'}},
    {{"/", "search", '/'},         {"o", "settings", 'o'}},
    {{"?", "help", '?'},           {"q", "quit", 'q'}},
  },
  [V_CONNECTIONS] = {
    {{"⏎", "menu", NCKEY_ENTER},   {"↑↓", "select", 0}},
    {{"c", "activate", 'c'},       {"d", "deactivate", 'd'}},
    {{"e", "edit", 'e'},    {"X", "delete", 'X'}},
    {{"W", "new WireGuard", 'W'},  {"I", "import VPN", 'I'}},
    {{"p", "WireGuard peers", 'p'}, {"⇥", "view", NCKEY_TAB}},
    {{"J", "details ↓", 'J'},      {"K", "details ↑", 'K'}},
    {{"/", "search", '/'},         {"o", "settings", 'o'}},
    {{"?", "help", '?'},           {"q", "quit", 'q'}},
  },
};

static void draw_footer(int y, int cols) {
  const FooterKey (*keys)[FOOTER_ROWS] = footer_keys[view];
  int ncols = 0;
  while (ncols < FOOTER_COLS && keys[ncols][0].key)
    ncols++;
  int width[FOOTER_COLS], total = 0, shown = 0;
  for (int c = 0; c < ncols; c++) {
    width[c] = 0;
    for (int r = 0; r < FOOTER_ROWS; r++)
      if (keys[c][r].key)
        width[c] = MAX(width[c], text_w(keys[c][r].key) + 1 + text_w(keys[c][r].label));
    if (1 + total + width[c] + 2 * shown > cols - 1)
      break; /* narrow terminal: drop trailing columns */
    total += width[c];
    shown++;
  }
  /* spread the spare room evenly between the columns */
  int gap = shown > 1 ? MAX(2, (cols - 2 - total) / (shown - 1)) : 2;

  fill(y, 0, FOOTER_ROWS, cols, C_SURF);
  bg(C_SURF);
  for (int c = 0, x = 1; c < shown; x += width[c] + gap, c++)
    for (int r = 0; r < FOOTER_ROWS; r++) {
      if (!keys[c][r].key)
        continue;
      int ew = text_w(keys[c][r].key) + 1 + text_w(keys[c][r].label);
      gboolean hov = keys[c][r].code && hovered(y + r, x - 1, 1, ew + 2);
      if (keys[c][r].code)
        hit_add(y + r, x - 1, 1, ew + 2, HIT_KEY, keys[c][r].code);
      if (hov)
        fill(y + r, x - 1, 1, ew + 2, C_SEL);
      bg(hov ? C_SEL : C_SURF);
      bold(TRUE);
      int kw = put(y + r, x, cols - x, C_BLUE, keys[c][r].key);
      bold(FALSE);
      put(y + r, x + kw + 1, cols - x - kw - 1, hov ? C_TEXT : C_SUB, keys[c][r].label);
      bg(C_SURF);
    }
}

/* ---------- modals ---------- */

static GPtrArray *wrap(const char *text, int width) {
  GPtrArray *out = g_ptr_array_new_with_free_func(g_free);
  g_auto(GStrv) paras = g_strsplit(text ? text : "", "\n", -1);
  for (char **p = paras; text && *p; p++) {
    g_auto(GStrv) words = g_strsplit(*p, " ", -1);
    GString *line = g_string_new(NULL);
    for (char **w = words; *w; w++) {
      if (line->len && text_w(line->str) + 1 + text_w(*w) > width) {
        g_ptr_array_add(out, g_string_free(line, FALSE));
        line = g_string_new(NULL);
      }
      if (line->len)
        g_string_append_c(line, ' ');
      g_string_append(line, *w);
    }
    g_ptr_array_add(out, g_string_free(line, FALSE));
  }
  return out;
}

static void draw_modal(Modal *m, int rows, int cols) {
  int w = MAX(40, text_w(m->title) + 6);
  for (guint i = 0; m->items && i < m->items->len; i++)
    w = MAX(w, text_w(m->items->pdata[i]) + 8);
  g_auto(GStrv) paras = g_strsplit(m->text ? m->text : "", "\n", -1);
  for (char **p = paras; *p; p++)
    w = MAX(w, MIN(72, text_w(*p) + 6));
  /* QR: two modules per cell vertically (▀), one per column */
  int qr_rows = m->qr ? (m->qr->size + 1) / 2 : 0;
  if (m->qr)
    w = MAX(w, m->qr->size + 6);
  gboolean qr_fits = !m->qr || w <= cols - 4;
  w = MIN(w, cols - 4);
  g_autoptr(GPtrArray) lines = wrap(m->text, w - 6);
  int items = m->items ? (int)m->items->len : 0;
  int h = 2 + 1 + lines->len + (lines->len && (items || m->kind == M_PROMPT) ? 1 : 0) + items +
          (m->kind == M_PROMPT ? 2 : 0) + 2;
  if (m->qr && qr_fits && h + qr_rows + 1 > rows - 2)
    qr_fits = FALSE;
  if (m->qr)
    h += qr_fits ? qr_rows + 1 : 2;
  h = MIN(h, rows - 2);
  int y = (rows - h) / 2, x = (cols - w) / 2;

  fill(y, x, h, w, C_SURF);
  hit_add(y, x, h, w, HIT_MODAL, 0);
  g_autofree char *title = g_strdup_printf(" %s ", m->title);
  box(y, x, h, w, C_BLUE, C_SURF, title, C_BLUE);
  bg(C_SURF);
  int yy = y + 2;
  for (guint i = 0; i < lines->len && yy < y + h - 2; i++)
    put(yy++, x + 3, w - 6, C_TEXT, lines->pdata[i]);
  if (lines->len && (items || m->kind == M_PROMPT))
    yy++;
  if (m->qr && !qr_fits) {
    g_autofree char *need = g_strdup_printf("Enlarge the terminal to show the QR code (needs %d×%d).",
                                            m->qr->size + 10, qr_rows + lines->len + 9);
    put(++yy, x + 3, w - 6, C_YELLOW, need);
  } else if (m->qr) {
    yy++;
    int qx = x + (w - m->qr->size) / 2, n = m->qr->size;
    for (int r = 0; r < qr_rows; r++, yy++)
      for (int c = 0; c < n; c++) {
        gboolean top = m->qr->dark[2 * r * n + c];
        gboolean bottom = 2 * r + 1 < n && m->qr->dark[(2 * r + 1) * n + c];
        /* real black on white, not theme colors: cameras need the contrast */
        ncplane_set_fg_rgb(P, top ? C_QR_DARK : C_QR_LIGHT);
        ncplane_set_bg_rgb(P, bottom ? C_QR_DARK : C_QR_LIGHT);
        ncplane_putstr_yx(P, yy, qx + c, "▀");
      }
    bg(C_SURF);
  }

  int first = 0, room = y + h - 2 - yy;
  if (items > room)
    first = CLAMP(m->sel - room + 1, 0, items - room);
  for (int i = first; i < items && yy < y + h - 2; i++, yy++) {
    gboolean s = i == m->sel;
    hit_add(yy, x + 2, 1, w - 4, HIT_ITEM, i);
    if (s) {
      fill(yy, x + 2, 1, w - 4, C_SEL);
      bold(TRUE);
    }
    bg(s ? C_SEL : C_SURF);
    put(yy, x + 3, 2, C_BLUE, s ? "›" : " ");
    put(yy, x + 5, w - 8, s ? C_TEXT : C_SUB, m->items->pdata[i]);
    bold(FALSE);
  }
  if (m->kind == M_PROMPT) {
    fill(yy, x + 3, 1, w - 6, C_BG);
    bg(C_BG);
    g_autoptr(GString) dots = g_string_new(NULL);
    for (glong i = m->secret ? g_utf8_strlen(m->input->str, -1) : 0; i > 0; i--)
      g_string_append(dots, "•");
    const char *in = m->secret ? dots->str : m->input->str;
    int iw = text_w(in), avail = w - 8;
    const char *shown = in;
    while (iw > avail) { /* keep the tail visible */
      iw -= char_w(g_utf8_get_char(shown));
      shown = g_utf8_next_char(shown);
    }
    int n = put(yy, x + 4, avail, C_TEXT, shown);
    put(yy, x + 4 + n, 1, C_BLUE, "▏");
  }
  bg(C_SURF);
  const char *hint = m->kind == M_MENU ? "↑↓/click select  ⏎ ok  q cancel"
                   : m->kind == M_PROMPT ? "⏎ ok  esc cancel" : "any key closes";
  put(y + h - 2, x + w - text_w(hint) - 3, w - 4, C_DIM, hint);
}

static Modal *modal_new(ModalKind kind, const char *title, const char *text, const char *tag) {
  if (!modals)
    modals = g_ptr_array_new();
  Modal *m = g_new0(Modal, 1);
  m->kind = kind;
  m->title = g_strdup(title);
  m->text = g_strdup(text);
  m->tag = g_strdup(tag);
  g_ptr_array_add(modals, m);
  app_dirty();
  return m;
}

static void modal_free(Modal *m) {
  if (m->free_ud)
    m->free_ud(m->ud);
  g_free(m->title);
  g_free(m->text);
  g_free(m->tag);
  if (m->items)
    g_ptr_array_unref(m->items);
  if (m->input)
    g_string_free(m->input, TRUE);
  qr_free(m->qr);
  g_free(m);
}

/* removes m from the stack, runs its callback, frees it */
static void modal_close(Modal *m, int idx, const char *text) {
  if (m->kind == M_MENU && idx >= (int)m->items->len)
    idx = -1; /* stale click from before the menu changed */
  g_ptr_array_remove(modals, m);
  if (m->kind == M_MENU && m->mcb)
    m->mcb(idx, m->ud);
  else if (m->kind == M_PROMPT && m->pcb)
    m->pcb(text, m->ud);
  modal_free(m);
  app_dirty();
}

void ui_menu(const char *title, const char *text, char **items, int sel, const char *tag,
             MenuCb cb, gpointer ud, GDestroyNotify free_ud) {
  Modal *m = modal_new(M_MENU, title, text, tag);
  m->items = g_ptr_array_new_with_free_func(g_free);
  for (char **i = items; i && *i; i++)
    g_ptr_array_add(m->items, g_strdup(*i));
  m->sel = CLAMP(sel, 0, MAX(0, (int)m->items->len - 1));
  m->mcb = cb;
  m->ud = ud;
  m->free_ud = free_ud;
}

void ui_prompt(const char *title, const char *text, const char *initial, gboolean numeric,
               const char *tag, PromptCb cb, gpointer ud, GDestroyNotify free_ud) {
  Modal *m = modal_new(M_PROMPT, title, text, tag);
  m->input = g_string_new(initial);
  m->numeric = numeric;
  m->pcb = cb;
  m->ud = ud;
  m->free_ud = free_ud;
}

void ui_secret(const char *title, const char *text, const char *tag, PromptCb cb, gpointer ud,
               GDestroyNotify free_ud) {
  ui_prompt(title, text, "", FALSE, tag, cb, ud, free_ud);
  ((Modal *)modals->pdata[modals->len - 1])->secret = TRUE;
}

void ui_info(const char *title, const char *text, const char *tag) {
  modal_new(M_INFO, title, text, tag);
}

void ui_info_qr(const char *title, const char *text, Qr *qr) {
  modal_new(M_INFO, title, text, NULL)->qr = qr;
}

void ui_close_tag(const char *tag) {
  for (guint i = modals ? modals->len : 0; i > 0; i--) {
    Modal *m = modals->pdata[i - 1];
    if (m->tag && g_str_equal(m->tag, tag)) {
      modal_close(m, -1, NULL);
      i = modals->len + 1; /* stack may have changed in the callback */
    }
  }
}

gboolean ui_modal_active(void) {
  return modals && modals->len > 0;
}

void ui_modal_input(const ncinput *ni) {
  Modal *m = modals->pdata[modals->len - 1];
  uint32_t k = ni->id;
  gboolean enter = k == NCKEY_ENTER || k == '\n' || k == '\r';
  gboolean esc = k == NCKEY_ESC;

  switch (m->kind) {
  case M_INFO:
    modal_close(m, -1, NULL); /* any key */
    break;
  case M_MENU: {
    int n = m->items->len;
    if (k == NCKEY_UP || k == 'k')
      m->sel = (m->sel + n - 1) % MAX(n, 1);
    else if (k == NCKEY_DOWN || k == 'j' || k == NCKEY_TAB)
      m->sel = (m->sel + 1) % MAX(n, 1);
    else if (k == NCKEY_HOME)
      m->sel = 0;
    else if (k == NCKEY_END)
      m->sel = MAX(0, n - 1);
    else if (k >= '1' && k <= '9' && (int)(k - '1') < n)
      modal_close(m, k - '1', NULL);
    else if (enter && n)
      modal_close(m, m->sel, NULL);
    else if (esc || k == 'q' || k == NCKEY_LEFT || k == NCKEY_BACKSPACE || k == 0x7f)
      modal_close(m, -1, NULL);
    break;
  }
  case M_PROMPT:
    if (enter) {
      g_autofree char *t = g_strdup(m->input->str);
      modal_close(m, 0, t);
    } else if (esc || (ncinput_ctrl_p(ni) && (k == 'c' || k == 'C'))) {
      modal_close(m, -1, NULL);
    } else if (k == NCKEY_BACKSPACE || k == 0x7f || k == 0x08) {
      if (m->input->len) {
        const char *prev = g_utf8_find_prev_char(m->input->str, m->input->str + m->input->len);
        g_string_truncate(m->input, prev ? (gsize)(prev - m->input->str) : 0);
      }
    } else if (!nckey_synthesized_p(k) && k >= 0x20 && !ncinput_ctrl_p(ni)) {
      if (!m->numeric || g_ascii_isdigit(k))
        g_string_append_unichar(m->input, k);
    }
    break;
  }
  app_dirty();
}

/* ---------- mouse ---------- */

static gboolean same_hit(const Hit *a, const Hit *b) {
  return a->kind == b->kind && a->value == b->value && a->y == b->y && a->x == b->x;
}

uint32_t ui_mouse(const ncinput *ni) {
  mouse_y = ni->y;
  mouse_x = ni->x;
  const Hit *h = hit_at(mouse_y, mouse_x);
  Modal *m = ui_modal_active() ? modals->pdata[modals->len - 1] : NULL;

  /* notcurses reports plain motion as NCKEY_MOTION/release, and motion with
   * a held button as repeated button presses: treat those as motion too */
  gboolean button = ni->id >= NCKEY_BUTTON1 && ni->id <= NCKEY_BUTTON3;
  if (button && ni->evtype == NCTYPE_RELEASE) {
    button_down = FALSE;
    sb_drag = NULL;
    return 0;
  }
  /* If a release got lost (button let go outside the window) the next real
   * click comes much later: don't treat it as motion. */
  gint64 now = g_get_monotonic_time();
  if (button && now - last_button > G_USEC_PER_SEC)
    button_down = FALSE;
  if (button)
    last_button = now;
  gboolean drag = button && button_down;
  if (button)
    button_down = TRUE;
  if (ni->id == NCKEY_MOTION)
    sb_drag = NULL; /* motion without a held button: the release got lost */
  if (!m && ni->id == NCKEY_BUTTON1 && (sb_drag || (!drag && h && h->kind == HIT_SCROLL))) {
    if (!sb_drag)
      sb_drag = &scrolls[h->value]; /* keeps tracking when the pointer leaves the bar */
    if (sb_drag == &scrolls[SC_LIST]) { /* the list follows its selection */
      g_autoptr(GPtrArray) list = visible();
      int r = CLAMP(mouse_y - sb_drag->y, 0, sb_drag->view - 1);
      select_idx(list, sb_drag->view > 1 ? r * (sb_drag->len - 1) / (sb_drag->view - 1) : 0);
    } else {
      scroll_set(sb_drag, scroll_pos(sb_drag, mouse_y));
    }
    app_dirty();
    return 0;
  }

  if (ni->id == NCKEY_MOTION || drag) {
    if (m && m->kind == M_MENU && h && h->kind == HIT_ITEM && m->sel != h->value)
      m->sel = h->value; /* hover selects menu items */
    if (have_hover != (h != NULL) || (h && !same_hit(h, &last_hover)))
      app_dirty();
    have_hover = h != NULL;
    if (h)
      last_hover = *h;
    return 0;
  }

  if (ni->id == NCKEY_SCROLL_UP || ni->id == NCKEY_SCROLL_DOWN) {
    int delta = ni->id == NCKEY_SCROLL_UP ? -1 : 1;
    Scroll *s = m ? NULL : scroll_at(mouse_y, mouse_x);
    if (s && s != &scrolls[SC_LIST]) { /* the list keeps moving its selection */
      scroll_set(s, s->top + delta * 2);
      app_dirty();
      return 0;
    }
    if (!m)
      return delta < 0 ? NCKEY_UP : NCKEY_DOWN;
    if (m->kind == M_MENU && m->items->len) {
      m->sel = (m->sel + delta + (int)m->items->len) % (int)m->items->len;
      app_dirty();
    }
    return 0;
  }

  gboolean left = ni->id == NCKEY_BUTTON1, right = ni->id == NCKEY_BUTTON3;
  if (m) {
    if (!left)
      return 0;
    if (h && h->kind == HIT_ITEM)
      modal_close(m, h->value, NULL);
    else if (!h || m->kind == M_INFO)
      modal_close(m, -1, NULL); /* click outside cancels */
    return 0;
  }
  if (!h || !(left || right))
    return 0;

  if (h->kind == HIT_KEY)
    return left ? (uint32_t)h->value : 0;
  if (h->kind == HIT_ROW && select_row(h->value) && right)
    return ' '; /* device menu */
  return 0;
}

/* ---------- lifecycle & render ---------- */

gboolean ui_init(void) {
  struct notcurses_options o = {.flags = NCOPTION_SUPPRESS_BANNERS};
  nc = notcurses_core_init(&o, NULL);
  if (!nc)
    return FALSE;
  P = notcurses_stdplane(nc);
  uint64_t ch = 0;
  ncchannels_set_fg_rgb(&ch, C_TEXT);
  ncchannels_set_bg_rgb(&ch, C_BG);
  ncplane_set_base(P, " ", 0, ch);
  notcurses_mice_enable(nc, NCMICE_MOVE_EVENT | NCMICE_BUTTON_EVENT);
  hits = g_array_new(FALSE, FALSE, sizeof(Hit));
  row_keys = g_ptr_array_new_with_free_func(g_free);
  return TRUE;
}

void ui_stop(void) {
  if (nc)
    notcurses_stop(nc);
  nc = NULL;
}

int ui_input_fd(void) { return notcurses_inputready_fd(nc); }

int ui_next_input(ncinput *ni) {
  uint32_t id = notcurses_get_nblock(nc, ni);
  return id == (uint32_t)-1 ? -1 : id != 0;
}

void ui_render(void) {
  unsigned rows, cols;
  ncplane_dim_yx(P, &rows, &cols);
  ncplane_set_styles(P, NCSTYLE_NONE);
  bg(C_BG);
  ncplane_erase(P);
  g_array_set_size(hits, 0);
  g_ptr_array_set_size(row_keys, 0);
  mouse_inert = ui_modal_active();

  if (rows < 20 || cols < 72) {
    put(rows / 2, 2, cols - 4, C_YELLOW, "Terminal too small (need 72×20)");
    notcurses_render(nc);
    return;
  }
  int log_h = MAX(6, (int)rows / 4);
  int main_h = rows - 1 - FOOTER_ROWS - log_h;
  int left_w = CLAMP((int)cols * 11 / 20, 44, (int)cols - 38);

  draw_header(cols);
  frame_list = build_visible();
  draw_list(1, 0, main_h, left_w);
  draw_details(1, left_w, main_h, cols - left_w);
  g_clear_pointer(&frame_list, g_ptr_array_unref);
  draw_log(1 + main_h, 0, log_h, cols);
  draw_footer(rows - FOOTER_ROWS, cols);
  if (ui_modal_active()) {
    g_array_set_size(hits, 0); /* only the modal is clickable */
    mouse_inert = FALSE;
  }
  for (guint i = 0; modals && i < modals->len; i++)
    draw_modal(modals->pdata[i], rows, cols);
  notcurses_render(nc);
}
