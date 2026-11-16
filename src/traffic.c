#include "traffic.h"
#include "app.h"
#include <string.h>

typedef struct {
  Traffic pub;
  guint64 last_rx, last_tx;
  gboolean seen;
  gboolean alive; /* present in the last scan */
} Iface;

static GHashTable *ifaces; /* name → Iface */
static gint64 last_time;

static gboolean read_u64(const char *iface, const char *name, guint64 *v) {
  g_autofree char *path = g_build_filename("/sys/class/net", iface, "statistics", name, NULL);
  g_autofree char *s = NULL;
  if (!g_file_get_contents(path, &s, NULL, NULL))
    return FALSE;
  *v = g_ascii_strtoull(s, NULL, 10);
  return TRUE;
}

static void push(double *ring, double v) {
  memmove(ring, ring + 1, (TRAFFIC_SAMPLES - 1) * sizeof *ring);
  ring[TRAFFIC_SAMPLES - 1] = v;
}

/* counter delta; a counter going down means the interface was recreated */
static guint64 delta(guint64 now, guint64 last) { return now >= last ? now - last : now; }

static gboolean sample(gpointer ud) {
  (void)ud;
  gint64 t = g_get_monotonic_time();
  double secs = last_time ? (t - last_time) / (double)G_USEC_PER_SEC : 1;
  last_time = t;
  GHashTableIter it;
  gpointer key, val;
  g_hash_table_iter_init(&it, ifaces);
  while (g_hash_table_iter_next(&it, &key, &val))
    ((Iface *)val)->alive = FALSE;

  g_autoptr(GDir) dir = g_dir_open("/sys/class/net", 0, NULL);
  const char *name;
  while (dir && (name = g_dir_read_name(dir))) {
    guint64 rx, tx;
    if (!read_u64(name, "rx_bytes", &rx) || !read_u64(name, "tx_bytes", &tx))
      continue;
    Iface *f = g_hash_table_lookup(ifaces, name);
    if (!f) {
      f = g_new0(Iface, 1);
      g_hash_table_insert(ifaces, g_strdup(name), f);
    }
    f->alive = TRUE;
    Traffic *p = &f->pub;
    p->rx_total = rx;
    p->tx_total = tx;
    if (f->seen) {
      guint64 drx = delta(rx, f->last_rx), dtx = delta(tx, f->last_tx);
      p->rx_session += drx;
      p->tx_session += dtx;
      push(p->rx, drx / secs);
      push(p->tx, dtx / secs);
      p->n = MIN(p->n + 1, TRAFFIC_SAMPLES);
      p->rx_peak = MAX(p->rx_peak, drx / secs);
      p->tx_peak = MAX(p->tx_peak, dtx / secs);
    }
    f->seen = TRUE;
    f->last_rx = rx;
    f->last_tx = tx;
  }
  g_hash_table_iter_init(&it, ifaces);
  while (g_hash_table_iter_next(&it, &key, &val))
    if (!((Iface *)val)->alive)
      g_hash_table_iter_remove(&it); /* interface gone (veth, tunnel down) */
  app_dirty();
  return G_SOURCE_CONTINUE;
}

void traffic_start(void) {
  if (ifaces)
    return;
  ifaces = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
  sample(NULL);
  g_timeout_add_seconds(1, sample, NULL);
}

const Traffic *traffic_get(const char *iface) {
  Iface *f = ifaces && iface ? g_hash_table_lookup(ifaces, iface) : NULL;
  return f ? &f->pub : NULL;
}

/* compact and fixed-ish width for columns: "  0 B/s", "12.3 KiB/s" */
char *traffic_rate(double b) {
  static const char *units[] = {"KiB", "MiB", "GiB"};
  if (b < 1024)
    return g_strdup_printf("%.0f B/s", b);
  int u = 0;
  for (b /= 1024; b >= 1024 && u < 2; u++)
    b /= 1024;
  return g_strdup_printf(b < 100 ? "%.1f %s/s" : "%.0f %s/s", b, units[u]);
}
