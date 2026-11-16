#include "lan.h"
#include "app.h"
#include "nm.h"
#include <gio/gio.h>
#include <string.h>

#define MAX_HOSTS 1022 /* larger subnets: scan the /22 around our address */

static GPtrArray *hosts; /* LanHost* */
static char *iface, *status, *gateway;
static guint prefix_len;
static gboolean scanning;
static guint32 net, mask; /* host byte order */
static GHashTable *vendors; /* "AABBCC" → vendor */

static void host_free(LanHost *h) {
  g_free(h->ip);
  g_free(h->mac);
  g_free(h->name);
  g_free(h->vendor);
  g_free(h->ports);
  g_free(h);
}

const GPtrArray *lan_hosts(void) { return hosts; }
gboolean lan_scanning(void) { return scanning; }
const char *lan_status(void) { return status; }
const char *lan_iface(void) { return iface; }

LanHost *lan_host(const char *ip) {
  for (guint i = 0; hosts && ip && i < hosts->len; i++)
    if (g_str_equal(((LanHost *)hosts->pdata[i])->ip, ip))
      return hosts->pdata[i];
  return NULL;
}

static void set_status(const char *fmt, ...) G_GNUC_PRINTF(1, 2);
static void set_status(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  g_free(status);
  status = g_strdup_vprintf(fmt, ap);
  va_end(ap);
  app_dirty();
}

/* ---------- vendors ---------- */

static const char *vendor_of(const char *mac) {
  char key[7] = {0};
  for (int i = 0, k = 0; mac[i] && k < 6; i++)
    if (g_ascii_isxdigit(mac[i]))
      key[k++] = g_ascii_toupper(mac[i]);
  /* locally administered (randomized) MACs have no vendor */
  if (strlen(key) == 6 && (g_ascii_xdigit_value(key[1]) & 2))
    return "randomized MAC";
  return vendors ? g_hash_table_lookup(vendors, key) : NULL;
}

/* nmap's list has ~40k lines: parsed in a worker thread on the first scan */
static void vendors_thread(GTask *t, gpointer src, gpointer data, GCancellable *c) {
  (void)src, (void)data, (void)c;
  GHashTable *v = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
  g_autofree char *text = NULL;
  if (g_file_get_contents("/usr/share/nmap/nmap-mac-prefixes", &text, NULL, NULL)) {
    g_auto(GStrv) lines = g_strsplit(text, "\n", -1);
    for (char **l = lines; *l; l++)
      if (**l != '#' && strlen(*l) > 7 && (*l)[6] == ' ')
        g_hash_table_insert(v, g_strndup(*l, 6), g_strdup(*l + 7));
  }
  g_task_return_pointer(t, v, (GDestroyNotify)g_hash_table_unref);
}

static void vendors_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  (void)src, (void)ud;
  vendors = g_task_propagate_pointer(G_TASK(res), NULL);
  for (guint i = 0; hosts && i < hosts->len; i++) {
    LanHost *h = hosts->pdata[i];
    if (!h->vendor && h->mac)
      h->vendor = g_strdup(vendor_of(h->mac));
  }
  app_dirty();
}

static void load_vendors(void) {
  static gboolean started;
  if (started)
    return;
  started = TRUE;
  GTask *t = g_task_new(NULL, NULL, vendors_cb, NULL);
  g_task_run_in_thread(t, vendors_thread);
  g_object_unref(t);
}

/* ---------- subnet ---------- */

static gboolean parse_ip(const char *s, guint32 *out) {
  g_autoptr(GInetAddress) a = g_inet_address_new_from_string(s);
  if (!a || g_inet_address_get_family(a) != G_SOCKET_FAMILY_IPV4)
    return FALSE;
  const guint8 *b = g_inet_address_to_bytes(a);
  *out = (guint32)b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3];
  return TRUE;
}

static char *ip_str(guint32 ip) {
  return g_strdup_printf("%u.%u.%u.%u", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
}

static NMIPAddress *first_v4(NMDevice *d) {
  NMIPConfig *c = nm_device_get_ip4_config(d);
  GPtrArray *a = c ? nm_ip_config_get_addresses(c) : NULL;
  return a && a->len ? a->pdata[0] : NULL;
}

GPtrArray *lan_ifaces(void) {
  GPtrArray *out = g_ptr_array_new_with_free_func(g_free);
  const GPtrArray *devs = net_devices();
  for (guint i = 0; devs && i < devs->len; i++) {
    NMDevice *d = devs->pdata[i];
    if (nm_device_get_device_type(d) != NM_DEVICE_TYPE_LOOPBACK && first_v4(d) &&
        nm_device_get_state(d) == NM_DEVICE_STATE_ACTIVATED)
      g_ptr_array_add(out, g_strdup(nm_device_get_ip_iface(d) ? nm_device_get_ip_iface(d) : nm_device_get_iface(d)));
  }
  return out;
}

/* the kernel name (ip_iface) is what we store and list; NetworkManager's own
 * name differs for ppp/modems and some VPNs */
static NMDevice *device_by_name(const char *name) {
  const GPtrArray *devs = net_devices();
  for (guint i = 0; devs && name && i < devs->len; i++)
    if (g_strcmp0(nm_device_get_ip_iface(devs->pdata[i]), name) == 0 ||
        g_strcmp0(nm_device_get_iface(devs->pdata[i]), name) == 0)
      return devs->pdata[i];
  return NULL;
}

static NMDevice *pick_device(const char *name) {
  NMClient *c = net_client();
  if (name)
    return device_by_name(name);
  NMActiveConnection *pc = c ? nm_client_get_primary_connection(c) : NULL;
  const GPtrArray *devs = pc ? nm_active_connection_get_devices(pc) : NULL;
  if (devs && devs->len && first_v4(devs->pdata[0]))
    return devs->pdata[0];
  g_autoptr(GPtrArray) all = lan_ifaces();
  return all->len ? device_by_name(all->pdata[0]) : NULL;
}

/* ---------- scan ---------- */

static gint host_cmp(gconstpointer a, gconstpointer b) {
  guint32 x = 0, y = 0;
  parse_ip((*(LanHost **)a)->ip, &x);
  parse_ip((*(LanHost **)b)->ip, &y);
  return x < y ? -1 : x > y;
}

static void name_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  g_autofree char *ip = ud;
  g_autofree char *name = g_resolver_lookup_by_address_finish(G_RESOLVER(src), res, NULL);
  LanHost *h = lan_host(ip);
  if (h && name && !g_str_equal(name, ip)) {
    g_free(h->name);
    h->name = g_steal_pointer(&name);
    app_dirty();
  }
}

/* complete ARP entries of our interface inside the scanned subnet */
static gboolean collect(gpointer ud) {
  (void)ud;
  g_autofree char *arp = NULL;
  g_file_get_contents("/proc/net/arp", &arp, NULL, NULL);
  g_auto(GStrv) lines = g_strsplit(arp ? arp : "", "\n", -1);
  for (char **l = lines[0] ? lines + 1 : lines; *l; l++) {
    g_auto(GStrv) f = g_regex_split_simple("\\s+", *l, 0, 0);
    guint32 ip;
    if (g_strv_length(f) < 6 || !g_str_equal(f[5], iface) || strtoul(f[2], NULL, 16) != 0x2 || !parse_ip(f[0], &ip) ||
        (ip & mask) != net || lan_host(f[0]))
      continue;
    LanHost *h = g_new0(LanHost, 1);
    h->ip = g_strdup(f[0]);
    h->mac = g_strdup(f[3]);
    h->vendor = g_strdup(vendor_of(f[3]));
    h->gateway = g_strcmp0(h->ip, gateway) == 0;
    g_ptr_array_add(hosts, h);
  }
  g_ptr_array_sort(hosts, host_cmp);
  GResolver *r = g_resolver_get_default();
  for (guint i = 0; i < hosts->len; i++) {
    LanHost *h = hosts->pdata[i];
    g_autoptr(GInetAddress) a = g_inet_address_new_from_string(h->ip);
    if (!h->name)
      g_resolver_lookup_by_address_async(r, a, NULL, name_cb, g_strdup(h->ip));
  }
  g_object_unref(r);
  scanning = FALSE;
  g_autofree char *n = ip_str(net);
  set_status("%s/%u on %s · %u hosts", n, prefix_len, iface, hosts->len);
  app_log(LOG_OK, "LAN scan: %u hosts on %s", hosts->len, iface);
  return G_SOURCE_REMOVE;
}

void lan_scan(const char *want) {
  if (scanning)
    return;
  NMDevice *d = pick_device(want);
  NMIPAddress *a = d ? first_v4(d) : NULL;
  guint32 self;
  if (!a || !parse_ip(nm_ip_address_get_address(a), &self)) {
    set_status("No interface with an IPv4 address");
    return;
  }
  guint prefix = nm_ip_address_get_prefix(a);
  if (prefix < 22) /* a /16 would be 65k packets: stay near our own address */
    prefix = 22;
  if (prefix > 30) {
    set_status("%s is a point-to-point link — nothing to scan", nm_device_get_iface(d));
    return;
  }
  prefix_len = prefix;
  mask = 0xffffffffu << (32 - prefix);
  net = self & mask;
  g_free(iface);
  iface = g_strdup(nm_device_get_ip_iface(d) ? nm_device_get_ip_iface(d) : nm_device_get_iface(d));
  load_vendors();
  if (hosts)
    g_ptr_array_unref(hosts);
  hosts = g_ptr_array_new_with_free_func((GDestroyNotify)host_free);

  /* this machine and the gateway are known without asking */
  LanHost *me = g_new0(LanHost, 1);
  me->ip = ip_str(self);
  me->mac = g_ascii_strdown(nm_device_get_hw_address(d) ? nm_device_get_hw_address(d) : "", -1); /* like the ARP table */
  me->name = g_strdup(g_get_host_name());
  me->vendor = g_strdup(me->mac ? vendor_of(me->mac) : NULL);
  me->self = TRUE;
  g_ptr_array_add(hosts, me);

  g_autoptr(GError) err = NULL;
  g_autoptr(GSocket) sock = g_socket_new(G_SOCKET_FAMILY_IPV4, G_SOCKET_TYPE_DATAGRAM, G_SOCKET_PROTOCOL_UDP, &err);
  if (!sock) {
    set_status("Scan failed: %s", err->message);
    return;
  }
  g_socket_set_blocking(sock, FALSE);
  int sent = 0;
  for (guint32 ip = net + 1; ip < (net | ~mask) && sent < MAX_HOSTS; ip++) {
    if (ip == self)
      continue;
    g_autofree char *s = ip_str(ip);
    g_autoptr(GInetAddress) ia = g_inet_address_new_from_string(s);
    g_autoptr(GSocketAddress) sa = g_inet_socket_address_new(ia, 9); /* discard */
    g_socket_send_to(sock, sa, "", 0, NULL, NULL); /* errors (unreachable) are fine */
    sent++;
  }
  scanning = TRUE;
  g_autofree char *n = ip_str(net);
  set_status("Scanning %s/%u on %s (%d addresses)…", n, prefix, iface, sent);
  NMIPConfig *c = nm_device_get_ip4_config(d);
  g_free(gateway);
  gateway = g_strdup(c ? nm_ip_config_get_gateway(c) : NULL); /* marked when it shows up in the ARP table */
  g_timeout_add(2500, collect, NULL);
}

/* ---------- ports (nmap, unprivileged connect scan) ---------- */

gboolean lan_can_portscan(void) {
  g_autofree char *p = g_find_program_in_path("nmap");
  return p != NULL;
}

static void ports_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  g_autofree char *ip = ud;
  g_autofree char *out = NULL;
  g_subprocess_communicate_utf8_finish(G_SUBPROCESS(src), res, &out, NULL, NULL);
  g_object_unref(src);
  LanHost *h = lan_host(ip);
  if (!h)
    return;
  h->port_scanning = FALSE;
  /* keep the port table: lines from "PORT" on, without nmap's footer */
  GString *t = g_string_new(NULL);
  gboolean in = FALSE;
  g_auto(GStrv) lines = g_strsplit(out ? out : "", "\n", -1);
  for (char **l = lines; *l; l++) {
    if (g_str_has_prefix(*l, "PORT") || g_str_has_prefix(*l, "All ") || g_str_has_prefix(*l, "Not shown"))
      in = TRUE;
    if (g_str_has_prefix(*l, "Nmap done") || g_str_has_prefix(*l, "MAC Address"))
      in = FALSE;
    if (in && **l)
      g_string_append_printf(t, "%s\n", *l);
  }
  g_free(h->ports);
  h->ports = t->len ? g_string_free(t, FALSE) : (g_string_free(t, TRUE), g_strdup("no answer (host down or filtered)\n"));
  app_log(LOG_OK, "Port scan of %s done", ip);
  app_dirty();
}

void lan_portscan(const char *ip) {
  LanHost *h = lan_host(ip);
  if (!h || h->port_scanning)
    return;
  g_autoptr(GError) err = NULL;
  /* -F: 100 common ports; -T4: faster timing; connect scan, so no root */
  GSubprocess *p = g_subprocess_new(G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_SILENCE, &err, "nmap",
                                    "-F", "-T4", "-Pn", "--", ip, NULL);
  if (!p) {
    app_log(LOG_ERR, "nmap: %s", err->message);
    return;
  }
  h->port_scanning = TRUE;
  app_log(LOG_INFO, "Scanning ports of %s (nmap -F)…", ip);
  g_subprocess_communicate_utf8_async(p, NULL, NULL, ports_cb, g_strdup(ip));
  app_dirty();
}
