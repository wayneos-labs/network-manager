#include "diag.h"
#include "app.h"
#include "nm.h"
#include <gio/gio.h>
#include <string.h>

typedef struct {
  DiagRun pub;
  GCancellable *cancel;
  GSubprocess *proc; /* ping / mtr */
  gboolean eof, exited, exit_ok; /* ping / mtr: summarize once both output and process are done */
  char *exit_msg;
  int pending;       /* outstanding async parts (DNS, public IP) */
  gint64 started;
} Run;

static Run runs[D_COUNT] = {
  [D_PING] = {.pub = {"Ping", "Host or address to ping (30 packets, every 0.5 s):", "1.1.1.1"}},
  [D_MTR] = {.pub = {"Traceroute (mtr)", "Host or address to trace (5 rounds per hop):", "1.1.1.1"}},
  [D_DNS] = {.pub = {"DNS lookup", "Name to resolve (A/AAAA, MX, NS, TXT) or an address (reverse):", "example.com"}},
  [D_PORT] = {.pub = {"Port check", "host:port to connect to (TCP), e.g. example.com:443:", "example.com:443"}},
  [D_CONN] = {.pub = {"Connectivity / captive portal", NULL, NULL}},
  [D_PUBIP] = {.pub = {"Public IP", NULL, NULL}},
};

const DiagRun *diag_get(DiagTool t) { return &runs[t].pub; }

/* a restart cancels the old run's operations: their callbacks see this */
static gboolean cancelled(const GError *err) { return g_error_matches(err, G_IO_ERROR, G_IO_ERROR_CANCELLED); }

static double ms_since(Run *r) { return (g_get_monotonic_time() - r->started) / 1000.0; }

G_GNUC_PRINTF(2, 3)
static void out(Run *r, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  g_string_append_vprintf(r->pub.out, fmt, ap);
  va_end(ap);
  g_string_append_c(r->pub.out, '\n');
  app_dirty();
}

static void finish(Run *r, DiagState st, const char *summary) {
  r->pub.state = st;
  g_free(r->pub.summary);
  r->pub.summary = g_strdup(summary);
  g_clear_object(&r->proc);
  app_log(st == DS_OK ? LOG_OK : LOG_WARN, "%s %s: %s", r->pub.name, r->pub.target ? r->pub.target : "", summary);
  app_dirty();
}

/* ---------- ping / mtr: stream the command's output ---------- */

static char *match1(const char *text, const char *re) {
  g_autoptr(GMatchInfo) m = NULL;
  g_autoptr(GRegex) rx = g_regex_new(re, G_REGEX_MULTILINE, 0, NULL);
  return g_regex_match(rx, text, 0, &m) ? g_match_info_fetch(m, 1) : NULL;
}

/* the exit and the last output lines arrive in either order: ping and mtr
 * print their statistics / table right before exiting */
static void proc_check(Run *r) {
  if (!r->eof || !r->exited || r->pub.state != DS_RUNNING)
    return;
  gboolean ok = r->exit_ok;
  const char *text = r->pub.out->str;
  if (r == &runs[D_PING]) {
    g_autofree char *loss = match1(text, "(\\d+(?:\\.\\d+)?)% packet loss");
    g_autofree char *avg = match1(text, "= [\\d.]+/([\\d.]+)/");
    g_autofree char *s = avg ? g_strdup_printf("avg %s ms · %s%% loss", avg, loss ? loss : "?")
                             : g_strdup_printf("no replies%s", loss ? "" : " (name or network error)");
    finish(r, avg ? DS_OK : DS_FAIL, s);
  } else {
    /* hop lines: " 8.|-- host  Loss% Snt Last Avg …"; the last one is the destination */
    g_autoptr(GRegex) hop = g_regex_new("^\\s*\\d+\\.\\|--\\s+.*?\\s+([\\d.]+)%\\s+\\d+\\s+[\\d.]+\\s+([\\d.]+)",
                                        G_REGEX_MULTILINE, 0, NULL);
    g_autoptr(GMatchInfo) m = NULL;
    int hops = 0;
    g_autofree char *loss = NULL, *avg = NULL;
    for (g_regex_match(hop, text, 0, &m); g_match_info_matches(m); g_match_info_next(m, NULL)) {
      hops++;
      g_free(loss);
      g_free(avg);
      loss = g_match_info_fetch(m, 1);
      avg = g_match_info_fetch(m, 2);
    }
    g_autofree char *s = hops ? g_strdup_printf("%d hops · last avg %s ms · %s%% loss", hops, avg, loss)
                              : g_strdup("no hops");
    finish(r, ok && hops ? DS_OK : DS_FAIL, ok || !r->exit_msg ? s : r->exit_msg);
  }
}

static void proc_done(GObject *src, GAsyncResult *res, gpointer ud) {
  Run *r = ud;
  g_autoptr(GError) err = NULL;
  gboolean ok = g_subprocess_wait_check_finish(G_SUBPROCESS(src), res, &err);
  if (G_SUBPROCESS(src) != r->proc)
    return; /* stopped or restarted: that run is already finished */
  r->exited = TRUE;
  r->exit_ok = ok;
  g_free(r->exit_msg);
  r->exit_msg = err ? g_strdup(err->message) : NULL;
  proc_check(r);
}

static void read_line(GDataInputStream *in, Run *r);

static void line_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  Run *r = ud;
  GDataInputStream *in = G_DATA_INPUT_STREAM(src);
  g_autoptr(GError) err = NULL;
  g_autofree char *line = g_data_input_stream_read_line_finish_utf8(in, res, NULL, &err);
  if (!line || cancelled(err)) {
    g_object_unref(in);
    if (!cancelled(err)) { /* end of output (or a read error): this run's reader is done */
      r->eof = TRUE;
      proc_check(r);
    }
    return;
  }
  out(r, "%s", line);
  if (r == &runs[D_PING]) { /* graph points: a reply time, or a loss (needs -O) */
    g_autofree char *ms = match1(line, "time=([\\d.]+) ms");
    double v = ms ? g_ascii_strtod(ms, NULL) : strstr(line, "no answer yet") ? -1 : -2;
    if (v > -2)
      g_array_append_val(r->pub.values, v);
  }
  read_line(in, r);
}

static void read_line(GDataInputStream *in, Run *r) {
  g_data_input_stream_read_line_async(in, G_PRIORITY_DEFAULT, r->cancel, line_cb, r);
}

static void spawn(Run *r, const char *const *argv) {
  g_autoptr(GError) err = NULL;
  r->proc = g_subprocess_newv(argv, G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_MERGE, &err);
  if (!r->proc) {
    out(r, "%s", err->message);
    finish(r, DS_FAIL, err->message);
    return;
  }
  r->eof = r->exited = FALSE;
  GDataInputStream *in = g_data_input_stream_new(g_subprocess_get_stdout_pipe(r->proc));
  read_line(in, r);
  g_subprocess_wait_check_async(r->proc, NULL, proc_done, r);
}

/* ---------- DNS ---------- */

static void part_done(Run *r) {
  if (--r->pending > 0)
    return;
  /* count result lines (indented); the first may start the output */
  const char *str = r->pub.out->str;
  int n = g_str_has_prefix(str, "  ");
  for (const char *p = str; (p = strstr(p, "\n  ")); p++)
    n++;
  g_autofree char *s = g_strdup_printf("%d records · %.0f ms", n, ms_since(r));
  finish(r, n ? DS_OK : DS_FAIL, n ? s : "nothing found");
}

static void names_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  Run *r = ud;
  g_autoptr(GError) err = NULL;
  GList *addrs = g_resolver_lookup_by_name_finish(G_RESOLVER(src), res, &err);
  if (cancelled(err))
    return;
  out(r, "A / AAAA:%s", addrs ? "" : "  —");
  for (GList *l = addrs; l; l = l->next) {
    g_autofree char *a = g_inet_address_to_string(l->data);
    out(r, "  %s", a);
  }
  g_resolver_free_addresses(addrs);
  part_done(r);
}

static void reverse_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  Run *r = ud;
  g_autoptr(GError) err = NULL;
  g_autofree char *name = g_resolver_lookup_by_address_finish(G_RESOLVER(src), res, &err);
  if (cancelled(err))
    return;
  out(r, "Reverse (PTR):%s", name ? "" : "  —");
  if (name)
    out(r, "  %s", name);
  part_done(r);
}

static const struct { GResolverRecordType type; const char *name; } record_types[] = {
  {G_RESOLVER_RECORD_MX, "MX"}, {G_RESOLVER_RECORD_NS, "NS"}, {G_RESOLVER_RECORD_TXT, "TXT"}};

static void records_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  Run *r = ud;
  g_autoptr(GError) err = NULL;
  GList *recs = g_resolver_lookup_records_finish(G_RESOLVER(src), res, &err);
  if (cancelled(err))
    return;
  for (GList *l = recs; l; l = l->next) {
    GVariant *v = l->data;
    if (g_variant_is_of_type(v, G_VARIANT_TYPE("(qs)"))) {
      guint16 prio;
      const char *host;
      g_variant_get(v, "(q&s)", &prio, &host);
      out(r, "  MX %u %s", prio, host);
    } else if (g_variant_is_of_type(v, G_VARIANT_TYPE("(s)"))) {
      const char *host;
      g_variant_get(v, "(&s)", &host);
      out(r, "  NS %s", host);
    } else if (g_variant_is_of_type(v, G_VARIANT_TYPE("(as)"))) {
      g_autoptr(GVariant) parts = g_variant_get_child_value(v, 0);
      GString *t = g_string_new(NULL);
      for (gsize i = 0; i < g_variant_n_children(parts); i++) {
        g_autoptr(GVariant) c = g_variant_get_child_value(parts, i);
        g_string_append(t, g_variant_get_string(c, NULL));
      }
      g_autofree char *ts = g_string_free(t, FALSE);
      out(r, "  TXT %s", ts);
    }
  }
  g_list_free_full(recs, (GDestroyNotify)g_variant_unref);
  part_done(r);
}

static void dns(Run *r) {
  GResolver *res = g_resolver_get_default();
  g_autoptr(GInetAddress) ip = g_inet_address_new_from_string(r->pub.target);
  if (ip) {
    r->pending = 1;
    g_resolver_lookup_by_address_async(res, ip, r->cancel, reverse_cb, r);
  } else {
    r->pending = 1 + G_N_ELEMENTS(record_types);
    g_resolver_lookup_by_name_async(res, r->pub.target, r->cancel, names_cb, r);
    for (guint i = 0; i < G_N_ELEMENTS(record_types); i++)
      g_resolver_lookup_records_async(res, r->pub.target, record_types[i].type, r->cancel, records_cb, r);
  }
  g_object_unref(res);
}

/* ---------- port check ---------- */

static void connected_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  Run *r = ud;
  g_autoptr(GError) err = NULL;
  g_autoptr(GSocketConnection) c = g_socket_client_connect_to_host_finish(G_SOCKET_CLIENT(src), res, &err);
  if (cancelled(err))
    return;
  if (!c) {
    out(r, "%s", err->message);
    finish(r, DS_FAIL, g_error_matches(err, G_IO_ERROR, G_IO_ERROR_TIMED_OUT) ? "no answer (filtered?)"
                     : g_error_matches(err, G_IO_ERROR, G_IO_ERROR_CONNECTION_REFUSED) ? "closed (refused)"
                                                                                          : "failed");
    return;
  }
  g_autoptr(GSocketAddress) remote = g_socket_connection_get_remote_address(c, NULL);
  g_autofree char *addr = remote ? g_socket_connectable_to_string(G_SOCKET_CONNECTABLE(remote)) : g_strdup("?");
  double ms = ms_since(r);
  out(r, "Connected to %s in %.0f ms", addr, ms);
  g_autofree char *s = g_strdup_printf("open · %.0f ms", ms);
  finish(r, DS_OK, s);
}

static void port(Run *r) {
  g_autoptr(GSocketClient) c = g_socket_client_new();
  g_socket_client_set_timeout(c, 5);
  out(r, "Connecting to %s (TCP, 5 s timeout)…", r->pub.target);
  g_socket_client_connect_to_host_async(c, r->pub.target, 0, r->cancel, connected_cb, r);
}

/* ---------- connectivity (NetworkManager's check: detects captive portals) ---------- */

static void conn_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  Run *r = ud;
  g_autoptr(GError) err = NULL;
  NMConnectivityState c = nm_client_check_connectivity_finish(NM_CLIENT(src), res, &err);
  if (cancelled(err))
    return;
  if (err) {
    out(r, "%s", err->message);
    finish(r, DS_FAIL, "check failed");
    return;
  }
  const char *uri = nm_client_connectivity_check_get_uri(NM_CLIENT(src));
  switch (c) {
  case NM_CONNECTIVITY_FULL:
    out(r, "Full internet access (%.0f ms).", ms_since(r));
    finish(r, DS_OK, "online");
    break;
  case NM_CONNECTIVITY_PORTAL:
    out(r, "A captive portal intercepts the connection (hotel, train or café login page).");
    out(r, "Open %s in a browser to get the login page.", uri ? uri : "any http:// page");
    finish(r, DS_FAIL, "captive portal — log in via a browser");
    break;
  case NM_CONNECTIVITY_LIMITED:
    out(r, "Connected to a network, but the internet is not reachable.");
    finish(r, DS_FAIL, "limited (no internet)");
    break;
  case NM_CONNECTIVITY_NONE:
    out(r, "No network connection.");
    finish(r, DS_FAIL, "no network");
    break;
  default:
    out(r, "NetworkManager could not tell (check disabled or not answered).");
    finish(r, DS_FAIL, "unknown");
  }
}

static void connectivity(Run *r) {
  NMClient *c = net_client();
  if (!c || !net_running()) {
    finish(r, DS_FAIL, "NetworkManager is not running");
    return;
  }
  if (!nm_client_connectivity_check_get_available(c) || !nm_client_connectivity_check_get_enabled(c)) {
    out(r, "NetworkManager's connectivity check is %s, so portals are not detected.",
        nm_client_connectivity_check_get_available(c) ? "switched off" : "not configured");
    finish(r, DS_FAIL, "check not available");
    return;
  }
  out(r, "Asking NetworkManager to check %s…", nm_client_connectivity_check_get_uri(c));
  nm_client_check_connectivity_async(c, r->cancel, conn_cb, r);
}

/* ---------- public IP (asks ipify.org and ipinfo.io) ---------- */

typedef struct {
  Run *r;
  const char *what;
} Part;

static void curl_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  Part *p = ud;
  Run *r = p->r;
  g_autofree char *body = NULL;
  g_autoptr(GError) err = NULL;
  gboolean ok = g_subprocess_communicate_utf8_finish(G_SUBPROCESS(src), res, &body, NULL, &err) &&
                g_subprocess_get_successful(G_SUBPROCESS(src)) && body && *body;
  gboolean stale = cancelled(err);
  if (!stale) {
    if (!ok) {
      out(r, "%s:  —", p->what);
    } else if (g_str_equal(p->what, "Location")) {
      /* flat JSON from ipinfo.io: pick the readable fields */
      static const char *keys[] = {"city", "region", "country", "org", "timezone"};
      for (guint i = 0; i < G_N_ELEMENTS(keys); i++) {
        g_autofree char *re = g_strdup_printf("\"%s\":\\s*\"([^\"]*)\"", keys[i]);
        g_autofree char *v = match1(body, re);
        if (v)
          out(r, "  %-9s %s", keys[i], v);
      }
    } else {
      out(r, "%s:  %s", p->what, g_strstrip(body));
    }
    if (ok && g_str_equal(p->what, "IPv4")) {
      g_free(r->pub.summary);
      r->pub.summary = g_strdup(g_strstrip(body));
    }
  }
  g_object_unref(src);
  g_free(p);
  if (!stale && --r->pending == 0) {
    g_autofree char *s = g_strdup(r->pub.summary ? r->pub.summary : "no answer");
    finish(r, r->pub.summary ? DS_OK : DS_FAIL, s);
  }
}

static void curl(Run *r, const char *what, const char *const *argv) {
  g_autoptr(GError) err = NULL;
  GSubprocess *p = g_subprocess_newv(argv, G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_SILENCE, &err);
  if (!p) {
    out(r, "%s: %s", what, err->message);
    r->pending--;
    return;
  }
  Part *part = g_new0(Part, 1);
  part->r = r;
  part->what = what;
  g_subprocess_communicate_utf8_async(p, NULL, r->cancel, curl_cb, part);
}

static void pubip(Run *r) {
  static const char *v4[] = {"curl", "-s", "-4", "--max-time", "6", "https://api.ipify.org", NULL};
  static const char *v6[] = {"curl", "-s", "-6", "--max-time", "6", "https://api64.ipify.org", NULL};
  static const char *geo[] = {"curl", "-s", "--max-time", "6", "https://ipinfo.io/json", NULL};
  g_clear_pointer(&r->pub.summary, g_free);
  out(r, "Asking api.ipify.org and ipinfo.io (they see this address)…");
  r->pending = 3;
  curl(r, "IPv4", v4);
  curl(r, "IPv6", v6);
  curl(r, "Location", geo);
  if (r->pending == 0)
    finish(r, DS_FAIL, "curl missing");
}

/* ---------- control ---------- */

void diag_stop(DiagTool t) {
  Run *r = &runs[t];
  if (r->pub.state != DS_RUNNING)
    return;
  g_cancellable_cancel(r->cancel);
  if (r->proc)
    g_subprocess_force_exit(r->proc);
  out(r, "(stopped)");
  finish(r, DS_FAIL, "stopped");
}

void diag_run(DiagTool t, const char *target) {
  Run *r = &runs[t];
  diag_stop(t);
  if (r->cancel) /* finished runs may still have a reader or curl going: cut them off */
    g_cancellable_cancel(r->cancel);
  g_clear_object(&r->cancel);
  r->cancel = g_cancellable_new();
  g_free(r->pub.target);
  r->pub.target = target ? g_strstrip(g_strdup(target)) : NULL;
  if (!r->pub.out)
    r->pub.out = g_string_new(NULL);
  g_string_truncate(r->pub.out, 0);
  if (!r->pub.values)
    r->pub.values = g_array_new(FALSE, FALSE, sizeof(double));
  g_array_set_size(r->pub.values, 0);
  g_clear_pointer(&r->pub.summary, g_free);
  r->pub.state = DS_RUNNING;
  r->started = g_get_monotonic_time();
  /* argv, not a shell: the target can't inject options past "--" */
  switch (t) {
  case D_PING: {
    /* -O reports lost packets, so the graph can mark them */
    const char *argv[] = {"ping", "-c", "30", "-i", "0.5", "-O", "-n", "-W", "2", "--", r->pub.target, NULL};
    spawn(r, argv);
    break;
  }
  case D_MTR: {
    const char *argv[] = {"mtr", "--report", "--report-wide", "--show-ips", "-c", "5", "--", r->pub.target, NULL};
    out(r, "Tracing — about 10 seconds…");
    spawn(r, argv);
    break;
  }
  case D_DNS: dns(r); break;
  case D_PORT: port(r); break;
  case D_CONN: connectivity(r); break;
  case D_PUBIP: pubip(r); break;
  default: break;
  }
  app_dirty();
}
