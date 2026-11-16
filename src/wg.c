#include "wg.h"
#include "app.h"
#include "config.h"
#include "conn.h"
#include "nm.h"
#include <gio/gio.h>
#include <string.h>
#include <sys/socket.h>

/* ---------- import ---------- */

const char *wg_ifname_owner(const char *ifname);

static void added_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  g_autofree char *id = ud;
  g_autoptr(GError) err = NULL;
  g_autoptr(NMRemoteConnection) rc = nm_client_add_connection_finish(NM_CLIENT(src), res, &err);
  if (rc)
    app_log(LOG_OK, "Imported WireGuard connection %s (autoconnect off — c activates it)", id);
  else
    app_log(LOG_ERR, "Importing %s failed: %s", id, err->message);
}

void wg_import(const char *path) {
  g_autofree char *p = g_str_has_prefix(path, "~/") ? g_build_filename(g_get_home_dir(), path + 2, NULL)
                                                     : g_strdup(path);
  g_autoptr(GError) err = NULL;
  g_autoptr(NMConnection) c = nm_conn_wireguard_import(p, &err);
  if (!c) {
    app_log(LOG_ERR, "Import failed: %s", err->message);
    return;
  }
  /* one profile per interface: a second one conflicts, and adding it crashed
   * Ubuntu's netplan-backed NetworkManager 1.46 (assertion, see CLAUDE.md) */
  const char *ifname = nm_connection_get_interface_name(c), *owner = wg_ifname_owner(ifname);
  if (owner) {
    app_log(LOG_WARN, "Not imported: connection “%s” already uses interface %s — delete or rename it first", owner,
            ifname);
    return;
  }
  g_object_set(nm_connection_get_setting_connection(c), NM_SETTING_CONNECTION_AUTOCONNECT, FALSE, NULL);
  nm_client_add_connection_async(net_client(), c, TRUE, NULL, added_cb, g_strdup(nm_connection_get_id(c)));
}

/* ---------- runtime state ---------- */

typedef struct {
  GHashTable *peers; /* public key → WgPeer */
  gint64 asked;      /* monotonic µs of the last request */
  gboolean running;
} WgIface;

static GHashTable *ifaces; /* name → WgIface */
static char *status;
static gboolean failed; /* sudo refused: don't ask again until re-enabled */

static void iface_free(WgIface *w) {
  g_hash_table_unref(w->peers);
  g_free(w);
}

const char *wg_status(void) {
  if (!cfg.wg_sudo)
    return "needs root — enable in settings (o) after adding a sudoers rule";
  return status;
}

typedef struct {
  char *iface;
  GSubprocess *proc;
} DumpReq;

/* wg show dump: interface line, then per peer (tab separated):
 * public-key preshared-key endpoint allowed-ips latest-handshake rx tx keepalive */
static void dump_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  DumpReq *r = ud;
  g_autofree char *out = NULL, *errs = NULL;
  g_autoptr(GError) err = NULL;
  WgIface *w = g_hash_table_lookup(ifaces, r->iface);
  gboolean ok = g_subprocess_communicate_utf8_finish(G_SUBPROCESS(src), res, &out, &errs, &err) &&
                g_subprocess_get_if_exited(r->proc) && g_subprocess_get_exit_status(r->proc) == 0;
  if (w)
    w->running = FALSE;
  if (!ok) {
    g_free(status);
    status = g_strdup_printf("sudo -n wg failed: %s", err ? err->message : errs && *errs ? g_strstrip(errs) : "?");
    app_log(LOG_WARN, "WireGuard handshakes: %s — not asking again until re-enabled in settings", status);
    failed = TRUE;
  } else if (w) {
    g_clear_pointer(&status, g_free);
    g_hash_table_remove_all(w->peers);
    g_auto(GStrv) lines = g_strsplit(out, "\n", -1);
    for (char **l = lines[0] ? lines + 1 : lines; *l; l++) {
      g_auto(GStrv) f = g_strsplit(*l, "\t", -1);
      if (g_strv_length(f) < 8)
        continue;
      WgPeer *p = g_new0(WgPeer, 1);
      p->handshake = g_ascii_strtoll(f[4], NULL, 10);
      p->rx = g_ascii_strtoull(f[5], NULL, 10);
      p->tx = g_ascii_strtoull(f[6], NULL, 10);
      g_hash_table_replace(w->peers, g_strdup(f[0]), p);
    }
  }
  g_object_unref(r->proc);
  g_free(r->iface);
  g_free(r);
  app_dirty();
}

void wg_refresh(const char *iface) {
  if (!cfg.wg_sudo) {
    failed = FALSE; /* re-enabling tries again */
    return;
  }
  if (failed || !iface)
    return;
  if (!ifaces)
    ifaces = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)iface_free);
  WgIface *w = g_hash_table_lookup(ifaces, iface);
  if (!w) {
    w = g_new0(WgIface, 1);
    w->peers = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    g_hash_table_insert(ifaces, g_strdup(iface), w);
  }
  gint64 now = g_get_monotonic_time();
  if (w->running || (w->asked && now - w->asked < 5 * G_USEC_PER_SEC))
    return;
  w->asked = now;
  g_autoptr(GError) err = NULL;
  /* -n: never prompt; fails unless a sudoers rule allows it without a password */
  GSubprocess *p = g_subprocess_new(G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_PIPE |
                                    G_SUBPROCESS_FLAGS_STDIN_INHERIT, &err,
                                    "sudo", "-n", "/usr/bin/wg", "show", iface, "dump", NULL);
  if (!p) {
    g_free(status);
    status = g_strdup(err->message);
    failed = TRUE;
    return;
  }
  DumpReq *r = g_new0(DumpReq, 1);
  r->iface = g_strdup(iface);
  r->proc = p;
  w->running = TRUE;
  g_subprocess_communicate_utf8_async(p, NULL, NULL, dump_cb, r);
}

const WgPeer *wg_peer(const char *iface, const char *pubkey) {
  WgIface *w = ifaces && iface ? g_hash_table_lookup(ifaces, iface) : NULL;
  return w && pubkey ? g_hash_table_lookup(w->peers, pubkey) : NULL;
}


/* ---------- keys (wireguard-tools; libnm has no Curve25519) ---------- */

static char *wg_tool(const char *cmd, const char *input, GError **err) {
  g_autoptr(GSubprocess) p = g_subprocess_new(G_SUBPROCESS_FLAGS_STDIN_PIPE | G_SUBPROCESS_FLAGS_STDOUT_PIPE |
                                              G_SUBPROCESS_FLAGS_STDERR_SILENCE, err, "wg", cmd, NULL);
  g_autofree char *out = NULL;
  if (!p || !g_subprocess_communicate_utf8(p, input, NULL, &out, NULL, err))
    return NULL;
  if (!g_subprocess_get_successful(p) || !out) {
    g_set_error(err, G_IO_ERROR, G_IO_ERROR_FAILED, "wg %s failed", cmd);
    return NULL;
  }
  return g_strdup(g_strstrip(out));
}

/* {private, public} key pair in a worker thread: a given private key is
 * only derived, NULL generates a new one */
static void keys_thread(GTask *t, gpointer src, gpointer data, GCancellable *c) {
  (void)src, (void)c;
  GError *err = NULL;
  g_autofree char *priv = data ? g_strdup(data) : wg_tool("genkey", NULL, &err);
  char *pub = priv ? wg_tool("pubkey", priv, &err) : NULL;
  if (!pub) {
    g_task_return_error(t, err);
    return;
  }
  char **pair = g_new0(char *, 3);
  pair[0] = g_steal_pointer(&priv);
  pair[1] = pub;
  g_task_return_pointer(t, pair, (GDestroyNotify)g_strfreev);
}

static void wg_keys_async(const char *priv, GAsyncReadyCallback cb, gpointer ud) {
  GTask *t = g_task_new(NULL, NULL, cb, ud);
  g_task_set_task_data(t, g_strdup(priv), g_free);
  g_task_run_in_thread(t, keys_thread);
  g_object_unref(t);
}

/* ---------- create ---------- */

const char *wg_ifname_owner(const char *ifname) {
  const GPtrArray *all = nm_client_get_connections(net_client());
  for (guint i = 0; all && i < all->len; i++)
    if (g_strcmp0(nm_connection_get_interface_name(all->pdata[i]), ifname) == 0)
      return nm_connection_get_id(all->pdata[i]);
  return NULL;
}

static gboolean bad(GError **err, const char *what, const char *value) {
  g_set_error(err, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Invalid %s: %s", what, value);
  return FALSE;
}

static void created_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  g_autofree char *id = ud;
  g_autoptr(GError) err = NULL;
  g_autoptr(NMRemoteConnection) rc = nm_client_add_connection_finish(NM_CLIENT(src), res, &err);
  if (rc)
    app_log(LOG_OK, "Created WireGuard connection %s (autoconnect off — c activates it)", id);
  else
    app_log(LOG_ERR, "Creating %s failed: %s", id, err->message);
}

static NMWireGuardPeer *build_peer(const WgNew *n, GError **err) {
  NMWireGuardPeer *p = nm_wireguard_peer_new();
  gboolean ok = nm_wireguard_peer_set_public_key(p, n->peer_key, FALSE) ||
                bad(err, "peer public key (44 base64 characters)", n->peer_key);
  if (ok && n->endpoint && *n->endpoint) {
    ok = nm_wireguard_peer_set_endpoint(p, n->endpoint, FALSE) || bad(err, "endpoint (host:port)", n->endpoint);
    nm_wireguard_peer_set_persistent_keepalive(p, 25); /* keeps NAT mappings open */
  }
  g_auto(GStrv) ips = g_regex_split_simple("[,\\s]+", n->allowed_ips ? n->allowed_ips : "", 0, 0);
  for (char **ip = ips; ok && *ip; ip++)
    ok = !**ip || nm_wireguard_peer_append_allowed_ip(p, *ip, FALSE) || bad(err, "allowed IP", *ip);
  if (!ok) {
    nm_wireguard_peer_unref(p);
    return NULL;
  }
  nm_wireguard_peer_seal(p);
  return p;
}

typedef struct {
  NMConnection *c;
  WgCreated done;
} Create;

static void keys_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  (void)src;
  Create *cr = ud;
  const char *id = nm_connection_get_id(cr->c);
  g_autoptr(GError) err = NULL;
  g_auto(GStrv) pair = g_task_propagate_pointer(G_TASK(res), &err);
  if (pair) {
    /* system-owned: stored by NetworkManager */
    g_object_set(nm_connection_get_setting(cr->c, NM_TYPE_SETTING_WIREGUARD), NM_SETTING_WIREGUARD_PRIVATE_KEY,
                 pair[0], NULL);
    nm_client_add_connection_async(net_client(), cr->c, TRUE, NULL, created_cb, g_strdup(id));
    cr->done(id, pair[1]);
  } else {
    app_log(LOG_ERR, "Creating %s failed: %s", id, err->message);
  }
  g_object_unref(cr->c);
  g_free(cr);
}

gboolean wg_create(const WgNew *n, WgCreated done, GError **err) {
  if (!nm_utils_is_valid_iface_name(n->ifname, NULL) || strlen(n->ifname) > 15)
    return bad(err, "interface name (1–15 characters, no spaces or slashes)", n->ifname);
  if (wg_ifname_owner(n->ifname))
    return bad(err, "interface name, already used by", wg_ifname_owner(n->ifname));

  g_autoptr(NMConnection) c = nm_simple_connection_new();
  NMSetting *s = nm_setting_connection_new();
  g_autofree char *uuid = nm_utils_uuid_generate();
  g_object_set(s, NM_SETTING_CONNECTION_ID, n->ifname, NM_SETTING_CONNECTION_UUID, uuid,
               NM_SETTING_CONNECTION_TYPE, NM_SETTING_WIREGUARD_SETTING_NAME, NM_SETTING_CONNECTION_INTERFACE_NAME,
               n->ifname, NM_SETTING_CONNECTION_AUTOCONNECT, FALSE, NULL);
  nm_connection_add_setting(c, s);

  /* addresses: IPv4 and IPv6 in one list; a family without any is disabled */
  GString *v4 = g_string_new(NULL), *v6 = g_string_new(NULL);
  g_auto(GStrv) addrs = g_regex_split_simple("[,\\s]+", n->addresses, 0, 0);
  for (char **a = addrs; *a; a++)
    if (**a)
      g_string_append_printf(strchr(*a, ':') ? v6 : v4, "%s ", *a);
  g_autofree char *v4s = g_string_free(v4, FALSE), *v6s = g_string_free(v6, FALSE);
  if (!*v4s && !*v6s)
    return bad(err, "addresses", "none given");
  NMSettingIPConfig *ip4 = conn_ip(c, AF_INET), *ip6 = conn_ip(c, AF_INET6);
  if (!conn_set_addresses(c, AF_INET, v4s, err) || !conn_set_addresses(c, AF_INET6, v6s, err))
    return FALSE;
  g_object_set(ip4, NM_SETTING_IP_CONFIG_METHOD, *v4s ? "manual" : "disabled", NULL);
  g_object_set(ip6, NM_SETTING_IP_CONFIG_METHOD, *v6s ? "manual" : "disabled", NULL);

  NMWireGuardPeer *peer = NULL;
  if (n->peer_key && *n->peer_key && !(peer = build_peer(n, err)))
    return FALSE;
  NMSetting *w = nm_setting_wireguard_new();
  if (peer) {
    nm_setting_wireguard_append_peer(NM_SETTING_WIREGUARD(w), peer);
    nm_wireguard_peer_unref(peer);
  }
  nm_connection_add_setting(c, w);
  if (!nm_connection_verify(c, err))
    return FALSE;
  Create *cr = g_new0(Create, 1);
  cr->c = g_steal_pointer(&c);
  cr->done = done;
  wg_keys_async(NULL, keys_cb, cr);
  return TRUE;
}

/* ---------- own public key (from the stored private key) ---------- */

static GHashTable *pubkeys; /* uuid → public key, "" = not readable */

static void pubkey_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  (void)src;
  g_auto(GStrv) pair = g_task_propagate_pointer(G_TASK(res), NULL);
  g_hash_table_replace(pubkeys, ud, g_strdup(pair ? pair[1] : ""));
  app_dirty();
}

static void secrets_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  g_autofree char *uuid = ud;
  g_autoptr(GVariant) v = nm_remote_connection_get_secrets_finish(NM_REMOTE_CONNECTION(src), res, NULL);
  g_autoptr(GVariant) w = v ? g_variant_lookup_value(v, NM_SETTING_WIREGUARD_SETTING_NAME, NULL) : NULL;
  const char *priv = NULL;
  if (w && g_variant_lookup(w, NM_SETTING_WIREGUARD_PRIVATE_KEY, "&s", &priv)) {
    wg_keys_async(priv, pubkey_cb, g_steal_pointer(&uuid));
    return;
  }
  g_hash_table_replace(pubkeys, g_steal_pointer(&uuid), g_strdup(""));
  app_dirty();
}

const char *wg_own_pubkey(NMRemoteConnection *rc) {
  const char *uuid = nm_connection_get_uuid(NM_CONNECTION(rc));
  if (!pubkeys)
    pubkeys = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
  if (!g_hash_table_contains(pubkeys, uuid)) {
    g_hash_table_insert(pubkeys, g_strdup(uuid), NULL); /* pending */
    nm_remote_connection_get_secrets_async(rc, NM_SETTING_WIREGUARD_SETTING_NAME, NULL, secrets_cb, g_strdup(uuid));
  }
  return g_hash_table_lookup(pubkeys, uuid);
}

/* ---------- peers of a saved connection ---------- */

static NMSettingWireGuard *wg_setting(NMConnection *c) {
  return NM_SETTING_WIREGUARD(nm_connection_get_setting(c, NM_TYPE_SETTING_WIREGUARD));
}

/* Peer changes save the secrets explicitly: NetworkManager normally keeps
 * stored secrets when an update omits them, but for WireGuard it dropped
 * all of them (private key included) after a peer was removed. So: read
 * the secrets, put them into the copy while it still has every peer, then
 * change the peers and save. Without readable secrets nothing is saved. */

typedef struct {
  char *key;             /* public key of the peer to replace or remove; NULL = append */
  gboolean remove;
  NMWireGuardPeer *peer; /* new peer (sealed), NULL when removing */
} PeerOp;

static void peer_op_free(PeerOp *op) {
  if (op->peer)
    nm_wireguard_peer_unref(op->peer);
  g_free(op->key);
  g_free(op);
}

/* position of a peer by public key: indexes shift when peers change meanwhile */
static int peer_index(NMSettingWireGuard *s, const char *key) {
  for (guint i = 0; key && i < nm_setting_wireguard_get_peers_len(s); i++)
    if (g_strcmp0(nm_wireguard_peer_get_public_key(nm_setting_wireguard_get_peer(s, i)), key) == 0)
      return (int)i;
  return -1;
}

static void peer_secrets_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  PeerOp *op = ud;
  NMRemoteConnection *rc = NM_REMOTE_CONNECTION(src);
  const char *id = nm_connection_get_id(NM_CONNECTION(rc));
  g_autoptr(GError) err = NULL;
  g_autoptr(GVariant) secrets = nm_remote_connection_get_secrets_finish(rc, res, &err);
  g_autoptr(NMConnection) c = nm_simple_connection_new_clone(NM_CONNECTION(rc));
  if (!secrets || !nm_connection_update_secrets(c, NM_SETTING_WIREGUARD_SETTING_NAME, secrets, &err)) {
    app_log(LOG_ERR, "%s: peers not changed — reading the stored keys failed: %s", id, err ? err->message : "?");
    peer_op_free(op);
    return;
  }
  NMSettingWireGuard *s = wg_setting(c);
  int idx = peer_index(s, op->key);
  if (op->key && idx < 0) {
    app_log(LOG_WARN, "%s: peers not changed — that peer was changed or removed meanwhile", id);
    peer_op_free(op);
    return;
  }
  if (op->remove) {
    nm_setting_wireguard_remove_peer(s, idx);
  } else if (idx >= 0) {
    /* keep the stored preshared key of the peer being edited */
    NMWireGuardPeer *old = nm_setting_wireguard_get_peer(s, idx);
    NMWireGuardPeer *p = nm_wireguard_peer_new_clone(op->peer, FALSE);
    nm_wireguard_peer_set_preshared_key(p, nm_wireguard_peer_get_preshared_key(old), FALSE);
    nm_wireguard_peer_set_preshared_key_flags(p, nm_wireguard_peer_get_preshared_key_flags(old));
    nm_wireguard_peer_seal(p);
    nm_setting_wireguard_set_peer(s, p, idx);
    nm_wireguard_peer_unref(p);
  } else {
    nm_setting_wireguard_append_peer(s, op->peer);
  }
  if (!conn_save(rc, c, TRUE, &err))
    app_log(LOG_ERR, "%s: peers not changed: %s", id, err->message);
  peer_op_free(op);
}

static void peer_op_start(NMRemoteConnection *rc, PeerOp *op) {
  nm_remote_connection_get_secrets_async(rc, NM_SETTING_WIREGUARD_SETTING_NAME, NULL, peer_secrets_cb, op);
}

/* key NULL adds. Input is checked now; the save follows asynchronously */
gboolean wg_peer_set(NMRemoteConnection *rc, const char *key, const WgPeerSpec *spec, GError **err) {
  NMSettingWireGuard *s = wg_setting(NM_CONNECTION(rc));
  if (!s)
    return bad(err, "connection", "not WireGuard");
  int idx = peer_index(s, key);
  if (key && idx < 0)
    return bad(err, "peer (changed or removed meanwhile)", key);
  NMWireGuardPeer *p = nm_wireguard_peer_new();
  gboolean ok = nm_wireguard_peer_set_public_key(p, spec->public_key, FALSE) ||
                bad(err, "peer public key (44 base64 characters)", spec->public_key);
  for (guint i = 0; ok && i < nm_setting_wireguard_get_peers_len(s); i++)
    if ((int)i != idx &&
        g_strcmp0(nm_wireguard_peer_get_public_key(nm_setting_wireguard_get_peer(s, i)), spec->public_key) == 0) {
      char n[16];
      g_snprintf(n, sizeof n, "%u", i + 1);
      ok = bad(err, "peer public key, already used by peer", n);
    }
  if (ok)
    ok = nm_wireguard_peer_set_endpoint(p, spec->endpoint && *spec->endpoint ? spec->endpoint : NULL, FALSE) ||
         bad(err, "endpoint (host:port)", spec->endpoint);
  guint64 ka = 0;
  if (ok && spec->keepalive && *spec->keepalive &&
      !g_ascii_string_to_unsigned(spec->keepalive, 10, 0, 65535, &ka, NULL))
    ok = bad(err, "keepalive (seconds, 0 = off)", spec->keepalive);
  nm_wireguard_peer_set_persistent_keepalive(p, (guint16)ka);
  g_auto(GStrv) ips = g_regex_split_simple("[,\\s]+", spec->allowed_ips ? spec->allowed_ips : "", 0, 0);
  for (char **ip = ips; ok && *ip; ip++)
    ok = !**ip || nm_wireguard_peer_append_allowed_ip(p, *ip, FALSE) || bad(err, "allowed IP", *ip);
  if (!ok) {
    nm_wireguard_peer_unref(p);
    return FALSE;
  }
  nm_wireguard_peer_seal(p);
  PeerOp *op = g_new0(PeerOp, 1);
  op->key = g_strdup(key);
  op->peer = p;
  peer_op_start(rc, op);
  return TRUE;
}

gboolean wg_peer_remove(NMRemoteConnection *rc, const char *key, GError **err) {
  NMSettingWireGuard *s = wg_setting(NM_CONNECTION(rc));
  if (!s || peer_index(s, key) < 0)
    return bad(err, "peer (changed or removed meanwhile)", key);
  PeerOp *op = g_new0(PeerOp, 1);
  op->key = g_strdup(key);
  op->remove = TRUE;
  peer_op_start(rc, op);
  return TRUE;
}
