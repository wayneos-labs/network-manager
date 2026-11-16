#pragma once
#include <NetworkManager.h>

/* Import a wg-quick .conf (~ expanded) as a saved connection named after
 * the file, with autoconnect off so a full-tunnel config doesn't take over
 * routing on import. */
void wg_import(const char *path);

/* Per-peer runtime state needs CAP_NET_ADMIN: read with `sudo -n wg show
 * <iface> dump` when enabled in the settings (needs a sudoers rule).
 * wg_refresh() is cheap to call often: it asks at most every 5 s. */
typedef struct {
  gint64 handshake; /* unix time, 0 = never */
  guint64 rx, tx;
} WgPeer;

void wg_refresh(const char *iface);
const WgPeer *wg_peer(const char *iface, const char *pubkey); /* NULL = unknown */
const char *wg_status(void); /* why per-peer data is missing, or NULL */
gboolean wg_iface_bytes(const char *iface, guint64 *rx, guint64 *tx); /* from sysfs, no root */

/* id of the connection using this interface name, or NULL */
const char *wg_ifname_owner(const char *ifname);

/* new connection with a fresh key pair, autoconnect off; peer optional
 * (empty peer_key). Lists are comma separated. On success *pubkey is this
 * side's public key (for the peer's config) and the add runs async. */
typedef struct {
  const char *ifname, *addresses, *peer_key, *endpoint, *allowed_ips;
} WgNew;
gboolean wg_create(const WgNew *n, char **pubkey, GError **err);
char *wg_genkey(GError **err);
char *wg_pubkey(const char *privkey, GError **err);
/* this side's public key, derived from the stored private key; NULL while
 * loading, "" if not readable */
const char *wg_own_pubkey(NMRemoteConnection *rc);

/* peers of a saved WireGuard connection; saved and applied right away
 * (when NetworkManager can't apply live, reconnecting does) */
typedef struct {
  const char *public_key, *endpoint, *allowed_ips, *keepalive; /* endpoint/keepalive may be empty */
} WgPeerSpec;
gboolean wg_peer_set(NMRemoteConnection *rc, int idx, const WgPeerSpec *spec, GError **err); /* idx -1 = add */
gboolean wg_peer_remove(NMRemoteConnection *rc, guint idx, GError **err);
