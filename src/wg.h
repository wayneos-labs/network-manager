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

/* id of the connection using this interface name, or NULL */
const char *wg_ifname_owner(const char *ifname);

/* new connection with a fresh key pair, autoconnect off; peer optional
 * (empty peer_key). Lists are comma separated. FALSE = invalid input;
 * else the keys are generated in a worker thread, the add runs async and
 * done gets this side's public key (for the peer's config). Key failures
 * are logged. */
typedef struct {
  const char *ifname, *addresses, *peer_key, *endpoint, *allowed_ips;
} WgNew;
typedef void (*WgCreated)(const char *ifname, const char *pubkey);
gboolean wg_create(const WgNew *n, WgCreated done, GError **err);
/* this side's public key, derived from the stored private key; NULL while
 * loading, "" if not readable */
const char *wg_own_pubkey(NMRemoteConnection *rc);

/* peers of a saved WireGuard connection; saved and applied right away
 * (when NetworkManager can't apply live, reconnecting does) */
typedef struct {
  const char *public_key, *endpoint, *allowed_ips, *keepalive; /* endpoint/keepalive may be empty */
} WgPeerSpec;
/* peers are identified by public key: positions shift when peers change */
gboolean wg_peer_set(NMRemoteConnection *rc, const char *key, const WgPeerSpec *spec, GError **err); /* key NULL = add */
gboolean wg_peer_remove(NMRemoteConnection *rc, const char *key, GError **err);
