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
