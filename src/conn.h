#pragma once
#include <NetworkManager.h>

/* saved connections (NMRemoteConnection*, borrowed): active first, then by type and name */
GPtrArray *conn_list(void);
NMRemoteConnection *conn_find(const char *uuid);
NMActiveConnection *conn_active(NMConnection *c); /* NULL if not active */
const char *conn_type_label(NMConnection *c);       /* "Ethernet", "Wi-Fi", "VPN (openvpn)", … */

void conn_activate(NMRemoteConnection *rc); /* NetworkManager picks the device */
void conn_deactivate(NMRemoteConnection *rc);
void conn_delete(NMRemoteConnection *rc);

/* Editing works on a copy (nm_simple_connection_new_clone) that conn_save()
 * writes back. family: AF_INET or AF_INET6. Lists are comma or space
 * separated; "" clears. Setters return FALSE with *err on invalid input. */
NMSettingIPConfig *conn_ip(NMConnection *c, int family); /* created if missing */
const char *const *conn_methods(int family);             /* NULL-terminated */
char *conn_addresses_str(NMSettingIPConfig *s);          /* "a/p, b/p" */
char *conn_dns_str(NMSettingIPConfig *s);
char *conn_search_str(NMSettingIPConfig *s);
void conn_set_method(NMConnection *c, int family, const char *method);
gboolean conn_set_addresses(NMConnection *c, int family, const char *list, GError **err);
gboolean conn_set_gateway(NMConnection *c, int family, const char *gw, GError **err);
gboolean conn_set_dns(NMConnection *c, int family, const char *list, GError **err);
gboolean conn_set_search(NMConnection *c, int family, const char *list, GError **err);
void conn_set_ignore_auto_dns(NMConnection *c, int family, gboolean ignore);
char *conn_routes_str(NMSettingIPConfig *s); /* "dest/prefix [via gw] [metric n], …" */
gboolean conn_set_routes(NMConnection *c, int family, const char *list, GError **err);

/* connection-wide */
gboolean conn_has_mtu(NMConnection *c); /* Ethernet, Wi-Fi, WireGuard */
guint32 conn_mtu(NMConnection *c);      /* 0 = automatic */
gboolean conn_set_mtu(NMConnection *c, const char *text, GError **err);
void conn_set_metered(NMConnection *c, NMMetered m);
const char *conn_metered_str(NMMetered m); /* "yes" / "no" / "automatic" */
void conn_set_autoconnect(NMConnection *c, gboolean on);
gboolean conn_set_priority(NMConnection *c, const char *text, GError **err);
/* verifies, writes to disk; apply: reapply on its devices without reconnecting */
gboolean conn_save(NMRemoteConnection *rc, NMConnection *edited, gboolean apply, GError **err);
