#pragma once
#include <glib.h>

/* Import a VPN config file: wg-quick files go to WireGuard, anything else
 * to the installed NetworkManager VPN plugins (OpenVPN .ovpn, L2TP, PPTP,
 * vpnc .pcf, …), first plugin that accepts it wins. ~ is expanded. */
void vpn_import(const char *path);
char *vpn_plugin_names(void); /* "openvpn, l2tp, …" of plugins that can import */
