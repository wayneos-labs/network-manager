#pragma once
#include <glib.h>

/* IPv4 hosts on the local subnet, found without root: a UDP packet to every
 * address makes the kernel resolve it, answered addresses land in the ARP
 * table (/proc/net/arp). Names via reverse DNS, vendors from nmap's MAC list. */
typedef struct {
  char *ip, *mac, *name, *vendor;
  gboolean self, gateway;
  char *ports; /* nmap -F output, NULL = not scanned */
  gboolean port_scanning;
} LanHost;

void lan_scan(const char *iface);  /* NULL = the primary connection's device */
const char *lan_iface(void);       /* interface of the last scan */
GPtrArray *lan_ifaces(void);       /* devices with an IPv4 address (char*, owned) */
const GPtrArray *lan_hosts(void);  /* LanHost*, sorted by address */
LanHost *lan_host(const char *ip);
gboolean lan_scanning(void);
const char *lan_status(void);      /* "10.10.0.0/24 on enp7s0 · 12 hosts" or why not */
gboolean lan_can_portscan(void);   /* nmap installed */
void lan_portscan(const char *ip);
