#pragma once
#include <NetworkManager.h>

typedef enum { SEC_OPEN, SEC_OWE, SEC_WEP, SEC_PSK, SEC_SAE, SEC_EAP } NetSec;

/* one network = one SSID, however many access points (BSSIDs) send it */
typedef struct {
  char *ssid;
  NMAccessPoint *ap;         /* strongest access point */
  NMDeviceWifi *dev;         /* device that sees it */
  gboolean active;           /* a device is connected to this SSID */
  NMRemoteConnection *saved; /* saved connection usable with it, or NULL */
  int nbss;                  /* access points seen with this SSID */
} NetAp;

void wifi_ap_free(NetAp *a);
G_DEFINE_AUTOPTR_CLEANUP_FUNC(NetAp, wifi_ap_free)

GPtrArray *wifi_list(void);         /* NetAp*, owned; connected first, then by signal */
NetAp *wifi_find(const char *ssid); /* NULL if out of range */
gboolean wifi_have_device(void);
gboolean wifi_enabled(void);
gint64 wifi_scan_age(void); /* seconds since the newest scan, -1 = never */

NetSec wifi_sec(NMAccessPoint *ap);
const char *wifi_sec_str(NMAccessPoint *ap);
const char *wifi_bars(guint8 strength); /* ▂▄▆█ with unlit bars as spaces */

void wifi_set_enabled(gboolean on);
void wifi_scan(void);
/* saved → activate it; else create one. password NULL: open network, or let a
 * secret agent ask for it */
void wifi_connect(const NetAp *a, const char *password);
void wifi_disconnect(const NetAp *a);
void wifi_forget(const char *ssid);

typedef void (*WifiSecretCb)(const char *psk, gpointer ud); /* psk NULL if unknown */
/* Wi-Fi password stored in a saved connection (NetworkManager lets the
 * session user read it, like nmcli --show-secrets) */
void wifi_saved_password(NMRemoteConnection *rc, WifiSecretCb cb, gpointer ud);

/* hidden network: no scan result, so the security must be given */
void wifi_connect_hidden(const char *ssid, NetSec sec, const char *password);

/* hotspot: WPA2 access point sharing this machine's connection, saved as
 * connection "Hotspot" (reused by GNOME Settings and nmcli as well) */
gboolean wifi_can_hotspot(void);            /* a usable device supports AP mode */
NMActiveConnection *wifi_hotspot_active(void); /* NULL if off */
char *wifi_hotspot_ssid(void);              /* running or saved hotspot's SSID, or NULL */
void wifi_hotspot_start(const char *ssid, const char *password);
void wifi_hotspot_stop(void);
void wifi_hotspot_resume(void); /* saved hotspot as is, else hostname + random password */
char *wifi_random_password(void);
void wifi_hotspot_password(WifiSecretCb cb, gpointer ud); /* running or saved hotspot */
