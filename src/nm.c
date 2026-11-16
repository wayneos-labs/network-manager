#include "nm.h"
#include "app.h"

static NMClient *client;

NMClient *net_client(void) { return client; }
gboolean net_running(void) { return client && nm_client_get_nm_running(client); }
const GPtrArray *net_devices(void) { return client ? nm_client_get_devices(client) : NULL; }

NMDevice *net_device(const char *iface) {
  return client && iface ? nm_client_get_device_by_iface(client, iface) : NULL;
}

/* ---------- strings ---------- */

static const char *state_name(NMDeviceState s) {
  switch (s) {
  case NM_DEVICE_STATE_UNMANAGED:    return "unmanaged";
  case NM_DEVICE_STATE_UNAVAILABLE:  return "unavailable";
  case NM_DEVICE_STATE_DISCONNECTED: return "disconnected";
  case NM_DEVICE_STATE_PREPARE:
  case NM_DEVICE_STATE_CONFIG:       return "connecting";
  case NM_DEVICE_STATE_NEED_AUTH:    return "needs auth";
  case NM_DEVICE_STATE_IP_CONFIG:    return "getting IP";
  case NM_DEVICE_STATE_IP_CHECK:     return "checking IP";
  case NM_DEVICE_STATE_SECONDARIES:  return "starting secondaries";
  case NM_DEVICE_STATE_ACTIVATED:    return "connected";
  case NM_DEVICE_STATE_DEACTIVATING: return "disconnecting";
  case NM_DEVICE_STATE_FAILED:       return "failed";
  default:                           return "unknown";
  }
}

const char *net_dev_state(NMDevice *d) {
  NMDeviceState s = nm_device_get_state(d);
  NMActiveConnection *ac = nm_device_get_active_connection(d);
  if (s == NM_DEVICE_STATE_ACTIVATED && ac &&
      (nm_active_connection_get_state_flags(ac) & NM_ACTIVATION_STATE_FLAG_EXTERNAL))
    return "connected (externally)";
  return state_name(s);
}

gboolean net_dev_active(NMDevice *d) {
  NMDeviceState s = nm_device_get_state(d);
  return s >= NM_DEVICE_STATE_PREPARE && s <= NM_DEVICE_STATE_DEACTIVATING;
}

const char *net_nm_state(NMState s) {
  switch (s) {
  case NM_STATE_ASLEEP:           return "asleep";
  case NM_STATE_DISCONNECTED:     return "offline";
  case NM_STATE_DISCONNECTING:    return "disconnecting";
  case NM_STATE_CONNECTING:       return "connecting";
  case NM_STATE_CONNECTED_LOCAL:  return "local only";
  case NM_STATE_CONNECTED_SITE:   return "site only";
  case NM_STATE_CONNECTED_GLOBAL: return "online";
  default:                        return "unknown";
  }
}

const char *net_connectivity(NMConnectivityState c) {
  switch (c) {
  case NM_CONNECTIVITY_NONE:    return "no connectivity";
  case NM_CONNECTIVITY_PORTAL:  return "captive portal";
  case NM_CONNECTIVITY_LIMITED: return "limited";
  case NM_CONNECTIVITY_FULL:    return "full";
  default:                      return "unknown";
  }
}

/* generated from the NMDeviceStateReason docs in libnm's nm-dbus-interface.h */
static const char *const reasons[] = {
  [NM_DEVICE_STATE_REASON_NONE] = "No reason given",
  [NM_DEVICE_STATE_REASON_UNKNOWN] = "Unknown error",
  [NM_DEVICE_STATE_REASON_NOW_MANAGED] = "Device is now managed",
  [NM_DEVICE_STATE_REASON_NOW_UNMANAGED] = "Device is now unmanaged",
  [NM_DEVICE_STATE_REASON_CONFIG_FAILED] = "The device could not be readied for configuration",
  [NM_DEVICE_STATE_REASON_IP_CONFIG_UNAVAILABLE] = "IP configuration could not be reserved (no available address, timeout, etc)",
  [NM_DEVICE_STATE_REASON_IP_CONFIG_EXPIRED] = "The IP config is no longer valid",
  [NM_DEVICE_STATE_REASON_NO_SECRETS] = "Secrets were required, but not provided",
  [NM_DEVICE_STATE_REASON_SUPPLICANT_DISCONNECT] = "802.1x supplicant disconnected",
  [NM_DEVICE_STATE_REASON_SUPPLICANT_CONFIG_FAILED] = "802.1x supplicant configuration failed",
  [NM_DEVICE_STATE_REASON_SUPPLICANT_FAILED] = "802.1x supplicant failed",
  [NM_DEVICE_STATE_REASON_SUPPLICANT_TIMEOUT] = "802.1x supplicant took too long to authenticate",
  [NM_DEVICE_STATE_REASON_PPP_START_FAILED] = "PPP service failed to start",
  [NM_DEVICE_STATE_REASON_PPP_DISCONNECT] = "PPP service disconnected",
  [NM_DEVICE_STATE_REASON_PPP_FAILED] = "PPP failed",
  [NM_DEVICE_STATE_REASON_DHCP_START_FAILED] = "DHCP client failed to start",
  [NM_DEVICE_STATE_REASON_DHCP_ERROR] = "DHCP client error",
  [NM_DEVICE_STATE_REASON_DHCP_FAILED] = "DHCP client failed",
  [NM_DEVICE_STATE_REASON_SHARED_START_FAILED] = "Shared connection service failed to start",
  [NM_DEVICE_STATE_REASON_SHARED_FAILED] = "Shared connection service failed",
  [NM_DEVICE_STATE_REASON_AUTOIP_START_FAILED] = "AutoIP service failed to start",
  [NM_DEVICE_STATE_REASON_AUTOIP_ERROR] = "AutoIP service error",
  [NM_DEVICE_STATE_REASON_AUTOIP_FAILED] = "AutoIP service failed",
  [NM_DEVICE_STATE_REASON_MODEM_BUSY] = "The line is busy",
  [NM_DEVICE_STATE_REASON_MODEM_NO_DIAL_TONE] = "No dial tone",
  [NM_DEVICE_STATE_REASON_MODEM_NO_CARRIER] = "No carrier could be established",
  [NM_DEVICE_STATE_REASON_MODEM_DIAL_TIMEOUT] = "The dialing request timed out",
  [NM_DEVICE_STATE_REASON_MODEM_DIAL_FAILED] = "The dialing attempt failed",
  [NM_DEVICE_STATE_REASON_MODEM_INIT_FAILED] = "Modem initialization failed",
  [NM_DEVICE_STATE_REASON_GSM_APN_FAILED] = "Failed to select the specified APN",
  [NM_DEVICE_STATE_REASON_GSM_REGISTRATION_NOT_SEARCHING] = "Not searching for networks",
  [NM_DEVICE_STATE_REASON_GSM_REGISTRATION_DENIED] = "Network registration denied",
  [NM_DEVICE_STATE_REASON_GSM_REGISTRATION_TIMEOUT] = "Network registration timed out",
  [NM_DEVICE_STATE_REASON_GSM_REGISTRATION_FAILED] = "Failed to register with the requested network",
  [NM_DEVICE_STATE_REASON_GSM_PIN_CHECK_FAILED] = "PIN check failed",
  [NM_DEVICE_STATE_REASON_FIRMWARE_MISSING] = "Necessary firmware for the device may be missing",
  [NM_DEVICE_STATE_REASON_REMOVED] = "The device was removed",
  [NM_DEVICE_STATE_REASON_SLEEPING] = "NetworkManager went to sleep",
  [NM_DEVICE_STATE_REASON_CONNECTION_REMOVED] = "The device's active connection disappeared",
  [NM_DEVICE_STATE_REASON_USER_REQUESTED] = "Device disconnected by user or client",
  [NM_DEVICE_STATE_REASON_CARRIER] = "Carrier/link changed",
  [NM_DEVICE_STATE_REASON_CONNECTION_ASSUMED] = "The device's existing connection was assumed",
  [NM_DEVICE_STATE_REASON_SUPPLICANT_AVAILABLE] = "The supplicant is now available",
  [NM_DEVICE_STATE_REASON_MODEM_NOT_FOUND] = "The modem could not be found",
  [NM_DEVICE_STATE_REASON_BT_FAILED] = "The Bluetooth connection failed or timed out",
  [NM_DEVICE_STATE_REASON_GSM_SIM_NOT_INSERTED] = "GSM Modem's SIM Card not inserted",
  [NM_DEVICE_STATE_REASON_GSM_SIM_PIN_REQUIRED] = "GSM Modem's SIM Pin required",
  [NM_DEVICE_STATE_REASON_GSM_SIM_PUK_REQUIRED] = "GSM Modem's SIM Puk required",
  [NM_DEVICE_STATE_REASON_GSM_SIM_WRONG] = "GSM Modem's SIM wrong",
  [NM_DEVICE_STATE_REASON_INFINIBAND_MODE] = "InfiniBand device does not support connected mode",
  [NM_DEVICE_STATE_REASON_DEPENDENCY_FAILED] = "A dependency of the connection failed",
  [NM_DEVICE_STATE_REASON_BR2684_FAILED] = "Problem with the RFC 2684 Ethernet over ADSL bridge",
  [NM_DEVICE_STATE_REASON_MODEM_MANAGER_UNAVAILABLE] = "ModemManager not running",
  [NM_DEVICE_STATE_REASON_SSID_NOT_FOUND] = "The Wi-Fi network could not be found",
  [NM_DEVICE_STATE_REASON_SECONDARY_CONNECTION_FAILED] = "A secondary connection of the base connection failed",
  [NM_DEVICE_STATE_REASON_DCB_FCOE_FAILED] = "DCB or FCoE setup failed",
  [NM_DEVICE_STATE_REASON_TEAMD_CONTROL_FAILED] = "Teamd control failed",
  [NM_DEVICE_STATE_REASON_MODEM_FAILED] = "Modem failed or no longer available",
  [NM_DEVICE_STATE_REASON_MODEM_AVAILABLE] = "Modem now ready and available",
  [NM_DEVICE_STATE_REASON_SIM_PIN_INCORRECT] = "SIM PIN was incorrect",
  [NM_DEVICE_STATE_REASON_NEW_ACTIVATION] = "New connection activation was enqueued",
  [NM_DEVICE_STATE_REASON_PARENT_CHANGED] = "The device's parent changed",
  [NM_DEVICE_STATE_REASON_PARENT_MANAGED_CHANGED] = "The device parent's management changed",
  [NM_DEVICE_STATE_REASON_OVSDB_FAILED] = "Problem communicating with Open vSwitch database",
  [NM_DEVICE_STATE_REASON_IP_ADDRESS_DUPLICATE] = "A duplicate IP address was detected",
  [NM_DEVICE_STATE_REASON_IP_METHOD_UNSUPPORTED] = "The selected IP method is not supported",
  [NM_DEVICE_STATE_REASON_SRIOV_CONFIGURATION_FAILED] = "Configuration of SR-IOV parameters failed",
  [NM_DEVICE_STATE_REASON_PEER_NOT_FOUND] = "The Wi-Fi P2P peer could not be found",
  [NM_DEVICE_STATE_REASON_DEVICE_HANDLER_FAILED] = "The device handler dispatcher returned an error",
};

const char *net_reason(NMDeviceStateReason r) {
  return r < G_N_ELEMENTS(reasons) && reasons[r] ? reasons[r] : NULL;
}

/* ---------- events ---------- */

static void changed(GObject *o, GParamSpec *p, gpointer ud) {
  (void)o; (void)p; (void)ud;
  app_dirty();
}

static void dev_state_cb(NMDevice *d, guint new_state, guint old_state, guint reason, gpointer ud) {
  (void)old_state; (void)ud;
  if (!nm_device_get_managed(d))
    return; /* docker veths etc. would flood the log */
  switch (new_state) { /* intermediate activation steps are noise */
  case NM_DEVICE_STATE_CONFIG:
  case NM_DEVICE_STATE_IP_CONFIG:
  case NM_DEVICE_STATE_IP_CHECK:
  case NM_DEVICE_STATE_SECONDARIES:
    return;
  }
  LogLevel lv = new_state == NM_DEVICE_STATE_ACTIVATED ? LOG_OK
              : new_state == NM_DEVICE_STATE_FAILED    ? LOG_ERR : LOG_INFO;
  if (reason != NM_DEVICE_STATE_REASON_NONE && reason != NM_DEVICE_STATE_REASON_UNKNOWN &&
      new_state != NM_DEVICE_STATE_ACTIVATED)
    app_log(lv, "%s: %s — %s", nm_device_get_iface(d), net_dev_state(d),
            net_reason(reason) ? net_reason(reason) : "unknown reason");
  else
    app_log(lv, "%s: %s", nm_device_get_iface(d), net_dev_state(d));
  app_dirty();
}

static void watch(NMDevice *d) {
  g_signal_connect(d, "state-changed", G_CALLBACK(dev_state_cb), NULL);
  g_signal_connect(d, "notify", G_CALLBACK(changed), NULL);
}

static void dev_added(NMClient *c, NMDevice *d, gpointer ud) {
  (void)c; (void)ud;
  watch(d);
  if (nm_device_get_managed(d))
    app_log(LOG_INFO, "Device added: %s (%s)", nm_device_get_iface(d), nm_device_get_type_description(d));
  app_dirty();
}

static void dev_removed(NMClient *c, NMDevice *d, gpointer ud) {
  (void)c; (void)ud;
  g_signal_handlers_disconnect_by_func(d, dev_state_cb, NULL);
  g_signal_handlers_disconnect_by_func(d, changed, NULL);
  if (nm_device_get_managed(d))
    app_log(LOG_INFO, "Device removed: %s", nm_device_get_iface(d));
  app_dirty();
}

static void running_cb(GObject *o, GParamSpec *p, gpointer ud) {
  (void)o; (void)p; (void)ud;
  if (net_running())
    app_log(LOG_OK, "NetworkManager %s is running", nm_client_get_version(client));
  else
    app_log(LOG_WARN, "NetworkManager is not running");
  app_dirty();
}

/* NetworkManager re-checks connectivity on its own; tell when a portal shows up */
static void connectivity_cb(GObject *o, GParamSpec *p, gpointer ud) {
  (void)o; (void)p; (void)ud;
  static NMConnectivityState last = NM_CONNECTIVITY_UNKNOWN;
  NMConnectivityState c = nm_client_get_connectivity(client);
  if (c == last)
    return;
  if (c == NM_CONNECTIVITY_PORTAL)
    app_log(LOG_WARN, "Captive portal detected — log in via a browser (Diagnostics: Connectivity)");
  else if (last == NM_CONNECTIVITY_PORTAL && c == NM_CONNECTIVITY_FULL)
    app_log(LOG_OK, "Captive portal passed — full internet access");
  else if (c == NM_CONNECTIVITY_LIMITED)
    app_log(LOG_WARN, "Limited connectivity — no internet");
  last = c;
}

static void client_ready(GObject *src, GAsyncResult *res, gpointer ud) {
  (void)src; (void)ud;
  g_autoptr(GError) err = NULL;
  client = nm_client_new_finish(res, &err);
  if (!client) {
    app_log(LOG_ERR, "NetworkManager client failed: %s", err->message);
    return;
  }
  g_signal_connect(client, "device-added", G_CALLBACK(dev_added), NULL);
  g_signal_connect(client, "device-removed", G_CALLBACK(dev_removed), NULL);
  g_signal_connect(client, "notify", G_CALLBACK(changed), NULL);
  g_signal_connect(client, "notify::" NM_CLIENT_NM_RUNNING, G_CALLBACK(running_cb), NULL);
  g_signal_connect(client, "notify::" NM_CLIENT_CONNECTIVITY, G_CALLBACK(connectivity_cb), NULL);
  const GPtrArray *devs = nm_client_get_devices(client);
  for (guint i = 0; i < devs->len; i++)
    watch(devs->pdata[i]);
  running_cb(NULL, NULL, NULL);
}

void net_init(void) {
  nm_client_new_async(NULL, client_ready, NULL);
}

void net_stop(void) {
  g_clear_object(&client);
}

/* ---------- actions ---------- */

static void activate_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  g_autofree char *iface = ud;
  g_autoptr(GError) err = NULL;
  g_autoptr(NMActiveConnection) ac = nm_client_activate_connection_finish(NM_CLIENT(src), res, &err);
  if (!ac)
    app_log(LOG_ERR, "%s: connect failed: %s", iface, err->message);
}

void net_connect(NMDevice *d) {
  app_log(LOG_INFO, "%s: connecting…", nm_device_get_iface(d));
  nm_client_activate_connection_async(client, NULL, d, NULL, NULL, activate_cb,
                                      g_strdup(nm_device_get_iface(d)));
}

static void disconnect_cb(GObject *src, GAsyncResult *res, gpointer ud) {
  g_autofree char *iface = ud;
  g_autoptr(GError) err = NULL;
  if (!nm_device_disconnect_finish(NM_DEVICE(src), res, &err))
    app_log(LOG_ERR, "%s: disconnect failed: %s", iface, err->message);
}

void net_disconnect(NMDevice *d) {
  app_log(LOG_INFO, "%s: disconnecting…", nm_device_get_iface(d));
  nm_device_disconnect_async(d, NULL, disconnect_cb, g_strdup(nm_device_get_iface(d)));
}
