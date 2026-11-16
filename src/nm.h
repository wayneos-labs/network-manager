#pragma once
#include <NetworkManager.h>

/* libnm model. Prefix net_ because libnm owns nm_. */
void net_init(void);  /* creates the NMClient asynchronously */
void net_stop(void);
NMClient *net_client(void);         /* NULL until ready */
gboolean net_running(void);         /* NetworkManager daemon reachable */
const GPtrArray *net_devices(void); /* realized NMDevice*, borrowed; NULL until ready */
NMDevice *net_device(const char *iface);

const char *net_dev_state(NMDevice *d); /* "connected (externally)", "connecting", … */
gboolean net_dev_active(NMDevice *d);   /* activating, active or deactivating */
const char *net_reason(NMDeviceStateReason r); /* NULL if unknown */
const char *net_nm_state(NMState s);
const char *net_connectivity(NMConnectivityState c);

void net_connect(NMDevice *d);    /* best available connection for the device */
void net_disconnect(NMDevice *d);
