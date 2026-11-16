#pragma once
#include <glib.h>
#include "wifi.h"

/* QR code as a square of modules, quiet zone included */
typedef struct {
  int size;
  guint8 *dark; /* size*size, 1 = dark */
} Qr;

void qr_free(Qr *q);
G_DEFINE_AUTOPTR_CLEANUP_FUNC(Qr, qr_free)

/* "WIFI:T:WPA;S:…;P:…;;" as phone cameras read it; psk NULL for open networks */
char *qr_wifi_text(const char *ssid, NetSec sec, const char *psk, gboolean hidden);
Qr *qr_encode(const char *text); /* NULL if too long */
