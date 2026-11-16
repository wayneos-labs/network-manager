#include "qr.h"
#include <qrencode.h>
#include <string.h>

#define QUIET 2 /* modules of white border; the spec says 4, phones cope with 2 */

void qr_free(Qr *q) {
  if (!q)
    return;
  g_free(q->dark);
  g_free(q);
}

/* \ ; , : " are escaped with a backslash in the WIFI: scheme */
static void append_escaped(GString *s, const char *v) {
  for (const char *p = v; *p; p++) {
    if (strchr("\\;,:\"", *p))
      g_string_append_c(s, '\\');
    g_string_append_c(s, *p);
  }
}

char *qr_wifi_text(const char *ssid, NetSec sec, const char *psk, gboolean hidden) {
  GString *s = g_string_new("WIFI:T:");
  /* WPA covers WPA/WPA2/WPA3 Personal in what phones accept */
  g_string_append(s, psk && sec != SEC_OPEN && sec != SEC_OWE ? (sec == SEC_WEP ? "WEP" : "WPA") : "nopass");
  g_string_append(s, ";S:");
  append_escaped(s, ssid);
  g_string_append(s, ";");
  if (psk && sec != SEC_OPEN && sec != SEC_OWE) {
    g_string_append(s, "P:");
    append_escaped(s, psk);
    g_string_append(s, ";");
  }
  if (hidden)
    g_string_append(s, "H:true;");
  g_string_append(s, ";");
  return g_string_free(s, FALSE);
}

Qr *qr_encode(const char *text) {
  QRcode *code = QRcode_encodeString8bit(text, 0, QR_ECLEVEL_M);
  if (!code)
    return NULL;
  Qr *q = g_new0(Qr, 1);
  q->size = code->width + 2 * QUIET;
  q->dark = g_new0(guint8, q->size * q->size);
  for (int y = 0; y < code->width; y++)
    for (int x = 0; x < code->width; x++)
      q->dark[(y + QUIET) * q->size + x + QUIET] = code->data[y * code->width + x] & 1;
  QRcode_free(code);
  return q;
}
