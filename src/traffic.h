#pragma once
#include <glib.h>

#define TRAFFIC_SAMPLES 120 /* 1 s each */

/* per-interface throughput from /sys/class/net/<if>/statistics (no root) */
typedef struct {
  double rx[TRAFFIC_SAMPLES], tx[TRAFFIC_SAMPLES]; /* bytes/s, oldest first; filled from the right */
  int n;                                           /* valid samples */
  guint64 rx_total, tx_total;                      /* kernel counters: since the interface came up */
  guint64 rx_session, tx_session;                  /* since this program started watching it */
  double rx_peak, tx_peak;
} Traffic;

void traffic_start(void); /* samples every second */
const Traffic *traffic_get(const char *iface); /* NULL until sampled */
char *traffic_rate(double bytes_per_s); /* "1.2 MiB/s" */
