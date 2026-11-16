#pragma once

/* NetworkManager secret agent: asks for Wi-Fi / 802.1X passwords in the
 * terminal UI (only registered while the TUI runs). */
void agent_init(void);
void agent_stop(void);
