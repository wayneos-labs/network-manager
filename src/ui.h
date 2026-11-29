#pragma once
#include <notcurses/notcurses.h>
#include <glib.h>
#include "nm.h"
#include "qr.h"

enum { V_DEVICES, V_WIFI, V_CONNECTIONS, V_TRAFFIC, V_DIAG, V_LAN, V_COUNT }; /* views */

typedef void (*MenuCb)(int idx, gpointer ud);            /* idx -1: cancelled */
typedef void (*PromptCb)(const char *text, gpointer ud); /* NULL: cancelled */

gboolean ui_init(void);
void ui_stop(void);
int ui_input_fd(void);
int ui_next_input(ncinput *ni); /* 1 = event, 0 = none, -1 = error */
void ui_render(void);

int ui_view(void);
void ui_set_view(int v); /* wraps around */
void ui_cycle_view(int dir);
void ui_select_key(int view, const char *key); /* select an item of a view by its key */
/* selected item of the current view: interface (Devices), SSID (Wi-Fi) or UUID
 * (Connections), tool name (Diagnostics), address (LAN); NULL = none */
const char *ui_selected_key(void);
void ui_move(int delta);
void ui_scroll_details(int delta);
void ui_set_search(const char *s);

/* Mouse event: updates hover/selection; returns a key to dispatch or 0. */
uint32_t ui_mouse(const ncinput *ni);

/* Modals are stacked; the callback runs after the modal is closed and
 * free_ud (if set) when it is destroyed. */
void ui_menu(const char *title, const char *text, char **items, int sel, const char *tag,
             MenuCb cb, gpointer ud, GDestroyNotify free_ud);
void ui_prompt(const char *title, const char *text, const char *initial, gboolean numeric,
               const char *tag, PromptCb cb, gpointer ud, GDestroyNotify free_ud);
/* prompt whose input is shown as dots */
void ui_secret(const char *title, const char *text, const char *tag, PromptCb cb, gpointer ud,
               GDestroyNotify free_ud);
void ui_info(const char *title, const char *text, const char *tag);
void ui_info_qr(const char *title, const char *text, Qr *qr); /* takes qr */
void ui_close_tag(const char *tag); /* runs the callback as cancelled */
gboolean ui_modal_active(void);
void ui_modal_input(const ncinput *ni);
