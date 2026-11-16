#include "agent.h"
#include "app.h"
#include "ui.h"
#include <NetworkManager.h>
#include <nm-secret-agent-old.h>
#include <string.h>

typedef struct {
  NMSecretAgentOld parent;
} NetAgent;

typedef struct {
  NMSecretAgentOldClass parent;
} NetAgentClass;

G_DEFINE_TYPE(NetAgent, net_agent, NM_TYPE_SECRET_AGENT_OLD)

/* one pending get_secrets request; asks its keys one after another */
typedef struct {
  NMSecretAgentOld *agent;
  NMConnection *conn;
  char *setting, *tag;
  GPtrArray *keys;   /* secret names to ask */
  GPtrArray *values; /* answers so far, parallel to keys */
  char *message;     /* VPN plugin's text, e.g. an OTP challenge */
  gboolean again;    /* previous secrets were rejected */
  NMSecretAgentOldGetSecretsFunc cb;
  gpointer data;
  gboolean canceled; /* withdrawn by NetworkManager: don't answer */
} Req;

static NMSecretAgentOld *agent;
static GList *pending; /* Req* */

static void req_free(Req *r) {
  pending = g_list_remove(pending, r);
  g_object_unref(r->agent);
  g_object_unref(r->conn);
  g_free(r->setting);
  g_free(r->tag);
  g_ptr_array_unref(r->keys);
  g_ptr_array_unref(r->values);
  g_free(r->message);
  g_free(r);
}

static void reply_error(NMSecretAgentOld *a, NMConnection *c, NMSecretAgentOldGetSecretsFunc cb, gpointer data,
                        int code, const char *msg) {
  g_autoptr(GError) err = g_error_new_literal(NM_SECRET_AGENT_ERROR, code, msg);
  cb(a, c, NULL, err, data);
}

static const char *key_label(const char *key) {
  static const struct { const char *key, *label; } labels[] = {
    {"psk", "Wi-Fi password"},
    {"password", "Password"},
    {"cert-pass", "Certificate / private key password"},
    {"http-proxy-password", "HTTP proxy password"},
    {"challenge-response", "One-time code / challenge response"},
    {"Xauth password", "Group (XAuth) password"},
    {"IPSec secret", "IPsec group secret"},
    {"ipsec-psk", "IPsec pre-shared key"},
    {"user-password", "User password"},
  };
  for (guint i = 0; i < G_N_ELEMENTS(labels); i++)
    if (g_str_equal(key, labels[i].key))
      return labels[i].label;
  return key;
}

/* one-time codes are typed while looking at a token: show them */
static gboolean key_visible(const char *key) { return g_str_equal(key, "challenge-response"); }

static void prompt_cb(const char *text, gpointer ud);

static void ask(Req *r, const char *note) {
  const char *key = r->keys->pdata[r->values->len];
  GString *msg = g_string_new(NULL);
  if (note)
    g_string_append_printf(msg, "%s\n", note);
  else if (r->again && r->values->len == 0)
    g_string_append(msg, "The previous secrets were rejected.\n");
  if (r->message)
    g_string_append_printf(msg, "%s\n", r->message);
  g_string_append_printf(msg, "%s for “%s”", key_label(key), nm_connection_get_id(r->conn));
  if (r->keys->len > 1)
    g_string_append_printf(msg, " (%u/%u)", r->values->len + 1, r->keys->len);
  g_string_append_c(msg, ':');
  const char *title = g_str_equal(r->setting, NM_SETTING_VPN_SETTING_NAME) ? "VPN login" : "Password required";
  if (key_visible(key))
    ui_prompt(title, msg->str, "", FALSE, r->tag, prompt_cb, r, NULL);
  else
    ui_secret(title, msg->str, r->tag, prompt_cb, r, NULL);
  g_string_free(msg, TRUE);
}

/* {"vpn": {"secrets": a{ss}}} for VPNs, {setting: {key: s}} otherwise */
static GVariant *answer(Req *r) {
  GVariantBuilder s, all;
  g_variant_builder_init(&s, G_VARIANT_TYPE("a{sv}"));
  if (g_str_equal(r->setting, NM_SETTING_VPN_SETTING_NAME)) {
    GVariantBuilder sec;
    g_variant_builder_init(&sec, G_VARIANT_TYPE("a{ss}"));
    for (guint i = 0; i < r->keys->len; i++)
      g_variant_builder_add(&sec, "{ss}", r->keys->pdata[i], r->values->pdata[i]);
    g_variant_builder_add(&s, "{sv}", NM_SETTING_VPN_SECRETS, g_variant_builder_end(&sec));
  } else {
    for (guint i = 0; i < r->keys->len; i++)
      g_variant_builder_add(&s, "{sv}", r->keys->pdata[i], g_variant_new_string(r->values->pdata[i]));
  }
  g_variant_builder_init(&all, G_VARIANT_TYPE("a{sa{sv}}"));
  g_variant_builder_add(&all, "{sa{sv}}", r->setting, &s);
  return g_variant_builder_end(&all);
}

static void prompt_cb(const char *text, gpointer ud) {
  Req *r = ud;
  if (r->canceled) {
    req_free(r);
    return;
  }
  if (!text) {
    app_log(LOG_INFO, "%s: password prompt canceled", nm_connection_get_id(r->conn));
    reply_error(r->agent, r->conn, r->cb, r->data, NM_SECRET_AGENT_ERROR_USER_CANCELED, "Canceled by the user");
    req_free(r);
    return;
  }
  const char *key = r->keys->pdata[r->values->len];
  if (g_str_equal(key, NM_SETTING_WIRELESS_SECURITY_PSK) && !nm_utils_wpa_psk_valid(text)) {
    ask(r, "Wi-Fi passwords have 8 to 63 bytes (accented letters count double) or 64 hex digits.");
    return;
  }
  g_ptr_array_add(r->values, g_strdup(text));
  if (r->values->len < r->keys->len) {
    ask(r, NULL);
    return;
  }
  r->cb(r->agent, r->conn, answer(r), NULL, r->data);
  req_free(r);
}

/* What a VPN needs: the plugin's hints if it sent any (OpenVPN and vpnc do,
 * e.g. "challenge-response" with "x-vpn-message:<OTP prompt>"), else every
 * secret that is not stored by NetworkManager and is required. */
static void vpn_keys(NMConnection *c, const char **hints, GPtrArray *keys, char **message) {
  for (const char **h = hints; h && *h; h++) {
    if (g_str_has_prefix(*h, "x-vpn-message:")) {
      g_free(*message);
      *message = g_strdup(*h + strlen("x-vpn-message:"));
    } else if (!g_str_has_prefix(*h, "x-vpn-")) {
      g_ptr_array_add(keys, g_strdup(*h));
    }
  }
  NMSettingVpn *s = nm_connection_get_setting_vpn(c);
  guint n = 0;
  g_autofree const char **data = s && !keys->len ? nm_setting_vpn_get_data_keys(s, &n) : NULL;
  for (guint i = 0; i < n; i++) {
    if (!g_str_has_suffix(data[i], "-flags"))
      continue;
    guint64 f = g_ascii_strtoull(nm_setting_vpn_get_data_item(s, data[i]), NULL, 10);
    if ((f & NM_SETTING_SECRET_FLAG_NOT_REQUIRED) ||
        !(f & (NM_SETTING_SECRET_FLAG_AGENT_OWNED | NM_SETTING_SECRET_FLAG_NOT_SAVED)))
      continue;
    g_ptr_array_add(keys, g_strndup(data[i], strlen(data[i]) - strlen("-flags")));
  }
  if (!keys->len)
    g_ptr_array_add(keys, g_strdup("password"));
  for (guint i = 1; i < keys->len; i++) /* the usual one first, then e.g. a key password */
    if (g_str_equal(keys->pdata[i], "password")) {
      gpointer p = keys->pdata[0];
      keys->pdata[0] = keys->pdata[i];
      keys->pdata[i] = p;
    }
}

static void get_secrets(NMSecretAgentOld *a, NMConnection *c, const char *path, const char *setting,
                        const char **hints, NMSecretAgentGetSecretsFlags flags,
                        NMSecretAgentOldGetSecretsFunc cb, gpointer data) {
  g_autoptr(GPtrArray) keys = g_ptr_array_new_with_free_func(g_free);
  g_autofree char *message = NULL;
  if (g_str_equal(setting, NM_SETTING_WIRELESS_SECURITY_SETTING_NAME)) {
    NMSettingWirelessSecurity *s = nm_connection_get_setting_wireless_security(c);
    const char *km = s ? nm_setting_wireless_security_get_key_mgmt(s) : NULL;
    if (g_strcmp0(km, "wpa-psk") == 0 || g_strcmp0(km, "sae") == 0)
      g_ptr_array_add(keys, g_strdup(NM_SETTING_WIRELESS_SECURITY_PSK));
  } else if (g_str_equal(setting, NM_SETTING_802_1X_SETTING_NAME)) {
    g_ptr_array_add(keys, g_strdup(NM_SETTING_802_1X_PASSWORD));
  } else if (g_str_equal(setting, NM_SETTING_VPN_SETTING_NAME)) {
    vpn_keys(c, hints, keys, &message);
  }
  if (!keys->len) {
    reply_error(a, c, cb, data, NM_SECRET_AGENT_ERROR_NO_SECRETS, "Not supported by network-manager yet");
    return;
  }
  if (!(flags & NM_SECRET_AGENT_GET_SECRETS_FLAG_ALLOW_INTERACTION)) {
    reply_error(a, c, cb, data, NM_SECRET_AGENT_ERROR_NO_SECRETS, "No stored secrets");
    return;
  }
  Req *r = g_new0(Req, 1);
  r->agent = g_object_ref(a);
  r->conn = g_object_ref(c);
  r->setting = g_strdup(setting);
  r->keys = g_steal_pointer(&keys);
  r->values = g_ptr_array_new_with_free_func(g_free);
  r->message = g_steal_pointer(&message);
  r->again = flags & NM_SECRET_AGENT_GET_SECRETS_FLAG_REQUEST_NEW;
  r->tag = g_strdup_printf("secret:%s:%s", path, setting);
  r->cb = cb;
  r->data = data;
  pending = g_list_prepend(pending, r);
  app_log(r->again ? LOG_WARN : LOG_INFO, "%s: %s", nm_connection_get_id(c),
          r->again ? "secrets rejected, asking again" : r->message ? r->message : "password needed");
  ask(r, NULL);
}

/* since libnm 1.24 the get_secrets callback may (and is ignored if) not called here */
static void cancel_get_secrets(NMSecretAgentOld *a, const char *path, const char *setting) {
  (void)a;
  g_autofree char *tag = g_strdup_printf("secret:%s:%s", path, setting);
  for (GList *l = pending; l; l = l->next) {
    Req *r = l->data;
    if (g_str_equal(r->tag, tag)) {
      r->canceled = TRUE;
      app_log(LOG_INFO, "%s: password request withdrawn", nm_connection_get_id(r->conn));
      ui_close_tag(tag); /* frees r via prompt_cb */
      return;
    }
  }
}

/* NetworkManager stores system-owned secrets itself; agent-owned ones
 * would need a keyring, which we don't keep */
static void save_secrets(NMSecretAgentOld *a, NMConnection *c, const char *path,
                         NMSecretAgentOldSaveSecretsFunc cb, gpointer data) {
  (void)path;
  cb(a, c, NULL, data);
}

static void delete_secrets(NMSecretAgentOld *a, NMConnection *c, const char *path,
                           NMSecretAgentOldDeleteSecretsFunc cb, gpointer data) {
  (void)path;
  cb(a, c, NULL, data);
}

static void net_agent_init(NetAgent *self) { (void)self; }

static void net_agent_class_init(NetAgentClass *klass) {
  NMSecretAgentOldClass *k = NM_SECRET_AGENT_OLD_CLASS(klass);
  k->get_secrets = get_secrets;
  k->cancel_get_secrets = cancel_get_secrets;
  k->save_secrets = save_secrets;
  k->delete_secrets = delete_secrets;
}

static void agent_ready(GObject *src, GAsyncResult *res, gpointer ud) {
  (void)ud;
  g_autoptr(GError) err = NULL;
  GObject *o = g_async_initable_new_finish(G_ASYNC_INITABLE(src), res, &err);
  if (!o) {
    app_log(LOG_WARN, "Secret agent unavailable: %s", err->message);
    return;
  }
  agent = NM_SECRET_AGENT_OLD(o);
}

void agent_init(void) {
  g_async_initable_new_async(net_agent_get_type(), G_PRIORITY_DEFAULT, NULL, agent_ready, NULL,
                             NM_SECRET_AGENT_OLD_IDENTIFIER, APP_ID, NM_SECRET_AGENT_OLD_AUTO_REGISTER, TRUE,
                             NULL);
}

void agent_stop(void) {
  if (!agent)
    return;
  nm_secret_agent_old_destroy(agent);
  g_clear_object(&agent);
}
