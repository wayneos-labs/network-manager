#include "agent.h"
#include "app.h"
#include "ui.h"
#include <NetworkManager.h>
#include <nm-secret-agent-old.h>

typedef struct {
  NMSecretAgentOld parent;
} NetAgent;

typedef struct {
  NMSecretAgentOldClass parent;
} NetAgentClass;

G_DEFINE_TYPE(NetAgent, net_agent, NM_TYPE_SECRET_AGENT_OLD)

/* one pending get_secrets request = one password prompt */
typedef struct {
  NMSecretAgentOld *agent;
  NMConnection *conn;
  char *setting, *key, *tag;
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
  g_free(r->key);
  g_free(r->tag);
  g_free(r);
}

static void reply_error(NMSecretAgentOld *a, NMConnection *c, NMSecretAgentOldGetSecretsFunc cb, gpointer data,
                        int code, const char *msg) {
  g_autoptr(GError) err = g_error_new_literal(NM_SECRET_AGENT_ERROR, code, msg);
  cb(a, c, NULL, err, data);
}

static void prompt_cb(const char *text, gpointer ud);

static void ask(Req *r, const char *note) {
  g_autofree char *msg = g_strdup_printf("%s%sPassword for “%s”:", note ? note : "", note ? "\n" : "",
                                         nm_connection_get_id(r->conn));
  ui_secret("Password required", msg, r->tag, prompt_cb, r, NULL);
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
  glong len = g_utf8_strlen(text, -1);
  if (g_str_equal(r->key, NM_SETTING_WIRELESS_SECURITY_PSK) && (len < 8 || len > 64)) {
    ask(r, "Wi-Fi passwords have 8 to 63 characters (or 64 hex digits).");
    return;
  }
  GVariantBuilder s, all;
  g_variant_builder_init(&s, G_VARIANT_TYPE("a{sv}"));
  g_variant_builder_add(&s, "{sv}", r->key, g_variant_new_string(text));
  g_variant_builder_init(&all, G_VARIANT_TYPE("a{sa{sv}}"));
  g_variant_builder_add(&all, "{sa{sv}}", r->setting, &s);
  r->cb(r->agent, r->conn, g_variant_builder_end(&all), NULL, r->data);
  req_free(r);
}

static void get_secrets(NMSecretAgentOld *a, NMConnection *c, const char *path, const char *setting,
                        const char **hints, NMSecretAgentGetSecretsFlags flags,
                        NMSecretAgentOldGetSecretsFunc cb, gpointer data) {
  (void)hints;
  const char *key = NULL;
  if (g_str_equal(setting, NM_SETTING_WIRELESS_SECURITY_SETTING_NAME)) {
    NMSettingWirelessSecurity *s = nm_connection_get_setting_wireless_security(c);
    const char *km = s ? nm_setting_wireless_security_get_key_mgmt(s) : NULL;
    if (g_strcmp0(km, "wpa-psk") == 0 || g_strcmp0(km, "sae") == 0)
      key = NM_SETTING_WIRELESS_SECURITY_PSK;
  } else if (g_str_equal(setting, NM_SETTING_802_1X_SETTING_NAME)) {
    key = NM_SETTING_802_1X_PASSWORD;
  }
  if (!key) {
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
  r->key = g_strdup(key);
  r->tag = g_strdup_printf("secret:%s:%s", path, setting);
  r->cb = cb;
  r->data = data;
  pending = g_list_prepend(pending, r);
  gboolean again = flags & NM_SECRET_AGENT_GET_SECRETS_FLAG_REQUEST_NEW;
  app_log(again ? LOG_WARN : LOG_INFO, "%s: %s", nm_connection_get_id(c),
          again ? "password rejected, asking again" : "password needed");
  ask(r, again ? "The previous password was rejected." : NULL);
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
