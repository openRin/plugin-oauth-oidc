import { defineAdminPlugin } from "@openrin/plugin-kernel/admin";
import { defineAsyncComponent } from "vue";
import { loadOAuthOidcAdminLocale } from "./i18n/admin-async.ts";

const OAuthOidcSettingsSection = defineAsyncComponent(
  () => import("./admin/OAuthOidcSettingsSection.vue"),
);

export const oauthOidcAdminPlugin = defineAdminPlugin({
  id: "oauth-oidc",
  inject: ["admin"],
  apply(ctx) {
    const admin = ctx.require("admin");
    ctx.onDispose(admin.addLocaleLoader(loadOAuthOidcAdminLocale));
    ctx.onDispose(
      admin.addSlot("settings:sections", {
        id: "oauth-oidc-settings",
        component: OAuthOidcSettingsSection,
        order: 55,
        titleKey: "oauthOidc.sectionTitle",
        group: "security",
        keywords: [
          "oauth",
          "oauth2",
          "oidc",
          "sso",
          "github",
          "google",
          "microsoft",
          "discord",
          "gitlab",
          "authentik",
          "login",
        ],
      }),
    );
  },
});

export default oauthOidcAdminPlugin;
