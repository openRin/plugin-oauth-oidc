# Generic OAuth2 / OIDC Login

`@openrin/plugin-oauth-oidc` provides zero-code multi-provider OAuth2 / OIDC login in Admin Settings (replacing legacy `oauth-github`), with no database migrations required.

## Installation

Add to `RIN_PLUGINS` in your OpenRin deployment environment:

```bash
RIN_PLUGINS="openRin/plugin-oauth-oidc#main"
```

## Screenshots

![Generic OAuth2 / OIDC login settings with preset provider buttons](/screenshots/plugin-oauth-admin.webp)

## Manifest & Capabilities

| Field | Value |
| :--- | :--- |
| **Plugin ID** | `oauth-oidc` |
| **Package** | `@openrin/plugin-oauth-oidc` |
| **Lock Status** | Optional (`"defaultEnabled": true`) |
| **Entrypoints** | `server`: `./src/server.ts`, `admin`: `./src/admin.ts` |
| **Dependencies** | `auth`, `router` (registers providers dynamically via `auth.registerOAuthProviderResolver`) |
| **Routes / Events** | `/v1/admin/oauth-oidc`, `admin:settings-sections` |
| **Storage Key** | `oauth.oidc.providers` in `site_settings` (`is_public = 0`, preserves `clientSecret`) |

## Key Capabilities

- **One-Click Presets**: GitHub, Google, Microsoft, Discord, GitLab, OIDC Discovery, and Custom OAuth2.
- **OIDC Discovery & Test**: Enter an `Issuer URL` and click **Discover & Test** to fetch `/.well-known/openid-configuration` (up to 3 HTTPS redirects with per-hop SSRF checks, issuer validation, in-flight deduplication, 128 KiB cap, bounded TTL cache: max 32 entries / 10 min).
- **PKCE S256 & Userinfo/ID Token Fallback**: Enables PKCE (`S256`) by default, supports `client_secret_post` / `client_secret_basic`, validates JWT `id_token` claims (including Entra ID multi-tenant issuers), and supports dot-path claim mapping plus Discord CDN avatar derivation.
- **Automatic Legacy Migration**: Automatically maps legacy `oauth.github` to the `github` preset (preserving `clientSecret`) until `oauth.oidc.providers` is saved.

## Callback URL Quick Reference

Open **Admin → Settings → Security & Sign-in → Generic OAuth2 / OIDC** to manage providers. Every callback URL follows `https://<your-domain>/api/v1/auth/oauth/<provider-id>/callback`:

| Provider / Preset | Default Slug | Callback URL (Redirect URI) | Key Notes |
| :--- | :--- | :--- | :--- |
| **GitHub** | `github` | `https://<your-domain>/api/v1/auth/oauth/github/callback` | Enter Client ID and Client Secret |
| **Google** | `google` | `https://<your-domain>/api/v1/auth/oauth/google/callback` | Select **Web application** client type |
| **Microsoft** | `microsoft` | `https://<your-domain>/api/v1/auth/oauth/microsoft/callback` | Entra App registrations (Web) |
| **Discord** | `discord` | `https://<your-domain>/api/v1/auth/oauth/discord/callback` | Built-in `identify email` scopes & CDN avatar URLs |
| **GitLab** | `gitlab` | `https://<your-domain>/api/v1/auth/oauth/gitlab/callback` | Enable `openid`, `email`, `profile`; self-hosted supported |
| **OIDC Discovery** | e.g. `authentik` | `https://<your-domain>/api/v1/auth/oauth/authentik/callback` | For Authentik / Keycloak / Authelia / Okta |
| **Custom OAuth2** | custom slug | `https://<your-domain>/api/v1/auth/oauth/<slug>/callback` | Manual endpoints, token auth method & dot-path claims |

## Security Best Practices

- **Keep PKCE (S256) Enabled**: Leave PKCE enabled unless integrating with a legacy OAuth2 server that rejects `code_challenge`.
- **Restrict Self Sign-Up**: `Allow new user sign-up` is disabled by default; if enabled, keep the default role at least privilege (`member`).
- **HTTPS & SSRF Protection**: Saved URLs and discovered OIDC endpoints reject non-HTTPS schemes, URL credentials, loopback/private/link-local IPv4 & IPv6 ranges (including `192.88.99.0/24`), and cloud metadata hosts.
- **Secret Handling**: Raw client secrets are never returned to browsers; leaving the field blank preserves the stored secret.
