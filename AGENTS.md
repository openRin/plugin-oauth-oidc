# AGENTS.md — `@openrin/plugin-oauth-oidc`

Official standalone generic OAuth2 & OpenID Connect (OIDC) multi-provider login plugin (`rin.plugin.json`, `manifestVersion: 2`, id `oauth-oidc`) for OpenRin apps: dynamic `auth.registerOAuthProviderResolver` registration, 6 presets (`google`, `microsoft`, `discord`, `gitlab`, `oidc`, `custom`), bounded-cache SSRF-safe OIDC discovery, PKCE S256, dual token auth (`client_secret_post` / `client_secret_basic`), userinfo + ID token fallback, dot-path claim mapping, zero-migration `site_settings` persistence (`oauth.oidc.providers`), and an Admin **Settings → Security** card (`settings:sections`, `order: 56`) with 4-locale i18n.

## Commands & Layout

- `bun run`: `lint` (`biome check .`), `lint:fix`, `check` (`tsc --noEmit`), `test` (`bun test`).
- Layout: `rin.plugin.json`, `src/lib/*` (types, presets, validation & secret-preserving normalizer), `src/provider/*` (SSRF-safe HTTPS validator & OIDC discovery cache, JWT/dot-path claim mapper, `GenericOAuthProvider`), `src/server.ts` + `src/server/*` (D1 config cache, `admin:settings-sections` handler, `OAuthProviderResolver`), `src/admin.ts` + `src/admin/*` (Vue 3 settings card + dialog + progressive disclosure), `src/i18n/*` (`admin.addLocaleLoader`), `src/__tests__/*`, `docs/zh_CN/` & `docs/en_US/`.

## Engineering Boundaries

- **Files**: Target `<300` lines per non-test source file. No `.mjs` (`.ts`/`.js` only).
- **Zero External Runtime Deps**: Pure Web Fetch + Web Crypto; no Node-only APIs (`node:fs`, `node:child_process`, `node:buffer`, native addons) in runtime code.
- **Security**:
  - Reject reserved provider IDs (including `"github"`) and enforce `/^[a-z0-9][a-z0-9-]{1,31}$/`.
  - Validate every configured and OIDC-discovered endpoint URL with `assertSafeHttpsUrl` (HTTPS only, no credentials, no loopback/private/link-local/metadata IPv4 or IPv6 hosts).
  - Never expose raw `clientSecret` to Admin UI; preserve stored secrets per provider ID when omitted on save.
- **UI & Styling**: Vue 3 (`<script setup lang="ts">`) + `@openrin/ui` `Rin*` primitives + `lucide-vue-next` (`:size="N"`). Pure `.less` consuming `var(--rin-*)` directly, zero left accent borders.
- **I18N**: Plugin-owned translations live in `src/i18n/` with compile-time `AssertExactDictionary` parity across `en`, `zh-CN`, `zh-TW`, `ja`.
- **Docs Sync**: Keep `docs/zh_CN/index.md` (`# 通用 OAuth2 / OIDC 登录`) and `docs/en_US/index.md` (`# Generic OAuth2 / OIDC Login`) synchronized with any behavior changes. Never leak prerelease version strings into `docs/`.
