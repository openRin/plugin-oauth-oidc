# @openrin/plugin-oauth-oidc

> **Built into OpenRin SDK (`1.0.2+`)**: `@openrin/plugin-oauth-oidc` is now bundled directly into OpenRin SDK and replaces the former built-in `oauth-github` plugin. You no longer need to install it separately via `RIN_PLUGINS` (existing `RIN_PLUGINS` entries are deduplicated automatically).

Official standalone generic OAuth2 & OpenID Connect (OIDC) multi-provider login plugin for OpenRin.

## Features

- **Dynamic Multi-Provider Registry**: Integrates via `auth.registerOAuthProviderResolver` so every configured provider automatically appears on the Admin Login page and Profile Connected Accounts.
- **Built-in Presets**: One-click presets for **Google**, **Microsoft**, **Discord**, **GitLab**, **OIDC Discovery** (`/.well-known/openid-configuration`), and **Custom OAuth2**.
- **PKCE S256 & Dual Token Auth**: Enables PKCE (`S256`) by default and supports both `client_secret_post` and `client_secret_basic`.
- **Flexible Profile Mapping**: Supports `userinfo_endpoint` fetching, JWT `id_token` claim fallback, nested dot-path claim mapping, and Discord CDN avatar URL derivation.
- **Hardened Security**: Strict HTTPS + SSRF protection on both saved and discovered endpoints, bounded OIDC discovery cache (max 32 entries, 10-minute TTL), reserved slug protection (`github`), and zero-leak secret preservation.
- **Zero External Runtime Dependencies**: Pure Web Fetch + Web Crypto compatible with Cloudflare Workers and Bun.

## Installation

Add to `RIN_PLUGINS` in your OpenRin deployment environment:

```bash
RIN_PLUGINS="openRin/plugin-oauth-oidc#main"
```

Deploy and configure under **Admin -> Settings -> Security -> Generic OAuth2 / OIDC**.

## Documentation

- [中文文档](./docs/zh_CN/index.md)
- [English Docs](./docs/en_US/index.md)

## Development

```bash
bun install
bun run lint
bun run check
bun run test
```
