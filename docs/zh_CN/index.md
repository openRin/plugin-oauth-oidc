# 通用 OAuth2 / OIDC 登录

`@openrin/plugin-oauth-oidc` 在管理后台提供开箱即用的多提供商 OAuth2 / OIDC 登录配置（已取代旧版 `oauth-github`），无需数据库迁移或编写胶水代码。

## 安装方式

在 OpenRin 部署环境中加入 `RIN_PLUGINS`：

```bash
RIN_PLUGINS="openRin/plugin-oauth-oidc#main"
```

## 界面预览

![通用 OAuth2 / OIDC 登录设置页与预设提供商列表](/screenshots/plugin-oauth-admin.webp)

## 清单与能力

| 字段 | 值 |
| :--- | :--- |
| **Plugin ID** | `oauth-oidc` |
| **Package** | `@openrin/plugin-oauth-oidc` |
| **锁定状态** | 可选（`"defaultEnabled": true`） |
| **目标入口** | `server`: `./src/server.ts`，`admin`: `./src/admin.ts` |
| **依赖服务** | `auth`、`router`（动态通过 `auth.registerOAuthProviderResolver` 挂载提供商） |
| **路由 / 事件** | `/v1/admin/oauth-oidc`、`admin:settings-sections` |
| **存储键** | `site_settings` 中的 `oauth.oidc.providers`（`is_public = 0`，自动保留 `clientSecret`） |

## 核心特性

- **一键内置预设**：支持 GitHub、Google、Microsoft、Discord、GitLab、OIDC 自动发现与自定义 OAuth2。
- **OIDC 自动发现与检测**：输入 `Issuer URL` 点击 **自动发现并检测** 即可拉取 `/.well-known/openid-configuration`（最多 3 跳 HTTPS 重定向、逐跳 SSRF 校验、Issuer 一致性校验、并发请求去重、128 KiB 上限、最多 32 条 / 10 分钟 TTL 缓存）。
- **PKCE S256 与双回退解析**：默认开启 PKCE（`S256`），支持 `client_secret_post` / `client_secret_basic`；优先请求 `userinfo_endpoint`，缺失时校验并解码 JWT `id_token`（支持 Entra ID 多租户），支持点路径 Claim 映射与 Discord 头像拼接。
- **旧版自动迁移**：若 D1 仍存在旧键 `oauth.github` 且未写入 `oauth.oidc.providers`，自动映射为 `github` 预设并保留 `clientSecret`；首次保存后停止回退。

## 回调地址速查表

进入 **管理后台 → 站点设置 → 安全与登录 → 通用 OAuth2 / OIDC 登录** 即可管理所有提供商。回调地址统一格式为 `https://<你的域名>/api/v1/auth/oauth/<provider-id>/callback`：

| 提供商 / 预设 | 推荐 Slug | 回调地址（Redirect URI） | 默认关键参数 / 说明 |
| :--- | :--- | :--- | :--- |
| **GitHub** | `github` | `https://<你的域名>/api/v1/auth/oauth/github/callback` | 填入 Client ID / Secret 即可 |
| **Google** | `google` | `https://<你的域名>/api/v1/auth/oauth/google/callback` | 应用类型选择 Web application |
| **Microsoft** | `microsoft` | `https://<你的域名>/api/v1/auth/oauth/microsoft/callback` | Entra App registrations（Web） |
| **Discord** | `discord` | `https://<你的域名>/api/v1/auth/oauth/discord/callback` | 内置 `identify email` 与 CDN 头像拼接 |
| **GitLab** | `gitlab` | `https://<你的域名>/api/v1/auth/oauth/gitlab/callback` | 勾选 `openid` / `email` / `profile`；自建可扩展高级端点 |
| **OIDC 自动发现** | 例：`authentik` | `https://<你的域名>/api/v1/auth/oauth/authentik/callback` | 适用于 Authentik / Keycloak / Authelia / Okta |
| **自定义 OAuth2** | 自定义 slug | `https://<你的域名>/api/v1/auth/oauth/<slug>/callback` | 支持手动端点、鉴权方式与点路径 Claim 映射 |

## 安全最佳实践

- **保持开启 PKCE（S256）**：除明确不兼容 PKCE 的旧版 OAuth2 服务外，建议始终启用以防止授权码拦截攻击。
- **谨慎开启自动注册**：`允许新用户注册` 默认关闭；如需开放注册，请将默认角色保持在最小权限（`member`）。
- **强制 HTTPS 与公网端点**：保存与 OIDC 自动发现均会拒绝非 `https://` 地址、URL 凭据及回环/内网/云元数据地址（含 `192.88.99.0/24`），防止 SSRF。
- **密钥保护**：后台仅返回 `hasClientSecret` 标记，留空保存即可安全保留现有密钥。
