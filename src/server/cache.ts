import { readSetting } from "@openrin/core";
import { DEFAULT_OAUTH_OIDC_CONFIG, normalizeStoredConfig } from "../lib/normalize.ts";
import { OAUTH_OIDC_SETTING_KEY, type StoredGenericOAuthConfig } from "../lib/types.ts";

interface CachedOAuthOidcConfig {
  readonly value: StoredGenericOAuthConfig;
  readonly expiresAt: number;
}

const OAUTH_OIDC_CONFIG_CACHE_TTL_MS = 30_000;
const configCache = new WeakMap<object, CachedOAuthOidcConfig>();

export function invalidateOAuthOidcConfigCache(db?: object | null): void {
  if (db) {
    configCache.delete(db);
  }
}

export async function readCachedOAuthOidcConfig(
  db: D1Database,
  cacheKey?: object | null,
): Promise<StoredGenericOAuthConfig> {
  const key = cacheKey ?? db;
  const now = Date.now();
  const cached = configCache.get(key);
  if (cached && cached.expiresAt > now) {
    return cached.value;
  }

  const raw = await readSetting<StoredGenericOAuthConfig>(
    db,
    OAUTH_OIDC_SETTING_KEY,
    DEFAULT_OAUTH_OIDC_CONFIG,
  );
  const value = normalizeStoredConfig(raw);
  configCache.set(key, {
    value,
    expiresAt: now + OAUTH_OIDC_CONFIG_CACHE_TTL_MS,
  });
  return value;
}
