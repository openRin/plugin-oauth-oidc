import { readSetting } from "@openrin/core";
import { DEFAULT_OAUTH_OIDC_CONFIG, normalizeStoredConfig } from "../lib/normalize.ts";
import { OAUTH_OIDC_SETTING_KEY, type StoredGenericOAuthConfig } from "../lib/types.ts";

interface CachedOAuthOidcConfig {
  readonly value: StoredGenericOAuthConfig;
  readonly expiresAt: number;
}

const OAUTH_OIDC_CONFIG_CACHE_TTL_MS = 30_000;
const configCache = new WeakMap<object, CachedOAuthOidcConfig>();

function toWeakMapKey(candidate: unknown): object | null {
  return candidate !== null && typeof candidate === "object" ? candidate : null;
}

export function invalidateOAuthOidcConfigCache(db?: unknown): void {
  const key = toWeakMapKey(db);
  if (key) {
    configCache.delete(key);
  }
}

export async function readCachedOAuthOidcConfig(
  db: D1Database,
  cacheKey?: unknown,
): Promise<StoredGenericOAuthConfig> {
  const key = toWeakMapKey(cacheKey) ?? toWeakMapKey(db);
  const now = Date.now();
  if (key) {
    const cached = configCache.get(key);
    if (cached && cached.expiresAt > now) {
      return cached.value;
    }
  }

  const raw = await readSetting<StoredGenericOAuthConfig>(
    db,
    OAUTH_OIDC_SETTING_KEY,
    DEFAULT_OAUTH_OIDC_CONFIG,
  );
  const value = normalizeStoredConfig(raw);
  if (key) {
    configCache.set(key, {
      value,
      expiresAt: now + OAUTH_OIDC_CONFIG_CACHE_TTL_MS,
    });
  }
  return value;
}
