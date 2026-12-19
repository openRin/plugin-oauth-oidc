import { readSetting } from "@openrin/core";
import { DEFAULT_OAUTH_OIDC_CONFIG, normalizeStoredConfig } from "../lib/normalize.ts";
import { OAUTH_OIDC_SETTING_KEY, type StoredGenericOAuthConfig } from "../lib/types.ts";

interface CachedOAuthOidcConfig {
  readonly value: StoredGenericOAuthConfig;
  readonly expiresAt: number;
}

const OAUTH_OIDC_CONFIG_CACHE_TTL_MS = 30_000;
const configCache = new WeakMap<object, CachedOAuthOidcConfig>();
const inFlight = new WeakMap<object, Promise<StoredGenericOAuthConfig>>();

function toWeakMapKey(candidate: unknown): object | null {
  return candidate !== null && typeof candidate === "object" ? candidate : null;
}

export function invalidateOAuthOidcConfigCache(db?: unknown): void {
  const key = toWeakMapKey(db);
  if (key) {
    configCache.delete(key);
    inFlight.delete(key);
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
    const existing = inFlight.get(key);
    if (existing) {
      return existing;
    }
  }

  let settled = false;
  let load: Promise<StoredGenericOAuthConfig> | undefined;
  load = (async () => {
    try {
      const raw = await readSetting<StoredGenericOAuthConfig>(
        db,
        OAUTH_OIDC_SETTING_KEY,
        DEFAULT_OAUTH_OIDC_CONFIG,
      );
      const value = normalizeStoredConfig(raw);
      if (key && inFlight.get(key) === load) {
        configCache.set(key, {
          value,
          expiresAt: Date.now() + OAUTH_OIDC_CONFIG_CACHE_TTL_MS,
        });
      }
      return value;
    } finally {
      settled = true;
      if (key && inFlight.get(key) === load) {
        inFlight.delete(key);
      }
    }
  })();

  if (key && !settled) {
    inFlight.set(key, load);
  }
  return load;
}
