import { assertSafeHttpsUrl, isSafeHttpsUrl } from "../lib/url-safety.ts";
import { cancelResponseBody, DEFAULT_MAX_JSON_BYTES, readBoundedJson } from "./http.ts";

export { assertSafeHttpsUrl, isSafeHttpsUrl };

export interface OidcDiscoveryDocument {
  readonly issuer?: string;
  readonly authorizationEndpoint: string;
  readonly tokenEndpoint: string;
  readonly userinfoEndpoint?: string;
}

interface CacheEntry {
  readonly doc: OidcDiscoveryDocument;
  readonly expiresAt: number;
}

export const DISCOVERY_CACHE_MAX_ENTRIES = 32;
export const DISCOVERY_CACHE_TTL_MS = 10 * 60 * 1000;
export const DISCOVERY_MAX_BYTES = DEFAULT_MAX_JSON_BYTES;
const DISCOVERY_TIMEOUT_MS = 8_000;

const discoveryCache = new Map<string, CacheEntry>();

export function buildOidcDiscoveryUrl(issuerUrl: string): string {
  const safeIssuer = assertSafeHttpsUrl(issuerUrl, "Issuer URL").replace(/\/+$/, "");
  if (safeIssuer.endsWith("/.well-known/openid-configuration")) {
    return safeIssuer;
  }
  return `${safeIssuer}/.well-known/openid-configuration`;
}

function pruneAndInsertCache(key: string, doc: OidcDiscoveryDocument, now: number): void {
  if (discoveryCache.has(key)) {
    discoveryCache.delete(key);
  }
  if (discoveryCache.size >= DISCOVERY_CACHE_MAX_ENTRIES) {
    for (const [entryKey, entry] of discoveryCache) {
      if (entry.expiresAt <= now) {
        discoveryCache.delete(entryKey);
      }
    }
  }
  while (discoveryCache.size >= DISCOVERY_CACHE_MAX_ENTRIES) {
    const oldestKey = discoveryCache.keys().next().value;
    if (oldestKey === undefined) break;
    discoveryCache.delete(oldestKey);
  }
  discoveryCache.set(key, { doc, expiresAt: now + DISCOVERY_CACHE_TTL_MS });
}

export async function discoverOidcEndpoints(
  issuerUrl: string,
  options?: { fetchImpl?: typeof fetch; now?: () => number },
): Promise<OidcDiscoveryDocument> {
  const discoveryUrl = buildOidcDiscoveryUrl(issuerUrl);
  const nowFn = options?.now ?? Date.now;
  const now = nowFn();

  const cached = discoveryCache.get(discoveryUrl);
  if (cached && cached.expiresAt > now) {
    // Promote on hit for true O(1) LRU eviction
    discoveryCache.delete(discoveryUrl);
    discoveryCache.set(discoveryUrl, cached);
    return cached.doc;
  }
  if (cached) {
    discoveryCache.delete(discoveryUrl);
  }

  const fetchFn = options?.fetchImpl ?? fetch;
  const res = await fetchFn(discoveryUrl, {
    headers: {
      Accept: "application/json",
      "User-Agent": "OpenRin/1.0",
    },
    redirect: "error",
    signal: AbortSignal.timeout(DISCOVERY_TIMEOUT_MS),
  });

  if (!res.ok) {
    await cancelResponseBody(res);
    throw new Error(`OIDC discovery failed (${res.status}) for ${discoveryUrl}`);
  }

  const parsed = await readBoundedJson(res, DISCOVERY_MAX_BYTES, "OIDC discovery document");
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Invalid OIDC discovery document");
  }
  const raw = parsed as Record<string, unknown>;

  const authorizationEndpoint =
    typeof raw.authorization_endpoint === "string"
      ? assertSafeHttpsUrl(raw.authorization_endpoint, "Discovered authorization_endpoint")
      : "";
  const tokenEndpoint =
    typeof raw.token_endpoint === "string"
      ? assertSafeHttpsUrl(raw.token_endpoint, "Discovered token_endpoint")
      : "";

  if (!authorizationEndpoint || !tokenEndpoint) {
    throw new Error("OIDC discovery document is missing authorization_endpoint or token_endpoint");
  }

  const userinfoEndpoint =
    typeof raw.userinfo_endpoint === "string" && raw.userinfo_endpoint.trim()
      ? assertSafeHttpsUrl(raw.userinfo_endpoint, "Discovered userinfo_endpoint")
      : undefined;

  const doc: OidcDiscoveryDocument = {
    ...(typeof raw.issuer === "string" && raw.issuer.trim() ? { issuer: raw.issuer.trim() } : {}),
    authorizationEndpoint,
    tokenEndpoint,
    ...(userinfoEndpoint ? { userinfoEndpoint } : {}),
  };

  pruneAndInsertCache(discoveryUrl, doc, nowFn());
  return doc;
}

export function clearOidcDiscoveryCache(): void {
  discoveryCache.clear();
}

export function getOidcDiscoveryCacheSize(): number {
  return discoveryCache.size;
}
