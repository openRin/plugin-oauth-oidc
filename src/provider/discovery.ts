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
const DISCOVERY_TIMEOUT_MS = 8_000;

const discoveryCache = new Map<string, CacheEntry>();

const BLOCKED_HOSTNAME_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".home.arpa",
  ".localdomain",
];

const BLOCKED_EXACT_HOSTNAMES = new Set([
  "localhost",
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
]);

function isPrivateIpv4Octets(a: number, b: number, c: number): boolean {
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function isBlockedIpv4(host: string): boolean {
  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) {
    return true;
  }
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  if (!parts.every((part) => /^(0|[1-9]\d{0,2}|0\d+|0x[0-9a-f]+)$/i.test(part))) {
    return false;
  }
  const octets: number[] = [];
  for (const part of parts) {
    if (part.length > 1 && part.startsWith("0")) {
      return true;
    }
    const num = Number(part);
    if (!Number.isInteger(num) || num < 0 || num > 255) {
      return false;
    }
    octets.push(num);
  }
  return isPrivateIpv4Octets(octets[0]!, octets[1]!, octets[2]!);
}

function isBlockedIpv6(rawHost: string): boolean {
  const host = rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost;
  if (!host.includes(":")) return false;
  const lower = host.toLowerCase();
  if (lower === "::" || lower === "::1" || lower === "0:0:0:0:0:0:0:1") return true;

  const mappedMatch = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mappedMatch?.[1]) {
    return isBlockedIpv4(mappedMatch[1]);
  }
  const mappedHexMatch = lower.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mappedHexMatch?.[1] && mappedHexMatch?.[2]) {
    const hi = Number.parseInt(mappedHexMatch[1], 16);
    const lo = Number.parseInt(mappedHexMatch[2], 16);
    return isPrivateIpv4Octets((hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff);
  }

  const firstSegment = lower.split(":")[0] ?? "";
  if (/^f[cd][0-9a-f]{2}$/.test(firstSegment)) return true;
  if (/^fe[89ab][0-9a-f]$/.test(firstSegment)) return true;
  if (/^ff[0-9a-f]{2}$/.test(firstSegment)) return true;
  return false;
}

export function assertSafeHttpsUrl(raw: string, fieldName = "URL"): string {
  const trimmed = raw.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`${fieldName} must be a valid HTTPS URL`);
  }

  if (parsed.protocol !== "https:") {
    throw new Error(`${fieldName} must use https://`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${fieldName} must not contain credentials`);
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  if (!hostname) {
    throw new Error(`${fieldName} must include a hostname`);
  }
  if (
    BLOCKED_EXACT_HOSTNAMES.has(hostname) ||
    BLOCKED_HOSTNAME_SUFFIXES.some((suffix) => hostname.endsWith(suffix))
  ) {
    throw new Error(`${fieldName} host "${hostname}" is not allowed`);
  }
  if (isBlockedIpv4(hostname) || isBlockedIpv6(hostname)) {
    throw new Error(`${fieldName} host "${hostname}" is not allowed`);
  }
  return parsed.toString();
}

export function isSafeHttpsUrl(raw: string): boolean {
  try {
    assertSafeHttpsUrl(raw);
    return true;
  } catch {
    return false;
  }
}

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
    throw new Error(`OIDC discovery failed (${res.status}) for ${discoveryUrl}`);
  }

  const raw = (await res.json()) as Record<string, unknown>;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Invalid OIDC discovery document");
  }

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

  pruneAndInsertCache(discoveryUrl, doc, now);
  return doc;
}

export function clearOidcDiscoveryCache(): void {
  discoveryCache.clear();
}

export function getOidcDiscoveryCacheSize(): number {
  return discoveryCache.size;
}
