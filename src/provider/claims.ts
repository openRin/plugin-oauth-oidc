import type { OAuthProfile } from "@openrin/plugin-kernel/server";
import {
  FORBIDDEN_CLAIM_SEGMENTS,
  type GenericOAuthPresetId,
  isRecord,
  isSafeClaimPath,
  type OAuthClaimMapping,
} from "../lib/types.ts";

export { isSafeClaimPath };

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const MAX_JWT_PAYLOAD_CHARS = 65_536;
const MAX_AVATAR_URL_CHARS = 2_048;
export const ID_TOKEN_CLOCK_SKEW_SECONDS = 60;

const ENTRA_MULTI_TENANT_ISSUER_RE =
  /^https:\/\/login\.microsoftonline\.com\/(?:common|organizations|consumers|\{tenantid\}|%7btenantid%7d)\/v2\.0$/i;
const ENTRA_TENANT_ISSUER_RE = /^https:\/\/login\.microsoftonline\.com\/([0-9a-zA-Z-]+)\/v2\.0$/i;

export function isEntraMultiTenantIssuer(rawIssuer: string): boolean {
  return ENTRA_MULTI_TENANT_ISSUER_RE.test(rawIssuer.trim().replace(/\/+$/, ""));
}

function issuerMatches(
  actualIssuer: string,
  expectedIssuer: string,
  claims: Record<string, unknown>,
): boolean {
  const normalizedExpected = normalizeIssuerForComparison(expectedIssuer);
  const normalizedActual = normalizeIssuerForComparison(actualIssuer);
  if (!normalizedExpected || !normalizedActual) return false;
  if (normalizedActual === normalizedExpected) return true;
  if (ENTRA_MULTI_TENANT_ISSUER_RE.test(normalizedExpected)) {
    const match = ENTRA_TENANT_ISSUER_RE.exec(normalizedActual);
    if (!match) return false;
    const tenantId = match[1]!;
    if (claims.tid !== undefined) {
      return (
        typeof claims.tid === "string" && claims.tid.trim().toLowerCase() === tenantId.toLowerCase()
      );
    }
    return true;
  }
  return false;
}

export interface IdTokenValidationOptions {
  readonly expectedIssuer?: string;
  readonly expectedAudience?: string;
  readonly nowSeconds?: number;
  readonly clockSkewSeconds?: number;
  readonly providerLabel?: string;
}

export function normalizeIssuerForComparison(rawIssuer: string): string | null {
  const trimmed = rawIssuer.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:") return null;
    const path = parsed.pathname.replace(/\/+$/, "");
    return `${parsed.origin}${path}${parsed.search}${parsed.hash}`;
  } catch {
    return null;
  }
}

export function validateIdTokenClaims(
  claims: Record<string, unknown>,
  options: IdTokenValidationOptions,
): void {
  const label = options.providerLabel ? ` for "${options.providerLabel}"` : "";
  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = options.clockSkewSeconds ?? ID_TOKEN_CLOCK_SKEW_SECONDS;

  const exp = claims.exp;
  if (typeof exp !== "number" || !Number.isFinite(exp)) {
    throw new Error(`OAuth id_token${label} is missing a valid exp claim`);
  }
  if (exp + skew <= nowSeconds) {
    throw new Error(`OAuth id_token${label} has expired`);
  }

  const expectedIssuer = options.expectedIssuer?.trim();
  if (expectedIssuer) {
    const actualIssuer = typeof claims.iss === "string" ? claims.iss.trim() : "";
    if (!issuerMatches(actualIssuer, expectedIssuer, claims)) {
      throw new Error(`OAuth id_token${label} issuer mismatch`);
    }
  }

  const expectedAudience = options.expectedAudience?.trim();
  if (expectedAudience) {
    const aud = claims.aud;
    const matches =
      typeof aud === "string"
        ? aud === expectedAudience
        : Array.isArray(aud) &&
          aud.some((item) => typeof item === "string" && item === expectedAudience);
    if (!matches) {
      throw new Error(`OAuth id_token${label} audience mismatch`);
    }
  }
}

export function mergeClaimsObjects(
  ...sources: ReadonlyArray<Record<string, unknown> | null | undefined>
): Record<string, unknown> {
  const merged = Object.create(null) as Record<string, unknown>;
  for (const source of sources) {
    if (!source || typeof source !== "object" || Array.isArray(source)) continue;
    for (const [key, value] of Object.entries(source)) {
      if (FORBIDDEN_CLAIM_SEGMENTS.has(key)) continue;
      merged[key] = value;
    }
  }
  return merged;
}

export function getClaimByPath(claims: Record<string, unknown>, path: string): unknown {
  const trimmed = path.trim();
  if (!trimmed || FORBIDDEN_CLAIM_SEGMENTS.has(trimmed)) {
    return undefined;
  }
  if (Object.hasOwn(claims, trimmed)) {
    return claims[trimmed];
  }
  const segments = trimmed.split(".");
  let current: unknown = claims;
  for (const segment of segments) {
    if (!segment || FORBIDDEN_CLAIM_SEGMENTS.has(segment)) {
      return undefined;
    }
    if (!isRecord(current)) {
      return undefined;
    }
    if (!Object.hasOwn(current, segment)) {
      return undefined;
    }
    current = current[segment];
  }
  return current;
}

function claimAsString(
  claims: Record<string, unknown>,
  paths: readonly (string | undefined)[],
): string {
  for (const path of paths) {
    if (!path?.trim()) continue;
    const value = getClaimByPath(claims, path);
    if (typeof value === "string" && value.trim()) {
      return value.trim();
    }
    if (typeof value === "number" && Number.isFinite(value)) {
      return String(value);
    }
  }
  return "";
}

function normalizeAvatarUrl(
  rawAvatar: string,
  preset: GenericOAuthPresetId,
  providerUserId: string,
): string | null {
  const trimmed = rawAvatar.trim();
  if (!trimmed || trimmed.length > MAX_AVATAR_URL_CHARS) return null;

  if (/^https:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === "https:" && !parsed.username && !parsed.password) {
        return parsed.toString();
      }
    } catch {
      return null;
    }
    return null;
  }

  if (preset === "discord" && /^[a-zA-Z0-9_-]{8,128}$/.test(trimmed) && providerUserId) {
    const ext = trimmed.startsWith("a_") ? "gif" : "png";
    return `https://cdn.discordapp.com/avatars/${encodeURIComponent(providerUserId)}/${encodeURIComponent(trimmed)}.${ext}`;
  }

  return null;
}

export function decodeJwtPayload(token: string): Record<string, unknown> | null {
  if (typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const headerPart = parts[0];
  const payloadPart = parts[1];
  if (
    !headerPart ||
    !payloadPart ||
    payloadPart.length > MAX_JWT_PAYLOAD_CHARS ||
    payloadPart.length % 4 === 1 ||
    !BASE64URL_PATTERN.test(headerPart) ||
    !BASE64URL_PATTERN.test(payloadPart)
  ) {
    return null;
  }
  try {
    const base64 = payloadPart.replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), "=");
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    const jsonText = new TextDecoder().decode(bytes);
    const parsed: unknown = JSON.parse(jsonText);
    if (!isRecord(parsed)) {
      return null;
    }
    return mergeClaimsObjects(parsed);
  } catch {
    return null;
  }
}

export function mapClaimsToProfile(
  claims: Record<string, unknown>,
  options: {
    preset: GenericOAuthPresetId;
    claimMapping?: OAuthClaimMapping;
  },
  accessToken: string,
): OAuthProfile {
  const mapping = options.claimMapping ?? {};

  const providerUserId = claimAsString(claims, [mapping.idField, "sub", "id", "oid", "user_id"]);
  if (!providerUserId) {
    throw new Error("OAuth profile is missing a user identifier claim (sub/id)");
  }

  const email =
    claimAsString(claims, [mapping.emailField, "email", "mail", "userPrincipalName"]) || null;

  const emailLocalPart = email?.includes("@") ? email.slice(0, email.indexOf("@")).trim() : "";
  const username =
    claimAsString(claims, [
      mapping.usernameField,
      "preferred_username",
      "username",
      "nickname",
      "login",
    ]) ||
    emailLocalPart ||
    providerUserId;

  const givenName = claimAsString(claims, ["given_name"]);
  const familyName = claimAsString(claims, ["family_name"]);
  const combinedName = [givenName, familyName].filter(Boolean).join(" ");

  const displayName =
    claimAsString(claims, [
      mapping.displayNameField,
      "name",
      "global_name",
      "display_name",
      "nickname",
    ]) ||
    combinedName ||
    username;

  const rawAvatar = claimAsString(claims, [mapping.avatarField, "picture", "avatar_url", "avatar"]);
  const avatarUrl = normalizeAvatarUrl(rawAvatar, options.preset, providerUserId);

  return {
    providerUserId,
    username,
    displayName,
    email,
    avatarUrl,
    accessToken,
  };
}
