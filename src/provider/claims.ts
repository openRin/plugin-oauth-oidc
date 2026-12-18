import type { OAuthProfile } from "@openrin/plugin-kernel/server";
import type { GenericOAuthPresetId, OAuthClaimMapping } from "../lib/types.ts";

const FORBIDDEN_PATH_SEGMENTS = new Set(["__proto__", "constructor", "prototype"]);

export function getClaimByPath(claims: Record<string, unknown>, path: string): unknown {
  const trimmed = path.trim();
  if (!trimmed) return undefined;
  if (Object.hasOwn(claims, trimmed)) {
    return claims[trimmed];
  }
  const segments = trimmed.split(".");
  let current: unknown = claims;
  for (const segment of segments) {
    if (!segment || FORBIDDEN_PATH_SEGMENTS.has(segment)) {
      return undefined;
    }
    if (!current || typeof current !== "object" || Array.isArray(current)) {
      return undefined;
    }
    const record = current as Record<string, unknown>;
    if (!Object.hasOwn(record, segment)) {
      return undefined;
    }
    current = record[segment];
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
  if (!trimmed) return null;

  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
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
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[1]) {
    return null;
  }
  try {
    const base64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), "=");
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    const jsonText = new TextDecoder().decode(bytes);
    const parsed: unknown = JSON.parse(jsonText);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    return parsed as Record<string, unknown>;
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
