import { readSetting } from "@openrin/core";
import type { AdminSettingsSection } from "@openrin/plugin-kernel/server";
import { AppError } from "@openrin/server/errors";
import {
  DEFAULT_OAUTH_OIDC_CONFIG,
  normalizeAndMergeProvidersInput,
  normalizeStoredConfig,
  toAdminProvider,
} from "../lib/normalize.ts";
import {
  OAUTH_OIDC_SECTION_ID,
  OAUTH_OIDC_SETTING_KEY,
  type StoredGenericOAuthConfig,
} from "../lib/types.ts";
import { clearOidcDiscoveryCache } from "../provider/discovery.ts";
import { invalidateOAuthOidcConfigCache } from "./cache.ts";

function parseStoredJson(rawJson: string | undefined): StoredGenericOAuthConfig {
  if (!rawJson) {
    return DEFAULT_OAUTH_OIDC_CONFIG;
  }
  try {
    return normalizeStoredConfig(JSON.parse(rawJson));
  } catch {
    return DEFAULT_OAUTH_OIDC_CONFIG;
  }
}

function resolveD1(env: Record<string, unknown>, explicitDb?: unknown): D1Database | undefined {
  const candidate = explicitDb ?? env.DB;
  if (
    candidate !== null &&
    typeof candidate === "object" &&
    "prepare" in candidate &&
    typeof candidate.prepare === "function"
  ) {
    return candidate as D1Database;
  }
  return undefined;
}

type OAuthOidcSettingsWriteCtx = Parameters<AdminSettingsSection["write"]>[0] & {
  prevByKey?: ReadonlyMap<string, string>;
};

export const oauthOidcSettingsSection: Omit<AdminSettingsSection, "write"> & {
  write(ctx: OAuthOidcSettingsWriteCtx): void | Promise<void>;
} = {
  id: OAUTH_OIDC_SECTION_ID,
  read({ byKey }) {
    const stored = parseStoredJson(byKey.get(OAUTH_OIDC_SETTING_KEY));
    return {
      providers: stored.providers.map(toAdminProvider),
    };
  },
  async write({ input, env, updates, prevByKey }) {
    if (!Object.hasOwn(input, "providers")) {
      return;
    }

    let existing = DEFAULT_OAUTH_OIDC_CONFIG;
    if (prevByKey) {
      existing = parseStoredJson(prevByKey.get(OAUTH_OIDC_SETTING_KEY));
    } else {
      const db = resolveD1(env);
      if (db) {
        const rawExisting = await readSetting<StoredGenericOAuthConfig>(
          db,
          OAUTH_OIDC_SETTING_KEY,
          DEFAULT_OAUTH_OIDC_CONFIG,
        );
        existing = normalizeStoredConfig(rawExisting);
      }
    }

    let nextProviders: StoredGenericOAuthConfig["providers"];
    try {
      nextProviders = normalizeAndMergeProvidersInput(input.providers, existing.providers);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Invalid OAuth2 / OIDC configuration";
      throw AppError.raw("VALIDATION_ERROR", 400, message);
    }

    updates.push({
      key: OAUTH_OIDC_SETTING_KEY,
      value: { providers: nextProviders } satisfies StoredGenericOAuthConfig,
      isPublic: false,
    });
  },
  afterWrite({ env, db }) {
    invalidateOAuthOidcConfigCache(env.DB);
    invalidateOAuthOidcConfigCache(db);
    clearOidcDiscoveryCache();
  },
};
