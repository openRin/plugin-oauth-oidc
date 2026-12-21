import { describe, expect, test } from "bun:test";
import type { RinD1Database } from "@openrin/contracts";
import type { AdminSettingsSection, PreserveSecretEntry } from "@openrin/plugin-kernel/server";
import {
  type AuthServiceWithResolver,
  type DynamicOAuthProviderResolver,
  OAUTH_OIDC_SECTION_ID,
  OAUTH_OIDC_SETTING_KEY,
  type StoredGenericOAuthConfig,
} from "../lib/types.ts";
import {
  invalidateOAuthOidcConfigCache,
  oauthOidcServerPlugin,
  oauthOidcSettingsSection,
} from "../server.ts";

function createMemoryD1(initialSettings: Record<string, string> = {}) {
  const store = new Map<string, string>(Object.entries(initialSettings));
  let reads = 0;

  const db = {
    store,
    get reads() {
      return reads;
    },
    prepare(sql: string) {
      return {
        bind(...args: unknown[]) {
          return {
            async first<T>() {
              if (sql.includes("FROM site_settings")) {
                reads++;
                const key = String(args[0] ?? "");
                const value = store.get(key);
                if (value === undefined) return null;
                return { value_json: value } as T;
              }
              return null;
            },
            async all<T>() {
              if (sql.includes("FROM site_settings")) {
                reads++;
                const results: Array<{ key: string; value_json: string }> = [];
                for (const rawKey of args) {
                  const key = String(rawKey ?? "");
                  const value = store.get(key);
                  if (value !== undefined) {
                    results.push({ key, value_json: value });
                  }
                }
                return { results: results as T[] };
              }
              return { results: [] as T[] };
            },
          };
        },
      };
    },
  };

  return db as unknown as D1Database & { store: Map<string, string>; readonly reads: number };
}

describe("oauthOidcServerPlugin & settings section", () => {
  test("registers OAuthProviderResolver and exposes ready providers", async () => {
    const stored: StoredGenericOAuthConfig = {
      providers: [
        {
          id: "google",
          name: "Google",
          preset: "google",
          enabled: true,
          clientId: "google-cid",
          clientSecret: "google-secret",
          issuerUrl: "https://accounts.google.com",
          authorizationUrl: "https://accounts.google.com/o/oauth2/v2/auth",
          tokenUrl: "https://oauth2.googleapis.com/token",
          userinfoUrl: "https://openidconnect.googleapis.com/v1/userinfo",
          scopes: "openid email profile",
          usePkce: true,
          tokenAuthMethod: "client_secret_post",
          claimMapping: {},
          allowSignUp: true,
          defaultRole: "author",
          icon: "google",
          order: 20,
        },
        {
          id: "disabled-sso",
          name: "Disabled SSO",
          preset: "oidc",
          enabled: false,
          clientId: "cid",
          clientSecret: "sec",
          issuerUrl: "https://sso.example.com",
          authorizationUrl: "",
          tokenUrl: "",
          userinfoUrl: "",
          scopes: "openid email profile",
          usePkce: true,
          tokenAuthMethod: "client_secret_post",
          claimMapping: {},
          allowSignUp: false,
          defaultRole: "member",
          icon: "oidc",
          order: 30,
        },
      ],
    };

    const db = createMemoryD1({
      [OAUTH_OIDC_SETTING_KEY]: JSON.stringify(stored),
    });

    let registeredResolver = null as DynamicOAuthProviderResolver | null;
    let disposed = false;
    let settingsHook = null as
      | ((sections: AdminSettingsSection[]) => AdminSettingsSection[])
      | null;

    const fakeAuth = {
      registerOAuthProviderResolver(resolver: DynamicOAuthProviderResolver) {
        registeredResolver = resolver;
        return () => {
          disposed = true;
        };
      },
    } as unknown as AuthServiceWithResolver;

    const disposers: Array<() => void> = [];
    await oauthOidcServerPlugin.apply(
      {
        require(name: string) {
          if (name === "auth") return fakeAuth;
          throw new Error(`Unexpected service: ${name}`);
        },
        on(event: string, listener: (sections: AdminSettingsSection[]) => AdminSettingsSection[]) {
          if (event === "admin:settings-sections") {
            settingsHook = listener;
          }
          return () => {};
        },
        onDispose(fn: () => void) {
          disposers.push(fn);
        },
      } as never,
      {},
    );

    expect(registeredResolver).not.toBeNull();
    expect(settingsHook?.([])).toEqual([oauthOidcSettingsSection]);

    const runtimeCtx = {
      db: db as unknown as RinD1Database,
      env: { DB: db },
    };

    const defs = await registeredResolver!.listProviders(runtimeCtx);
    expect(defs).toHaveLength(2);
    expect(defs[0]!.id).toBe("google");
    expect(defs[0]!.kind).toBe("oidc");
    expect(defs[0]!.allowSignUp).toBe(true);
    expect(defs[0]!.defaultRole).toBe("author");
    expect(await defs[0]!.isEnabled(runtimeCtx)).toBe(true);
    const googleInstance = await defs[0]!.createProvider(runtimeCtx);
    expect(googleInstance?.id).toBe("google");
    expect(googleInstance?.usePkce).toBe(true);

    expect(await defs[1]!.isEnabled(runtimeCtx)).toBe(false);
    expect(await defs[1]!.createProvider(runtimeCtx)).toBeNull();

    const fetched = await registeredResolver!.getProvider("GOOGLE", runtimeCtx);
    expect(fetched?.id).toBe("google");
    expect(await registeredResolver!.getProvider("unknown", runtimeCtx)).toBeUndefined();

    // Cached reads do not hit D1 repeatedly until invalidated
    expect(db.reads).toBe(1);
    invalidateOAuthOidcConfigCache(db);
    await registeredResolver!.listProviders(runtimeCtx);
    expect(db.reads).toBe(2);

    for (const dispose of disposers) dispose();
    expect(disposed).toBe(true);
  });

  test("settings section masks secrets on read, preserves secrets on write, and rejects invalid payloads", async () => {
    const initial: StoredGenericOAuthConfig = {
      providers: [
        {
          id: "gitlab",
          name: "GitLab",
          preset: "gitlab",
          enabled: true,
          clientId: "gl-id",
          clientSecret: "gl-existing-secret",
          issuerUrl: "https://gitlab.com",
          authorizationUrl: "https://gitlab.com/oauth/authorize",
          tokenUrl: "https://gitlab.com/oauth/token",
          userinfoUrl: "https://gitlab.com/oauth/userinfo",
          scopes: "openid email profile",
          usePkce: true,
          tokenAuthMethod: "client_secret_post",
          claimMapping: {},
          allowSignUp: false,
          defaultRole: "member",
          icon: "gitlab",
          order: 20,
        },
      ],
    };

    const db = createMemoryD1({
      [OAUTH_OIDC_SETTING_KEY]: JSON.stringify(initial),
    });

    const byKey = new Map([[OAUTH_OIDC_SETTING_KEY, JSON.stringify(initial)]]);
    const readResult = oauthOidcSettingsSection.read({ byKey, env: { DB: db } }) as {
      providers: Array<{ id: string; clientSecret: string; hasClientSecret: boolean }>;
    };
    expect(oauthOidcSettingsSection.id).toBe(OAUTH_OIDC_SECTION_ID);
    expect(readResult.providers).toHaveLength(1);
    expect(readResult.providers[0]!.clientSecret).toBe("");
    expect(readResult.providers[0]!.hasClientSecret).toBe(true);

    const updates: Array<{ key: string; value: unknown; isPublic: boolean }> = [];
    const preserveSecrets: PreserveSecretEntry[] = [];
    await oauthOidcSettingsSection.write({
      input: {
        providers: [
          {
            ...readResult.providers[0]!,
            name: "Company GitLab",
            clientSecret: "",
          },
        ],
      },
      env: { DB: db },
      reqUrl: "https://blog.example.com/api/v1/admin/settings",
      updates,
      preserveSecrets,
    });

    expect(updates).toHaveLength(1);
    expect(updates[0]!.key).toBe(OAUTH_OIDC_SETTING_KEY);
    expect(updates[0]!.isPublic).toBe(false);
    const saved = updates[0]!.value as StoredGenericOAuthConfig;
    expect(saved.providers[0]!.name).toBe("Company GitLab");
    expect(saved.providers[0]!.clientSecret).toBe("gl-existing-secret");

    await expect(
      oauthOidcSettingsSection.write({
        input: {
          providers: [{ ...readResult.providers[0]!, id: "login" }],
        },
        env: { DB: db },
        reqUrl: "https://blog.example.com/api/v1/admin/settings",
        updates: [],
        preserveSecrets: [],
      }),
    ).rejects.toThrow(/reserved/i);

    // afterWrite invalidates both env.DB and session db keys AND clears OIDC discovery cache
    const sessionWrapper = { prepare: db.prepare.bind(db) } as unknown as D1Database;
    const { readCachedOAuthOidcConfig } = await import("../server/cache.ts");
    const { discoverOidcEndpoints, getOidcDiscoveryCacheSize } = await import(
      "../provider/discovery.ts"
    );

    const beforeReads = db.reads;
    await readCachedOAuthOidcConfig(sessionWrapper, db);
    await readCachedOAuthOidcConfig(sessionWrapper, db);
    expect(db.reads).toBe(beforeReads + 1);

    await discoverOidcEndpoints("https://afterwrite.example.com", {
      fetchImpl: (async () =>
        new Response(
          JSON.stringify({
            authorization_endpoint: "https://afterwrite.example.com/auth",
            token_endpoint: "https://afterwrite.example.com/token",
          }),
          { status: 200 },
        )) as unknown as typeof fetch,
    });
    expect(getOidcDiscoveryCacheSize()).toBeGreaterThan(0);

    await oauthOidcSettingsSection.afterWrite?.({ env: { DB: db }, db: sessionWrapper });
    expect(getOidcDiscoveryCacheSize()).toBe(0);

    await readCachedOAuthOidcConfig(sessionWrapper, db);
    expect(db.reads).toBe(beforeReads + 2);
  });

  test("settings section write reuses prevByKey without D1 read and falls back when omitted", async () => {
    const initial: StoredGenericOAuthConfig = {
      providers: [
        {
          id: "gitlab",
          name: "GitLab",
          preset: "gitlab",
          enabled: true,
          clientId: "gl-id",
          clientSecret: "gl-prev-secret",
          issuerUrl: "https://gitlab.com",
          authorizationUrl: "https://gitlab.com/oauth/authorize",
          tokenUrl: "https://gitlab.com/oauth/token",
          userinfoUrl: "https://gitlab.com/oauth/userinfo",
          scopes: "openid email profile",
          usePkce: true,
          tokenAuthMethod: "client_secret_post",
          claimMapping: {},
          allowSignUp: false,
          defaultRole: "member",
          icon: "gitlab",
          order: 20,
        },
      ],
    };

    const db = createMemoryD1({
      [OAUTH_OIDC_SETTING_KEY]: JSON.stringify(initial),
    });

    const prevByKey = new Map([[OAUTH_OIDC_SETTING_KEY, JSON.stringify(initial)]]);
    const readResult = oauthOidcSettingsSection.read({ byKey: prevByKey, env: { DB: db } }) as {
      providers: Array<{ id: string; clientSecret: string; hasClientSecret: boolean }>;
    };

    // 1. prevByKey populated: skips D1 read and preserves stored secret
    const updatesWithPrev: Array<{ key: string; value: unknown; isPublic: boolean }> = [];
    await oauthOidcSettingsSection.write({
      input: {
        providers: [
          {
            ...readResult.providers[0]!,
            name: "GitLab via prevByKey",
            clientSecret: "",
          },
        ],
      },
      env: { DB: db },
      reqUrl: "https://blog.example.com/api/v1/admin/settings",
      updates: updatesWithPrev,
      preserveSecrets: [],
      prevByKey,
    });

    expect(db.reads).toBe(0);
    expect(updatesWithPrev).toHaveLength(1);
    const savedWithPrev = updatesWithPrev[0]!.value as StoredGenericOAuthConfig;
    expect(savedWithPrev.providers[0]!.name).toBe("GitLab via prevByKey");
    expect(savedWithPrev.providers[0]!.clientSecret).toBe("gl-prev-secret");

    // 2. prevByKey present but missing key: still skips D1 read and uses empty defaults
    const updatesWithEmptyPrev: Array<{ key: string; value: unknown; isPublic: boolean }> = [];
    await oauthOidcSettingsSection.write({
      input: {
        providers: [
          {
            ...readResult.providers[0]!,
            name: "GitLab empty prev",
            clientSecret: "",
          },
        ],
      },
      env: { DB: db },
      reqUrl: "https://blog.example.com/api/v1/admin/settings",
      updates: updatesWithEmptyPrev,
      preserveSecrets: [],
      prevByKey: new Map(),
    });

    expect(db.reads).toBe(0);
    const savedWithEmptyPrev = updatesWithEmptyPrev[0]!.value as StoredGenericOAuthConfig;
    expect(savedWithEmptyPrev.providers[0]!.name).toBe("GitLab empty prev");
    expect(savedWithEmptyPrev.providers[0]!.clientSecret).toBe("");

    // 3. prevByKey omitted: falls back to D1 readSetting and preserves stored secret
    const updatesFallback: Array<{ key: string; value: unknown; isPublic: boolean }> = [];
    await oauthOidcSettingsSection.write({
      input: {
        providers: [
          {
            ...readResult.providers[0]!,
            name: "GitLab fallback",
            clientSecret: "",
          },
        ],
      },
      env: { DB: db },
      reqUrl: "https://blog.example.com/api/v1/admin/settings",
      updates: updatesFallback,
      preserveSecrets: [],
    });

    expect(db.reads).toBe(1);
    const savedFallback = updatesFallback[0]!.value as StoredGenericOAuthConfig;
    expect(savedFallback.providers[0]!.name).toBe("GitLab fallback");
    expect(savedFallback.providers[0]!.clientSecret).toBe("gl-prev-secret");
  });

  test("readCachedOAuthOidcConfig coalesces concurrent cold/expired reads and cleans up inFlight", async () => {
    const { readCachedOAuthOidcConfig } = await import("../server/cache.ts");
    const stored: StoredGenericOAuthConfig = {
      providers: [
        {
          id: "google",
          name: "Google",
          preset: "google",
          enabled: true,
          clientId: "g-cid",
          clientSecret: "g-secret",
          issuerUrl: "https://accounts.google.com",
          authorizationUrl: "https://accounts.google.com/o/oauth2/v2/auth",
          tokenUrl: "https://oauth2.googleapis.com/token",
          userinfoUrl: "https://openidconnect.googleapis.com/v1/userinfo",
          scopes: "openid email profile",
          usePkce: true,
          tokenAuthMethod: "client_secret_post",
          claimMapping: {},
          allowSignUp: true,
          defaultRole: "member",
          icon: "google",
          order: 10,
        },
      ],
    };

    let reads = 0;
    let shouldFail = false;
    let releaseRead!: () => void;
    let currentGate = new Promise<void>((resolve) => {
      releaseRead = resolve;
    });
    let currentPayload = JSON.stringify(stored);

    const db = {
      prepare(sql: string) {
        return {
          bind() {
            return {
              async first<T>() {
                if (sql.includes("FROM site_settings")) {
                  reads++;
                  const payload = currentPayload;
                  const fail = shouldFail;
                  await currentGate;
                  if (fail) {
                    throw new Error("D1 read failed");
                  }
                  return { value_json: payload } as T;
                }
                return null;
              },
              async all<T>() {
                if (sql.includes("FROM site_settings")) {
                  reads++;
                  const payload = currentPayload;
                  const fail = shouldFail;
                  await currentGate;
                  if (fail) {
                    throw new Error("D1 read failed");
                  }
                  return { results: [{ key: "oauth.oidc.providers", value_json: payload }] as T[] };
                }
                return { results: [] as T[] };
              },
            };
          },
        };
      },
    } as unknown as D1Database;

    const resetGate = () => {
      currentGate = new Promise<void>((resolve) => {
        releaseRead = resolve;
      });
    };

    // Concurrent cold-cache reads share a single D1 read
    const p1 = readCachedOAuthOidcConfig(db);
    const p2 = readCachedOAuthOidcConfig(db);
    const p3 = readCachedOAuthOidcConfig(db);
    expect(reads).toBe(1);
    releaseRead();
    const [r1, r2, r3] = await Promise.all([p1, p2, p3]);
    expect(r1.providers[0]!.id).toBe("google");
    expect(r2).toBe(r1);
    expect(r3).toBe(r1);
    expect(reads).toBe(1);

    // Expired cache also coalesces concurrent reads into a single D1 read
    const originalNow = Date.now;
    try {
      Date.now = () => originalNow() + 31_000;
      resetGate();
      currentPayload = JSON.stringify({
        providers: [{ ...stored.providers[0]!, name: "Google Refreshed" }],
      });
      const e1 = readCachedOAuthOidcConfig(db);
      const e2 = readCachedOAuthOidcConfig(db);
      expect(reads).toBe(2);
      releaseRead();
      const [er1, er2] = await Promise.all([e1, e2]);
      expect(er1.providers[0]!.name).toBe("Google Refreshed");
      expect(er2).toBe(er1);
      expect(reads).toBe(2);
    } finally {
      Date.now = originalNow;
    }

    // D1 error path rejects both coalesced callers and cleans up inFlight cleanly
    invalidateOAuthOidcConfigCache(db);
    resetGate();
    shouldFail = true;
    const f1 = readCachedOAuthOidcConfig(db);
    const f2 = readCachedOAuthOidcConfig(db);
    expect(reads).toBe(3);
    releaseRead();
    await expect(Promise.all([f1, f2])).rejects.toThrow("D1 read failed");

    // After invalidation, inFlight is gone and next call executes a fresh D1 read
    shouldFail = false;
    invalidateOAuthOidcConfigCache(db);
    resetGate();
    const retry = readCachedOAuthOidcConfig(db);
    expect(reads).toBe(4);
    releaseRead();
    expect((await retry).providers[0]!.name).toBe("Google Refreshed");

    // Invalidation during an in-flight read prevents stale cache poisoning
    invalidateOAuthOidcConfigCache(db);
    resetGate();
    currentPayload = JSON.stringify({
      providers: [{ ...stored.providers[0]!, name: "Stale" }],
    });
    const staleLoad = readCachedOAuthOidcConfig(db);
    const releaseStale = releaseRead;

    invalidateOAuthOidcConfigCache(db);
    resetGate();
    currentPayload = JSON.stringify({
      providers: [{ ...stored.providers[0]!, name: "Fresh" }],
    });
    const freshLoad = readCachedOAuthOidcConfig(db);
    const releaseFresh = releaseRead;

    releaseFresh();
    expect((await freshLoad).providers[0]!.name).toBe("Fresh");
    releaseStale();
    expect((await staleLoad).providers[0]!.name).toBe("Stale");

    // Subsequent cache hit serves "Fresh", not "Stale"
    expect((await readCachedOAuthOidcConfig(db)).providers[0]!.name).toBe("Fresh");
    expect(reads).toBe(6);
  });
});
