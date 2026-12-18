import { beforeEach, describe, expect, test } from "bun:test";
import {
  buildOidcDiscoveryUrl,
  clearOidcDiscoveryCache,
  DISCOVERY_CACHE_MAX_ENTRIES,
  DISCOVERY_CACHE_TTL_MS,
  discoverOidcEndpoints,
  getOidcDiscoveryCacheSize,
} from "../provider/discovery.ts";

describe("OIDC discovery & bounded TTL cache", () => {
  beforeEach(() => {
    clearOidcDiscoveryCache();
  });

  test("normalizes issuer URL to /.well-known/openid-configuration", () => {
    expect(buildOidcDiscoveryUrl("https://auth.example.com/application/o/rin/")).toBe(
      "https://auth.example.com/application/o/rin/.well-known/openid-configuration",
    );
    expect(buildOidcDiscoveryUrl("https://auth.example.com/.well-known/openid-configuration")).toBe(
      "https://auth.example.com/.well-known/openid-configuration",
    );
  });

  test("caches discovery responses for TTL and refreshes after expiration", async () => {
    let calls = 0;
    let now = 1_000_000;

    const mockFetch = (async () => {
      calls++;
      return new Response(
        JSON.stringify({
          issuer: "https://auth.example.com",
          authorization_endpoint: "https://auth.example.com/authorize",
          token_endpoint: "https://auth.example.com/token",
          userinfo_endpoint: "https://auth.example.com/userinfo",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof fetch;

    const first = await discoverOidcEndpoints("https://auth.example.com", {
      fetchImpl: mockFetch,
      now: () => now,
    });
    expect(first.authorizationEndpoint).toBe("https://auth.example.com/authorize");
    expect(first.tokenEndpoint).toBe("https://auth.example.com/token");
    expect(first.userinfoEndpoint).toBe("https://auth.example.com/userinfo");
    expect(calls).toBe(1);

    now += DISCOVERY_CACHE_TTL_MS - 1_000;
    const second = await discoverOidcEndpoints("https://auth.example.com/", {
      fetchImpl: mockFetch,
      now: () => now,
    });
    expect(second).toEqual(first);
    expect(calls).toBe(1);

    now += 2_000;
    await discoverOidcEndpoints("https://auth.example.com", {
      fetchImpl: mockFetch,
      now: () => now,
    });
    expect(calls).toBe(2);
  });

  test("bounds discovery cache to 32 entries", async () => {
    const mockFetch = (async (input: string | URL | Request) => {
      const url =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const origin = new URL(url).origin;
      return new Response(
        JSON.stringify({
          authorization_endpoint: `${origin}/auth`,
          token_endpoint: `${origin}/token`,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof fetch;

    for (let i = 0; i < DISCOVERY_CACHE_MAX_ENTRIES + 8; i++) {
      await discoverOidcEndpoints(`https://idp-${i}.example.com`, { fetchImpl: mockFetch });
    }

    expect(getOidcDiscoveryCacheSize()).toBe(DISCOVERY_CACHE_MAX_ENTRIES);
  });

  test("rejects SSRF issuer URLs and unsafe discovered endpoints", async () => {
    await expect(discoverOidcEndpoints("https://169.254.169.254/latest")).rejects.toThrow(
      /not allowed/i,
    );

    const poisonedFetch = (async () =>
      new Response(
        JSON.stringify({
          authorization_endpoint: "https://auth.example.com/authorize",
          token_endpoint: "https://127.0.0.1/internal/token",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      )) as unknown as typeof fetch;

    await expect(
      discoverOidcEndpoints("https://auth.example.com", { fetchImpl: poisonedFetch }),
    ).rejects.toThrow(/not allowed/i);
  });
});
