import { describe, expect, test } from "bun:test";
import { migrateLegacyGitHubConfig } from "../lib/legacy-github.ts";
import { validateIdTokenClaims } from "../provider/claims.ts";
import { GenericOAuthProvider } from "../provider/generic-oauth.ts";

describe("plugin-oauth-oidc SSOT merged features", () => {
  test("migrates legacy oauth.github config into github preset", () => {
    const migrated = migrateLegacyGitHubConfig({
      enabled: true,
      clientId: "gh-cid",
      clientSecret: "gh-secret",
    });
    expect(migrated?.providers).toHaveLength(1);
    expect(migrated?.providers[0]?.id).toBe("github");
    expect(migrated?.providers[0]?.preset).toBe("github");
    expect(migrated?.providers[0]?.clientSecret).toBe("gh-secret");
    expect(migrated?.providers[0]?.usePkce).toBe(false);
  });

  test("accepts Entra ID multi-tenant issuer and enforces matching tid when present", () => {
    const nowSeconds = 1_700_000_000;
    const tid = "11111111-2222-3333-4444-555555555555";
    expect(() =>
      validateIdTokenClaims(
        {
          exp: nowSeconds + 300,
          aud: "client-1",
          iss: `https://login.microsoftonline.com/${tid}/v2.0`,
          tid,
        },
        {
          expectedIssuer: "https://login.microsoftonline.com/common/v2.0",
          expectedAudience: "client-1",
          nowSeconds,
        },
      ),
    ).not.toThrow();

    expect(() =>
      validateIdTokenClaims(
        {
          exp: nowSeconds + 300,
          aud: "client-1",
          iss: `https://login.microsoftonline.com/${tid}/v2.0`,
          tid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        },
        {
          expectedIssuer: "https://login.microsoftonline.com/common/v2.0",
          expectedAudience: "client-1",
          nowSeconds,
        },
      ),
    ).toThrow(/issuer mismatch/i);
  });

  test("uses redirect: manual on token exchange and rejects 3xx without following", async () => {
    const seenRedirects: Array<RequestInit["redirect"]> = [];
    const provider = new GenericOAuthProvider(
      {
        id: "corp",
        name: "Corp",
        preset: "custom",
        enabled: true,
        clientId: "cid",
        clientSecret: "csec",
        issuerUrl: "",
        authorizationUrl: "https://idp.example.com/auth",
        tokenUrl: "https://idp.example.com/token",
        userinfoUrl: "https://idp.example.com/userinfo",
        scopes: "openid",
        usePkce: true,
        tokenAuthMethod: "client_secret_post",
        claimMapping: {},
        allowSignUp: false,
        defaultRole: "member",
        icon: "key",
        order: 1,
      },
      (async (_url: string | URL | Request, init?: RequestInit) => {
        seenRedirects.push(init?.redirect);
        return new Response(null, {
          status: 302,
          headers: { Location: "https://evil.example.com/steal" },
        });
      }) as unknown as typeof fetch,
    );

    await expect(
      provider.exchangeCodeForProfile("code-1", "https://blog.example.com/callback"),
    ).rejects.toThrow(/unexpected redirect/i);
    expect(seenRedirects).toEqual(["manual"]);
  });
});
