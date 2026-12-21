import { describe, expect, test } from "bun:test";
import {
  decodeJwtPayload,
  getClaimByPath,
  ID_TOKEN_CLOCK_SKEW_SECONDS,
  isSafeClaimPath,
  mapClaimsToProfile,
  mergeClaimsObjects,
  validateIdTokenClaims,
} from "../provider/claims.ts";

describe("claims mapping, JWT decoding & prototype-pollution defense", () => {
  test("derives Discord CDN avatar URLs and rejects credentialed avatar URLs", () => {
    const staticDiscord = mapClaimsToProfile(
      {
        id: "123456789012345678",
        username: "wumpus",
        global_name: "Wumpus",
        email: "wumpus@discord.test",
        avatar: "abcdef1234567890",
      },
      { preset: "discord" },
      "discord-tok",
    );
    expect(staticDiscord.avatarUrl).toBe(
      "https://cdn.discordapp.com/avatars/123456789012345678/abcdef1234567890.png",
    );

    const animatedDiscord = mapClaimsToProfile(
      {
        id: "123456789012345678",
        username: "wumpus",
        avatar: "a_abcdef1234567890",
      },
      { preset: "discord" },
      "discord-tok",
    );
    expect(animatedDiscord.avatarUrl).toBe(
      "https://cdn.discordapp.com/avatars/123456789012345678/a_abcdef1234567890.gif",
    );

    const credAvatar = mapClaimsToProfile(
      { sub: "u-cred", picture: "https://user:pass@cdn.example.com/a.png" },
      { preset: "oidc" },
      "tok",
    );
    expect(credAvatar.avatarUrl).toBeNull();

    const httpAvatar = mapClaimsToProfile(
      { sub: "u-http", picture: "http://cdn.example.com/a.png" },
      { preset: "oidc" },
      "tok",
    );
    expect(httpAvatar.avatarUrl).toBeNull();

    const httpsAvatar = mapClaimsToProfile(
      { sub: "u-https", picture: "https://cdn.example.com/a.png" },
      { preset: "oidc" },
      "tok",
    );
    expect(httpsAvatar.avatarUrl).toBe("https://cdn.example.com/a.png");

    const relativeAvatar = mapClaimsToProfile(
      { sub: "u-rel", picture: "/avatars/a.png" },
      { preset: "oidc" },
      "tok",
    );
    expect(relativeAvatar.avatarUrl).toBeNull();
  });

  test("validates id_token exp (with skew), iss, and aud claims", () => {
    const now = 1_700_000_000;

    // Valid with string aud & trailing slash normalized iss
    expect(() =>
      validateIdTokenClaims(
        { exp: now + 300, iss: "https://idp.example.com/", aud: "client-1" },
        {
          expectedIssuer: "https://idp.example.com",
          expectedAudience: "client-1",
          nowSeconds: now,
        },
      ),
    ).not.toThrow();

    // Valid with array aud & within clock skew grace
    expect(() =>
      validateIdTokenClaims(
        {
          exp: now - (ID_TOKEN_CLOCK_SKEW_SECONDS - 1),
          iss: "https://IDP.EXAMPLE.COM/o",
          aud: ["other-app", "client-1"],
        },
        {
          expectedIssuer: "https://idp.example.com/o/",
          expectedAudience: "client-1",
          nowSeconds: now,
        },
      ),
    ).not.toThrow();

    // Expired beyond clock skew
    expect(() =>
      validateIdTokenClaims(
        { exp: now - ID_TOKEN_CLOCK_SKEW_SECONDS, iss: "https://idp.example.com", aud: "client-1" },
        {
          expectedIssuer: "https://idp.example.com",
          expectedAudience: "client-1",
          nowSeconds: now,
        },
      ),
    ).toThrow(/expired/i);

    // Missing or invalid exp
    expect(() =>
      validateIdTokenClaims(
        { iss: "https://idp.example.com", aud: "client-1" },
        {
          expectedIssuer: "https://idp.example.com",
          expectedAudience: "client-1",
          nowSeconds: now,
        },
      ),
    ).toThrow(/exp/i);

    // Wrong issuer
    expect(() =>
      validateIdTokenClaims(
        { exp: now + 300, iss: "https://evil.example.com", aud: "client-1" },
        {
          expectedIssuer: "https://idp.example.com",
          expectedAudience: "client-1",
          nowSeconds: now,
        },
      ),
    ).toThrow(/issuer mismatch/i);

    // Wrong audience (string & array)
    expect(() =>
      validateIdTokenClaims(
        { exp: now + 300, iss: "https://idp.example.com", aud: "wrong-client" },
        {
          expectedIssuer: "https://idp.example.com",
          expectedAudience: "client-1",
          nowSeconds: now,
        },
      ),
    ).toThrow(/audience mismatch/i);

    expect(() =>
      validateIdTokenClaims(
        { exp: now + 300, iss: "https://idp.example.com", aud: ["other-a", "other-b"] },
        {
          expectedIssuer: "https://idp.example.com",
          expectedAudience: "client-1",
          nowSeconds: now,
        },
      ),
    ).toThrow(/audience mismatch/i);

    // Missing audience
    expect(() =>
      validateIdTokenClaims(
        { exp: now + 300, iss: "https://idp.example.com" },
        {
          expectedIssuer: "https://idp.example.com",
          expectedAudience: "client-1",
          nowSeconds: now,
        },
      ),
    ).toThrow(/audience mismatch/i);
  });

  test("blocks prototype-pollution claim paths including own JSON keys", () => {
    expect(isSafeClaimPath("data.profile.handle")).toBe(true);
    expect(isSafeClaimPath("__proto__")).toBe(false);
    expect(isSafeClaimPath("a.__proto__.b")).toBe(false);
    expect(isSafeClaimPath("constructor.prototype")).toBe(false);

    expect(getClaimByPath({ a: 1 }, "__proto__.polluted")).toBeUndefined();
    expect(getClaimByPath({ a: 1 }, "constructor.prototype")).toBeUndefined();

    const jsonWithOwnProto = JSON.parse(
      '{"__proto__":"evil","constructor":"bad","prototype":"nope","sub":"u1"}',
    ) as Record<string, unknown>;
    expect(getClaimByPath(jsonWithOwnProto, "__proto__")).toBeUndefined();
    expect(getClaimByPath(jsonWithOwnProto, "constructor")).toBeUndefined();
    expect(getClaimByPath(jsonWithOwnProto, "prototype")).toBeUndefined();
    expect(getClaimByPath(jsonWithOwnProto, "sub")).toBe("u1");

    const merged = mergeClaimsObjects(jsonWithOwnProto, { email: "u1@example.com" });
    expect(Object.getPrototypeOf(merged)).toBeNull();
    expect(Object.hasOwn(merged, "__proto__")).toBe(false);
    expect(Object.hasOwn(merged, "constructor")).toBe(false);
    expect(Object.hasOwn(merged, "prototype")).toBe(false);
    expect(merged.sub).toBe("u1");
    expect(merged.email).toBe("u1@example.com");
  });

  test("strictly validates JWT base64url structure and payload size", () => {
    expect(decodeJwtPayload("not-a-jwt")).toBeNull();
    expect(decodeJwtPayload(".e30.sig")).toBeNull();
    expect(decodeJwtPayload("eyJhbGciOiJub25lIn0.invalid+base64/.sig")).toBeNull();
    expect(decodeJwtPayload("eyJhbGciOiJub25lIn0.a.sig")).toBeNull();
    expect(decodeJwtPayload(`eyJhbGciOiJub25lIn0.${"a".repeat(70_000)}.sig`)).toBeNull();
  });
});
