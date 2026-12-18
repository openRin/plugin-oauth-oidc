import type { OAuthProfile } from "@openrin/plugin-kernel/server";
import { getOAuthPreset } from "../lib/presets.ts";
import type {
  DynamicOAuthProvider,
  OAuthPkceChallenge,
  OAuthTokenExchangeOptions,
  StoredGenericOAuthProvider,
} from "../lib/types.ts";
import { decodeJwtPayload, mapClaimsToProfile } from "./claims.ts";
import { assertSafeHttpsUrl, discoverOidcEndpoints } from "./discovery.ts";

interface OAuthTokenResponse {
  access_token?: string;
  id_token?: string;
  token_type?: string;
  error?: string;
  error_description?: string;
}

interface ResolvedEndpoints {
  readonly authorizationUrl: string;
  readonly tokenUrl: string;
  readonly userinfoUrl: string;
}

const REQUEST_TIMEOUT_MS = 10_000;

function encodeBasicCredentials(clientId: string, clientSecret: string): string {
  const bytes = new TextEncoder().encode(`${clientId}:${clientSecret}`);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

export class GenericOAuthProvider implements DynamicOAuthProvider {
  readonly id: string;
  readonly usePkce: boolean;

  constructor(
    private readonly config: StoredGenericOAuthProvider,
    private readonly fetchImpl: typeof fetch = fetch,
  ) {
    this.id = config.id;
    this.usePkce = Boolean(config.usePkce);
  }

  private async resolveEndpoints(): Promise<ResolvedEndpoints> {
    let authorizationUrl = this.config.authorizationUrl.trim();
    let tokenUrl = this.config.tokenUrl.trim();
    let userinfoUrl = this.config.userinfoUrl.trim();

    if ((!authorizationUrl || !tokenUrl) && this.config.issuerUrl.trim()) {
      const discovered = await discoverOidcEndpoints(this.config.issuerUrl, {
        fetchImpl: this.fetchImpl,
      });
      authorizationUrl = authorizationUrl || discovered.authorizationEndpoint;
      tokenUrl = tokenUrl || discovered.tokenEndpoint;
      userinfoUrl = userinfoUrl || discovered.userinfoEndpoint || "";
    }

    if (!authorizationUrl || !tokenUrl) {
      throw new Error(`OAuth provider "${this.id}" is missing authorization or token endpoint`);
    }

    return {
      authorizationUrl: assertSafeHttpsUrl(authorizationUrl, "Authorization URL"),
      tokenUrl: assertSafeHttpsUrl(tokenUrl, "Token URL"),
      userinfoUrl: userinfoUrl ? assertSafeHttpsUrl(userinfoUrl, "Userinfo URL") : "",
    };
  }

  async getAuthorizationUrl(
    redirectUri: string,
    state: string,
    pkce?: OAuthPkceChallenge,
  ): Promise<string> {
    const endpoints = await this.resolveEndpoints();
    const url = new URL(endpoints.authorizationUrl);
    const scopes = this.config.scopes.trim() || getOAuthPreset(this.config.preset).scopes;

    url.searchParams.set("client_id", this.config.clientId);
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("response_type", "code");
    if (scopes) {
      url.searchParams.set("scope", scopes);
    }
    url.searchParams.set("state", state);

    if (this.usePkce && pkce) {
      url.searchParams.set("code_challenge", pkce.codeChallenge);
      url.searchParams.set("code_challenge_method", pkce.codeChallengeMethod);
    }

    return url.toString();
  }

  async exchangeCodeForProfile(
    code: string,
    redirectUri: string,
    options?: OAuthTokenExchangeOptions,
  ): Promise<OAuthProfile> {
    const endpoints = await this.resolveEndpoints();

    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
    });
    if (this.usePkce && options?.codeVerifier) {
      body.set("code_verifier", options.codeVerifier);
    }

    const headers: Record<string, string> = {
      Accept: "application/json",
      "Content-Type": "application/x-www-form-urlencoded",
      "User-Agent": "OpenRin/1.0",
    };

    if (this.config.tokenAuthMethod === "client_secret_basic") {
      headers.Authorization = `Basic ${encodeBasicCredentials(
        this.config.clientId,
        this.config.clientSecret,
      )}`;
    } else {
      body.set("client_id", this.config.clientId);
      if (this.config.clientSecret) {
        body.set("client_secret", this.config.clientSecret);
      }
    }

    const tokenRes = await this.fetchImpl(endpoints.tokenUrl, {
      method: "POST",
      headers,
      body: body.toString(),
      redirect: "error",
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });

    const tokenData = (await tokenRes.json().catch(() => ({}))) as OAuthTokenResponse;
    if (!tokenRes.ok) {
      const detail = tokenData.error_description || tokenData.error || `HTTP ${tokenRes.status}`;
      throw new Error(`OAuth token exchange failed for "${this.id}": ${detail}`);
    }

    const accessToken = tokenData.access_token?.trim() ?? "";
    const idTokenClaims = tokenData.id_token ? decodeJwtPayload(tokenData.id_token) : null;

    if (!accessToken && !idTokenClaims) {
      throw new Error(
        tokenData.error_description ||
          tokenData.error ||
          `OAuth token response for "${this.id}" is missing access_token`,
      );
    }

    let userinfoClaims: Record<string, unknown> | null = null;
    if (endpoints.userinfoUrl && accessToken) {
      const userRes = await this.fetchImpl(endpoints.userinfoUrl, {
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${accessToken}`,
          "User-Agent": "OpenRin/1.0",
        },
        redirect: "error",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
      if (!userRes.ok) {
        if (!idTokenClaims) {
          throw new Error(`OAuth userinfo fetch failed for "${this.id}" (${userRes.status})`);
        }
      } else {
        const parsed: unknown = await userRes.json().catch(() => null);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          userinfoClaims = parsed as Record<string, unknown>;
        }
      }
    }

    const mergedClaims: Record<string, unknown> = {
      ...(idTokenClaims ?? {}),
      ...(userinfoClaims ?? {}),
    };

    if (Object.keys(mergedClaims).length === 0) {
      throw new Error(
        `OAuth provider "${this.id}" returned neither userinfo claims nor a decodable id_token`,
      );
    }

    return mapClaimsToProfile(
      mergedClaims,
      {
        preset: this.config.preset,
        claimMapping: this.config.claimMapping,
      },
      accessToken || tokenData.id_token || "",
    );
  }
}
