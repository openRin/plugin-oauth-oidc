import { describe, expect, test } from "bun:test";

describe("reduced-motion accessibility guardrails", () => {
  test("ProviderListItem disables .oidc-provider-row transition when reduced motion is preferred", async () => {
    const source = await Bun.file(new URL("../admin/ProviderListItem.vue", import.meta.url)).text();
    expect(source).toMatch(
      /@media\s*\(prefers-reduced-motion:\s*reduce\)\s*\{[\s\S]*?\.oidc-provider-row\s*\{[\s\S]*?transition:\s*none;/,
    );
  });

  test("OidcDiscoveryBox disables .oidc-spin animation when reduced motion is preferred", async () => {
    const source = await Bun.file(new URL("../admin/OidcDiscoveryBox.vue", import.meta.url)).text();
    expect(source).toMatch(
      /@media\s*\(prefers-reduced-motion:\s*reduce\)\s*\{[\s\S]*?\.oidc-spin\s*\{[\s\S]*?animation:\s*none;/,
    );
  });

  test("ProviderEditorDialog disables .oidc-preset-btn transition when reduced motion is preferred", async () => {
    const source = await Bun.file(
      new URL("../admin/ProviderEditorDialog.vue", import.meta.url),
    ).text();
    expect(source).toMatch(
      /@media\s*\(prefers-reduced-motion:\s*reduce\)\s*\{[\s\S]*?\.oidc-preset-btn\s*\{[\s\S]*?transition:\s*none;/,
    );
  });
});
