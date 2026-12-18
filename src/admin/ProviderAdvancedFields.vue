<script setup lang="ts">
import { useAdminI18n } from "@openrin/admin-runtime";
import { RinColumn, RinGrid, RinInput, RinSelect, type RinSelectOption } from "@openrin/ui";
import { ChevronDown, ChevronRight } from "lucide-vue-next";
import { computed } from "vue";
import { PROVIDER_ICON_OPTIONS } from "../lib/presets.ts";
import type { ProviderDraft } from "./provider-form.ts";

const props = defineProps<{
  draft: ProviderDraft;
  open: boolean;
  hideIssuer: boolean;
}>();

const emit = defineEmits<{
  "update:open": [value: boolean];
}>();

const { t } = useAdminI18n();

const tokenAuthOptions = computed<RinSelectOption[]>(() => [
  { value: "client_secret_post", label: t("oauthOidc.tokenAuthPost") },
  { value: "client_secret_basic", label: t("oauthOidc.tokenAuthBasic") },
]);

const iconOptions = computed<RinSelectOption[]>(() =>
  PROVIDER_ICON_OPTIONS.map((icon) => ({ value: icon, label: icon })),
);
</script>

<template>
  <div class="oidc-advanced-wrap">
    <button
      type="button"
      class="oidc-advanced-toggle"
      :aria-expanded="props.open"
      @click="emit('update:open', !props.open)"
    >
      <ChevronDown v-if="props.open" :size="15" />
      <ChevronRight v-else :size="15" />
      <span class="rin-text" data-size="sm" data-weight="medium">
        {{ t("oauthOidc.advancedToggle") }}
      </span>
    </button>

    <RinColumn v-if="props.open" :gap="3" class="oidc-advanced-body">
      <span class="rin-text" data-size="xs" data-tone="muted">
        {{ t("oauthOidc.advancedHint") }}
      </span>

      <RinInput
        v-if="!props.hideIssuer"
        id="oidc-issuer-adv"
        v-model="props.draft.issuerUrl"
        type="url"
        :label="t('oauthOidc.issuerUrlLabel')"
        :placeholder="t('oauthOidc.issuerUrlPlaceholder')"
      />

      <RinGrid :cols="2" :gap="3">
        <RinInput
          id="oidc-auth-url"
          v-model="props.draft.authorizationUrl"
          type="url"
          :label="t('oauthOidc.authorizationUrlLabel')"
          placeholder="https://idp.example.com/oauth2/authorize"
        />
        <RinInput
          id="oidc-token-url"
          v-model="props.draft.tokenUrl"
          type="url"
          :label="t('oauthOidc.tokenUrlLabel')"
          placeholder="https://idp.example.com/oauth2/token"
        />
      </RinGrid>

      <RinInput
        id="oidc-userinfo-url"
        v-model="props.draft.userinfoUrl"
        type="url"
        :label="t('oauthOidc.userinfoUrlLabel')"
        placeholder="https://idp.example.com/oauth2/userinfo"
      />

      <RinGrid :cols="3" :gap="3">
        <RinInput
          id="oidc-scopes"
          v-model="props.draft.scopes"
          :label="t('oauthOidc.scopesLabel')"
          :placeholder="t('oauthOidc.scopesPlaceholder')"
        />
        <RinSelect
          id="oidc-auth-method"
          v-model="props.draft.tokenAuthMethod"
          :label="t('oauthOidc.tokenAuthMethodLabel')"
          :options="tokenAuthOptions"
        />
        <RinSelect
          id="oidc-icon"
          v-model="props.draft.icon"
          :label="t('oauthOidc.iconLabel')"
          :options="iconOptions"
        />
      </RinGrid>

      <RinColumn :gap="2" class="oidc-claims-box">
        <span class="rin-text" data-size="xs" data-weight="semibold">
          {{ t("oauthOidc.claimMappingHeading") }}
        </span>
        <RinGrid :cols="2" :gap="3">
          <RinInput
            id="oidc-claim-id"
            v-model="props.draft.claimIdField"
            :label="t('oauthOidc.claimIdLabel')"
            placeholder="sub"
          />
          <RinInput
            id="oidc-claim-user"
            v-model="props.draft.claimUsernameField"
            :label="t('oauthOidc.claimUsernameLabel')"
            placeholder="preferred_username"
          />
          <RinInput
            id="oidc-claim-name"
            v-model="props.draft.claimDisplayNameField"
            :label="t('oauthOidc.claimDisplayNameLabel')"
            placeholder="name"
          />
          <RinInput
            id="oidc-claim-email"
            v-model="props.draft.claimEmailField"
            :label="t('oauthOidc.claimEmailLabel')"
            placeholder="email"
          />
          <RinInput
            id="oidc-claim-avatar"
            v-model="props.draft.claimAvatarField"
            :label="t('oauthOidc.claimAvatarLabel')"
            placeholder="picture"
          />
        </RinGrid>
      </RinColumn>
    </RinColumn>
  </div>
</template>

<style scoped lang="less">
.oidc-advanced-wrap {
  border: 1px solid var(--rin-border);
  border-radius: var(--rin-radius-md);
  background: var(--rin-surface);
  overflow: hidden;
}

.oidc-advanced-toggle {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  width: 100%;
  padding: 0.65rem 0.85rem;
  border: 0;
  background: transparent;
  color: var(--rin-text);
  text-align: left;
  cursor: pointer;

  &:hover {
    background: var(--rin-surface-muted);
  }

  &:focus-visible {
    outline: 2px solid var(--rin-accent);
    outline-offset: -2px;
  }
}

.oidc-advanced-body {
  padding: 0.85rem;
  border-top: 1px solid var(--rin-border);
}

.oidc-claims-box {
  padding-top: 0.5rem;
  border-top: 1px solid var(--rin-border);
}
</style>
