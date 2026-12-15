<!--
SPDX-FileCopyrightText: The Nyktus Authors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { t } from '../i18n';
import { takeReauthenticationFailure } from '../session/reauthentication';

// The identity provider returns here, in the tab that the dialog of a confirmation
// opened, so that the form in the other tab keeps what the user entered.
const failed = ref(false);

onMounted(() => {
  failed.value = takeReauthenticationFailure(globalThis.location, globalThis.history);
});
</script>

<template>
  <section class="page">
    <h1>{{ t('reauthenticated.title') }}</h1>
    <p v-if="failed" class="notice notice-error" role="alert">{{ t('reauthenticated.failed') }}</p>
    <p v-else class="notice notice-ok" role="status">{{ t('reauthenticated.done') }}</p>
  </section>
</template>

<style scoped>
.page {
  display: grid;
  gap: 0.75rem;
  max-width: 36rem;
}
</style>
