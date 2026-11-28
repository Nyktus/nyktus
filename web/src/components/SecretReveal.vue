<!--
SPDX-FileCopyrightText: The Nyktus Authors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import { saveFile } from '../download';
import { t } from '../i18n';
import CopyButton from './CopyButton.vue';
import HelpLink from './HelpLink.vue';

const props = defineProps<{ config: string }>();
defineEmits<{ done: [] }>();

// The file is saved under the name that the sensor and its container look for.
function download(): void {
  saveFile(new Blob([props.config], { type: 'application/yaml' }), 'sensor.yaml');
}
</script>

<template>
  <div class="section panel reveal" role="region" :aria-label="t('secret.title')">
    <div class="with-help">
      <h2>{{ t('secret.title') }}</h2>
      <HelpLink :about="t('secret.title')" page="sensorSetup" />
    </div>
    <p class="notice" role="status">{{ t('secret.warning') }}</p>
    <div class="stack">
      <div>
        <p class="label">{{ t('secret.config') }}</p>
        <pre class="mono value config">{{ config }}</pre>
        <div class="actions-row">
          <CopyButton :value="config" />
          <button class="button button-ghost small" type="button" @click="download">{{ t('secret.download') }}</button>
        </div>
      </div>
      <div class="actions-row">
        <button class="button button-primary" type="button" @click="$emit('done')">{{ t('secret.done') }}</button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.label {
  margin-bottom: 0.35rem;
  font-size: 0.8125rem;
  font-weight: 600;
}

.value {
  padding: 0.5rem 0.7rem;
  border-radius: var(--radius-sm);
  background: var(--ink);
  color: #e2e9e5;
  font-size: 0.8125rem;
  overflow-wrap: anywhere;
}

.config {
  margin: 0 0 0.5rem;
  white-space: pre-wrap;
}
</style>
