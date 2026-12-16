<!--
SPDX-FileCopyrightText: The Nyktus Authors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import { ref } from 'vue';
import { api } from '../api/client';
import { ApiError } from '../api/errors';
import type { CatalogDeception } from '../api/generated';
import { errorText } from '../api/messages';
import { saveFile } from '../download';
import { t } from '../i18n';
import FileSize from './FileSize.vue';
import MarkdownView from './MarkdownView';

// The guide, then the example files, below the title of the page, a level 1.
const props = defineProps<{ deception: CatalogDeception }>();

const error = ref<string | undefined>();

// The file is handed to the browser to save and never opened in the console: it can be HTML or the
// configuration of a tool.
async function download(name: string): Promise<void> {
  error.value = undefined;
  try {
    const { body } = await api.call('downloadCatalogDeceptionFile', { path: { id: props.deception.id, name } });
    saveFile(body, name);
  } catch (failure) {
    error.value = `${t('catalog.downloadFailed')} ${errorText(failure instanceof ApiError ? failure : new ApiError('server', 0))}`;
  }
}
</script>

<template>
  <div class="detail">
    <h2 class="part">{{ t('catalog.guide') }}</h2>
    <MarkdownView :source="deception.guide" :under="2" />

    <template v-if="deception.files.length > 0">
      <h2 class="part">{{ t('catalog.files') }}</h2>
      <p class="hint">{{ t('catalog.files.hint') }}</p>
      <p v-if="error" class="notice notice-error" role="alert">{{ error }}</p>
      <div class="table-wrap">
        <table class="table">
          <tbody>
            <tr v-for="file in deception.files" :key="file.name">
              <td class="mono"><bdi>{{ file.name }}</bdi></td>
              <td>{{ t(`fileFormat.${file.format}`) }}</td>
              <td><FileSize :bytes="file.size" /></td>
              <td class="end">
                <button class="button button-ghost small" type="button" @click="download(file.name)">{{ t('catalog.download') }}</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>
  </div>
</template>

<style scoped>
.hint {
  color: var(--slate);
  font-size: 0.8125rem;
}

.end {
  text-align: right;
}
</style>
