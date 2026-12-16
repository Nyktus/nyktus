<!--
SPDX-FileCopyrightText: The Nyktus Authors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import HelpLink from '../components/HelpLink.vue';
import { onMounted, ref } from 'vue';
import { api } from '../api/client';
import { ApiError } from '../api/errors';
import type { CatalogDeceptionSummary } from '../api/generated';
import { errorText } from '../api/messages';
import { t } from '../i18n';

const deceptions = ref<CatalogDeceptionSummary[] | undefined>();
const error = ref<string | undefined>();

// The catalog is the same in every installation and is not paged.
async function load(): Promise<void> {
  try {
    deceptions.value = (await api.call('listCatalogDeceptions', {})).body.deceptions;
  } catch (failure) {
    error.value = errorText(failure instanceof ApiError ? failure : new ApiError('server', 0));
  }
}

onMounted(load);
</script>

<template>
  <section>
    <div class="page-head">
      <div>
        <div class="with-help">
          <h1>{{ t('catalog.title') }}</h1>
          <HelpLink :about="t('catalog.title')" page="catalog" />
        </div>
      </div>
    </div>

    <p class="hint">{{ t('catalog.hint') }}</p>

    <p v-if="error" class="notice notice-error" role="alert">{{ t('catalog.loadFailed') }} {{ error }}</p>
    <p v-else-if="deceptions === undefined" role="status">{{ t('app.loading') }}</p>
    <ul v-else class="cards">
      <li v-for="entry in deceptions" :key="entry.id" class="card panel">
        <h2>
          <RouterLink :to="{ name: 'catalog-deception', params: { id: entry.id } }">{{ entry.title }}</RouterLink>
        </h2>
        <p>{{ entry.summary }}</p>
        <p class="ids mono">{{ entry.techniques.join(', ') }}</p>
      </li>
    </ul>
  </section>
</template>

<style scoped>
.hint {
  margin-bottom: 1rem;
  color: var(--slate);
  font-size: 0.8125rem;
}

.cards {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(18rem, 1fr));
  gap: 1rem;
  margin: 0;
  padding: 0;
  list-style: none;
}

.card {
  display: grid;
  gap: 0.6rem;
  align-content: start;
  padding: 1.1rem;
}

.card h2 {
  font-size: 1.05rem;
}

.ids {
  color: var(--slate);
  font-size: 0.8125rem;
}
</style>
