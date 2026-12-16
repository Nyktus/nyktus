<!--
SPDX-FileCopyrightText: The Nyktus Authors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { useRoute } from 'vue-router';
import { api } from '../api/client';
import { ApiError } from '../api/errors';
import type { CatalogDeception } from '../api/generated';
import { errorText } from '../api/messages';
import DeceptionDetail from '../components/DeceptionDetail.vue';
import TechniqueNames from '../components/TechniqueNames.vue';
import { t } from '../i18n';

const route = useRoute();

const id = computed(() => String(route.params.id));
const deception = ref<CatalogDeception | undefined>();
const loading = ref(true);
const missing = ref(false);
const loadError = ref<string | undefined>();

async function load(): Promise<void> {
  try {
    deception.value = (await api.call('getCatalogDeception', { path: { id: id.value } })).body;
  } catch (failure) {
    if (failure instanceof ApiError && failure.kind === 'not_found') {
      missing.value = true;
    } else {
      loadError.value = errorText(failure instanceof ApiError ? failure : new ApiError('server', 0));
    }
  } finally {
    loading.value = false;
  }
}

onMounted(load);
</script>

<template>
  <section>
    <p><RouterLink :to="{ name: 'catalog' }">{{ t('catalog.back') }}</RouterLink></p>

    <p v-if="loading" role="status">{{ t('app.loading') }}</p>
    <p v-else-if="missing" class="notice" role="status">{{ t('error.not_found') }}</p>

    <template v-else-if="deception">
      <div class="page-head">
        <div>
          <h1>{{ deception.title }}</h1>
          <p class="lede">{{ deception.summary }}</p>
        </div>
      </div>

      <div class="section panel">
        <dl class="definition">
          <dt>{{ t('catalog.techniques') }}</dt>
          <dd><TechniqueNames :ids="deception.techniques" /></dd>
        </dl>
      </div>

      <div class="section panel">
        <DeceptionDetail :deception="deception" />
      </div>
    </template>

    <p v-else-if="loadError" class="notice notice-error" role="alert">{{ loadError }}</p>
  </section>
</template>
