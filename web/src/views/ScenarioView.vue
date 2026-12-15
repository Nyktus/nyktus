<!--
SPDX-FileCopyrightText: The Nyktus Authors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { api } from '../api/client';
import { ApiError } from '../api/errors';
import type { OperationTypes, Scenario } from '../api/generated';
import { errorText } from '../api/messages';
import ConfirmDialog from '../components/ConfirmDialog.vue';
import ScenarioForm from '../components/ScenarioForm.vue';
import ScenarioResources from '../components/ScenarioResources.vue';
import TimeStamp from '../components/TimeStamp.vue';
import { t } from '../i18n';
import { session } from '../session';

const route = useRoute();
const router = useRouter();

const id = computed(() => String(route.params.id));
const scenario = ref<Scenario | undefined>();
const loading = ref(true);
const missing = ref(false);
const error = ref<string | undefined>();
const saved = ref(false);
const busy = ref(false);
const deleting = ref(false);
// A honeytoken that was created from this page leads back here, so the page says that it was created. The note belongs
// to that arrival only: it goes from the address at once, and with the next change on the page.
const created = ref(route.query.created === '1');
const canWrite = computed(() => session.can('scenarios:write'));
// Deleting the resources with the scenario needs the permissions to write both of them.
const canDeleteResources = computed(() => session.can('honeytokens:write') && session.can('honeypots:write'));

// Whether the honeytokens and honeypots of the scenario are deleted with it. Keeping them is the safe choice.
const withResources = ref(false);

// Whatever closes the dialog, the next one starts with keeping: a choice to delete that was made and given up must not
// be the one that a later click on "Delete" carries out.
watch(deleting, () => {
  withResources.value = false;
});

function show(failure: unknown): string {
  return errorText(failure instanceof ApiError ? failure : new ApiError('server', 0));
}

async function load(): Promise<void> {
  loading.value = true;
  error.value = undefined;
  try {
    scenario.value = (await api.call('getScenario', { path: { id: id.value } })).body;
  } catch (failure) {
    if (failure instanceof ApiError && failure.kind === 'not_found') {
      missing.value = true;
    } else {
      error.value = show(failure);
    }
  } finally {
    loading.value = false;
  }
}

async function update(body: OperationTypes['updateScenario']['body']): Promise<void> {
  created.value = false;
  error.value = undefined;
  saved.value = false;
  if (Object.keys(body).length === 0) {
    saved.value = true;
    return;
  }
  busy.value = true;
  try {
    scenario.value = (await api.call('updateScenario', { path: { id: id.value }, body })).body;
    saved.value = true;
  } catch (failure) {
    error.value = show(failure);
  } finally {
    busy.value = false;
  }
}

async function remove(): Promise<void> {
  busy.value = true;
  try {
    // Keeping is what the server does without a parameter, so only deleting is asked for.
    const query: OperationTypes['deleteScenario']['query'] = {};
    if (withResources.value && canDeleteResources.value) {
      query.honeytokens = 'delete';
      query.honeypots = 'delete';
    }
    await api.call('deleteScenario', { path: { id: id.value }, query });
    await router.replace({ name: 'scenarios' });
  } catch (failure) {
    deleting.value = false;
    error.value = show(failure);
  } finally {
    busy.value = false;
  }
}

onMounted(() => {
  if (created.value) {
    void router.replace({ name: 'scenario', params: { id: id.value } });
  }
  void load();
});
</script>

<template>
  <section>
    <p><RouterLink :to="{ name: 'scenarios' }">{{ t('scenarios.back') }}</RouterLink></p>

    <p v-if="loading" role="status">{{ t('app.loading') }}</p>
    <p v-else-if="missing" class="notice" role="status">{{ t('error.not_found') }}</p>

    <template v-else-if="scenario">
      <div class="page-head">
        <div>
          <h1>{{ scenario.name }}</h1>
        </div>
        <button v-if="canWrite" class="button button-ghost" type="button" @click="deleting = true">{{ t('common.delete') }}</button>
      </div>

      <p v-if="created" class="notice notice-ok" role="status">{{ t('honeytokens.created') }}</p>
      <p v-if="error" class="notice notice-error" role="alert">{{ error }}</p>

      <div class="section panel">
        <dl class="definition">
          <dt>{{ t('field.notes') }}</dt>
          <dd class="notes">{{ scenario.notes === '' ? t('common.none') : scenario.notes }}</dd>
          <dt>{{ t('field.created') }}</dt>
          <dd><TimeStamp :value="scenario.created_at" /></dd>
          <dt>{{ t('field.updated') }}</dt>
          <dd><TimeStamp :value="scenario.updated_at" /></dd>
        </dl>
      </div>

      <ScenarioResources :scenario-id="id" />

      <div v-if="canWrite" class="section panel narrow">
        <h2>{{ t('scenarios.change') }}</h2>
        <p v-if="saved" class="notice notice-ok" role="status">{{ t('common.saved') }}</p>
        <ScenarioForm :key="scenario.updated_at" :existing="scenario" :busy="busy" :submit-label="t('common.save')" @update="update" />
      </div>

      <ConfirmDialog
        v-if="canWrite"
        :open="deleting"
        :title="t('scenarios.delete.title')"
        :confirm="t('scenarios.delete.confirm')"
        :busy="busy"
        @confirm="remove"
        @cancel="deleting = false"
      >
        <p>{{ t('scenarios.delete.body') }}</p>
        <div v-if="canDeleteResources" class="field">
          <label class="check"><input v-model="withResources" type="checkbox" />{{ t('scenarios.delete.with') }}</label>
          <span class="hint">{{ t('scenarios.delete.withHint') }}</span>
        </div>
      </ConfirmDialog>
    </template>

    <p v-else-if="error" class="notice notice-error" role="alert">{{ error }}</p>
  </section>
</template>

<style scoped>
.notes {
  white-space: pre-wrap;
}

.narrow {
  max-width: 36rem;
}

.hint {
  color: var(--slate);
}

.check {
  display: flex;
  gap: 0.5rem;
  align-items: center;
}
</style>
