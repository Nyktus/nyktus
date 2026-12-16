<!--
SPDX-FileCopyrightText: The Nyktus Authors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import { computed, ref, useId } from 'vue';
import { techniqueLabel, useTechniques, type AttackTechnique } from '../attackTechniques';
import { t } from '../i18n';

// The techniques of ATT&CK to choose, by name: a search above checkboxes grouped by tactic, and the chosen ones as
// chips that can be removed. Native checkboxes bring the keyboard, the labels and the announcements.
const chosen = defineModel<string[]>({ required: true });

const props = defineProps<{
  /** The hint under the legend, which says what the techniques describe here. */
  hint: string;
  /** A refusal of the server for the techniques, shown below them. */
  problem?: string;
}>();

// The most that the server accepts (`maxItems` of `techniques` in the specification).
const limit = 20;

// The tactics in the order of the matrix of ATT&CK Enterprise. A tactic that a later version adds stands after them.
const matrix = [
  'Reconnaissance',
  'Resource Development',
  'Initial Access',
  'Execution',
  'Persistence',
  'Privilege Escalation',
  'Stealth',
  'Defense Impairment',
  'Credential Access',
  'Discovery',
  'Lateral Movement',
  'Collection',
  'Command and Control',
  'Exfiltration',
  'Impact',
];

const { list, names, loaded, failed, load } = useTechniques();
const search = ref('');
const id = useId();

function rank(tactic: string): number {
  const i = matrix.indexOf(tactic);
  return i < 0 ? matrix.length : i;
}

// Each technique stands once, under the first of its tactics, which the list names in the order of the matrix.
const groups = computed(() => {
  const query = search.value.trim().toLowerCase();
  const byTactic = new Map<string, AttackTechnique[]>();
  for (const technique of list.value) {
    if (query !== '' && !technique.id.toLowerCase().includes(query) && !technique.name.toLowerCase().includes(query)) {
      continue;
    }
    const tactic = technique.tactics[0] ?? '';
    byTactic.set(tactic, [...(byTactic.get(tactic) ?? []), technique]);
  }
  return [...byTactic.entries()].sort(([a], [b]) => rank(a) - rank(b) || a.localeCompare(b)).map(([tactic, techniques]) => ({ tactic, techniques }));
});

const full = computed(() => chosen.value.length >= limit);

function toggle(techniqueId: string, on: boolean): void {
  if (on && !chosen.value.includes(techniqueId) && !full.value) {
    chosen.value = [...chosen.value, techniqueId];
  } else if (!on) {
    chosen.value = chosen.value.filter((value) => value !== techniqueId);
  }
}
</script>

<template>
  <fieldset class="group" :aria-describedby="`${id}-hint`">
    <legend>{{ t('field.techniques') }}</legend>
    <p :id="`${id}-hint`" class="hint">{{ props.hint }}</p>

    <p class="hint" role="status">{{ chosen.length === 0 ? t('techniques.none') : t('techniques.chosen', { count: chosen.length, limit }) }}</p>
    <ul v-if="chosen.length > 0" class="chips">
      <li v-for="techniqueId in chosen" :key="techniqueId" class="chip">
        <bdi>{{ techniqueLabel(techniqueId, names) }}</bdi>
        <button type="button" class="remove" :aria-label="t('techniques.remove', { name: techniqueLabel(techniqueId, names) })" @click="toggle(techniqueId, false)"><span aria-hidden="true">&times;</span></button>
      </li>
    </ul>
    <p v-if="props.problem" class="hint problem" role="alert">{{ props.problem }}</p>

    <div v-if="failed" class="notice notice-error" role="alert">
      {{ t('techniques.loadFailed') }}
      <button class="button button-ghost small" type="button" @click="load">{{ t('techniques.retry') }}</button>
    </div>
    <p v-else-if="!loaded" role="status" class="hint">{{ t('app.loading') }}</p>
    <template v-else>
      <div class="field">
        <label :for="`${id}-search`">{{ t('techniques.search') }}</label>
        <!-- Enter filters and never submits the form that the picker stands in. -->
        <input
          :id="`${id}-search`"
          v-model="search"
          type="search"
          autocomplete="off"
          spellcheck="false"
          :aria-describedby="`${id}-search-hint`"
          @keydown.enter.prevent
        />
        <span :id="`${id}-search-hint`" class="hint">{{ t('techniques.searchHint') }}</span>
      </div>
      <p v-if="full" class="hint" role="status">{{ t('techniques.limit', { limit }) }}</p>
      <p v-if="groups.length === 0" class="hint" role="status">{{ t('techniques.noMatch') }}</p>
      <div v-for="group in groups" :key="group.tactic" class="tactic" role="group" :aria-label="group.tactic">
        <p class="tactic-name">{{ group.tactic }}</p>
        <label v-for="technique in group.techniques" :key="technique.id" class="check">
          <input
            type="checkbox"
            :value="technique.id"
            :checked="chosen.includes(technique.id)"
            :disabled="full && !chosen.includes(technique.id)"
            @change="toggle(technique.id, ($event.target as HTMLInputElement).checked)"
          />
          <span class="mono">{{ technique.id }}</span>
          <bdi>{{ technique.name }}</bdi>
        </label>
      </div>
    </template>
  </fieldset>
</template>

<style scoped>
.group {
  display: grid;
  gap: 0.5rem;
  margin: 0;
  padding: 0.5rem 0.75rem 0.75rem;
  border: 1px solid var(--line);
  border-radius: var(--radius-sm);
}

.group legend {
  padding: 0 0.3rem;
  font-weight: 600;
}

.hint {
  margin: 0;
  color: var(--slate);
  font-size: 0.8125rem;
}

.problem {
  color: var(--danger);
}

.chips {
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem;
  margin: 0;
  padding: 0;
  list-style: none;
}

.chip {
  display: inline-flex;
  gap: 0.35rem;
  align-items: center;
  padding: 0.15rem 0.25rem 0.15rem 0.55rem;
  border: 1px solid var(--line);
  border-radius: 999px;
  font-size: 0.8125rem;
}

.remove {
  padding: 0 0.35rem;
  border: 0;
  background: none;
  color: var(--slate);
  cursor: pointer;
}

.tactic {
  display: grid;
  gap: 0.3rem;
}

.tactic-name {
  margin: 0.4rem 0 0;
  font-weight: 600;
  font-size: 0.875rem;
}

.check {
  display: grid;
  grid-template-columns: auto 5.5rem 1fr;
  gap: 0.5rem;
  align-items: baseline;
}
</style>
