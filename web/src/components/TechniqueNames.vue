<!--
SPDX-FileCopyrightText: The Nyktus Authors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import { techniqueLabel, useTechniqueNames } from '../attackTechniques';
import { t } from '../i18n';

// Techniques of ATT&CK by identifier and name, one a line, or "None". A name that is not read yet, or not known,
// leaves the identifier alone.
defineProps<{ ids: readonly string[] }>();
const names = useTechniqueNames();
</script>

<template>
  <span v-if="ids.length === 0">{{ t('common.none') }}</span>
  <ul v-else class="techniques">
    <li v-for="id in ids" :key="id"><bdi>{{ techniqueLabel(id, names) }}</bdi></li>
  </ul>
</template>

<style scoped>
.techniques {
  margin: 0;
  padding: 0;
  list-style: none;
}
</style>
