<!--
SPDX-FileCopyrightText: The Nyktus Authors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import { docsLink, type DocsPage } from '../docs';
import { t } from '../i18n';

// A small sign next to a title or a field that opens the page of the documentation about it in a
// new tab, so that the console keeps what the user entered.
// about names what the page is about, such as the label of the field, so that every sign on a page has
// a name of its own for a screen reader.
defineProps<{ page: DocsPage; about: string }>();
</script>

<template>
  <a class="help-link" :href="docsLink(page)" target="_blank" rel="noopener noreferrer" :title="t('docs.help', { topic: about })">
    <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" focusable="false">
      <circle cx="8" cy="8" r="7" fill="none" stroke="currentColor" stroke-width="1.5" />
      <path d="M6 6.2a2 2 0 1 1 2.8 1.8c-.5.3-.8.6-.8 1.2v.4" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" />
      <circle cx="8" cy="11.6" r="0.9" fill="currentColor" />
    </svg>
    <span class="visually-hidden">{{ t('docs.help', { topic: about }) }} {{ t('docs.newTab') }}</span>
  </a>
</template>
