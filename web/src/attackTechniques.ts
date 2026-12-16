// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { computed, onMounted, ref, type ComputedRef } from 'vue';
import { api } from './api/client';

export interface AttackTechnique {
  id: string;
  name: string;
  tactics: string[];
}

let techniques: Promise<AttackTechnique[]> | undefined;

/**
 * The techniques of MITRE ATT&CK that the server accepts, with their names and tactics, in English: MITRE publishes no
 * translation. The list is the same for everyone and for the life of the page, so it is read once; a failure is not
 * kept, so that the next page asks again.
 */
export function loadTechniques(): Promise<AttackTechnique[]> {
  techniques ??= api
    .call('listAttackTechniques', {})
    .then((result) => result.body.techniques)
    .catch((failure: unknown) => {
      techniques = undefined;
      throw failure;
    });
  return techniques;
}

/** An identifier with the name behind it, such as "T1110 Brute Force"; the identifier alone while the name is unknown. */
export function techniqueLabel(id: string, names: ReadonlyMap<string, string>): string {
  const name = names.get(id);
  return name === undefined ? id : `${id} ${name}`;
}

/**
 * The techniques in the order of the list and their names by identifier, empty until they are read. `failed` says that
 * they could not be, and `load` asks again.
 */
export function useTechniques() {
  const list = ref<AttackTechnique[]>([]);
  const loaded = ref(false);
  const failed = ref(false);

  async function load(): Promise<void> {
    failed.value = false;
    try {
      list.value = await loadTechniques();
      loaded.value = true;
    } catch {
      failed.value = true;
    }
  }

  const names = computed(() => new Map(list.value.map((technique) => [technique.id, technique.name])));

  onMounted(load);
  return { list, names, loaded, failed, load };
}

/**
 * The names by identifier, empty until they are read and for good if they cannot be: a name is a courtesy, and the
 * identifier alone says the same.
 */
export function useTechniqueNames(): ComputedRef<ReadonlyMap<string, string>> {
  return useTechniques().names;
}

/** Whether two lists name the same techniques: the picker adds them in the order of the clicks, which changes nothing. */
export function sameTechniques(a: readonly string[], b: readonly string[]): boolean {
  return [...a].sort().join(',') === [...b].sort().join(',');
}
