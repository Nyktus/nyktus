// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { flushPromises } from '@vue/test-utils';
import { afterEach, describe, expect, test } from 'vitest';
import { boot, chooseTechnique, submit, type } from './testing/boot';
import { attackTechniques, failure, fakeServer, honeytoken, json, sessionBody } from './testing/fakeServer';

afterEach(() => {
  document.body.innerHTML = '';
  history.replaceState(null, '', '/');
});

const path = '/honeytokens/new';

function server(extra: Record<string, () => Response> = {}) {
  return fakeServer({
    'GET /api/v1/session': () => json(200, sessionBody('admin')),
    'GET /api/v1/scenarios': () => json(200, { scenarios: [] }),
    'POST /api/v1/honeytokens': () => json(201, honeytoken()),
    'GET /api/v1/honeytokens/c0ffee00-1111-4222-8333-944444444444': () => json(200, honeytoken()),
    ...extra,
  });
}

type Wrapper = Awaited<ReturnType<typeof boot>>['wrapper'];

const groups = (wrapper: Wrapper) =>
  wrapper.findAll('fieldset .tactic').map((g) => [g.get('.tactic-name').text(), g.findAll('input').map((box) => (box.element as HTMLInputElement).value)]);

describe('the choice of the techniques of ATT&CK', () => {
  test('groups each technique once, under its first tactic, in the order of the matrix', async () => {
    const { wrapper } = await boot(server(), path);
    await flushPromises();
    expect(groups(wrapper)).toEqual([
      ['Reconnaissance', ['T1595']],
      ['Initial Access', ['T1078']],
      ['Credential Access', ['T1110', 'T1110.001']],
      ['Lateral Movement', ['T1021.004']],
      ['Collection', ['T1213']],
    ]);
    expect(wrapper.get('fieldset legend').text()).toBe('ATT&CK techniques');
    expect(wrapper.text()).toContain('No technique chosen.');
  });

  test('finds a technique by name or identifier, in any case, and says when nothing matches', async () => {
    const { wrapper } = await boot(server(), path);
    await flushPromises();
    const search = wrapper.get('fieldset input[type=search]');
    await search.setValue('brute');
    expect(groups(wrapper)).toEqual([['Credential Access', ['T1110', 'T1110.001']]]);
    await search.setValue('t1021.0');
    expect(groups(wrapper)).toEqual([['Lateral Movement', ['T1021.004']]]);
    await search.setValue('kerberoasting');
    expect(groups(wrapper)).toEqual([]);
    expect(wrapper.text()).toContain('No technique matches the search.');
  });

  test('shows the chosen ones as chips, which stay while the search hides them, and removes one by its button', async () => {
    const s = server();
    const { wrapper } = await boot(s, path);
    await chooseTechnique(wrapper, 'T1110.001');
    await chooseTechnique(wrapper, 'T1078');
    await wrapper.get('fieldset input[type=search]').setValue('scanning');
    expect(wrapper.text()).toContain('Chosen: 2 of 20');
    const chips = wrapper.findAll('fieldset .chip');
    expect(chips.map((c) => c.get('bdi').text())).toEqual(['T1110.001 Brute Force: Password Guessing', 'T1078 Valid Accounts']);
    const remove = chips[0]!.get('button');
    expect(remove.attributes('aria-label')).toBe('Remove T1110.001 Brute Force: Password Guessing');
    await remove.trigger('click');
    await type(wrapper, '#name', 'x');
    await submit(wrapper);
    expect((s.requests.find((r) => r.method === 'POST')?.body as { techniques: string[] }).techniques).toEqual(['T1078']);
  });

  // A browser submits a form on Enter in a text field; the search filters only.
  test('keeps Enter in the search from submitting the form', async () => {
    const s = server();
    const { wrapper } = await boot(s, path);
    await type(wrapper, '#name', 'x');
    await flushPromises();
    const search = wrapper.get('fieldset input[type=search]');
    await search.setValue('brute');
    const enter = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
    search.element.dispatchEvent(enter);
    await flushPromises();
    expect(enter.defaultPrevented).toBe(true);
    expect(s.requests.filter((r) => r.method === 'POST')).toHaveLength(0);
  });

  // The server accepts at most 20 (maxItems of techniques).
  test('offers no further box once 20 are chosen, and every box again once one is removed', async () => {
    const many = Array.from({ length: 21 }, (_, i) => ({ id: `T1${String(i).padStart(3, '0')}`, name: `Technique ${i}`, tactics: ['Discovery'] }));
    const { wrapper } = await boot(server({ 'GET /api/v1/attack/techniques': () => json(200, { version: '20.0', techniques: many }) }), path);
    for (const t of many.slice(0, 20)) {
      await chooseTechnique(wrapper, t.id);
    }
    const last = wrapper.get<HTMLInputElement>(`fieldset input[value="${many[20]!.id}"]`);
    expect(last.element.disabled).toBe(true);
    expect(wrapper.text()).toContain('At most 20 techniques. Remove one to choose another.');
    await chooseTechnique(wrapper, many[0]!.id, false);
    expect(last.element.disabled).toBe(false);
  });

  test('says when the list could not be loaded, and loads it again on request', async () => {
    const s = server({ 'GET /api/v1/attack/techniques': () => failure(503, 'unavailable') });
    const { wrapper } = await boot(s, path);
    await flushPromises();
    expect(wrapper.get('fieldset [role=alert]').text()).toContain('The list of techniques could not be loaded.');
    s.on('GET /api/v1/attack/techniques', () => json(200, { version: '20.0', techniques: attackTechniques }));
    await wrapper.get('fieldset [role=alert] button').trigger('click');
    await flushPromises();
    expect(wrapper.find('fieldset [role=alert]').exists()).toBe(false);
    expect(wrapper.findAll('fieldset input[type=checkbox]')).toHaveLength(attackTechniques.length);
  });

  test('shows a name of the list as text, never as markup', async () => {
    const hostile = [{ id: 'T1078', name: '<img src=x onerror=alert(1)>', tactics: ['<b>Initial Access</b>'] }];
    const { wrapper } = await boot(server({ 'GET /api/v1/attack/techniques': () => json(200, { version: '20.0', techniques: hostile }) }), path);
    await chooseTechnique(wrapper, 'T1078');
    expect(wrapper.find('fieldset img').exists()).toBe(false);
    expect(wrapper.find('fieldset b').exists()).toBe(false);
    expect(wrapper.get('fieldset .chip bdi').text()).toBe('T1078 <img src=x onerror=alert(1)>');
  });
});
