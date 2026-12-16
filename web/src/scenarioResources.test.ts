// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { flushPromises } from '@vue/test-utils';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { arrive, boot, submit, type } from './testing/boot';
import { fakeServer, honeypot, honeytoken, json, scenario, scenarioId, sessionBody } from './testing/fakeServer';

afterEach(() => {
  vi.unstubAllGlobals();
  document.body.innerHTML = '';
  history.replaceState(null, '', '/');
});

type Role = 'admin' | 'user' | 'viewer';

const detail = `/api/v1/scenarios/${scenarioId}`;
function server(role: Role = 'admin', extra: Record<string, () => Response> = {}) {
  return fakeServer({
    'GET /api/v1/session': () => json(200, sessionBody(role)),
    [`GET ${detail}`]: () => json(200, scenario()),
    'GET /api/v1/honeytokens': () => json(200, { honeytokens: [] }),
    'GET /api/v1/honeypots': () => json(200, { honeypots: [] }),
    'GET /api/v1/scenarios': () => json(200, { scenarios: [scenario()] }),
    ...extra,
  });
}

/** The panel that a heading names, such as the table of the honeytokens of the scenario. */
function panel(wrapper: Awaited<ReturnType<typeof boot>>['wrapper'], title: string) {
  const found = wrapper.findAll('.section').find((p) => p.find('h2').exists() && p.get('h2').text() === title);
  if (found === undefined) {
    throw new Error(`no panel named ${title}`);
  }
  return found;
}

describe('the honeytokens and honeypots of a scenario', () => {
  const path = `/scenarios/${scenarioId}`;
  const url = honeytoken({ scenario_id: scenarioId });
  const dns = honeytoken({
    id: 'c0ffee00-2222-4222-8333-944444444444',
    type: 'dns',
    name: 'Database host',
    trigger_url: null,
    trigger_names: ['abcdefghijklmnopqrstuvwxyz.dns.example.net', 'abcdefghijklmnopqrstuvwxyz.dns.example.org'],
    scenario_id: scenarioId,
  });

  test('show the value to place of each honeytoken, every name of a DNS honeytoken, each with a button that copies it', async () => {
    const s = server('admin', { 'GET /api/v1/honeytokens': () => json(200, { honeytokens: [url, dns] }) });
    const { wrapper } = await boot(s, path);
    const table = panel(wrapper, 'Honeytokens of this scenario');
    const rows = table.findAll('tbody tr');
    expect(rows.map((r) => r.findAll('.value .mono').map((v) => v.text()))).toEqual([
      ['https://t.example.net/abcdefghijklmnopqrstuvwxyz'],
      ['abcdefghijklmnopqrstuvwxyz.dns.example.net', 'abcdefghijklmnopqrstuvwxyz.dns.example.org'],
    ]);
    expect(rows.flatMap((r) => r.findAll('.value button').map((b) => b.attributes('aria-label')))).toEqual([
      'Copy: https://t.example.net/abcdefghijklmnopqrstuvwxyz',
      'Copy: abcdefghijklmnopqrstuvwxyz.dns.example.net',
      'Copy: abcdefghijklmnopqrstuvwxyz.dns.example.org',
    ]);
    expect(table.findAll('th').map((h) => h.text())).toEqual(['Name', 'Type', 'Status', 'Severity', 'Value to place', '']);
  });

  test('show a honeypot with its service and status, and no value to place', async () => {
    const s = server('admin', { 'GET /api/v1/honeypots': () => json(200, { honeypots: [honeypot({ scenario_id: scenarioId, service: 'postgres' })] }) });
    const { wrapper } = await boot(s, path);
    const table = panel(wrapper, 'Honeypots of this scenario');
    expect(table.findAll('th').map((h) => h.text())).toEqual(['Name', 'Type', 'Status', 'Severity', '']);
    expect(table.get('tbody tr').text()).toContain('Jump host');
    expect(table.get('tbody tr').text()).toContain('PostgreSQL');
  });

});

describe('the form opened from a scenario', () => {
  const link = (query: string) => `/honeytokens/new?${query}`;

  // The address is written by whoever sends a link, so the form takes the scenario from it and nothing else.
  test('joins the scenario of the link and takes nothing else from the address', async () => {
    const query = new URLSearchParams({ scenario: scenarioId, type: 'dns', name: '<img src=x onerror=alert(1)>', severity: 'high', techniques: 'T1078' });
    const { wrapper } = await boot(server(), link(query.toString()));
    expect(wrapper.get<HTMLSelectElement>('#scenario').element.value).toBe(scenarioId);
    expect(wrapper.get<HTMLSelectElement>('#type').element.value).toBe('web_url');
    expect(wrapper.get<HTMLInputElement>('#name').element.value).toBe('');
    expect(wrapper.get<HTMLSelectElement>('#severity').element.value).toBe('');
    await flushPromises();
    expect(wrapper.findAll<HTMLInputElement>('fieldset input[type=checkbox]').filter((box) => box.element.checked)).toHaveLength(0);
    document.body.innerHTML = '';
    const pot = await boot(server(), `/honeypots/new?scenario=${scenarioId}&service=postgres&name=Database`);
    expect(pot.wrapper.get<HTMLSelectElement>('#service').element.value).toBe('ssh');
    expect(pot.wrapper.get<HTMLInputElement>('#name').element.value).toBe('');
  });

  test('leads back to the scenario once the honeytoken is created in it', async () => {
    const s = server('admin', { 'POST /api/v1/honeytokens': () => json(201, honeytoken({ scenario_id: scenarioId })) });
    const { wrapper, router } = await boot(s, link(`scenario=${scenarioId}`));
    await type(wrapper, '#name', 'Portal');
    await submit(wrapper);
    await arrive(router, 'scenario');
    expect(router.currentRoute.value.params.id).toBe(scenarioId);
    // The page that it leads to says that the honeytoken was created, as the page of the honeytoken would.
    expect(wrapper.get('[role=status]').text()).toContain('The honeytoken has been created.');
  });

  // The note belongs to the arrival: a reload or a link that is passed on must not say it again.
  test('says that the honeytoken was created once, and takes the note from the address', async () => {
    const s = server('admin', {
      'POST /api/v1/honeytokens': () => json(201, honeytoken({ scenario_id: scenarioId })),
      [`PATCH ${detail}`]: () => json(200, scenario({ notes: 'Moved' })),
    });
    const { wrapper, router } = await boot(s, link(`scenario=${scenarioId}`));
    await type(wrapper, '#name', 'Portal');
    await submit(wrapper);
    await arrive(router, 'scenario');
    await vi.waitFor(() => expect(router.currentRoute.value.query).toEqual({}));
    expect(wrapper.text()).toContain('The honeytoken has been created.');
    await type(wrapper, '#notes', 'Moved');
    await submit(wrapper);
    expect(wrapper.text()).not.toContain('The honeytoken has been created.');
  });

  test('leads to the honeytoken when it did not join the scenario of the link', async () => {
    const s = server('admin', {
      'POST /api/v1/honeytokens': () => json(201, honeytoken({ scenario_id: null })),
      'GET /api/v1/honeytokens/c0ffee00-1111-4222-8333-944444444444': () => json(200, honeytoken()),
    });
    const { wrapper, router } = await boot(s, link(`scenario=${scenarioId}`));
    await type(wrapper, '#name', 'Portal');
    await wrapper.get('#scenario').setValue('');
    await submit(wrapper);
    await arrive(router, 'honeytoken');
  });

  test('leads to the honeytoken when the page was not opened from a scenario', async () => {
    const s = server('admin', {
      'POST /api/v1/honeytokens': () => json(201, honeytoken({ scenario_id: scenarioId })),
      'GET /api/v1/honeytokens/c0ffee00-1111-4222-8333-944444444444': () => json(200, honeytoken({ scenario_id: scenarioId })),
    });
    const { wrapper, router } = await boot(s, '/honeytokens/new');
    await type(wrapper, '#name', 'Portal');
    await wrapper.get('#scenario').setValue(scenarioId);
    await submit(wrapper);
    await arrive(router, 'honeytoken');
  });
});
