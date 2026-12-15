// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { flushPromises } from '@vue/test-utils';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { arrive, boot, submit, type } from './testing/boot';
import { failure, fakeServer, honeypot, honeypotConfig, honeypotId, honeypotSecret, json, noContent, refused, scenario, scenarioId, sessionBody, withSecret } from './testing/fakeServer';

afterEach(() => {
  vi.unstubAllGlobals();
  document.body.innerHTML = '';
  history.replaceState(null, '', '/');
});

type Role = 'admin' | 'user' | 'viewer';

function server(role: Role = 'admin', extra: Record<string, () => Response> = {}) {
  return fakeServer({
    'GET /api/v1/session': () => json(200, sessionBody(role)),
    'GET /api/v1/honeypots': () => json(200, { honeypots: [honeypot()] }),
    'GET /api/v1/scenarios': () => json(200, { scenarios: [] }),
    ...extra,
  });
}

const detail = `/api/v1/honeypots/${honeypotId}`;

describe('the list of honeypots', () => {
  test('shows the service, the status and the last report', async () => {
    const never = honeypot({ id: 'beefbeef-2222-4222-8333-944444444444', name: 'New LDAP', service: 'ldap', status: 'never', last_seen_at: null, sensor_version: null });
    const { wrapper } = await boot(server('admin', { 'GET /api/v1/honeypots': () => json(200, { honeypots: [honeypot(), never] }) }), '/honeypots');
    const rows = wrapper.findAll('tbody tr');
    expect(rows[0]?.text()).toContain('Jump host');
    expect(rows[0]?.text()).toContain('SSH');
    expect(rows[0]?.text()).toContain('Online');
    expect(rows[0]?.get('time').attributes('title')).toBe('2026-10-22T07:55:00Z (UTC)');
    expect(rows[1]?.text()).toContain('LDAP');
    expect(rows[1]?.text()).toContain('No report');
    expect(rows[1]?.text()).toContain('No report yet');
  });

  test('names each column once, the state of the honeypot apart from the reports of its sensor', async () => {
    const { wrapper } = await boot(server('admin', { 'GET /api/v1/honeypots': () => json(200, { honeypots: [honeypot()] }) }), '/honeypots');
    const heads = wrapper.findAll('thead th').map((th) => th.text()).filter((text) => text !== '');
    expect(new Set(heads).size).toBe(heads.length);
    expect(heads).toContain('Sensor');
  });

  test('asks for what the filters name', async () => {
    const s = server();
    const { wrapper } = await boot(s, '/honeypots');
    await wrapper.get('#filter-service').setValue('postgres');
    await flushPromises();
    await wrapper.get('#filter-state').setValue('true');
    await flushPromises();
    expect(s.requests.at(-1)?.url).toBe('/api/v1/honeypots?limit=50&service=postgres&enabled=true');
  });

  test('offers every service as a filter, MCP among them', async () => {
    const s = server();
    const { wrapper } = await boot(s, '/honeypots');
    const options = wrapper.findAll('#filter-service option').map((option) => option.attributes('value'));
    expect(options).toEqual(['', 'ssh', 'telnet', 'postgres', 'ldap', 'mcp', 'smtp', 'tcp']);
    await wrapper.get('#filter-service').setValue('mcp');
    await flushPromises();
    expect(s.requests.at(-1)?.url).toBe('/api/v1/honeypots?limit=50&service=mcp');
  });

  test('offers to create one to whoever may', async () => {
    for (const [role, offered] of [['admin', true], ['user', true], ['viewer', false]] as const) {
      const { wrapper } = await boot(server(role), '/honeypots');
      expect(wrapper.find('a[href="/honeypots/new"]').exists(), role).toBe(offered);
    }
  });

  test('is in the navigation', async () => {
    const { wrapper } = await boot(server('viewer'), '/honeypots');
    expect(wrapper.get('nav').text()).toContain('Honeypots');
  });

  test('cannot be created by a viewer', async () => {
    const s = server('viewer');
    const { router } = await boot(s, '/honeypots/new');
    await arrive(router, 'forbidden');
  });
});

describe('creating a honeypot into a scenario', () => {
  const created = () => json(201, withSecret(honeypot({ scenario_id: scenarioId })), { 'Cache-Control': 'no-store' });
  const withScenarios = () =>
    server('admin', { 'GET /api/v1/scenarios': () => json(200, { scenarios: [scenario()] }), 'POST /api/v1/honeypots': created });
  const bodyOf = (s: ReturnType<typeof server>) => s.requests.find((r) => r.method === 'POST')?.body as Record<string, unknown>;

  test('sends the scenario that was chosen, and none when none was', async () => {
    const s = withScenarios();
    const { wrapper } = await boot(s, '/honeypots/new');
    expect(wrapper.get<HTMLSelectElement>('#scenario').element.value).toBe('');
    await type(wrapper, '#name', 'Linked');
    await wrapper.get('#scenario').setValue(scenarioId);
    await submit(wrapper);
    expect(bodyOf(s)).toMatchObject({ name: 'Linked', service: 'ssh', scenario_id: scenarioId });

    const alone = withScenarios();
    const second = await boot(alone, '/honeypots/new');
    await type(second.wrapper, '#name', 'Alone');
    await submit(second.wrapper);
    expect(bodyOf(alone)).not.toHaveProperty('scenario_id');
  });

  test('takes the scenario that a link names, and drops one that the list does not hold', async () => {
    const s = withScenarios();
    const { wrapper } = await boot(s, `/honeypots/new?scenario=${scenarioId}`);
    expect(wrapper.get<HTMLSelectElement>('#scenario').element.value).toBe(scenarioId);
    await type(wrapper, '#name', 'From a scenario');
    await submit(wrapper);
    expect(bodyOf(s)).toMatchObject({ scenario_id: scenarioId });

    const unknown = withScenarios();
    const second = await boot(unknown, '/honeypots/new?scenario=00000000-0000-4000-8000-000000000000');
    expect(second.wrapper.get<HTMLSelectElement>('#scenario').element.value).toBe('');
    await type(second.wrapper, '#name', 'Unknown');
    await submit(second.wrapper);
    expect(bodyOf(unknown)).not.toHaveProperty('scenario_id');
  });

  test('still shows the secret once, and says so when the scenario is gone', async () => {
    const s = withScenarios();
    const { wrapper } = await boot(s, `/honeypots/new?scenario=${scenarioId}`);
    await type(wrapper, '#name', 'Secret');
    await submit(wrapper);
    expect(wrapper.get('[role=region]').text()).toContain(honeypotSecret);

    const gone = server('admin', {
      'GET /api/v1/scenarios': () => json(200, { scenarios: [scenario()] }),
      'POST /api/v1/honeypots': () => failure(422, 'scenario_not_found'),
    });
    const second = await boot(gone, `/honeypots/new?scenario=${scenarioId}`);
    await type(second.wrapper, '#name', 'Too late');
    await submit(second.wrapper);
    expect(second.wrapper.get('[role=alert]').text()).toBe('The request cannot be carried out.');
    expect(second.wrapper.find('[role=region]').exists()).toBe(false);
  });
});

describe('the secret of a new honeypot', () => {
  const created = () => json(201, withSecret(honeypot()), { 'Cache-Control': 'no-store' });

  async function make(s = server('admin', { 'POST /api/v1/honeypots': created, [`GET ${detail}`]: () => json(200, honeypot({ status: 'never', last_seen_at: null })) })) {
    const app = await boot(s, '/honeypots/new');
    await type(app.wrapper, '#name', '  Jump host  ');
    await type(app.wrapper, '#techniques', 'T1078');
    await app.wrapper.get('#service').setValue('ssh');
    await submit(app.wrapper);
    return { ...app, s };
  }

  test('says at the field which techniques the server refused, and shows no secret', async () => {
    const { wrapper } = await make(server('admin', { 'POST /api/v1/honeypots': () => refused('techniques') }));
    expect(wrapper.get('#techniques').attributes('aria-invalid')).toBe('true');
    expect(wrapper.get('#techniques').element.parentElement!.querySelector('[role=alert]')?.textContent).toBe(
      'A technique is not one of MITRE ATT&CK, such as T1078 or T1003.001, or there are more than 20.',
    );
    expect(wrapper.find('[role=region]').exists()).toBe(false);
  });

  test('offers an MCP honeypot and says what it emulates', async () => {
    const app = await boot(server('admin'), '/honeypots/new');
    await app.wrapper.get('#service').setValue('mcp');
    expect(app.wrapper.get('#service-hint').text()).toContain('MCP server');
    expect(app.wrapper.get<HTMLSelectElement>('#service').element.value).toBe('mcp');
  });

  test('sends what was entered, with the default severity left to the server', async () => {
    const { s } = await make();
    expect(s.requests.find((r) => r.method === 'POST')?.body).toEqual({
      service: 'ssh',
      name: 'Jump host',
      notes: '',
      enabled: true,
      techniques: ['T1078'],
    });
  });

  test('asks for a name that is more than spaces, before it asks the server', async () => {
    const s = server('admin', { 'POST /api/v1/honeypots': created });
    const { wrapper } = await boot(s, '/honeypots/new');
    await type(wrapper, '#name', '   ');
    await submit(wrapper);
    expect(wrapper.get('#name-problem').text()).toBe('Enter a name.');
    expect(s.requests.filter((r) => r.method === 'POST')).toHaveLength(0);
  });

  test('has help next to the service and the severity, and on how to set up the sensor', async () => {
    const helpOf = (wrapper: Awaited<ReturnType<typeof make>>['wrapper'], id: string) =>
      wrapper.get(`#${id}`).element.parentElement!.querySelector<HTMLAnchorElement>('a.help-link')?.getAttribute('href');
    const app = await boot(server('admin', {}), '/honeypots/new');
    expect(helpOf(app.wrapper, 'service')).toBe('https://docs.nyktus.org/guides/honeypots#choose-a-service');
    expect(helpOf(app.wrapper, 'severity')).toBe('https://docs.nyktus.org/guides/honeypots#severity');
    const { wrapper } = await make();
    expect(wrapper.get('[role=region] a.help-link').attributes('href')).toBe('https://docs.nyktus.org/guides/honeypots#set-it-up');
  });

  test('is shown after the creation, with the configuration file of the sensor', async () => {
    const { wrapper } = await make();
    expect(wrapper.get('[role=region]').text()).toContain(honeypotSecret);
    expect(wrapper.get('pre').text()).toBe(honeypotConfig.trimEnd());
    expect(wrapper.text()).toContain('Copy or download the config and adjust it to your needs. The config can be shown again.');
  });

  test('is saved as sensor.yaml as the server wrote it, and never opened', async () => {
    const blobs: Blob[] = [];
    const create = vi.fn((blob: Blob) => {
      blobs.push(blob);
      return 'blob:test';
    });
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: create, revokeObjectURL: vi.fn() }));
    const names: string[] = [];
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      names.push(this.download);
    });
    const { wrapper } = await make();
    await wrapper.findAll('[role=region] button').find((b) => b.text() === 'Download sensor.yaml')!.trigger('click');
    expect(click).toHaveBeenCalledOnce();
    expect(await blobs[0]!.text()).toBe(honeypotConfig);
    expect(blobs[0]!.type).toBe('application/yaml');
    expect(names).toEqual(['sensor.yaml']);
    click.mockRestore();
  });

  test('is gone once the user says that they copied it, and the page of the honeypot opens', async () => {
    const { wrapper, router } = await make();
    await wrapper.get('[role=region] button.button-primary').trigger('click');
    await arrive(router, 'honeypot');
    expect(router.currentRoute.value.params.id).toBe(honeypot().id);
    expect(wrapper.html()).not.toContain(honeypotSecret);
    expect(wrapper.find('[role=region]').exists()).toBe(false);
  });

  test('leaves a way to the honeypot when its page does not open', async () => {
    const { wrapper, router } = await make();
    router.beforeEach((to) => (to.name === 'honeypot' ? false : true));
    await wrapper.get('[role=region] button.button-primary').trigger('click');
    await flushPromises();
    expect(wrapper.html()).not.toContain(honeypotSecret);
    expect(wrapper.get('a.button-primary').attributes('href')).toBe(`/honeypots/${honeypot().id}`);
  });

  // The state of the page is what scripts of the console can read, so the secret is out of it, not only out of the picture.
  test('is gone from the state of the page once the user says that they copied it', async () => {
    const { wrapper } = await make();
    const state = wrapper.findComponent({ name: 'HoneypotNewView' }).vm as unknown as { revealed: unknown; createdId: unknown };
    expect(JSON.stringify(state.revealed)).toContain(honeypotSecret);
    await wrapper.get('[role=region] button.button-primary').trigger('click');
    expect(state.revealed).toBeUndefined();
    expect(JSON.stringify(state)).not.toContain(honeypotSecret);
  });

  test('is gone when the user leaves, and the page that they go to does not have it', async () => {
    const { wrapper, router } = await make();
    await router.push({ name: 'honeypots' });
    await arrive(router, 'honeypots');
    expect(wrapper.html()).not.toContain(honeypotSecret);
    expect(wrapper.find('[role=region]').exists()).toBe(false);
  });

  // The secret must not outlive the page in any place that scripts or the browser keep.
  test('is kept nowhere: not in the address, the history, the storage or a request', async () => {
    const { s, router, wrapper } = await make();
    const everything = JSON.stringify([
      globalThis.location.href,
      history.state,
      router.currentRoute.value,
      Object.entries(localStorage),
      Object.entries(sessionStorage),
      document.cookie,
      s.requests.map((r) => r.url),
      s.requests.filter((r) => r.method !== 'POST').map((r) => r.body),
    ]);
    expect(everything).not.toContain(honeypotSecret);
    // The one place that holds it is the page, and that is what the user is asked to copy from.
    expect(wrapper.html()).toContain(honeypotSecret);
  });

  test('is not shown when the server refuses', async () => {
    const { wrapper } = await make(server('admin', { 'POST /api/v1/honeypots': () => failure(400, 'invalid_request') }));
    expect(wrapper.find('[role=region]').exists()).toBe(false);
    expect(wrapper.get('[role=alert]').text()).toBe('The input is not valid.');
    expect(wrapper.find('form').exists()).toBe(true);
  });
});

describe('a honeypot', () => {
  const one = (h = honeypot(), extra: Record<string, () => Response> = {}, role: Role = 'admin') => server(role, { [`GET ${detail}`]: () => json(200, h), ...extra });
  const path = `/honeypots/${honeypotId}`;

  test('shows its status and what the sensor last reported', async () => {
    const { wrapper } = await boot(one(), path);
    expect(wrapper.get('h1').text()).toBe('Jump host');
    expect(wrapper.text()).toContain('Online');
    expect(wrapper.text()).toContain('0.1.0');
    expect(wrapper.get('.notes').text()).toBe('VLAN 20, rack 4');
  });

  test('shows no secret until the user asks for it', async () => {
    const { wrapper } = await boot(one(), path);
    expect(wrapper.find('[role=region]').exists()).toBe(false);
    expect(wrapper.html()).not.toContain('secret:');
    expect(wrapper.html()).not.toContain(honeypotSecret);
  });

  describe('with its secret read again', () => {
    const shown = () => json(200, { ...honeypot(), secret: honeypotSecret, sensor_config: honeypotConfig }, { 'Cache-Control': 'no-store' });
    const showButton = (wrapper: Awaited<ReturnType<typeof boot>>['wrapper']) => wrapper.findAll('button').find((b) => b.text() === 'Show config');

    test('is offered to whoever may change honeypots, and not to a viewer', async () => {
      for (const [role, offered] of [['admin', true], ['user', true], ['viewer', false]] as const) {
        const { wrapper } = await boot(one(honeypot(), {}, role), path);
        expect(showButton(wrapper) !== undefined, role).toBe(offered);
      }
    });

    test('shows the secret and the configuration file of the sensor, as the server holds them', async () => {
      const s = one(honeypot(), { [`GET ${detail}/secret`]: shown });
      const { wrapper } = await boot(s, path);
      await showButton(wrapper)!.trigger('click');
      await flushPromises();
      expect(s.requests.filter((r) => r.url === `${detail}/secret`).map((r) => r.method)).toEqual(['GET']);
      expect(wrapper.get('[role=region]').text()).toContain(honeypotSecret);
      expect(wrapper.get('pre').text()).toBe(honeypotConfig.trimEnd());
      expect(wrapper.findAll('[role=region] button').some((b) => b.text() === 'Download sensor.yaml')).toBe(true);
      expect(wrapper.get('.badges').text()).toContain('Online');
      expect(showButton(wrapper)).toBeUndefined();
    });

    test('is hidden again when the user is done, and is in no state of the page then', async () => {
      const { wrapper } = await boot(one(honeypot(), { [`GET ${detail}/secret`]: shown }), path);
      await showButton(wrapper)!.trigger('click');
      await flushPromises();
      const state = () => wrapper.findComponent({ name: 'HoneypotView' }).vm as unknown as { honeypot: unknown; revealed: unknown };
      expect(JSON.stringify(state().honeypot)).not.toContain(honeypotSecret);
      await wrapper.get('[role=region] button.button-primary').trigger('click');
      expect(wrapper.html()).not.toContain(honeypotSecret);
      expect(state().revealed).toBeUndefined();
      expect(JSON.stringify(state())).not.toContain(honeypotSecret);
      expect(showButton(wrapper)).toBeDefined();
    });

    test('is kept nowhere: not in the address, the history, the storage or a later request', async () => {
      const s = one(honeypot(), { [`GET ${detail}/secret`]: shown });
      const { wrapper, router } = await boot(s, path);
      await showButton(wrapper)!.trigger('click');
      await flushPromises();
      expect(
        JSON.stringify([globalThis.location.href, history.state, router.currentRoute.value, Object.entries(localStorage), Object.entries(sessionStorage), document.cookie, s.requests.map((r) => r.url)]),
      ).not.toContain(honeypotSecret);
    });

    test('says so when the server cannot show it, and shows no secret', async () => {
      const { wrapper } = await boot(one(honeypot(), { [`GET ${detail}/secret`]: () => failure(500, 'internal_error') }), path);
      await showButton(wrapper)!.trigger('click');
      await flushPromises();
      expect(wrapper.get('[role=alert]').text()).toBe('Something went wrong on the server.');
      expect(wrapper.find('[role=region]').exists()).toBe(false);
    });
  });

  test('shows a name that is markup as text', async () => {
    const { wrapper } = await boot(one(honeypot({ name: '<img src=x onerror=alert(1)>', notes: '<b>x</b>' })), path);
    expect(wrapper.find('img[src=x]').exists()).toBe(false);
    expect(wrapper.find('b').exists()).toBe(false);
  });

  test('is only read by a viewer', async () => {
    const s = fakeServer({ 'GET /api/v1/session': () => json(200, sessionBody('viewer')), [`GET ${detail}`]: () => json(200, honeypot()) });
    const { wrapper } = await boot(s, path);
    expect(wrapper.find('form').exists()).toBe(false);
    // The frame has two buttons of its own: the one that opens the menu on a narrow screen, and the sign-out.
    expect(wrapper.findAll('button').map((b) => b.text())).toEqual(['Menu', 'Sign out']);
  });

  test('cannot change its service', async () => {
    const { wrapper } = await boot(one(), path);
    expect(wrapper.get('#service').attributes('disabled')).toBeDefined();
  });

  test('sends only what changed', async () => {
    const s = one(honeypot(), { [`PATCH ${detail}`]: () => json(200, honeypot({ name: 'Renamed', updated_at: '2026-10-22T10:00:00Z' })) });
    const { wrapper } = await boot(s, path);
    await type(wrapper, '#name', 'Renamed');
    await submit(wrapper);
    expect(s.requests.find((r) => r.method === 'PATCH')?.body).toEqual({ name: 'Renamed' });
    expect(wrapper.get('h1').text()).toBe('Renamed');
  });

  test('leaves out what it did not change, also the name', async () => {
    const s = one(honeypot(), { [`PATCH ${detail}`]: () => json(200, honeypot({ notes: 'Moved', enabled: false, severity: 'critical', techniques: [] })) });
    const { wrapper } = await boot(s, path);
    await type(wrapper, '#notes', 'Moved');
    await wrapper.get('#enabled').setValue(false);
    await wrapper.get('#severity').setValue('critical');
    await type(wrapper, '#techniques', '');
    await submit(wrapper);
    expect(s.requests.find((r) => r.method === 'PATCH')?.body).toEqual({ notes: 'Moved', enabled: false, severity: 'critical', techniques: [] });
  });

  describe('with a replaced secret', () => {
    async function ask(extra: Record<string, () => Response> = {}) {
      const s = one(honeypot(), { [`POST ${detail}/secret`]: () => json(200, withSecret(honeypot()), { 'Cache-Control': 'no-store' }), ...extra });
      const app = await boot(s, path);
      await app.wrapper.findAll('button').find((b) => b.text() === 'Replace secret')!.trigger('click');
      await flushPromises();
      return { ...app, s };
    }

    test('asks first, and says what it costs', async () => {
      const { wrapper, s } = await ask();
      expect(wrapper.find('dialog[open]').exists()).toBe(true);
      expect(wrapper.get('dialog[open]').text()).toContain('cannot report events until it is configured with the new one');
      expect(s.requests.filter((r) => r.method === 'POST')).toHaveLength(0);
    });

    test('does nothing when the user cancels', async () => {
      const { wrapper, s } = await ask();
      await wrapper.get('dialog .button-ghost').trigger('click');
      await flushPromises();
      expect(s.requests.filter((r) => r.method === 'POST')).toHaveLength(0);
      expect(wrapper.html()).not.toContain(honeypotSecret);
    });

    test('shows the new secret, with the status reset', async () => {
      const { wrapper } = await ask();
      await wrapper.get('dialog .danger').trigger('click');
      await flushPromises();
      expect(wrapper.get('[role=region]').text()).toContain(honeypotSecret);
      expect(wrapper.get('.badges').text()).toContain('No report');
      await wrapper.get('[role=region] button.button-primary').trigger('click');
      expect(wrapper.html()).not.toContain(honeypotSecret);
    });

    // The record of the honeypot that the page keeps is what a later change sends from; it never holds the secret.
    test('is not part of the record that the page keeps, nor of the state after the user is done', async () => {
      const { wrapper } = await ask();
      await wrapper.get('dialog .danger').trigger('click');
      await flushPromises();
      const state = () => wrapper.findComponent({ name: 'HoneypotView' }).vm as unknown as { honeypot: unknown; revealed: unknown };
      expect(JSON.stringify(state().honeypot)).not.toContain(honeypotSecret);
      expect(JSON.stringify(state().honeypot)).not.toContain('sensor_config');
      expect(JSON.stringify(state().revealed)).toContain(honeypotSecret);
      await wrapper.get('[role=region] button.button-primary').trigger('click');
      expect(state().revealed).toBeUndefined();
      expect(JSON.stringify(state())).not.toContain(honeypotSecret);
    });

    test('is kept nowhere else', async () => {
      const { wrapper, router } = await ask();
      await wrapper.get('dialog .danger').trigger('click');
      await flushPromises();
      expect(JSON.stringify([globalThis.location.href, history.state, router.currentRoute.value, Object.entries(localStorage), Object.entries(sessionStorage)])).not.toContain(
        honeypotSecret,
      );
    });

    test('says so when the server refuses, and shows no secret', async () => {
      const { wrapper } = await ask({ [`POST ${detail}/secret`]: () => failure(503, 'unavailable') });
      await wrapper.get('dialog .danger').trigger('click');
      await flushPromises();
      expect(wrapper.get('[role=alert]').text()).toBe('The server is busy. Try again in a moment.');
      expect(wrapper.find('[role=region]').exists()).toBe(false);
    });
  });

  describe('deleted', () => {
    test('only after the user confirms', async () => {
      const s = one(honeypot(), { [`DELETE ${detail}`]: noContent });
      const { wrapper, router } = await boot(s, path);
      await wrapper.findAll('button').find((b) => b.text() === 'Delete')!.trigger('click');
      await flushPromises();
      expect(wrapper.get('dialog[open] h2').text()).toBe('Delete this honeypot?');
      expect(s.requests.filter((r) => r.method === 'DELETE')).toHaveLength(0);
      await wrapper.get('dialog[open] .danger').trigger('click');
      await flushPromises();
      await arrive(router, 'honeypots');
      expect(s.requests.filter((r) => r.method === 'DELETE')).toHaveLength(1);
    });
  });

  test('says when it does not exist', async () => {
    const { wrapper } = await boot(one(honeypot(), { [`GET ${detail}`]: () => failure(404, 'not_found') }), path);
    expect(wrapper.get('[role=status]').text()).toBe('Nothing found here.');
  });
});
