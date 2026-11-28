// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { flushPromises } from '@vue/test-utils';
import { afterEach, expect, test, vi } from 'vitest';
import { navigation } from './navigation';
import { boot } from './testing/boot';
import { auditEntry, metricsText, plain, apiKey, userId, userRecord, alertChannel, alertDelivery, catalogDeception, catalogSummary, event, eventId, fakeServer, honeypot, honeypotId, honeytoken, incident, incidentId, joined, json, scenario, scenarioId, sessionBody } from './testing/fakeServer';

afterEach(() => {
  vi.unstubAllGlobals();
  document.body.innerHTML = '';
  history.replaceState(null, '', '/');
});

const htId = 'c0ffee00-1111-4222-8333-944444444444';

function server() {
  return fakeServer({
    'GET /api/v1/session': () => json(200, sessionBody('admin')),
    'GET /api/v1/honeytokens': () => json(200, { honeytokens: [honeytoken()] }),
    [`GET /api/v1/honeytokens/${htId}`]: () => json(200, honeytoken()),
    'GET /api/v1/honeypots': () => json(200, { honeypots: [honeypot()] }),
    [`GET /api/v1/honeypots/${honeypotId}`]: () => json(200, honeypot()),
    'GET /api/v1/scenarios': () => json(200, { scenarios: [scenario()] }),
    [`GET /api/v1/scenarios/${scenarioId}`]: () => json(200, scenario({ deceptions: [joined('browser-bookmarks')] })),
    [`GET /api/v1/scenarios/${scenarioId}/guide`]: () => json(200, { guides: [{ deception_id: 'browser-bookmarks', language: 'en', content: '# Guide' }] }),
    'GET /api/v1/catalog/deceptions': () => json(200, { deceptions: [catalogSummary()] }),
    'GET /api/v1/catalog/deceptions/browser-bookmarks': () => json(200, catalogDeception()),
    'GET /api/v1/alert-channels': () => json(200, { alert_channels: [alertChannel()] }),
    [`GET /api/v1/alert-channels/${alertChannel().id}`]: () => json(200, alertChannel()),
    [`GET /api/v1/incidents/${incidentId}/deliveries`]: () => json(200, { deliveries: [alertDelivery()] }),
    'GET /api/v1/audit-entries': () => json(200, { entries: [auditEntry()] }),
    'GET /api/v1/metrics': () => plain(200, metricsText),
    'GET /api/v1/api-keys': () => json(200, { api_keys: [apiKey()] }),
    'GET /api/v1/users': () => json(200, { users: [userRecord()] }),
    [`GET /api/v1/users/${userId}`]: () => json(200, userRecord()),
    'GET /api/v1/incidents': () => json(200, { incidents: [incident()] }),
    [`GET /api/v1/incidents/${incidentId}`]: () => json(200, incident()),
    'GET /api/v1/events': () => json(200, { events: [event()] }),
    [`GET /api/v1/events/${eventId}`]: () => json(200, event()),
  });
}

// An id names one element of the page: a label, a hint and a script find it by it, so a second
// element with the same id breaks them without any sign.
test.each([
  '/',
  '/honeytokens',
  '/honeytokens/new',
  `/honeytokens/${htId}`,
  '/honeypots',
  '/honeypots/new',
  `/honeypots/${honeypotId}`,
  '/scenarios',
  '/scenarios/new',
  `/scenarios/${scenarioId}`,
  '/incidents',
  `/incidents/${incidentId}`,
  `/events/${eventId}`,
  '/alert-channels',
  '/alert-channels/new',
  `/alert-channels/${alertChannel().id}`,
  '/api-keys',
  '/api-keys/new',
  '/audit',
  '/metrics',
  '/users',
  '/users/new',
  `/users/${userId}`,
  '/catalog',
  '/catalog/browser-bookmarks',
  '/account',
  '/forbidden',
])('%s has no id twice, and every label points at a field', async (path) => {
  const { wrapper } = await boot(server(), path);
  const ids = [...document.body.querySelectorAll('[id]')].map((e) => e.id);
  expect(ids.filter((id, i) => ids.indexOf(id) !== i), 'ids that are used twice').toEqual([]);
  for (const label of wrapper.findAll('label[for]')) {
    expect(document.getElementById(label.attributes('for') ?? ''), `the target of the label "${label.text()}"`).not.toBeNull();
  }
  for (const element of wrapper.findAll('[aria-describedby]')) {
    for (const target of (element.attributes('aria-describedby') ?? '').split(' ')) {
      expect(document.getElementById(target), `the description ${target}`).not.toBeNull();
    }
  }
});

// The pages of the sign-in and of the links of the server need no session, and have the same
// duty: no id twice, every label at a field.
test.each(['/sign-in', '/setup', '/activate', '/reset-password'])('%s has no id twice, and every label points at a field', async (path) => {
  const signedOut = fakeServer({
    'GET /api/v1/session': () => json(401, { error: { code: 'unauthenticated', message: 'x' } }),
    'GET /api/v1/sign-in-options': () => json(200, { password: true, oidc: 'available' }),
  });
  const { wrapper } = await boot(signedOut, path);
  expect(wrapper.find('input').exists() || wrapper.find('h1').exists()).toBe(true);
  const ids = [...document.body.querySelectorAll('[id]')].map((e) => e.id);
  expect(ids.filter((id, i) => ids.indexOf(id) !== i), 'ids that are used twice').toEqual([]);
  for (const label of wrapper.findAll('label[for]')) {
    expect(document.getElementById(label.attributes('for') ?? ''), `the target of the label "${label.text()}"`).not.toBeNull();
  }
  for (const element of wrapper.findAll('[aria-describedby]')) {
    for (const target of (element.attributes('aria-describedby') ?? '').split(' ')) {
      expect(document.getElementById(target), `the description ${target}`).not.toBeNull();
    }
  }
});

// Every page of the navigation points to its page of the documentation instead of explaining itself,
// with the sign of the help next to its title, and the link opens a new tab, so that the console stays
// where it is.
const menuPages: Record<string, string> = {
  '/': '/getting-started/concepts',
  '/incidents': '/guides/incidents',
  '/honeytokens': '/guides/honeytokens',
  '/honeypots': '/guides/honeypots',
  '/scenarios': '/guides/scenarios',
  '/catalog': '/guides/catalog',
  '/alert-channels': '/guides/alerting',
  '/users': '/operate/users',
  '/api-keys': '/api/authentication',
  '/audit': '/operate/audit-log',
  '/metrics': '/operate/metrics',
};

test('the list of pages with a link to the documentation is the navigation', () => {
  expect(Object.keys(menuPages)).toHaveLength(navigation.length);
});

test.each(Object.entries(menuPages))('%s links to %s of the documentation next to its title, and opens it in a new tab', async (path, page) => {
  const { wrapper } = await boot(server(), path);
  const link = wrapper.get('.page-head a.help-link');
  expect(link.attributes('href')).toBe(`https://docs.nyktus.org${page}`);
  expect(link.attributes('target')).toBe('_blank');
  expect(link.attributes('rel')).toBe('noopener noreferrer');
  const title = link.element.parentElement?.querySelector('h1')?.textContent ?? '';
  expect(title).not.toBe('');
  expect(link.text()).toBe(`Help in the documentation: ${title} (opens in a new tab)`);
  expect(wrapper.find('main a[href="https://docs.nyktus.org"]').exists()).toBe(false);
});

test.each(['/honeytokens/new', '/honeypots/new', '/api-keys/new', '/users/new'])('the help signs of %s each have a name of their own', async (path) => {
  const { wrapper } = await boot(server(), path);
  const names = wrapper.findAll('a.help-link').map((a) => a.text());
  expect(names.length).toBeGreaterThan(1);
  expect(new Set(names).size).toBe(names.length);
});

test('the link to the documentation is in German as well', async () => {
  const { wrapper, i18n } = await boot(server(), '/incidents');
  i18n.setLocale('de');
  await flushPromises();
  expect(wrapper.get('.page-head a.help-link').text()).toBe(`Hilfe in der Dokumentation: ${wrapper.get('h1').text()} (öffnet in einem neuen Tab)`);
});
