// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { flushPromises } from '@vue/test-utils';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { boot } from './testing/boot';
import { catalogDeception, catalogSummary, failure, fakeServer, json, sessionBody } from './testing/fakeServer';

// The console saves a file with a link that it makes, and never opens it.
const saved: { download: string; href: string }[] = [];

beforeEach(() => {
  saved.length = 0;
  vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: vi.fn(() => 'blob:console/1'), revokeObjectURL: vi.fn() }));
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
    saved.push({ download: this.download, href: this.href });
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  document.body.innerHTML = '';
  history.replaceState(null, '', '/');
});

type Role = 'admin' | 'user' | 'viewer';

const one = '/api/v1/catalog/deceptions/browser-bookmarks';

function server(role: Role = 'admin', extra: Record<string, () => Response> = {}) {
  return fakeServer({
    'GET /api/v1/session': () => json(200, sessionBody(role)),
    'GET /api/v1/catalog/deceptions': () => json(200, { deceptions: [catalogSummary(), catalogSummary({ id: 'ssh-jump-host', title: 'SSH jump host' })] }),
    [`GET ${one}`]: () => json(200, catalogDeception()),
    ...extra,
  });
}

describe('the catalog', () => {
  test('lists the deceptions', async () => {
    const s = server();
    const { wrapper } = await boot(s, '/catalog');
    expect(wrapper.findAll('.card h2').map((h) => h.text())).toEqual(['Browser bookmarks', 'SSH jump host']);
    expect(s.requests.at(-1)?.url).toBe('/api/v1/catalog/deceptions');
    expect(wrapper.get('.card a').attributes('href')).toBe('/catalog/browser-bookmarks');
  });

  test('says when it could not be loaded', async () => {
    const { wrapper } = await boot(server('admin', { 'GET /api/v1/catalog/deceptions': () => failure(503, 'unavailable') }), '/catalog');
    expect(wrapper.get('[role=alert]').text()).toContain('The catalog could not be loaded.');
  });

  test('is in the navigation of every role', async () => {
    const { wrapper } = await boot(server('viewer'), '/catalog');
    expect(wrapper.get('nav').text()).toContain('Catalog');
  });
});

describe('a deception', () => {
  const path = '/catalog/browser-bookmarks';
  const file = `GET ${one}/files/bookmarks.html`;

  test('shows its guide as text, its techniques and its files', async () => {
    const { wrapper } = await boot(server(), path);
    expect(wrapper.get('h1').text()).toBe('Browser bookmarks');
    expect(wrapper.get('.markdown').text()).toContain('with Honeytoken-URL as the link');
    expect(wrapper.text()).toContain('bookmarks.html');
    expect(wrapper.text()).toContain('HTML');
    expect(wrapper.text()).toContain('2 KiB');
    expect(wrapper.text()).toContain('T1217');
    expect(wrapper.text()).toContain('Replace Honeytoken-Domain or Honeytoken-URL');
  });

  test('shows the guide with its markup as text', async () => {
    const guide = 'Company: <img src=x onerror=alert(1)> [x](javascript:alert(2))';
    const { wrapper } = await boot(server('viewer', { [`GET ${one}`]: () => json(200, catalogDeception({ guide })) }), path);
    expect(wrapper.find('.markdown img').exists()).toBe(false);
    expect(wrapper.find('.markdown a').exists()).toBe(false);
    expect(wrapper.get('.markdown').text()).toContain('<img src=x onerror=alert(1)>');
  });

  test('shows no part for files when it offers none', async () => {
    const bare = server('admin', { [`GET ${one}`]: () => json(200, catalogDeception({ files: [] })) });
    const { wrapper } = await boot(bare, path);
    expect(wrapper.text()).not.toContain('Example files');
  });

  test('says when it does not exist', async () => {
    const { wrapper } = await boot(server('admin', { [`GET ${one}`]: () => failure(404, 'not_found') }), path);
    expect(wrapper.get('[role=status]').text()).toBe('Nothing found here.');
  });

  describe('downloaded file', () => {
    const content = () =>
      new Response('<html><script>alert(1)</script></html>', { status: 200, headers: { 'Content-Type': 'text/html', 'Content-Disposition': 'attachment; filename="bookmarks.html"' } });

    test('is saved under its name and never opened or shown', async () => {
      const s = server('viewer', { [file]: content });
      const { wrapper } = await boot(s, path);
      await wrapper.get('table button').trigger('click');
      await flushPromises();
      expect(saved).toEqual([{ download: 'bookmarks.html', href: 'blob:console/1' }]);
      expect(vi.mocked(URL.createObjectURL).mock.calls[0]?.[0]).toBeInstanceOf(Blob);
      expect(wrapper.text()).not.toContain('alert(1)');
      expect(document.body.querySelectorAll('a[download]')).toHaveLength(0);
    });

    test('asks for the name that it has, also when it holds a space', async () => {
      const spaced = server('viewer', {
        [`GET ${one}`]: () => json(200, catalogDeception({ files: [{ name: 'Read me.txt', format: 'text', size: 12 }] })),
        [`GET ${one}/files/Read%20me.txt`]: content,
      });
      const { wrapper } = await boot(spaced, path);
      await wrapper.get('table button').trigger('click');
      await flushPromises();
      expect(saved.map((f) => f.download)).toEqual(['Read me.txt']);
    });

    test('says when it could not be downloaded', async () => {
      const { wrapper } = await boot(server('viewer', { [file]: () => failure(503, 'unavailable') }), path);
      await wrapper.get('table button').trigger('click');
      await flushPromises();
      expect(wrapper.get('[role=alert]').text()).toContain('The file could not be downloaded.');
      expect(saved).toEqual([]);
    });
  });
});
