// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { expect, test } from 'vitest';
import { docsLink, docsPages, type DocsPage } from './docs';

// The documentation has clean addresses: a page is its path without a file ending and without a
// trailing slash, and a section is the anchor that VitePress makes of its heading.
test.each(Object.entries(docsPages))('%s is a path of the documentation in the form of its addresses: %s', (_, path) => {
  expect(path).toMatch(/^(\/[a-z0-9-]+)+(#[a-z0-9-]+)?$/);
});

test('a link is the address of the documentation with the path of the page', () => {
  const page: DocsPage = 'sensorSetup';
  expect(docsLink(page)).toBe('https://docs.nyktus.org/guides/honeypots#set-it-up');
});
