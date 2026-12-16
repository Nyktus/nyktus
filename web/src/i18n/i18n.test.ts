// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { en } from './en';
import { formatMinutes, locale, locales, setLocale, t } from './index';
import { initialLocale } from './preference';

describe('the catalog', () => {
  test('no text is empty', () => {
    for (const [key, text] of Object.entries(en)) {
      expect(text.trim(), key).not.toBe('');
    }
  });

  test('a hint under a field says more than the label of the field', () => {
    const labels = new Set(Object.entries(en).filter(([key]) => key.startsWith('field.')).map(([, text]) => text));
    for (const [key, text] of Object.entries(en).filter(([key]) => key.endsWith('Hint'))) {
      expect(labels.has(text), key).toBe(false);
    }
  });

  test('no text holds markup, because texts are shown as text', () => {
    for (const [key, text] of Object.entries(en)) {
      expect(text, key).not.toMatch(/[<>]/);
    }
  });
});

describe('t', () => {
  beforeEach(() => {
    localStorage.clear();
    setLocale('en');
  });

  test('inserts the values as they are', () => {
    expect(t('scenarios.addDeception.already', { title: '<img src=x onerror=alert(1)> {title}' })).toBe(
      '<img src=x onerror=alert(1)> {title} (already part of this scenario)',
    );
  });

  test('speaks English and sets the language of the document', () => {
    expect(t('menu.signOut')).toBe('Sign out');
    expect(document.documentElement.lang).toBe('en');
  });
});

describe('the language', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
  });

  test('is English, the only language of the console', () => {
    expect(locales).toEqual(['en']);
    expect(initialLocale(['en-US'])).toBe('en');
  });

  test('is English when nothing matches', () => {
    expect(initialLocale(['fr', 'ja'])).toBe('en');
    expect(initialLocale([])).toBe('en');
  });

  // A browser may keep the choice of a language that the console no longer has.
  test('ignores a stored value that is no language of the console', () => {
    for (const stored of ['de', '<script>', '']) {
      localStorage.setItem('nyktus.locale', stored);
      expect(initialLocale(['de-DE']), stored).toBe('en');
    }
  });

  test('is found without storage', () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new DOMException('blocked', 'SecurityError');
    });
    expect(initialLocale(['en'])).toBe('en');
  });

  test('can be set without storage', () => {
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new DOMException('full', 'QuotaExceededError');
    });
    setLocale('en');
    expect(locale.value).toBe('en');
  });
});

describe('formatMinutes', () => {
  beforeEach(() => {
    setLocale('en');
  });

  test('rounds up to whole minutes, at least one', () => {
    expect(formatMinutes(840)).toBe('14 minutes');
    expect(formatMinutes(841)).toBe('15 minutes');
    expect(formatMinutes(1)).toBe('1 minute');
    expect(formatMinutes(0)).toBe('1 minute');
  });
});
