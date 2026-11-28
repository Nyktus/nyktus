// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

/** The documentation. Pages link to it and open it only when the user follows the link; the console loads nothing from it. */
export const docsUrl = 'https://docs.nyktus.org';

/**
 * The pages and sections of the documentation that the console links to, in one place, so that a
 * page or a heading that the documentation renames is changed here and nowhere else.
 */
export const docsPages = {
  concepts: '/getting-started/concepts',
  incidents: '/guides/incidents',
  triage: '/guides/incidents#triage',
  honeytokens: '/guides/honeytokens',
  honeytokenCreate: '/guides/honeytokens#create-one',
  honeytokenTypes: '/guides/honeytokens#choose-a-type',
  honeytokenSeverity: '/guides/honeytokens#severity',
  honeytokenAnswer: '/guides/honeytokens#what-the-trigger-answers',
  dnsHoneytokens: '/guides/dns-honeytokens',
  honeypots: '/guides/honeypots',
  honeypotCreate: '/guides/honeypots#create-one',
  honeypotServices: '/guides/honeypots#choose-a-service',
  honeypotSeverity: '/guides/honeypots#severity',
  sensorSetup: '/guides/honeypots#set-it-up',
  scenarios: '/guides/scenarios',
  scenarioCreate: '/guides/scenarios#create-one',
  catalog: '/guides/catalog',
  applyDeception: '/guides/catalog#apply-a-deception',
  alerting: '/guides/alerting',
  alertChannelCreate: '/guides/alerting#create-a-channel',
  users: '/operate/users',
  roles: '/operate/users#roles',
  apiKeys: '/api/authentication',
  scopes: '/api/authentication#choosing-scopes',
  audit: '/operate/audit-log',
  metrics: '/operate/metrics',
} as const;

export type DocsPage = keyof typeof docsPages;

/** The address of a page or section of the documentation. */
export function docsLink(page: DocsPage): string {
  return docsUrl + docsPages[page];
}
