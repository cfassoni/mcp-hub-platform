import { describe, expect, it } from 'vitest';
import { renderConsentPage, renderLoginPage } from '../src/oauth/consent-ui.js';

const authorizeRequest = {
  client: { clientId: 'chatgpt', clientName: 'ChatGPT' },
  redirectUri: 'https://chatgpt.com/cb',
  codeChallenge: 'abc',
  codeChallengeMethod: 'S256',
  resourceUri: 'https://hub.example.com/fiainvest/mcp',
  pluginSlug: 'fiainvest',
  scope: 'portfolio:read',
  state: 'st',
} as unknown as Parameters<typeof renderConsentPage>[0]['authorizeRequest'];

describe('responsive portal views', () => {
  const login = renderLoginPage({ authorizeRequest, csrfToken: 't' });
  const consent = renderConsentPage({ authorizeRequest, csrfToken: 't', userEmail: 'a@b.co' });

  it.each([
    ['login', login],
    ['consent', consent],
  ])('%s view ships mobile-first responsive CSS and brand header', (_name, html) => {
    expect(html).toContain('name="viewport"');
    expect(html).toContain('@media (max-width: 480px)');
    expect(html).toContain('min-height: 44px');
    expect(html).toContain('font-size: 16px');
    expect(html).toContain(':focus-visible');
    expect(html).toContain('prefers-color-scheme: light');
    expect(html).toContain('class="brand"');
    expect(html).not.toContain('<script');
  });

  it('login email field uses username autocomplete', () => {
    expect(login).toContain('autocomplete="username"');
    expect(login).toContain('autocomplete="current-password"');
  });
});
