/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  createAesGcmCipher,
  type PluginLoginPrompt,
  type UpstreamValidationResult,
} from '@mcphub/core';
import { createSqliteStorageDriver, type SqliteStorageDriver } from '@mcphub/storage-sqlite';
import { Hono } from 'hono';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  createApp,
  hashOpaqueToken,
  type CimdFetchFn,
  type GatewayAppOptions,
  type OAuthAuthorizeHandler,
  type PluginAuthDescriptor,
  type UpstreamLoginVerifier,
} from '../src/index.js';
import { createNodeGatewayServer, type NodeGatewayServerHandle } from '../src/node-server.js';
import {
  CONSENT_FORM_MAX_BYTES,
  createSsoAuthorizeHandler,
  registerSsoConsentRoutes,
  type SsoConsentRoutesOptions,
} from '../src/oauth/consent-routes.js';
import {
  DEFAULT_LOGIN_PROMPT,
  escapeHtml,
  renderConsentPage,
  renderLoginPage,
} from '../src/oauth/consent-ui.js';

const APP_BASE_URL = 'https://hub.example.com';
const PLUGIN_RESOURCE = 'https://hub.example.com/fiainvest/mcp';
const OTHER_PLUGIN_RESOURCE = 'https://hub.example.com/other-plugin/mcp';
const CLAUDE_CLIENT_ID = 'https://claude.ai/oauth/client.json';
const CLAUDE_REDIRECT = 'https://claude.ai/api/mcp/auth_callback';
const CHATGPT_CLIENT_ID = 'chatgpt';
const CHATGPT_REDIRECT = 'https://chatgpt.com/aip/g-123456/oauth/callback';
const SYNTHETIC_KEY_HEX = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

// RFC 7636 Appendix B test vector
const TEST_VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const TEST_CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

interface RawSqliteStatement {
  all(): readonly Record<string, string | number | null>[];
}

interface RawSqliteDb {
  prepare(sql: string): RawSqliteStatement;
}

function querySqliteRows(
  storage: SqliteStorageDriver,
  sql: string,
): readonly Record<string, string | number | null>[] {
  const internal = storage as unknown as { readonly db: RawSqliteDb };
  return internal.db.prepare(sql).all();
}

const activeHandles: NodeGatewayServerHandle[] = [];
const activeStorages: SqliteStorageDriver[] = [];

afterEach(async () => {
  while (activeHandles.length > 0) {
    const handle = activeHandles.pop();
    if (handle) {
      await handle.stop();
    }
  }
  while (activeStorages.length > 0) {
    const storage = activeStorages.pop();
    if (storage) {
      await storage.close();
    }
  }
});

async function createTestStorage(): Promise<SqliteStorageDriver> {
  const storage = createSqliteStorageDriver({ filename: ':memory:' });
  await storage.migrate();
  activeStorages.push(storage);
  return storage;
}

function makeClaudeCimdFetch(clientName = 'Claude Desktop'): CimdFetchFn {
  return async () =>
    new Response(
      JSON.stringify({
        client_id: CLAUDE_CLIENT_ID,
        client_name: clientName,
        redirect_uris: [CLAUDE_REDIRECT],
        token_endpoint_auth_method: 'none',
      }),
      {
        status: 200,
        headers: { 'content-type': 'application/json' },
      },
    );
}

function expectPortalSecurityHeaders(res: Response): void {
  expect(res.headers.get('cache-control')).toBe('no-store');
  expect(res.headers.get('pragma')).toBe('no-cache');
  expect(res.headers.get('x-frame-options')).toBe('DENY');
  expect(res.headers.get('content-security-policy')).toBe(
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
  );
  expect(res.headers.get('x-content-type-options')).toBe('nosniff');
  expect(res.headers.get('referrer-policy')).toBe('no-referrer');
}

function findSetCookie(res: Response, name: string): { raw: string; value: string } {
  const prefix = `${name}=`;
  const matching = res.headers.getSetCookie().filter((entry) => entry.startsWith(prefix));
  expect(matching).toHaveLength(1);
  const raw = matching[0]!;
  const firstSegment = raw.split(';')[0] ?? '';
  return { raw, value: firstSegment.slice(prefix.length) };
}

function extractCsrfFromHtml(html: string): string {
  const match = /<input\b(?=[^>]*\bname="csrf_token")(?=[^>]*\bvalue="([^"]+)")[^>]*>/i.exec(html);
  expect(match?.[1]).toBeTruthy();
  return match![1]!;
}

function buildAuthorizeUrl(baseUrl: string, overrides?: Readonly<Record<string, string>>): string {
  const url = new URL(`${baseUrl}/oauth/authorize`);
  const defaults: Record<string, string> = {
    client_id: CLAUDE_CLIENT_ID,
    redirect_uri: CLAUDE_REDIRECT,
    response_type: 'code',
    code_challenge: TEST_CHALLENGE,
    code_challenge_method: 'S256',
    resource: PLUGIN_RESOURCE,
    scope: 'portfolio:read',
    state: 'state_sso_1',
    ...overrides,
  };
  for (const [k, v] of Object.entries(defaults)) {
    url.searchParams.set(k, v);
  }
  return url.toString();
}

function buildOAuthFormParams(
  csrfToken: string,
  overrides?: Readonly<Record<string, string>>,
): URLSearchParams {
  return new URLSearchParams({
    csrf_token: csrfToken,
    client_id: CLAUDE_CLIENT_ID,
    redirect_uri: CLAUDE_REDIRECT,
    response_type: 'code',
    code_challenge: TEST_CHALLENGE,
    code_challenge_method: 'S256',
    resource: PLUGIN_RESOURCE,
    scope: 'portfolio:read',
    state: 'state_sso_1',
    ...overrides,
  });
}

describe('consent-ui and consent-flow', () => {
  describe('escapeHtml and consent-ui exports', () => {
    it('exports DEFAULT_LOGIN_PROMPT, renderConsentPage, and renderLoginPage', () => {
      expect(typeof renderConsentPage).toBe('function');
      expect(typeof renderLoginPage).toBe('function');
      expect(DEFAULT_LOGIN_PROMPT.fields.length).toBeGreaterThanOrEqual(2);
      expect(CONSENT_FORM_MAX_BYTES).toBe(16 * 1024);
    });

    it('escapes &, <, >, ", and \' in escapeHtml', () => {
      expect(escapeHtml('safe text 123')).toBe('safe text 123');
      expect(escapeHtml(`<script>alert("xss" & 'test')</script>`)).toBe(
        '&lt;script&gt;alert(&quot;xss&quot; &amp; &#39;test&#39;)&lt;/script&gt;',
      );
    });
  });

  describe('createApp wiring', () => {
    it('preserves TSK-02.6 fail-closed access_denied redirect when encryptionMasterKey is omitted', async () => {
      const storage = await createTestStorage();
      const app = createApp({
        appBaseUrl: APP_BASE_URL,
        storage,
        cimdFetch: makeClaudeCimdFetch(),
      });

      const res = await app.request(buildAuthorizeUrl(APP_BASE_URL));
      expect(res.status).toBe(302);
      const location = new URL(res.headers.get('location')!);
      expect(location.searchParams.get('error')).toBe('access_denied');
      expect(location.searchParams.get('state')).toBe('state_sso_1');
    });

    it('respects explicit authorizeHandler override even when encryptionMasterKey and storage are provided', async () => {
      const storage = await createTestStorage();
      const customHandler: OAuthAuthorizeHandler = async ({ authorizeRequest }) =>
        new Response(`custom:${authorizeRequest.pluginSlug}`, { status: 200 });

      const app = createApp({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: SYNTHETIC_KEY_HEX,
        cimdFetch: makeClaudeCimdFetch(),
        authorizeHandler: customHandler,
      });

      const res = await app.request(buildAuthorizeUrl(APP_BASE_URL));
      expect(res.status).toBe(200);
      expect(await res.text()).toBe('custom:fiainvest');
    });

    it('returns 503 server_misconfigured on POST /oauth/authorize/* when storage is unconfigured', async () => {
      const app = new Hono();
      const routeOptions: SsoConsentRoutesOptions = {
        appBaseUrl: APP_BASE_URL,
        encryptionMasterKey: SYNTHETIC_KEY_HEX,
      };
      registerSsoConsentRoutes(app, routeOptions);

      for (const path of [
        '/oauth/authorize/consent',
        '/oauth/authorize/login',
        '/oauth/authorize/switch',
      ]) {
        const res = await app.request(`${APP_BASE_URL}${path}`, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: 'csrf_token=test',
        });
        expect(res.status).toBe(503);
        expect(await res.json()).toMatchObject({ error: 'server_misconfigured' });
      }
    });
  });

  describe('full SSO login, 1-click consent, deny, and account switch flows', () => {
    it('executes login -> mcphub_session -> AES-256-GCM vault -> auth code -> token, then 1-click consent for ChatGPT', async () => {
      const storage = await createTestStorage();
      const loginVerifier = vi.fn<UpstreamLoginVerifier>(
        async (_pluginSlug, input): Promise<UpstreamValidationResult> => ({
          valid: true,
          upstreamAccountId: 'acct_fiainvest_1',
          email: input.email ?? 'investidor@example.com',
          credentials: {
            email: input.email,
            accessToken: 'upstream-secret-jwt-token',
          },
          expiresAt: '2027-01-01T00:00:00.000Z',
        }),
      );

      const appOptions: GatewayAppOptions = {
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: SYNTHETIC_KEY_HEX,
        sessionTtlDays: 45,
        cimdFetch: makeClaudeCimdFetch('Claude Desktop'),
        loginVerifier,
      };
      const app = createApp(appOptions);

      // Step 1: Claude GET /oauth/authorize without mcphub_session -> Case B Upstream Login HTML
      const loginViewRes = await app.request(buildAuthorizeUrl(APP_BASE_URL));
      expect(loginViewRes.status).toBe(200);
      expect(loginViewRes.headers.get('content-type')).toContain('text/html');
      expectPortalSecurityHeaders(loginViewRes);

      const csrfCookie1 = findSetCookie(loginViewRes, 'mcphub_csrf');
      expect(csrfCookie1.raw).toContain('Path=/');
      expect(csrfCookie1.raw).toContain('HttpOnly');
      expect(csrfCookie1.raw).toContain('Secure');
      expect(csrfCookie1.raw).toContain('SameSite=Lax');
      expect(csrfCookie1.raw).not.toMatch(/Domain=/i);

      const loginHtml = await loginViewRes.text();
      expect(loginHtml).toContain('action="/oauth/authorize/login"');
      expect(loginHtml).toMatch(/autocomplete="(current-password|off)"/);
      const csrfToken1 = extractCsrfFromHtml(loginHtml);
      expect(csrfToken1).toBe(csrfCookie1.value);

      // Step 2: Submit credentials to POST /oauth/authorize/login
      const loginBody = buildOAuthFormParams(csrfToken1, {
        email: 'investidor@example.com',
        password: 'super-secret-password',
      });
      const loginPostRes = await app.request(`${APP_BASE_URL}/oauth/authorize/login`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_csrf=${csrfCookie1.value}`,
        },
        body: loginBody.toString(),
      });
      expect(loginPostRes.status).toBe(302);
      expectPortalSecurityHeaders(loginPostRes);

      const sessionCookie = findSetCookie(loginPostRes, 'mcphub_session');
      expect(sessionCookie.raw).toContain(`Max-Age=${45 * 86_400}`);
      expect(sessionCookie.raw).toContain('Path=/');
      expect(sessionCookie.raw).toContain('HttpOnly');
      expect(sessionCookie.raw).toContain('Secure');
      expect(sessionCookie.raw).toContain('SameSite=Lax');
      expect(sessionCookie.raw).not.toMatch(/Domain=/i);

      const clearedCsrf1 = findSetCookie(loginPostRes, 'mcphub_csrf');
      expect(clearedCsrf1.raw).toContain('Max-Age=0');

      const redirect1 = new URL(loginPostRes.headers.get('location')!);
      expect(redirect1.origin + redirect1.pathname).toBe(CLAUDE_REDIRECT);
      expect(redirect1.searchParams.get('state')).toBe('state_sso_1');
      const authCode1 = redirect1.searchParams.get('code')!;
      expect(authCode1.length).toBeGreaterThan(16);

      // Verify user, web_sessions (hashed only), and AES-256-GCM encrypted credential in vault
      const user = await storage.getUserByEmail('investidor@example.com');
      expect(user).not.toBeNull();
      const storedCred = await storage.getUserCredential(user!.id, 'fiainvest');
      expect(storedCred).not.toBeNull();

      const cipher = await createAesGcmCipher({ masterKey: SYNTHETIC_KEY_HEX });
      const decrypted = (await cipher.decryptJson(storedCred!.encryptedPayload, {
        aad: `${user!.id}:fiainvest`,
      })) as { email: string; accessToken: string };
      expect(decrypted).toEqual({
        email: 'investidor@example.com',
        accessToken: 'upstream-secret-jwt-token',
      });

      const webSessionRows = querySqliteRows(storage, 'SELECT cookie_hash FROM web_sessions');
      expect(webSessionRows).toHaveLength(1);
      expect(webSessionRows[0]?.cookie_hash).toBe(await hashOpaqueToken(sessionCookie.value));

      // Exchange authCode1 at POST /oauth/token
      const tokenRes1 = await app.request(`${APP_BASE_URL}/oauth/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: CLAUDE_CLIENT_ID,
          redirect_uri: CLAUDE_REDIRECT,
          code: authCode1,
          code_verifier: TEST_VERIFIER,
          resource: PLUGIN_RESOURCE,
        }).toString(),
      });
      expect(tokenRes1.status).toBe(200);
      const tokenJson1 = (await tokenRes1.json()) as { access_token: string; token_type: string };
      expect(tokenJson1.token_type).toBe('Bearer');

      // Step 3: Subsequent client (ChatGPT) reuses mcphub_session -> 1-Click Consent HTML (no password!)
      const consentViewRes = await app.request(
        buildAuthorizeUrl(APP_BASE_URL, {
          client_id: CHATGPT_CLIENT_ID,
          redirect_uri: CHATGPT_REDIRECT,
          state: 'state_chatgpt_2',
        }),
        {
          headers: { cookie: `mcphub_session=${sessionCookie.value}` },
        },
      );
      expect(consentViewRes.status).toBe(200);
      expectPortalSecurityHeaders(consentViewRes);
      const csrfCookie2 = findSetCookie(consentViewRes, 'mcphub_csrf');
      const consentHtml = await consentViewRes.text();
      expect(consentHtml).toContain('investidor@example.com');
      expect(consentHtml).toContain('ChatGPT');
      expect(consentHtml).toContain('fiainvest');
      expect(consentHtml).toContain('portfolio:read');
      expect(consentHtml).toContain('action="/oauth/authorize/consent"');
      expect(consentHtml).toContain('action="/oauth/authorize/switch"');
      expect(consentHtml).toContain('Autorizar Acesso');
      expect(consentHtml).toContain('value="allow"');
      expect(consentHtml).toContain('Negar');
      expect(consentHtml).toContain('value="deny"');
      expect(consentHtml).toContain('Trocar de Conta');
      const csrfToken2 = extractCsrfFromHtml(consentHtml);

      // Step 4: POST /oauth/authorize/consent (allow) issues code without calling loginVerifier again
      const allowRes = await app.request(`${APP_BASE_URL}/oauth/authorize/consent`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_session=${sessionCookie.value}; mcphub_csrf=${csrfCookie2.value}`,
        },
        body: buildOAuthFormParams(csrfToken2, {
          client_id: CHATGPT_CLIENT_ID,
          redirect_uri: CHATGPT_REDIRECT,
          state: 'state_chatgpt_2',
          decision: 'allow',
        }).toString(),
      });
      expect(allowRes.status).toBe(302);
      expectPortalSecurityHeaders(allowRes);
      expect(findSetCookie(allowRes, 'mcphub_csrf').raw).toContain('Max-Age=0');
      expect(loginVerifier).toHaveBeenCalledTimes(1);

      const redirect2 = new URL(allowRes.headers.get('location')!);
      expect(redirect2.origin + redirect2.pathname).toBe(CHATGPT_REDIRECT);
      expect(redirect2.searchParams.get('state')).toBe('state_chatgpt_2');
      const authCode2 = redirect2.searchParams.get('code')!;

      const tokenRes2 = await app.request(`${APP_BASE_URL}/oauth/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: CHATGPT_CLIENT_ID,
          redirect_uri: CHATGPT_REDIRECT,
          code: authCode2,
          code_verifier: TEST_VERIFIER,
          resource: PLUGIN_RESOURCE,
        }).toString(),
      });
      expect(tokenRes2.status).toBe(200);
    });

    it('handles consent decision=deny and invalid decision values', async () => {
      const storage = await createTestStorage();
      const app = createApp({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: SYNTHETIC_KEY_HEX,
        cimdFetch: makeClaudeCimdFetch(),
        loginVerifier: async () => ({
          valid: true,
          upstreamAccountId: 'acct_deny',
          email: 'deny@example.com',
          credentials: { ok: true },
        }),
      });

      const loginView = await app.request(buildAuthorizeUrl(APP_BASE_URL));
      const csrf1 = findSetCookie(loginView, 'mcphub_csrf').value;
      const loginRes = await app.request(`${APP_BASE_URL}/oauth/authorize/login`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_csrf=${csrf1}`,
        },
        body: buildOAuthFormParams(csrf1, {
          email: 'deny@example.com',
          password: 'pw',
        }).toString(),
      });
      const sessionVal = findSetCookie(loginRes, 'mcphub_session').value;

      const consentView = await app.request(buildAuthorizeUrl(APP_BASE_URL), {
        headers: { cookie: `mcphub_session=${sessionVal}` },
      });
      const csrf2 = findSetCookie(consentView, 'mcphub_csrf').value;

      const denyRes = await app.request(`${APP_BASE_URL}/oauth/authorize/consent`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_session=${sessionVal}; mcphub_csrf=${csrf2}`,
        },
        body: buildOAuthFormParams(csrf2, { decision: 'deny' }).toString(),
      });
      expect(denyRes.status).toBe(302);
      const denyLoc = new URL(denyRes.headers.get('location')!);
      expect(denyLoc.searchParams.get('error')).toBe('access_denied');
      expect(denyLoc.searchParams.get('state')).toBe('state_sso_1');

      const invalidDecisionRes = await app.request(`${APP_BASE_URL}/oauth/authorize/consent`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_session=${sessionVal}; mcphub_csrf=${csrf2}`,
        },
        body: buildOAuthFormParams(csrf2, { decision: 'maybe' }).toString(),
      });
      expect(invalidDecisionRes.status).toBe(400);
    });

    it('handles POST /oauth/authorize/switch by deleting web_sessions row, clearing cookie, and redirecting 303 to login', async () => {
      const storage = await createTestStorage();
      const app = createApp({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: SYNTHETIC_KEY_HEX,
        cimdFetch: makeClaudeCimdFetch(),
        loginVerifier: async () => ({
          valid: true,
          upstreamAccountId: 'acct_switch',
          email: 'switch@example.com',
          credentials: { ok: true },
        }),
      });

      const loginView = await app.request(buildAuthorizeUrl(APP_BASE_URL));
      const csrf1 = findSetCookie(loginView, 'mcphub_csrf').value;
      const loginRes = await app.request(`${APP_BASE_URL}/oauth/authorize/login`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_csrf=${csrf1}`,
        },
        body: buildOAuthFormParams(csrf1, {
          email: 'switch@example.com',
          password: 'pw',
        }).toString(),
      });
      const sessionVal = findSetCookie(loginRes, 'mcphub_session').value;

      const consentView = await app.request(buildAuthorizeUrl(APP_BASE_URL), {
        headers: { cookie: `mcphub_session=${sessionVal}` },
      });
      const csrf2 = findSetCookie(consentView, 'mcphub_csrf').value;

      const switchRes = await app.request(`${APP_BASE_URL}/oauth/authorize/switch`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_session=${sessionVal}; mcphub_csrf=${csrf2}`,
        },
        body: buildOAuthFormParams(csrf2).toString(),
      });
      expect(switchRes.status).toBe(303);
      expectPortalSecurityHeaders(switchRes);
      expect(findSetCookie(switchRes, 'mcphub_session').raw).toContain('Max-Age=0');
      expect(findSetCookie(switchRes, 'mcphub_csrf').raw).toContain('Max-Age=0');
      expect(querySqliteRows(storage, 'SELECT cookie_hash FROM web_sessions')).toHaveLength(0);

      const location = switchRes.headers.get('location')!;
      expect(location.startsWith(`${APP_BASE_URL}/oauth/authorize?`)).toBe(true);

      const afterSwitchRes = await app.request(location);
      expect(afterSwitchRes.status).toBe(200);
      expect(await afterSwitchRes.text()).toContain('action="/oauth/authorize/login"');
    });

    it('prompts login for a second pluginSlug and preserves existing user without UNIQUE(email) conflicts', async () => {
      const storage = await createTestStorage();
      const customPrompt: PluginLoginPrompt = {
        title: 'Conectar Outro Plugin',
        fields: [
          {
            name: 'apiKey',
            label: 'Chave de API',
            type: 'password',
            required: true,
          },
        ],
      };
      const resolvePluginAuth = (slug: string): PluginAuthDescriptor | undefined =>
        slug === 'other-plugin' ? { loginPrompt: customPrompt } : undefined;

      const app = createApp({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: SYNTHETIC_KEY_HEX,
        cimdFetch: makeClaudeCimdFetch(),
        resolvePluginAuth,
        loginVerifier: async (pluginSlug, input) => ({
          valid: true,
          upstreamAccountId: `acct_${pluginSlug}`,
          email: input.email ?? 'multi@example.com',
          credentials: input,
        }),
      });

      // Login for fiainvest
      const res1 = await app.request(buildAuthorizeUrl(APP_BASE_URL));
      const csrf1 = findSetCookie(res1, 'mcphub_csrf').value;
      const login1 = await app.request(`${APP_BASE_URL}/oauth/authorize/login`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_csrf=${csrf1}`,
        },
        body: buildOAuthFormParams(csrf1, {
          email: 'multi@example.com',
          password: 'pw1',
        }).toString(),
      });
      const sessionVal = findSetCookie(login1, 'mcphub_session').value;
      const userAfterFirst = await storage.getUserByEmail('multi@example.com');
      expect(userAfterFirst).not.toBeNull();

      // Request other-plugin with active mcphub_session -> still prompts login because no credential for other-plugin
      const res2 = await app.request(
        buildAuthorizeUrl(APP_BASE_URL, { resource: OTHER_PLUGIN_RESOURCE }),
        { headers: { cookie: `mcphub_session=${sessionVal}` } },
      );
      expect(res2.status).toBe(200);
      const html2 = await res2.text();
      expect(html2).toContain('action="/oauth/authorize/login"');
      expect(html2).toContain('Conectar Outro Plugin');
      expect(html2).toContain('name="apiKey"');
      const csrf2 = findSetCookie(res2, 'mcphub_csrf').value;

      const login2 = await app.request(`${APP_BASE_URL}/oauth/authorize/login`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_session=${sessionVal}; mcphub_csrf=${csrf2}`,
        },
        body: buildOAuthFormParams(csrf2, {
          resource: OTHER_PLUGIN_RESOURCE,
          apiKey: 'secret_api_key_123',
        }).toString(),
      });
      expect(login2.status).toBe(302);
      const otherCred = await storage.getUserCredential(userAfterFirst!.id, 'other-plugin');
      expect(otherCred).not.toBeNull();
    });
  });

  describe('XSS escaping, security guards, and fail-closed error handling', () => {
    it('escapes malicious clientName, email, scope, and errorMessage in rendered HTML', async () => {
      const storage = await createTestStorage();
      const xssPayload = `<script>alert(1)</script>"'`;
      const app = createApp({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: SYNTHETIC_KEY_HEX,
        cimdFetch: makeClaudeCimdFetch(xssPayload),
        loginVerifier: async () => ({
          valid: false,
          error: `Falha: ${xssPayload}`,
        }),
      });

      const loginView = await app.request(buildAuthorizeUrl(APP_BASE_URL, { scope: 'read' }));
      const csrf1 = findSetCookie(loginView, 'mcphub_csrf').value;
      const failedLogin = await app.request(`${APP_BASE_URL}/oauth/authorize/login`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_csrf=${csrf1}`,
        },
        body: buildOAuthFormParams(csrf1, {
          email: xssPayload,
          password: 'my-secret-password-never-echo',
        }).toString(),
      });
      expect(failedLogin.status).toBe(401);
      expectPortalSecurityHeaders(failedLogin);
      const failedHtml = await failedLogin.text();
      expect(failedHtml).not.toContain('<script>alert(1)</script>');
      expect(failedHtml).toContain('&lt;script&gt;alert(1)&lt;/script&gt;&quot;&#39;');
      expect(failedHtml).not.toContain('my-secret-password-never-echo');
      expect(failedHtml).not.toContain(SYNTHETIC_KEY_HEX);

      // Now seed a user + session + credential with XSS email to verify Consent page escaping
      await storage.upsertUser({
        id: 'user_xss',
        email: `evil${xssPayload}@example.com`,
        nowIso: '2026-12-01T10:00:00.000Z',
      });
      const cipher = await createAesGcmCipher({ masterKey: SYNTHETIC_KEY_HEX });
      const encryptedPayload = await cipher.encryptJson(
        { ok: true },
        { aad: 'user_xss:fiainvest' },
      );
      await storage.upsertUserCredential({
        userId: 'user_xss',
        pluginSlug: 'fiainvest',
        encryptedPayload,
        nowIso: '2026-12-01T10:00:00.000Z',
      });
      const rawSession = 'xss_test_session_token_0123456789abcdef';
      await storage.createWebSession({
        cookieHash: await hashOpaqueToken(rawSession),
        userId: 'user_xss',
        createdAt: '2026-12-01T10:00:00.000Z',
        expiresAt: '2027-02-01T10:00:00.000Z',
      });

      const consentView = await app.request(buildAuthorizeUrl(APP_BASE_URL), {
        headers: { cookie: `mcphub_session=${rawSession}` },
      });
      expect(consentView.status).toBe(200);
      const consentHtml = await consentView.text();
      expect(consentHtml).not.toContain('<script>alert(1)</script>');
      expect(consentHtml).toContain('&lt;script&gt;alert(1)&lt;/script&gt;&quot;&#39;');
    });

    it('rejects missing/mismatched CSRF tokens with 403, tampered OAuth params with 400, and oversized bodies with 413', async () => {
      const storage = await createTestStorage();
      const app = createApp({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: SYNTHETIC_KEY_HEX,
        cimdFetch: makeClaudeCimdFetch(),
        loginVerifier: async () => ({
          valid: true,
          upstreamAccountId: 'acct_sec',
          email: 'sec@example.com',
          credentials: { ok: true },
        }),
      });

      const validCsrf = 'c'.repeat(32);

      // 1. Missing/mismatched CSRF on all 3 POST endpoints -> 403
      for (const path of [
        '/oauth/authorize/consent',
        '/oauth/authorize/login',
        '/oauth/authorize/switch',
      ]) {
        const res = await app.request(`${APP_BASE_URL}${path}`, {
          method: 'POST',
          headers: {
            'content-type': 'application/x-www-form-urlencoded',
            cookie: `mcphub_csrf=${validCsrf}`,
          },
          body: buildOAuthFormParams('mismatched_csrf_token_0123456789abcdef').toString(),
        });
        expect(res.status).toBe(403);
        expect(res.headers.get('cache-control')).toBe('no-store');
      }

      // 2. Tampered Phase 1 redirect_uri on POST -> 400 JSON (never redirects!)
      const tamperedRedirectRes = await app.request(`${APP_BASE_URL}/oauth/authorize/login`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_csrf=${validCsrf}`,
        },
        body: buildOAuthFormParams(validCsrf, {
          redirect_uri: 'https://evil.example.com/steal',
          email: 'sec@example.com',
          password: 'pw',
        }).toString(),
      });
      expect(tamperedRedirectRes.status).toBe(400);
      expect(tamperedRedirectRes.headers.get('location')).toBeNull();

      // 3. Tampered Phase 2 code_challenge_method=plain -> error redirect, never issues code
      const tamperedPkceRes = await app.request(`${APP_BASE_URL}/oauth/authorize/login`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_csrf=${validCsrf}`,
        },
        body: buildOAuthFormParams(validCsrf, {
          code_challenge_method: 'plain',
          email: 'sec@example.com',
          password: 'pw',
        }).toString(),
      });
      expect(tamperedPkceRes.status).toBe(302);
      const tamperedLoc = new URL(tamperedPkceRes.headers.get('location')!);
      expect(tamperedLoc.searchParams.get('code')).toBeNull();
      expect(tamperedLoc.searchParams.get('error')).toBe('invalid_request');

      // 4. Oversized > 16 KB body -> 413
      const hugeBody = `csrf_token=${validCsrf}&email=${'a'.repeat(17 * 1024)}`;
      const hugeRes = await app.request(`${APP_BASE_URL}/oauth/authorize/login`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_csrf=${validCsrf}`,
        },
        body: hugeBody,
      });
      expect(hugeRes.status).toBe(413);

      // 5. Missing required login fields -> 400 re-render without storing credentials
      const missingFieldRes = await app.request(`${APP_BASE_URL}/oauth/authorize/login`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_csrf=${validCsrf}`,
        },
        body: buildOAuthFormParams(validCsrf, { email: '', password: '' }).toString(),
      });
      expect(missingFieldRes.status).toBe(400);
      expect(await missingFieldRes.text()).toContain('action="/oauth/authorize/login"');
      expect(querySqliteRows(storage, 'SELECT user_id FROM user_credentials')).toHaveLength(0);

      // 6. POST /oauth/authorize/consent without active mcphub_session -> 303 to GET /oauth/authorize
      const noSessionConsent = await app.request(`${APP_BASE_URL}/oauth/authorize/consent`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_csrf=${validCsrf}`,
        },
        body: buildOAuthFormParams(validCsrf, { decision: 'allow' }).toString(),
      });
      expect(noSessionConsent.status).toBe(303);
      expect(noSessionConsent.headers.get('location')!).toContain('/oauth/authorize?');
    });
  });

  describe('live createNodeGatewayServer roundtrip and static portability checks', () => {
    it('executes full SSO login + 1-click consent over live Node.js 26 HTTP adapter', async () => {
      const handle = await createNodeGatewayServer({
        env: {
          HOST: '127.0.0.1',
          PORT: '0',
          APP_BASE_URL: 'https://staging.example.com',
          SQLITE_PATH: ':memory:',
          ENCRYPTION_MASTER_KEY: SYNTHETIC_KEY_HEX,
        },
        createGatewayApp: (options) =>
          createApp({
            ...options,
            loginVerifier: async (_slug, input) => ({
              valid: true,
              upstreamAccountId: 'live_acct_1',
              email: input.email ?? 'live@example.com',
              credentials: { email: input.email, token: 'live_upstream_tok' },
            }),
          }),
      });
      activeHandles.push(handle);

      const baseUrl = `http://127.0.0.1:${handle.port}`;
      const dcrRes = await fetch(`${baseUrl}/oauth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          client_name: 'VS Code Live',
          redirect_uris: ['https://vscode.dev/redirect'],
        }),
      });
      expect(dcrRes.status).toBe(201);
      const { client_id: clientId } = (await dcrRes.json()) as { client_id: string };

      const authRes = await fetch(
        buildAuthorizeUrl(baseUrl, {
          client_id: clientId,
          redirect_uri: 'https://vscode.dev/redirect',
          resource: 'https://staging.example.com/fiainvest/mcp',
          state: 'live_state_sso',
        }),
      );
      expect(authRes.status).toBe(200);
      const csrf1 = findSetCookie(authRes, 'mcphub_csrf').value;

      const loginRes = await fetch(`${baseUrl}/oauth/authorize/login`, {
        method: 'POST',
        redirect: 'manual',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_csrf=${csrf1}`,
        },
        body: buildOAuthFormParams(csrf1, {
          client_id: clientId,
          redirect_uri: 'https://vscode.dev/redirect',
          resource: 'https://staging.example.com/fiainvest/mcp',
          state: 'live_state_sso',
          email: 'live@example.com',
          password: 'live-password',
        }).toString(),
      });
      expect(loginRes.status).toBe(302);
      const sessionVal = findSetCookie(loginRes, 'mcphub_session').value;
      const code1 = new URL(loginRes.headers.get('location')!).searchParams.get('code')!;

      const tokenRes = await fetch(`${baseUrl}/oauth/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: clientId,
          redirect_uri: 'https://vscode.dev/redirect',
          code: code1,
          code_verifier: TEST_VERIFIER,
          resource: 'https://staging.example.com/fiainvest/mcp',
        }).toString(),
      });
      expect(tokenRes.status).toBe(200);

      // Re-authorize with active session -> 1-click consent
      const consentRes = await fetch(
        buildAuthorizeUrl(baseUrl, {
          client_id: clientId,
          redirect_uri: 'https://vscode.dev/redirect',
          resource: 'https://staging.example.com/fiainvest/mcp',
          state: 'live_state_consent',
        }),
        { headers: { cookie: `mcphub_session=${sessionVal}` } },
      );
      expect(consentRes.status).toBe(200);
      const consentHtml = await consentRes.text();
      expect(consentHtml).toContain('Autorizar Acesso');
    });

    it('keeps consent-ui.ts and consent-routes.ts free of node:*, process.env, Buffer, and v8 ignore comments', () => {
      for (const relPath of ['../src/oauth/consent-ui.ts', '../src/oauth/consent-routes.ts']) {
        const filePath = fileURLToPath(new URL(relPath, import.meta.url));
        const source = readFileSync(filePath, 'utf8');

        expect(source).not.toMatch(/['"]node:[^'"]+['"]/);
        expect(source).not.toMatch(/\bprocess\.env\b/);
        expect(source).not.toMatch(/\bBuffer\b/);
        expect(source).not.toMatch(/v8\s+ignore/);
      }
    });
  });

  describe('supplementary coverage for consent-ui and consent-routes branches', () => {
    it('renders default scope badge, optional field attributes, and clientId fallback when clientName is omitted', async () => {
      const storage = await createTestStorage();
      const dcrRes = await createApp({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: SYNTHETIC_KEY_HEX,
      }).request(`${APP_BASE_URL}/oauth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          redirect_uris: ['https://vscode.dev/redirect'],
        }),
      });
      expect(dcrRes.status).toBe(201);
      const { client_id: clientId } = (await dcrRes.json()) as { client_id: string };

      const customPrompt: PluginLoginPrompt = {
        title: 'Conectar Sem Descrição',
        fields: [
          {
            name: 'token',
            label: 'Token',
            type: 'text',
            required: false,
            placeholder: 'cole-aqui',
            helpText: 'Opcional para modo leitura',
          },
        ],
        submitLabel: 'Continuar',
      };

      const app = createApp({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: SYNTHETIC_KEY_HEX,
        defaultPluginSlug: 'fiainvest',
        resolvePluginAuth: () => ({
          loginPrompt: customPrompt,
          validateUpstream: async () => ({
            valid: true,
            upstreamAccountId: 'acct_fallback',
            credentials: { mode: 'ro' },
          }),
        }),
      });

      const loginView = await app.request(
        buildAuthorizeUrl(APP_BASE_URL, {
          client_id: clientId,
          redirect_uri: 'https://vscode.dev/redirect',
          scope: '',
          state: '',
        }).replace('&scope=&state=', ''),
      );
      expect(loginView.status).toBe(200);
      const loginHtml = await loginView.text();
      expect(loginHtml).toContain('Acesso padrão ao conector');
      expect(loginHtml).toContain('placeholder="cole-aqui"');
      expect(loginHtml).toContain('Opcional para modo leitura');
      expect(loginHtml).toContain('Continuar');
      expect(loginHtml).toContain(clientId);

      const csrf1 = findSetCookie(loginView, 'mcphub_csrf').value;
      const loginRes = await app.request(`${APP_BASE_URL}/oauth/authorize/login`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_csrf=${csrf1}`,
        },
        body: new URLSearchParams({
          csrf_token: csrf1,
          client_id: clientId,
          redirect_uri: 'https://vscode.dev/redirect',
          response_type: 'code',
          code_challenge: TEST_CHALLENGE,
          code_challenge_method: 'S256',
          resource: PLUGIN_RESOURCE,
          token: 'abc',
        }).toString(),
      });
      expect(loginRes.status).toBe(302);
      const sessionVal = findSetCookie(loginRes, 'mcphub_session').value;

      // Consent page with empty scope and no state
      const consentView = await app.request(
        `${APP_BASE_URL}/oauth/authorize?${new URLSearchParams({
          client_id: clientId,
          redirect_uri: 'https://vscode.dev/redirect',
          response_type: 'code',
          code_challenge: TEST_CHALLENGE,
          code_challenge_method: 'S256',
          resource: PLUGIN_RESOURCE,
        }).toString()}`,
        { headers: { cookie: `mcphub_session=${sessionVal}` } },
      );
      expect(consentView.status).toBe(200);
      expect(await consentView.text()).toContain('Acesso padrão ao conector');
    });

    it('returns 503 for missing appBaseUrl, encryptionMasterKey, or loginVerifier', async () => {
      const appNoBase = new Hono();
      registerSsoConsentRoutes(appNoBase, {});
      const noBaseRes = await appNoBase.request(`${APP_BASE_URL}/oauth/authorize/consent`, {
        method: 'POST',
      });
      expect(noBaseRes.status).toBe(503);

      const storage = await createTestStorage();
      const appNoKey = new Hono();
      registerSsoConsentRoutes(appNoKey, {
        appBaseUrl: APP_BASE_URL,
        storage,
        defaultPluginSlug: 'fiainvest',
      });
      const noKeyRes = await appNoKey.request(`${APP_BASE_URL}/oauth/authorize/login`, {
        method: 'POST',
      });
      expect(noKeyRes.status).toBe(503);

      const appNoVerifier = createApp({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: SYNTHETIC_KEY_HEX,
        cimdFetch: makeClaudeCimdFetch(),
      });
      const validCsrf = 'v'.repeat(32);
      const noVerifierRes = await appNoVerifier.request(`${APP_BASE_URL}/oauth/authorize/login`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_csrf=${validCsrf}`,
        },
        body: buildOAuthFormParams(validCsrf, {
          email: 'a@b.com',
          password: 'pw',
        }).toString(),
      });
      expect(noVerifierRes.status).toBe(503);
    });

    it('handles form parsing errors, Phase 1/2 POST rejections, empty error fallback, and missing credential on consent', async () => {
      const storage = await createTestStorage();
      const app = createApp({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: SYNTHETIC_KEY_HEX,
        scopesSupported: ['portfolio:read'],
        cimdFetch: async (url) => {
          if (url.includes('boom')) {
            throw new Error('boom');
          }
          return makeClaudeCimdFetch()(url);
        },
        loginVerifier: async () => ({ valid: false, error: '' }),
      });
      const validCsrf = 'd'.repeat(32);

      // Wrong content-type -> 400
      const badCt = await app.request(`${APP_BASE_URL}/oauth/authorize/consent`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}',
      });
      expect(badCt.status).toBe(400);

      // Content-Length > 16 KB -> 413
      const bigCl = await app.request(`${APP_BASE_URL}/oauth/authorize/consent`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          'content-length': String(CONSENT_FORM_MAX_BYTES + 1),
        },
        body: 'a=1',
      });
      expect(bigCl.status).toBe(413);

      // Empty body (request.body === null) -> 400
      const emptyBody = await app.request(
        new Request(`${APP_BASE_URL}/oauth/authorize/consent`, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
        }),
      );
      expect(emptyBody.status).toBe(400);

      // Stream error -> 400
      const brokenStream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.error(new Error('stream broken'));
        },
      });
      const streamErr = await app.request(
        new Request(`${APP_BASE_URL}/oauth/authorize/consent`, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: brokenStream,
          duplex: 'half',
        } as RequestInit),
      );
      expect(streamErr.status).toBe(400);

      // Invalid UTF-8 -> 400
      const badUtf8 = await app.request(`${APP_BASE_URL}/oauth/authorize/consent`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new Uint8Array([0xff, 0xfe]),
      });
      expect(badUtf8.status).toBe(400);

      // Duplicate form key -> 400
      const dupKey = await app.request(`${APP_BASE_URL}/oauth/authorize/consent`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: 'csrf_token=a&csrf_token=b',
      });
      expect(dupKey.status).toBe(400);

      // Missing client_id / redirect_uri -> 400
      const missingClient = await app.request(`${APP_BASE_URL}/oauth/authorize/consent`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_csrf=${validCsrf}`,
        },
        body: new URLSearchParams({ csrf_token: validCsrf }).toString(),
      });
      expect(missingClient.status).toBe(400);

      // Unexpected error during client resolution -> 500
      vi.spyOn(storage, 'getOAuthClient').mockRejectedValueOnce(new Error('db down'));
      const errClient = await app.request(`${APP_BASE_URL}/oauth/authorize/consent`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_csrf=${validCsrf}`,
        },
        body: buildOAuthFormParams(validCsrf, {
          client_id: 'https://boom.example.com/client.json',
        }).toString(),
      });
      expect(errClient.status).toBe(500);

      // Phase 2 invalid state, missing/wrong response_type, invalid code_challenge, invalid resource, invalid scope
      const phase2InvalidCases: Array<Record<string, string>> = [
        { state: '' },
        { response_type: 'token' },
        { code_challenge: 'bad' },
        { resource: 'https://evil.example.com/fiainvest/mcp' },
        { scope: 'a'.repeat(1025) },
        { scope: 'unsupported:scope' },
      ];
      for (const override of phase2InvalidCases) {
        const res = await app.request(`${APP_BASE_URL}/oauth/authorize/consent`, {
          method: 'POST',
          headers: {
            'content-type': 'application/x-www-form-urlencoded',
            cookie: `mcphub_csrf=${validCsrf}`,
          },
          body: buildOAuthFormParams(validCsrf, override).toString(),
        });
        expect(res.status).toBe(302);
        expect(new URL(res.headers.get('location')!).searchParams.get('error')).toBeTruthy();
      }

      // Missing response_type key altogether -> 302 invalid_request
      const noRtParams = buildOAuthFormParams(validCsrf);
      noRtParams.delete('response_type');
      const noRtRes = await app.request(`${APP_BASE_URL}/oauth/authorize/consent`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_csrf=${validCsrf}`,
        },
        body: noRtParams.toString(),
      });
      expect(noRtRes.status).toBe(302);

      // Empty validation.error -> fallback 'Credenciais inválidas.'
      const emptyErrLogin = await app.request(`${APP_BASE_URL}/oauth/authorize/login`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_csrf=${validCsrf}`,
        },
        body: buildOAuthFormParams(validCsrf, {
          email: 'user@example.com',
          password: 'pw',
        }).toString(),
      });
      expect(emptyErrLogin.status).toBe(401);
      expect(await emptyErrLogin.text()).toContain('Credenciais inválidas.');

      // Active session but no credential for pluginSlug on POST /consent -> 303 to /oauth/authorize
      await storage.upsertUser({
        id: 'u_nocred',
        email: 'nocred@example.com',
        nowIso: '2026-12-01T10:00:00.000Z',
      });
      const rawSess = 'nocred_session_token_0123456789abcdef';
      await storage.createWebSession({
        cookieHash: await hashOpaqueToken(rawSess),
        userId: 'u_nocred',
        createdAt: '2026-12-01T10:00:00.000Z',
        expiresAt: '2027-02-01T10:00:00.000Z',
      });
      const noCredConsent = await app.request(`${APP_BASE_URL}/oauth/authorize/consent`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: `mcphub_session=${rawSess}; mcphub_csrf=${validCsrf}`,
        },
        body: buildOAuthFormParams(validCsrf, { decision: 'allow' }).toString(),
      });
      expect(noCredConsent.status).toBe(303);
      expect(noCredConsent.headers.get('location')!).toContain('/oauth/authorize?');
    });
  });
});

// Keep unused helper reference clean in strict TS
void createSsoAuthorizeHandler;
