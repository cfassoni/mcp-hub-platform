/// <reference types="node" />
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { MCP_SKILLS_EXTENSION_ID, createAesGcmCipher } from '@mcphub/core';
import {
  FIAINVEST_SKILL_NAMES,
  FIAINVEST_TOOL_NAMES,
  createFiaInvestPlugin,
  createUpstreamOriginGuard,
  type FiaInvestFetchFn,
} from '@mcphub/plugin-fiainvest';
import { createSqliteStorageDriver, type SqliteStorageDriver } from '@mcphub/storage-sqlite';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  MCP_PROTOCOL_VERSION_HEADER,
  MCP_SESSION_ID_HEADER,
  createApp,
  hashOpaqueToken,
  type CimdFetchFn,
  type GetSkillResult,
  type ListSkillsResult,
} from '../src/index.js';

const APP_BASE_URL = 'https://hub.example.com';
const PLUGIN_RESOURCE = 'https://hub.example.com/fiainvest/mcp';
const MASTER_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

const CLAUDE_CLIENT_ID = 'https://claude.ai/oauth/client-metadata.json';
const CLAUDE_REDIRECT = 'https://claude.ai/api/mcp/auth_callback';
const CHATGPT_CLIENT_ID = 'chatgpt';
const CHATGPT_REDIRECT = 'https://chatgpt.com/aip/g-test/oauth/callback';
const GEMINI_REDIRECT = 'https://gemini.google.com/oauth/callback';

// RFC 7636 Appendix B test vector
const TEST_VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const TEST_CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

interface RawSqliteStatement {
  all(): readonly Record<string, string | number | null>[];
}

interface RawSqliteDb {
  prepare(sql: string): RawSqliteStatement;
}

interface JsonRpcResponse {
  readonly jsonrpc: '2.0';
  readonly id: string | number | null;
  readonly result?: {
    readonly protocolVersion?: string;
    readonly serverInfo?: {
      readonly name: string;
      readonly version: string;
      readonly title?: string;
    };
    readonly tools?: ReadonlyArray<{ readonly name: string }>;
    readonly contents?: ReadonlyArray<{
      readonly uri: string;
      readonly mimeType?: string;
      readonly text?: string;
    }>;
    readonly isError?: boolean;
    readonly content?: ReadonlyArray<{ readonly type: string; readonly text?: string }>;
    readonly structuredContent?: unknown;
  };
  readonly error?: {
    readonly code: number;
    readonly message: string;
  };
}

const activeStorages: SqliteStorageDriver[] = [];

afterEach(async () => {
  while (activeStorages.length > 0) {
    const storage = activeStorages.pop();
    if (storage) {
      await storage.close();
    }
  }
});

function querySqliteRows(
  storage: SqliteStorageDriver,
  sql: string,
): readonly Record<string, string | number | null>[] {
  const internal = storage as unknown as { readonly db: RawSqliteDb };
  return internal.db.prepare(sql).all();
}

function loadFixture<T>(name: string): T {
  const path = fileURLToPath(
    new URL(`../../../plugins/fiainvest/test/fixtures/${name}`, import.meta.url),
  );
  return JSON.parse(readFileSync(path, 'utf8')) as T;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function createJwtWithExp(expSeconds: number, sub: string): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ sub, exp: expSeconds })).toString('base64url');
  return `${header}.${payload}.sig`;
}

function buildFixtureRouter(): Readonly<Record<string, unknown>> {
  return {
    '/api/wallet/wallets/simplified_list/': loadFixture('simplified-list.json'),
    '/api/wallet/current_positions/': loadFixture('current-positions.json'),
    '/api/wallet/account_open_options_positions/': loadFixture('account-open-options.json'),
    '/api/user/communications/': loadFixture('communications-unread.json'),
    '/api/user/accounts/': { results: [{ id: '1001' }] },
  };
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

function buildAuthorizeUrl(overrides: Readonly<Record<string, string>>): string {
  const url = new URL(`${APP_BASE_URL}/oauth/authorize`);
  const defaults: Record<string, string> = {
    response_type: 'code',
    code_challenge: TEST_CHALLENGE,
    code_challenge_method: 'S256',
    resource: PLUGIN_RESOURCE,
    scope: 'mcp',
    ...overrides,
  };
  for (const [k, v] of Object.entries(defaults)) {
    url.searchParams.set(k, v);
  }
  return url.toString();
}

async function exchangeAuthCode(
  app: ReturnType<typeof createApp>,
  params: {
    readonly clientId: string;
    readonly redirectUri: string;
    readonly code: string;
  },
): Promise<string> {
  const tokenRes = await app.request(`${APP_BASE_URL}/oauth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: params.clientId,
      redirect_uri: params.redirectUri,
      code: params.code,
      code_verifier: TEST_VERIFIER,
      resource: PLUGIN_RESOURCE,
    }).toString(),
  });
  expect(tokenRes.status).toBe(200);
  const tokenJson = (await tokenRes.json()) as { access_token: string; token_type: string };
  expect(tokenJson.token_type).toBe('Bearer');
  expect(tokenJson.access_token.length).toBeGreaterThan(16);
  return tokenJson.access_token;
}

async function authorizeViaConsent(
  app: ReturnType<typeof createApp>,
  sessionCookieValue: string,
  params: {
    readonly clientId: string;
    readonly redirectUri: string;
    readonly state: string;
  },
): Promise<{ readonly code: string; readonly token: string }> {
  const consentViewRes = await app.request(
    buildAuthorizeUrl({
      client_id: params.clientId,
      redirect_uri: params.redirectUri,
      state: params.state,
    }),
    {
      headers: { cookie: `mcphub_session=${sessionCookieValue}` },
    },
  );
  expect(consentViewRes.status).toBe(200);
  const csrfCookie = findSetCookie(consentViewRes, 'mcphub_csrf');
  const consentHtml = await consentViewRes.text();
  expect(consentHtml).toContain('action="/oauth/authorize/consent"');
  expect(consentHtml).toContain('Autorizar Acesso');
  expect(consentHtml).not.toContain('name="password"');
  const csrfToken = extractCsrfFromHtml(consentHtml);

  const allowRes = await app.request(`${APP_BASE_URL}/oauth/authorize/consent`, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      cookie: `mcphub_session=${sessionCookieValue}; mcphub_csrf=${csrfCookie.value}`,
    },
    body: new URLSearchParams({
      csrf_token: csrfToken,
      client_id: params.clientId,
      redirect_uri: params.redirectUri,
      response_type: 'code',
      code_challenge: TEST_CHALLENGE,
      code_challenge_method: 'S256',
      resource: PLUGIN_RESOURCE,
      scope: 'mcp',
      state: params.state,
      decision: 'allow',
    }).toString(),
  });
  expect([302, 303]).toContain(allowRes.status);
  const redirect = new URL(allowRes.headers.get('location')!);
  expect(`${redirect.origin}${redirect.pathname}`).toBe(params.redirectUri);
  expect(redirect.searchParams.get('state')).toBe(params.state);
  const code = redirect.searchParams.get('code')!;
  expect(code.length).toBeGreaterThan(16);

  const token = await exchangeAuthCode(app, {
    clientId: params.clientId,
    redirectUri: params.redirectUri,
    code,
  });
  return { code, token };
}

async function mcpPost(
  app: ReturnType<typeof createApp>,
  bearerToken: string,
  body: unknown,
  sessionId?: string,
): Promise<{
  readonly status: number;
  readonly headers: Headers;
  readonly json: JsonRpcResponse;
}> {
  const headers: Record<string, string> = {
    origin: APP_BASE_URL,
    authorization: `Bearer ${bearerToken}`,
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
  };
  if (sessionId !== undefined) {
    headers[MCP_SESSION_ID_HEADER] = sessionId;
    headers[MCP_PROTOCOL_VERSION_HEADER] = '2026-07-28';
  }
  const res = await app.request('/fiainvest/mcp', {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
  });
  const text = await res.text();
  const json = text.length > 0 ? (JSON.parse(text) as JsonRpcResponse) : ({} as JsonRpcResponse);
  return { status: res.status, headers: res.headers, json };
}

describe('TSK-06.3 Multi-Client Triad Homologation E2E (Claude CIMD + ChatGPT Static + Gemini DCR)', () => {
  it('validates discovery, 401 challenge, 1-click SSO across triad, Streamable HTTP 2026-07-28, and cross-client/tenant isolation', async () => {
    const storage = createSqliteStorageDriver({ filename: ':memory:' });
    await storage.migrate();
    activeStorages.push(storage);

    const fixtures = buildFixtureRouter();
    const accessJwtA = createJwtWithExp(2_000_000_000, 'acct-a');
    const accessJwtB = createJwtWithExp(2_000_000_000, 'acct-b');

    const upstreamFetch = vi.fn<FiaInvestFetchFn>(async (input, init) => {
      const url = new URL(
        typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
      );
      if (url.pathname === '/api/auth/login/' && init?.method === 'POST') {
        const parsed = JSON.parse(String(init.body ?? '{}')) as {
          email?: string;
          password?: string;
        };
        if (parsed.email === 'investidor@example.com' && parsed.password === 'senha-segura-123') {
          return jsonResponse({
            access: accessJwtA,
            refresh: 'refresh-a',
            user: { id: 'acct-a', email: parsed.email },
          });
        }
        if (parsed.email === 'investidor-b@example.com' && parsed.password === 'senha-b-123') {
          return jsonResponse({
            access: accessJwtB,
            refresh: 'refresh-b',
            user: { id: 'acct-b', email: parsed.email },
          });
        }
        return jsonResponse({ detail: 'Invalid credentials' }, 401);
      }

      const data = fixtures[url.pathname];
      return data !== undefined ? jsonResponse(data) : jsonResponse({ detail: 'Not found' }, 404);
    });

    const cimdFetch = vi.fn<CimdFetchFn>(async (input) => {
      const url = typeof input === 'string' ? input : String(input);
      if (url === CLAUDE_CLIENT_ID) {
        return jsonResponse({
          client_id: CLAUDE_CLIENT_ID,
          client_name: 'Claude',
          redirect_uris: [CLAUDE_REDIRECT],
          token_endpoint_auth_method: 'none',
        });
      }
      return jsonResponse({ error: 'not_found' }, 404);
    });

    const originGuard = createUpstreamOriginGuard({
      maxConcurrency: 1,
      minDelayMs: 0,
      maxDelayMs: 0,
      sleep: () => Promise.resolve(),
    });

    const plugin = createFiaInvestPlugin({
      fetchFn: upstreamFetch,
      originGuard,
    });

    const app = createApp({
      appBaseUrl: APP_BASE_URL,
      storage,
      encryptionMasterKey: MASTER_KEY,
      plugins: [plugin],
      cimdFetch,
      streamableHttp: true,
    });

    // -------------------------------------------------------------------------
    // Scenario 1: Ratified Discovery & Canonical 401 Challenge
    // -------------------------------------------------------------------------
    const prmRes = await app.request(`${APP_BASE_URL}/.well-known/oauth-protected-resource`);
    expect(prmRes.status).toBe(200);
    await expect(prmRes.json()).resolves.toMatchObject({
      resource: APP_BASE_URL,
      authorization_servers: [APP_BASE_URL],
      bearer_methods_supported: ['header'],
    });

    const asRes = await app.request(`${APP_BASE_URL}/.well-known/oauth-authorization-server`);
    expect(asRes.status).toBe(200);
    await expect(asRes.json()).resolves.toMatchObject({
      issuer: APP_BASE_URL,
      authorization_endpoint: `${APP_BASE_URL}/oauth/authorize`,
      token_endpoint: `${APP_BASE_URL}/oauth/token`,
      registration_endpoint: `${APP_BASE_URL}/oauth/register`,
      token_endpoint_auth_methods_supported: ['none'],
      code_challenge_methods_supported: ['S256'],
      client_id_metadata_document_supported: true,
    });

    const challengeRes = await app.request(`${APP_BASE_URL}/fiainvest/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
    });
    expect(challengeRes.status).toBe(401);
    expect(challengeRes.headers.get('www-authenticate')).toBe(
      `Bearer resource_metadata="${APP_BASE_URL}/.well-known/oauth-protected-resource"`,
    );

    // -------------------------------------------------------------------------
    // Scenario 2: Full OAuth 2.1 + PKCE S256 + mcphub_session 1-Click SSO
    // -------------------------------------------------------------------------
    // 2a. Claude (cimd) -> upstream login -> mcphub_session -> code -> T_claude
    const claudeAuthRes = await app.request(
      buildAuthorizeUrl({
        client_id: CLAUDE_CLIENT_ID,
        redirect_uri: CLAUDE_REDIRECT,
        state: 'claude_state_1',
      }),
    );
    expect(claudeAuthRes.status).toBe(200);
    const claudeCsrfCookie = findSetCookie(claudeAuthRes, 'mcphub_csrf');
    const claudeLoginHtml = await claudeAuthRes.text();
    expect(claudeLoginHtml).toContain('Conectar sua conta FIA Invest');
    expect(claudeLoginHtml).toContain('action="/oauth/authorize/login"');
    const claudeCsrfToken = extractCsrfFromHtml(claudeLoginHtml);

    const claudeLoginPost = await app.request(`${APP_BASE_URL}/oauth/authorize/login`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: `mcphub_csrf=${claudeCsrfCookie.value}`,
      },
      body: new URLSearchParams({
        csrf_token: claudeCsrfToken,
        client_id: CLAUDE_CLIENT_ID,
        redirect_uri: CLAUDE_REDIRECT,
        response_type: 'code',
        code_challenge: TEST_CHALLENGE,
        code_challenge_method: 'S256',
        resource: PLUGIN_RESOURCE,
        scope: 'mcp',
        state: 'claude_state_1',
        email: 'investidor@example.com',
        password: 'senha-segura-123',
      }).toString(),
    });
    expect([302, 303]).toContain(claudeLoginPost.status);
    const sessionCookie = findSetCookie(claudeLoginPost, 'mcphub_session');
    expect(sessionCookie.raw).toContain('HttpOnly');
    expect(sessionCookie.raw).toContain('Secure');
    expect(sessionCookie.raw).toContain('SameSite=Lax');
    expect(sessionCookie.raw).not.toMatch(/Domain=/i);

    const claudeRedirect = new URL(claudeLoginPost.headers.get('location')!);
    expect(`${claudeRedirect.origin}${claudeRedirect.pathname}`).toBe(CLAUDE_REDIRECT);
    expect(claudeRedirect.searchParams.get('state')).toBe('claude_state_1');
    const claudeCode1 = claudeRedirect.searchParams.get('code')!;
    const tClaude1 = await exchangeAuthCode(app, {
      clientId: CLAUDE_CLIENT_ID,
      redirectUri: CLAUDE_REDIRECT,
      code: claudeCode1,
    });

    // 2b. ChatGPT (static) reuses mcphub_session -> 1-click consent -> T_chatgpt
    const { code: chatgptCode, token: tChatgpt } = await authorizeViaConsent(
      app,
      sessionCookie.value,
      {
        clientId: CHATGPT_CLIENT_ID,
        redirectUri: CHATGPT_REDIRECT,
        state: 'chatgpt_state_1',
      },
    );

    // 2c. Gemini (dcr) + 2048-char state reuses mcphub_session -> 1-click consent -> T_gemini
    const dcrRes = await app.request(`${APP_BASE_URL}/oauth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Gemini',
        redirect_uris: [GEMINI_REDIRECT],
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code'],
        response_types: ['code'],
      }),
    });
    expect(dcrRes.status).toBe(201);
    const dcrBody = (await dcrRes.json()) as { client_id: string };
    expect(dcrBody.client_id.length).toBeGreaterThan(8);

    const longGeminiState = 'g'.repeat(2048);
    const { code: geminiCode, token: tGemini } = await authorizeViaConsent(
      app,
      sessionCookie.value,
      {
        clientId: dcrBody.client_id,
        redirectUri: GEMINI_REDIRECT,
        state: longGeminiState,
      },
    );

    // -------------------------------------------------------------------------
    // Scenario 3: Streamable HTTP (2026-07-28) Execution Across the Triad
    // -------------------------------------------------------------------------
    const sessionsByClient = new Map<string, string>();
    for (const [clientName, token] of [
      ['claude', tClaude1],
      ['chatgpt', tChatgpt],
      ['gemini', tGemini],
    ] as const) {
      const initRes = await mcpPost(app, token, {
        jsonrpc: '2.0',
        id: `init-${clientName}`,
        method: 'initialize',
        params: {
          protocolVersion: '2026-07-28',
          capabilities: {},
          clientInfo: { name: clientName, version: '1.0.0' },
        },
      });
      expect(initRes.status).toBe(200);
      expect(initRes.headers.get(MCP_PROTOCOL_VERSION_HEADER)).toBe('2026-07-28');
      const sessionId = initRes.headers.get(MCP_SESSION_ID_HEADER);
      expect(sessionId).toBeTruthy();
      expect(initRes.json.result?.protocolVersion).toBe('2026-07-28');
      expect(initRes.json.result?.serverInfo).toMatchObject({
        name: 'fiainvest',
        title: 'FIA Invest',
      });
      sessionsByClient.set(clientName, sessionId!);

      const notifRes = await mcpPost(
        app,
        token,
        { jsonrpc: '2.0', method: 'notifications/initialized' },
        sessionId!,
      );
      expect(notifRes.status).toBe(202);

      const listRes = await mcpPost(
        app,
        token,
        { jsonrpc: '2.0', id: `list-${clientName}`, method: 'tools/list', params: {} },
        sessionId!,
      );
      expect(listRes.status).toBe(200);
      expect(listRes.json.result?.tools?.map((t) => t.name)).toEqual([...FIAINVEST_TOOL_NAMES]);

      const readRes = await mcpPost(
        app,
        token,
        {
          jsonrpc: '2.0',
          id: `read-${clientName}`,
          method: 'resources/read',
          params: { uri: 'fiainvest://carteiras/posicoes' },
        },
        sessionId!,
      );
      expect(readRes.status).toBe(200);
      const resourceContent = readRes.json.result?.contents?.[0];
      expect(resourceContent?.mimeType).toBe('application/json');
      expect(JSON.parse(resourceContent!.text!)).toEqual({
        simplified_list: fixtures['/api/wallet/wallets/simplified_list/'],
        current_positions: fixtures['/api/wallet/current_positions/'],
        account_open_options_positions: fixtures['/api/wallet/account_open_options_positions/'],
      });

      const callRes = await mcpPost(
        app,
        token,
        {
          jsonrpc: '2.0',
          id: `call-${clientName}`,
          method: 'tools/call',
          params: { name: 'consultar_posicoes_carteira', arguments: {} },
        },
        sessionId!,
      );
      expect(callRes.status).toBe(200);
      expect(callRes.json.result?.isError).toBeUndefined();
      expect(callRes.json.result?.structuredContent).toEqual({
        mode: 'account',
        simplified_list: fixtures['/api/wallet/wallets/simplified_list/'],
        current_positions: fixtures['/api/wallet/current_positions/'],
        account_open_options_positions: fixtures['/api/wallet/account_open_options_positions/'],
      });
    }

    // -------------------------------------------------------------------------
    // Scenario 4: Cross-Client Token Isolation, Rotation & Persistence Hygiene
    // -------------------------------------------------------------------------
    // Re-authorize (user_a, claude_client_id) -> revokes T_claude1, keeps T_chatgpt & T_gemini active
    const { code: claudeCode2, token: tClaude2 } = await authorizeViaConsent(
      app,
      sessionCookie.value,
      {
        clientId: CLAUDE_CLIENT_ID,
        redirectUri: CLAUDE_REDIRECT,
        state: 'claude_state_2',
      },
    );
    expect(tClaude2).not.toBe(tClaude1);

    const revokedClaudeRes = await mcpPost(
      app,
      tClaude1,
      {
        jsonrpc: '2.0',
        id: 'revoked-claude',
        method: 'tools/call',
        params: { name: 'consultar_notificacoes', arguments: {} },
      },
      sessionsByClient.get('claude')!,
    );
    expect(revokedClaudeRes.status).toBe(401);

    for (const [clientName, token] of [
      ['claude-rotated', tClaude2],
      ['chatgpt', tChatgpt],
      ['gemini', tGemini],
    ] as const) {
      const sessionKey = clientName === 'claude-rotated' ? 'claude' : clientName;
      const okRes = await mcpPost(
        app,
        token,
        {
          jsonrpc: '2.0',
          id: `after-rotate-${clientName}`,
          method: 'tools/call',
          params: { name: 'consultar_notificacoes', arguments: {} },
        },
        sessionsByClient.get(sessionKey)!,
      );
      expect(okRes.status).toBe(200);
      expect(okRes.json.result?.isError).toBeUndefined();
      expect(okRes.json.result?.structuredContent).toEqual(fixtures['/api/user/communications/']);
    }

    // Cross-user Mcp-Session-Id isolation: user_b's token cannot use user_a's Mcp-Session-Id
    const userBLoginPage = await app.request(
      buildAuthorizeUrl({
        client_id: CHATGPT_CLIENT_ID,
        redirect_uri: CHATGPT_REDIRECT,
        state: 'user_b_state',
      }),
    );
    const userBCsrfCookie = findSetCookie(userBLoginPage, 'mcphub_csrf');
    const userBCsrfToken = extractCsrfFromHtml(await userBLoginPage.text());
    const userBLoginPost = await app.request(`${APP_BASE_URL}/oauth/authorize/login`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: `mcphub_csrf=${userBCsrfCookie.value}`,
      },
      body: new URLSearchParams({
        csrf_token: userBCsrfToken,
        client_id: CHATGPT_CLIENT_ID,
        redirect_uri: CHATGPT_REDIRECT,
        response_type: 'code',
        code_challenge: TEST_CHALLENGE,
        code_challenge_method: 'S256',
        resource: PLUGIN_RESOURCE,
        scope: 'mcp',
        state: 'user_b_state',
        email: 'investidor-b@example.com',
        password: 'senha-b-123',
      }).toString(),
    });
    const userBCode = new URL(userBLoginPost.headers.get('location')!).searchParams.get('code')!;
    const tUserB = await exchangeAuthCode(app, {
      clientId: CHATGPT_CLIENT_ID,
      redirectUri: CHATGPT_REDIRECT,
      code: userBCode,
    });

    const crossUserRes = await mcpPost(
      app,
      tUserB,
      { jsonrpc: '2.0', id: 'cross-user', method: 'tools/list', params: {} },
      sessionsByClient.get('claude')!,
    );
    expect([401, 403, 404]).toContain(crossUserRes.status);

    // Direct SQLite persistence hygiene inspection
    const tokenRows = querySqliteRows(storage, 'SELECT token_hash, revoked_at FROM oauth_tokens');
    expect(tokenRows).toHaveLength(5);
    const tokenHashes = tokenRows.map((r) => String(r['token_hash']));
    for (const rawToken of [tClaude1, tClaude2, tChatgpt, tGemini, tUserB]) {
      expect(tokenHashes).not.toContain(rawToken);
      expect(tokenHashes).toContain(await hashOpaqueToken(rawToken));
    }

    const authCodeRows = querySqliteRows(
      storage,
      'SELECT code_hash, used_at FROM oauth_auth_codes',
    );
    expect(authCodeRows).toHaveLength(5);
    const codeHashes = authCodeRows.map((r) => String(r['code_hash']));
    for (const rawCode of [claudeCode1, chatgptCode, geminiCode, claudeCode2, userBCode]) {
      expect(codeHashes).not.toContain(rawCode);
      expect(codeHashes).toContain(await hashOpaqueToken(rawCode));
    }
    expect(authCodeRows.every((r) => typeof r['used_at'] === 'string')).toBe(true);

    const sessionRows = querySqliteRows(storage, 'SELECT cookie_hash FROM web_sessions');
    const sessionHashes = sessionRows.map((r) => String(r['cookie_hash']));
    expect(sessionHashes).not.toContain(sessionCookie.value);
    expect(sessionHashes).toContain(await hashOpaqueToken(sessionCookie.value));

    const userA = await storage.getUserByEmail('investidor@example.com');
    expect(userA).not.toBeNull();
    const credRows = querySqliteRows(
      storage,
      `SELECT ciphertext, iv, auth_tag FROM user_credentials WHERE user_id = '${userA!.id}'`,
    );
    expect(credRows).toHaveLength(1);
    const rawCiphertext = String(credRows[0]!['ciphertext']);
    expect(rawCiphertext).not.toContain('senha-segura-123');
    expect(rawCiphertext).not.toContain(accessJwtA);
    expect(rawCiphertext).not.toContain('refresh-a');

    const storedCred = await storage.getUserCredential(userA!.id, 'fiainvest');
    expect(storedCred).not.toBeNull();
    const cipher = await createAesGcmCipher({ masterKey: MASTER_KEY });
    const decrypted = await cipher.decryptJson(storedCred!.encryptedPayload, {
      aad: `${userA!.id}:fiainvest`,
    });
    expect(decrypted).toEqual({
      access: accessJwtA,
      refresh: 'refresh-a',
    });
  });

  it('executes SEP-2640 skills flow (initialize -> skills/list -> skills/get -> resources/read) on FIA Invest with zero upstream fetches', async () => {
    const storage = createSqliteStorageDriver({ filename: ':memory:' });
    await storage.migrate();
    activeStorages.push(storage);

    const accessJwt = createJwtWithExp(2_000_000_000, 'acct-skills');
    const upstreamFetch = vi.fn<FiaInvestFetchFn>(async (input, init) => {
      const url = new URL(
        typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
      );
      if (url.pathname === '/api/auth/login/' && init?.method === 'POST') {
        return jsonResponse({
          access: accessJwt,
          refresh: 'refresh-skills',
          user: { id: 'acct-skills', email: 'skills@example.com' },
        });
      }
      return jsonResponse({ detail: 'Unexpected upstream call' }, 500);
    });

    const plugin = createFiaInvestPlugin({
      fetchFn: upstreamFetch,
      originGuard: createUpstreamOriginGuard({
        maxConcurrency: 1,
        minDelayMs: 0,
        maxDelayMs: 0,
        sleep: () => Promise.resolve(),
      }),
    });

    const app = createApp({
      appBaseUrl: APP_BASE_URL,
      storage,
      encryptionMasterKey: MASTER_KEY,
      plugins: [plugin],
      streamableHttp: true,
    });

    // OAuth 2.1 login to obtain Bearer token
    const authRes = await app.request(
      buildAuthorizeUrl({
        client_id: CHATGPT_CLIENT_ID,
        redirect_uri: CHATGPT_REDIRECT,
        state: 'skills_e2e_state',
      }),
    );
    const csrfCookie = findSetCookie(authRes, 'mcphub_csrf');
    const csrfToken = extractCsrfFromHtml(await authRes.text());
    const loginPost = await app.request(`${APP_BASE_URL}/oauth/authorize/login`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: `mcphub_csrf=${csrfCookie.value}`,
      },
      body: new URLSearchParams({
        csrf_token: csrfToken,
        client_id: CHATGPT_CLIENT_ID,
        redirect_uri: CHATGPT_REDIRECT,
        response_type: 'code',
        code_challenge: TEST_CHALLENGE,
        code_challenge_method: 'S256',
        resource: PLUGIN_RESOURCE,
        scope: 'mcp',
        state: 'skills_e2e_state',
        email: 'skills@example.com',
        password: 'senha-skills-123',
      }).toString(),
    });
    const code = new URL(loginPost.headers.get('location')!).searchParams.get('code')!;
    const bearerToken = await exchangeAuthCode(app, {
      clientId: CHATGPT_CLIENT_ID,
      redirectUri: CHATGPT_REDIRECT,
      code,
    });

    const callsAfterLogin = upstreamFetch.mock.calls.length;
    expect(callsAfterLogin).toBe(1);

    // 1. initialize -> capabilities.extensions['io.modelcontextprotocol/skills']
    const initRes = await mcpPost(app, bearerToken, {
      jsonrpc: '2.0',
      id: 'init-skills',
      method: 'initialize',
      params: {
        protocolVersion: '2026-07-28',
        capabilities: {},
        clientInfo: { name: 'chatgpt', version: '1.0.0' },
      },
    });
    expect(initRes.status).toBe(200);
    const sessionId = initRes.headers.get(MCP_SESSION_ID_HEADER)!;
    const initResult = initRes.json.result as unknown as {
      readonly capabilities: {
        readonly extensions?: Readonly<Record<string, unknown>>;
      };
    };
    expect(initResult.capabilities.extensions).toEqual({
      [MCP_SKILLS_EXTENSION_ID]: { directoryRead: false },
    });

    await mcpPost(
      app,
      bearerToken,
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      sessionId,
    );

    // 2. skills/list
    const listRes = await mcpPost(
      app,
      bearerToken,
      { jsonrpc: '2.0', id: 'skills-list', method: 'skills/list', params: {} },
      sessionId,
    );
    expect(listRes.status).toBe(200);
    const listResult = listRes.json.result as unknown as ListSkillsResult;
    expect(listResult.cacheScope).toBe('public');
    expect(listResult.skills.map((s) => s.frontmatter.name)).toEqual([...FIAINVEST_SKILL_NAMES]);

    // 3. skills/get
    const getRes = await mcpPost(
      app,
      bearerToken,
      {
        jsonrpc: '2.0',
        id: 'skills-get',
        method: 'skills/get',
        params: { uri: 'skill://fiainvest-rotina-diaria/SKILL.md' },
      },
      sessionId,
    );
    expect(getRes.status).toBe(200);
    const getResult = getRes.json.result as unknown as GetSkillResult;
    expect(getResult.skill.uri).toBe('skill://fiainvest-rotina-diaria/SKILL.md');
    const manifests = getResult.skill.resources;
    expect(manifests.map((m) => m.uri)).toEqual([
      'skill://fiainvest-rotina-diaria/SKILL.md',
      'skill://fiainvest-rotina-diaria/references/mapa-ferramentas.md',
    ]);

    // 4. resources/read for SKILL.md and supporting reference
    for (const targetUri of [
      'skill://fiainvest-rotina-diaria/SKILL.md',
      'skill://fiainvest-rotina-diaria/references/mapa-ferramentas.md',
    ]) {
      const manifest = manifests.find((m) => m.uri === targetUri)!;
      const readRes = await mcpPost(
        app,
        bearerToken,
        {
          jsonrpc: '2.0',
          id: `read-${targetUri}`,
          method: 'resources/read',
          params: { uri: targetUri },
        },
        sessionId,
      );
      expect(readRes.status).toBe(200);
      const content = readRes.json.result?.contents?.[0];
      expect(content?.uri).toBe(targetUri);
      expect(content?.mimeType).toBe('text/markdown');
      const text = content!.text!;
      expect(new TextEncoder().encode(text).byteLength).toBe(manifest.size);
      const digest = `sha256:${createHash('sha256').update(new TextEncoder().encode(text)).digest('hex')}`;
      expect(digest).toBe(manifest.digest);
    }

    // Zero additional upstream HTTP fetches during initialize/skills/list/skills/get/resources/read
    expect(upstreamFetch).toHaveBeenCalledTimes(callsAfterLogin);
  });
});
