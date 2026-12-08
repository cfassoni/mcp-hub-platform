/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { IStorageDriver } from '@mcphub/core';
import { createSqliteStorageDriver, type SqliteStorageDriver } from '@mcphub/storage-sqlite';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  DCR_MAX_CLIENT_NAME_LENGTH,
  DCR_MAX_PAYLOAD_BYTES,
  DCR_MAX_REDIRECT_URIS,
  DCR_MAX_SCOPE_LENGTH,
  DcrValidationError,
  createApp,
  validateDcrRegistrationRequest,
} from '../src/index.js';
import { createNodeGatewayServer, type NodeGatewayServerHandle } from '../src/node-server.js';

const SYNTHETIC_KEY_HEX = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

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

describe('DCR RFC 7591 validation', () => {
  it('validates minimal, deduplicated, and full public PKCE client registration payloads', () => {
    const minimal = validateDcrRegistrationRequest({
      redirect_uris: ['https://gemini.google.com/oauth/callback'],
    });

    expect(minimal).toEqual({
      redirectUris: ['https://gemini.google.com/oauth/callback'],
      grantTypes: ['authorization_code'],
      responseTypes: ['code'],
      tokenEndpointAuthMethod: 'none',
    });

    const full = validateDcrRegistrationRequest({
      redirect_uris: [
        'https://vscode.dev/redirect',
        'http://localhost:8080/callback',
        'https://vscode.dev/redirect',
        'http://127.0.0.1:4321/cb',
        'http://[::1]:9000/cb',
      ],
      client_name: '  VS Code MCP Client  ',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      scope: 'portfolio:read orders:simulate',
      logo_uri: 'https://vscode.dev/logo.png',
      software_id: 'vscode-mcp',
      contacts: ['security@example.com'],
    });

    expect(full).toEqual({
      redirectUris: [
        'https://vscode.dev/redirect',
        'http://localhost:8080/callback',
        'http://127.0.0.1:4321/cb',
        'http://[::1]:9000/cb',
      ],
      clientName: 'VS Code MCP Client',
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
      tokenEndpointAuthMethod: 'none',
      scope: 'portfolio:read orders:simulate',
    });

    const reorderedGrantTypes = validateDcrRegistrationRequest({
      redirect_uris: ['https://vscode.dev/redirect'],
      grant_types: ['refresh_token', 'authorization_code', 'refresh_token'],
    });
    expect(reorderedGrantTypes.grantTypes).toEqual(['authorization_code', 'refresh_token']);
  });

  it('rejects non-object payloads with invalid_client_metadata', () => {
    for (const invalid of [null, 'string', 42, []]) {
      expect(() => validateDcrRegistrationRequest(invalid)).toThrow(DcrValidationError);
      try {
        validateDcrRegistrationRequest(invalid);
      } catch (error) {
        expect((error as DcrValidationError).code).toBe('invalid_client_metadata');
      }
    }
  });

  it('rejects invalid redirect_uris with invalid_redirect_uri', () => {
    const tooManyUris = Array.from(
      { length: DCR_MAX_REDIRECT_URIS + 1 },
      (_, idx) => `https://client.example.com/cb/${idx}`,
    );

    const invalidCases: unknown[] = [
      {},
      { redirect_uris: [] },
      { redirect_uris: 'https://client.example.com/cb' },
      { redirect_uris: [123] },
      { redirect_uris: [''] },
      { redirect_uris: ['https://client.example.com/cb with spaces'] },
      { redirect_uris: ['https://client.example.com/cb\n'] },
      { redirect_uris: ['not-a-url'] },
      { redirect_uris: ['https://client.example.com/cb#fragment'] },
      { redirect_uris: ['https://user:pass@client.example.com/cb'] },
      { redirect_uris: ['http://evil.example.com/cb'] },
      { redirect_uris: ['vscode://vscode.authentication/cb'] },
      { redirect_uris: ['javascript:alert(1)'] },
      { redirect_uris: [`https://client.example.com/${'a'.repeat(2050)}`] },
      { redirect_uris: tooManyUris },
    ];

    for (const payload of invalidCases) {
      expect(() => validateDcrRegistrationRequest(payload)).toThrow(DcrValidationError);
      try {
        validateDcrRegistrationRequest(payload);
      } catch (error) {
        expect((error as DcrValidationError).code).toBe('invalid_redirect_uri');
      }
    }
  });

  it('rejects caller-supplied credentials and invalid client_name, grant_types, response_types, auth method, and scope', () => {
    const base = { redirect_uris: ['https://gemini.google.com/cb'] };

    const invalidCases: Record<string, unknown>[] = [
      { ...base, client_id: 'caller-chosen-id' },
      { ...base, client_secret: 'caller-chosen-secret' },
      { ...base, client_name: 123 },
      { ...base, client_name: '   ' },
      { ...base, client_name: 'bad\u0000name' },
      { ...base, client_name: 'x'.repeat(DCR_MAX_CLIENT_NAME_LENGTH + 1) },
      { ...base, grant_types: 'authorization_code' },
      { ...base, grant_types: [] },
      { ...base, grant_types: [123] },
      { ...base, grant_types: ['client_credentials'] },
      { ...base, grant_types: ['refresh_token'] },
      { ...base, grant_types: ['authorization_code', 'implicit'] },
      { ...base, response_types: 'code' },
      { ...base, response_types: [] },
      { ...base, response_types: [123] },
      { ...base, response_types: ['token'] },
      { ...base, response_types: ['code', 'id_token'] },
      { ...base, token_endpoint_auth_method: 'client_secret_post' },
      { ...base, token_endpoint_auth_method: 'client_secret_basic' },
      { ...base, scope: 123 },
      { ...base, scope: '' },
      { ...base, scope: 'a'.repeat(DCR_MAX_SCOPE_LENGTH + 1) },
      { ...base, scope: 'portfolio:read  orders:simulate' },
      { ...base, scope: 'bad"scope' },
    ];

    for (const payload of invalidCases) {
      expect(() => validateDcrRegistrationRequest(payload)).toThrow(DcrValidationError);
      try {
        validateDcrRegistrationRequest(payload);
      } catch (error) {
        expect((error as DcrValidationError).code).toBe('invalid_client_metadata');
      }
    }
  });
});

describe('POST /oauth/register endpoint', () => {
  it('fails closed with 503 when storage driver is unconfigured', async () => {
    const app = createApp();
    const res = await app.request('/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: ['https://gemini.google.com/cb'] }),
    });

    expect(res.status).toBe(503);
    expect(res.headers.get('cache-control')).toBe('no-store');
    await expect(res.json()).resolves.toEqual({
      error: 'server_misconfigured',
      error_description: 'Storage driver is not configured',
    });
  });

  it('rejects non-JSON Content-Type, empty/errored/malformed/non-UTF-8 bodies, and oversized payloads', async () => {
    const storage = await createTestStorage();
    const app = createApp({ storage });

    const wrongTypeWithBodyRes = await app.request('/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: JSON.stringify({ redirect_uris: ['https://gemini.google.com/cb'] }),
    });
    expect(wrongTypeWithBodyRes.status).toBe(400);
    expect(wrongTypeWithBodyRes.headers.get('cache-control')).toBe('no-store');
    await expect(wrongTypeWithBodyRes.json()).resolves.toMatchObject({
      error: 'invalid_client_metadata',
    });

    const wrongTypeNullBodyRes = await app.request('/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
    });
    expect(wrongTypeNullBodyRes.status).toBe(400);
    await expect(wrongTypeNullBodyRes.json()).resolves.toMatchObject({
      error: 'invalid_client_metadata',
    });

    const emptyBodyRes = await app.request('/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
    });
    expect(emptyBodyRes.status).toBe(400);
    expect(emptyBodyRes.headers.get('cache-control')).toBe('no-store');
    await expect(emptyBodyRes.json()).resolves.toMatchObject({
      error: 'invalid_client_metadata',
    });

    const malformedRes = await app.request('/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json; charset=utf-8' },
      body: '{not-valid-json',
    });
    expect(malformedRes.status).toBe(400);
    await expect(malformedRes.json()).resolves.toMatchObject({
      error: 'invalid_client_metadata',
    });

    const invalidUtf8Res = await app.request('/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: new Uint8Array([0xff, 0xfe]),
    });
    expect(invalidUtf8Res.status).toBe(400);
    await expect(invalidUtf8Res.json()).resolves.toMatchObject({
      error: 'invalid_client_metadata',
    });

    const erroredStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.error(new Error('stream interrupted'));
      },
    });
    const erroredStreamInit: RequestInit & { duplex: 'half' } = {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: erroredStream,
      duplex: 'half',
    };
    const erroredStreamRes = await app.request('/oauth/register', erroredStreamInit);
    expect(erroredStreamRes.status).toBe(400);
    await expect(erroredStreamRes.json()).resolves.toMatchObject({
      error: 'invalid_client_metadata',
    });

    const oversizedHeaderWithBodyRes = await app.request('/oauth/register', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'content-length': String(DCR_MAX_PAYLOAD_BYTES + 1),
      },
      body: '{}',
    });
    expect(oversizedHeaderWithBodyRes.status).toBe(413);
    expect(oversizedHeaderWithBodyRes.headers.get('cache-control')).toBe('no-store');
    await expect(oversizedHeaderWithBodyRes.json()).resolves.toMatchObject({
      error: 'invalid_client_metadata',
    });

    const oversizedHeaderNullBodyRes = await app.request('/oauth/register', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'content-length': String(DCR_MAX_PAYLOAD_BYTES + 1),
      },
    });
    expect(oversizedHeaderNullBodyRes.status).toBe(413);
    await expect(oversizedHeaderNullBodyRes.json()).resolves.toMatchObject({
      error: 'invalid_client_metadata',
    });

    const oversizedBody = JSON.stringify({
      redirect_uris: ['https://gemini.google.com/cb'],
      client_name: 'a'.repeat(DCR_MAX_PAYLOAD_BYTES + 100),
    });
    const oversizedBodyRes = await app.request('/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: oversizedBody,
    });
    expect(oversizedBodyRes.status).toBe(413);
    await expect(oversizedBodyRes.json()).resolves.toMatchObject({
      error: 'invalid_client_metadata',
    });
  });

  it('registers and persists a valid DCR client via IStorageDriver with deterministic timestamps', async () => {
    const storage = await createTestStorage();
    const app = createApp({
      storage,
      dcrOptions: { now: () => 1_700_000_000_500 },
    });

    const res = await app.request('/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        redirect_uris: ['https://gemini.google.com/oauth/cb', 'http://127.0.0.1:5173/cb'],
        client_name: 'Gemini Web',
        grant_types: ['authorization_code', 'refresh_token'],
        scope: 'portfolio:read',
      }),
    });

    expect(res.status).toBe(201);
    expect(res.headers.get('cache-control')).toBe('no-store');

    const body = (await res.json()) as {
      client_id: string;
      client_id_issued_at: number;
      redirect_uris: string[];
      grant_types: string[];
      response_types: string[];
      token_endpoint_auth_method: string;
      client_name: string;
      scope: string;
    };

    expect(body.client_id).toMatch(/^dcr_[0-9a-f-]{36}$/);
    expect(body.client_id_issued_at).toBe(1_700_000_000);
    expect(body.redirect_uris).toEqual([
      'https://gemini.google.com/oauth/cb',
      'http://127.0.0.1:5173/cb',
    ]);
    expect(body.grant_types).toEqual(['authorization_code', 'refresh_token']);
    expect(body.response_types).toEqual(['code']);
    expect(body.token_endpoint_auth_method).toBe('none');
    expect(body.client_name).toBe('Gemini Web');
    expect(body.scope).toBe('portfolio:read');

    const persisted = await storage.getOAuthClient(body.client_id);
    expect(persisted).toMatchObject({
      clientId: body.client_id,
      kind: 'dcr',
      clientName: 'Gemini Web',
      redirectUris: ['https://gemini.google.com/oauth/cb', 'http://127.0.0.1:5173/cb'],
      scope: 'portfolio:read',
      tokenEndpointAuthMethod: 'none',
    });
  });

  it('returns 500 server_error on client_id collision without overwriting existing clients or leaking storage errors', async () => {
    const storage = await createTestStorage();
    await storage.upsertOAuthClient({
      clientId: 'dcr_existing_client',
      kind: 'dcr',
      clientName: 'Original Client',
      redirectUris: ['https://original.example.com/cb'],
      tokenEndpointAuthMethod: 'none',
      nowIso: '2026-12-01T00:00:00.000Z',
    });

    const collisionApp = createApp({
      storage,
      dcrOptions: { generateClientId: () => 'dcr_existing_client' },
    });

    const collisionRes = await collisionApp.request('/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        redirect_uris: ['https://attacker.example.com/cb'],
        client_name: 'Overwriting Client',
      }),
    });
    expect(collisionRes.status).toBe(500);
    expect(collisionRes.headers.get('cache-control')).toBe('no-store');
    await expect(collisionRes.json()).resolves.toEqual({
      error: 'server_error',
      error_description: 'Failed to persist client registration',
    });

    const preserved = await storage.getOAuthClient('dcr_existing_client');
    expect(preserved?.clientName).toBe('Original Client');
    expect(preserved?.redirectUris).toEqual(['https://original.example.com/cb']);

    const failingStorage = {
      getOAuthClient: async () => null,
      upsertOAuthClient: async () => {
        throw new Error('SQLITE_BUSY: secret internal path /data/vault.db');
      },
    } as unknown as IStorageDriver;

    const failingApp = createApp({ storage: failingStorage });
    const failingRes = await failingApp.request('/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: ['https://gemini.google.com/cb'] }),
    });
    expect(failingRes.status).toBe(500);
    expect(failingRes.headers.get('cache-control')).toBe('no-store');
    await expect(failingRes.json()).resolves.toEqual({
      error: 'server_error',
      error_description: 'Failed to persist client registration',
    });
  });

  it('returns 400 invalid_redirect_uri for bad redirect_uris on POST /oauth/register', async () => {
    const storage = await createTestStorage();
    const app = createApp({ storage });

    const res = await app.request('/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        redirect_uris: ['http://attacker.example.com/cb'],
      }),
    });

    expect(res.status).toBe(400);
    expect(res.headers.get('cache-control')).toBe('no-store');
    await expect(res.json()).resolves.toMatchObject({
      error: 'invalid_redirect_uri',
    });
  });

  it('persists DCR clients over live Node.js 26 HTTP adapter', async () => {
    const handle = await createNodeGatewayServer({
      env: {
        HOST: '127.0.0.1',
        PORT: '0',
        APP_BASE_URL: 'https://staging.example.com',
        SQLITE_PATH: ':memory:',
        ENCRYPTION_MASTER_KEY: SYNTHETIC_KEY_HEX,
      },
    });
    activeHandles.push(handle);

    const res = await fetch(`http://127.0.0.1:${handle.port}/oauth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        redirect_uris: ['https://vscode.dev/redirect'],
      }),
    });

    expect(res.status).toBe(201);
    const body = (await res.json()) as { client_id: string };
    const stored = await handle.storage.getOAuthClient(body.client_id);
    expect(stored?.kind).toBe('dcr');
    expect(stored?.redirectUris).toEqual(['https://vscode.dev/redirect']);
  });

  it('logs sanitized metadata diagnostics on DCR rejection without exposing secrets', async () => {
    const storage = await createTestStorage();
    const app = createApp({ storage });
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});

    try {
      const res = await app.request('/oauth/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          redirect_uris: [123, 'not-a-valid-url', 'https://client.example.com/cb'],
          token_endpoint_auth_method: 'client_secret_basic',
          grant_types: ['authorization_code'],
          response_types: ['code'],
        }),
      });

      expect(res.status).toBe(400);
      expect(warnSpy).toHaveBeenCalledTimes(1);
      const logged = JSON.parse(warnSpy.mock.calls[0]?.[0] as string) as {
        event: string;
        status: number;
        error: string;
        metadata: {
          token_endpoint_auth_method: string;
          redirect_origins: string[];
          has_client_secret: boolean;
        };
      };
      expect(logged.event).toBe('oauth_dcr_rejected');
      expect(logged.status).toBe(400);
      expect(logged.metadata.token_endpoint_auth_method).toBe('client_secret_basic');
      expect(logged.metadata.redirect_origins).toEqual([
        'non-string',
        'invalid-url',
        'https://client.example.com',
      ]);
      expect(logged.metadata.has_client_secret).toBe(false);
    } finally {
      warnSpy.mockRestore();
    }
  });

  it('keeps oauth/dcr.ts free of node:*, process.env, Buffer, and v8 ignore comments', () => {
    const dcrPath = fileURLToPath(new URL('../src/oauth/dcr.ts', import.meta.url));
    const source = readFileSync(dcrPath, 'utf8');

    expect(source).not.toMatch(/['"]node:[^'"]+['"]/);
    expect(source).not.toMatch(/\bprocess\.env\b/);
    expect(source).not.toMatch(/\bBuffer\b/);
    expect(source).not.toMatch(/v8\s+ignore/);
  });
});
