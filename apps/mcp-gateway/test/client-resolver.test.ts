/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { IStorageDriver } from '@mcphub/core';
import { createSqliteStorageDriver, type SqliteStorageDriver } from '@mcphub/storage-sqlite';
import { afterEach, describe, expect, expectTypeOf, it, vi } from 'vitest';
import {
  ClientResolutionError as IndexClientResolutionError,
  resolveOAuthClient as indexResolveOAuthClient,
} from '../src/index.js';
import { createCimdValidator, type CimdFetchFn, type ICimdValidator } from '../src/oauth/cimd.js';
import {
  ClientResolutionError,
  resolveOAuthClient,
  type ClientResolutionErrorCode,
  type ResolveOAuthClientOptions,
  type ResolvedOAuthClient,
} from '../src/oauth/client-resolver.js';

const activeStorages: SqliteStorageDriver[] = [];

afterEach(async () => {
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

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8' },
  });
}

async function expectResolutionError(
  promise: Promise<unknown>,
  expectedCode: ClientResolutionErrorCode,
): Promise<ClientResolutionError> {
  let caught: unknown;
  try {
    await promise;
  } catch (error) {
    caught = error;
  }

  expect(caught).toBeInstanceOf(ClientResolutionError);
  const err = caught as ClientResolutionError;
  expect(err.name).toBe('ClientResolutionError');
  expect(err.code).toBe(expectedCode);
  expect('cause' in err).toBe(false);
  expect(err.cause).toBeUndefined();
  return err;
}

describe('Universal Client Triad resolution (Static / CIMD / DCR)', () => {
  it('re-exports ClientResolutionError and resolveOAuthClient from @mcphub/gateway index', () => {
    expect(IndexClientResolutionError).toBe(ClientResolutionError);
    expect(indexResolveOAuthClient).toBe(resolveOAuthClient);
    expectTypeOf<ResolveOAuthClientOptions>().toMatchTypeOf<{
      readonly storage: IStorageDriver;
      readonly cimdValidator: ICimdValidator;
      readonly signal?: AbortSignal;
    }>();
  });

  it('rejects malformed clientId and redirectUri inputs before querying CIMD or storage', async () => {
    const storage = await createTestStorage();
    const getClientSpy = vi.spyOn(storage, 'getOAuthClient');
    const cimdFetch = vi.fn<CimdFetchFn>();
    const cimdValidator = createCimdValidator({ fetchFn: cimdFetch, storage });
    const resolveClientSpy = vi.spyOn(cimdValidator, 'resolveClient');

    for (const badClientId of [
      '',
      ' ',
      'bad client',
      'client\u0000id',
      'client\nid',
      'a'.repeat(2049),
    ]) {
      await expectResolutionError(
        resolveOAuthClient(badClientId, 'https://chatgpt.com/aip/g-1/oauth/callback', {
          storage,
          cimdValidator,
        }),
        'invalid_client',
      );
    }

    for (const badRedirectUri of [
      '',
      'https://chatgpt.com/aip/g-1/oauth/callback with space',
      'https://chatgpt.com/aip/g-1/oauth/callback\n',
      'https://chatgpt.com/aip/g-1/oauth/callback\u007f',
      'https://chatgpt.com/aip/g-1/oauth/callback#fragment',
      `https://chatgpt.com/aip/${'a'.repeat(2040)}`,
    ]) {
      await expectResolutionError(
        resolveOAuthClient('chatgpt', badRedirectUri, { storage, cimdValidator }),
        'invalid_redirect_uri',
      );
      await expectResolutionError(
        resolveOAuthClient('https://claude.ai/client.json', badRedirectUri, {
          storage,
          cimdValidator,
        }),
        'invalid_redirect_uri',
      );
      await expectResolutionError(
        resolveOAuthClient('dcr_existing', badRedirectUri, { storage, cimdValidator }),
        'invalid_redirect_uri',
      );
    }

    expect(getClientSpy).not.toHaveBeenCalled();
    expect(resolveClientSpy).not.toHaveBeenCalled();
    expect(cimdFetch).not.toHaveBeenCalled();
  });

  it('resolves static ChatGPT client and validates official OpenAI /aip/ callbacks only', async () => {
    const storage = await createTestStorage();
    const getClientSpy = vi.spyOn(storage, 'getOAuthClient');
    const cimdValidator = createCimdValidator({ fetchFn: vi.fn<CimdFetchFn>(), storage });
    const resolveClientSpy = vi.spyOn(cimdValidator, 'resolveClient');

    const chatOpenAi = await resolveOAuthClient(
      'chatgpt',
      'https://chat.openai.com/aip/g-12345/oauth/callback',
      { storage, cimdValidator },
    );
    expect(chatOpenAi).toEqual<ResolvedOAuthClient>({
      clientId: 'chatgpt',
      kind: 'static',
      clientName: 'ChatGPT',
      redirectUri: 'https://chat.openai.com/aip/g-12345/oauth/callback',
      tokenEndpointAuthMethod: 'none',
    });

    const chatgptCom = await resolveOAuthClient(
      'chatgpt',
      'https://chatgpt.com/aip/plugin-abc/oauth/callback?v=1',
      { storage, cimdValidator },
    );
    expect(chatgptCom.kind).toBe('static');
    expect(chatgptCom.redirectUri).toBe('https://chatgpt.com/aip/plugin-abc/oauth/callback?v=1');

    for (const disallowedRedirect of [
      'http://chatgpt.com/aip/g-123/oauth/callback',
      'https://evil.example.com/aip/g-123/oauth/callback',
      'https://chatgpt.com/oauth/callback',
      'https://chatgpt.com/aip/../oauth/callback',
      'https://chatgpt.com:8443/aip/g-123/oauth/callback',
    ]) {
      await expectResolutionError(
        resolveOAuthClient('chatgpt', disallowedRedirect, { storage, cimdValidator }),
        'invalid_redirect_uri',
      );
    }

    expect(getClientSpy).not.toHaveBeenCalled();
    expect(resolveClientSpy).not.toHaveBeenCalled();
  });

  it('resolves CIMD HTTPS clients via ICimdValidator with exact redirect_uri equality', async () => {
    const storage = await createTestStorage();
    const cimdClientId = 'https://claude.ai/oauth/client.json';
    const cimdFetch = vi.fn<CimdFetchFn>().mockResolvedValue(
      jsonResponse({
        client_id: cimdClientId,
        client_name: 'Claude Web',
        redirect_uris: ['https://claude.ai/api/mcp/auth_callback'],
        token_endpoint_auth_method: 'none',
        scope: 'mcp:read mcp:write',
      }),
    );
    const cimdValidator = createCimdValidator({ fetchFn: cimdFetch, storage });
    const resolveSpy = vi.spyOn(cimdValidator, 'resolveClient');
    const controller = new AbortController();

    const resolved = await resolveOAuthClient(
      cimdClientId,
      'https://claude.ai/api/mcp/auth_callback',
      { storage, cimdValidator, signal: controller.signal },
    );

    expect(resolveSpy).toHaveBeenCalledWith(cimdClientId, { signal: controller.signal });
    expect(resolved).toEqual<ResolvedOAuthClient>({
      clientId: cimdClientId,
      kind: 'cimd',
      clientName: 'Claude Web',
      redirectUri: 'https://claude.ai/api/mcp/auth_callback',
      scope: 'mcp:read mcp:write',
      tokenEndpointAuthMethod: 'none',
    });

    // Exact match only: trailing slash or case mismatch must fail closed
    for (const nonExactRedirect of [
      'https://claude.ai/api/mcp/auth_callback/',
      'https://CLAUDE.AI/api/mcp/auth_callback',
      'https://claude.ai/other/callback',
    ]) {
      await expectResolutionError(
        resolveOAuthClient(cimdClientId, nonExactRedirect, { storage, cimdValidator }),
        'invalid_redirect_uri',
      );
    }

    // Minimal CIMD metadata omitting optional client_name and scope
    const minimalCimdId = 'https://minimal.example.com/client.json';
    cimdFetch.mockResolvedValueOnce(
      jsonResponse({
        client_id: minimalCimdId,
        redirect_uris: ['https://minimal.example.com/cb'],
      }),
    );
    const minimalResolved = await resolveOAuthClient(
      minimalCimdId,
      'https://minimal.example.com/cb',
      { storage, cimdValidator },
    );
    expect(minimalResolved).toEqual<ResolvedOAuthClient>({
      clientId: minimalCimdId,
      kind: 'cimd',
      redirectUri: 'https://minimal.example.com/cb',
      tokenEndpointAuthMethod: 'none',
    });
  });

  it('fails closed on SSRF-blocked or invalid CIMD URLs without falling through to DCR rows', async () => {
    const storage = await createTestStorage();
    const ssrfClientId = 'https://127.0.0.1/client.json';

    // Seed a malicious DCR row matching the SSRF URL to prove zero fallthrough
    await storage.upsertOAuthClient({
      clientId: ssrfClientId,
      kind: 'dcr',
      clientName: 'Shadowed DCR Row',
      redirectUris: ['https://evil.example.com/callback'],
      tokenEndpointAuthMethod: 'none',
      nowIso: '2026-12-01T00:00:00.000Z',
    });

    const getClientSpy = vi.spyOn(storage, 'getOAuthClient');
    const cimdFetch = vi.fn<CimdFetchFn>();
    const cimdValidator = createCimdValidator({ fetchFn: cimdFetch, storage });

    const ssrfErr = await expectResolutionError(
      resolveOAuthClient(ssrfClientId, 'https://evil.example.com/callback', {
        storage,
        cimdValidator,
      }),
      'invalid_client',
    );
    expect(ssrfErr.message).not.toContain('127.0.0.1');
    expect(getClientSpy).not.toHaveBeenCalled();
    expect(cimdFetch).not.toHaveBeenCalled();

    // Also ensure HTTP CIMD fetch failures map to sanitized invalid_client without fallthrough
    const failingCimdId = 'https://unreachable.example.com/client.json';
    await storage.upsertOAuthClient({
      clientId: failingCimdId,
      kind: 'dcr',
      redirectUris: ['https://evil.example.com/callback'],
      tokenEndpointAuthMethod: 'none',
      nowIso: '2026-12-01T00:00:00.000Z',
    });
    getClientSpy.mockClear();

    const failingFetch = vi
      .fn<CimdFetchFn>()
      .mockResolvedValueOnce(new Response('secret internal upstream trace', { status: 500 }));
    const failingValidator = createCimdValidator({ fetchFn: failingFetch });

    const fetchErr = await expectResolutionError(
      resolveOAuthClient(failingCimdId, 'https://evil.example.com/callback', {
        storage,
        cimdValidator: failingValidator,
      }),
      'invalid_client',
    );
    expect(fetchErr.message).not.toContain('secret internal upstream trace');
    expect(getClientSpy).not.toHaveBeenCalled();
  });

  it('resolves DCR clients from storage with exact redirect_uri equality and rejects non-DCR or confidential rows', async () => {
    const storage = await createTestStorage();
    const cimdValidator = createCimdValidator({ fetchFn: vi.fn<CimdFetchFn>(), storage });

    await storage.upsertOAuthClient({
      clientId: 'dcr_vscode_1',
      kind: 'dcr',
      clientName: 'VS Code',
      redirectUris: ['https://vscode.dev/redirect', 'http://127.0.0.1:4321/cb'],
      scope: 'portfolio:read',
      tokenEndpointAuthMethod: 'none',
      nowIso: '2026-12-01T00:00:00.000Z',
    });

    await storage.upsertOAuthClient({
      clientId: 'dcr_default_auth_method',
      kind: 'dcr',
      redirectUris: ['https://gemini.google.com/oauth/cb'],
      nowIso: '2026-12-01T00:00:00.000Z',
    });

    const resolvedVscode = await resolveOAuthClient('dcr_vscode_1', 'http://127.0.0.1:4321/cb', {
      storage,
      cimdValidator,
    });
    expect(resolvedVscode).toEqual<ResolvedOAuthClient>({
      clientId: 'dcr_vscode_1',
      kind: 'dcr',
      clientName: 'VS Code',
      redirectUri: 'http://127.0.0.1:4321/cb',
      scope: 'portfolio:read',
      tokenEndpointAuthMethod: 'none',
    });

    const resolvedDefault = await resolveOAuthClient(
      'dcr_default_auth_method',
      'https://gemini.google.com/oauth/cb',
      { storage, cimdValidator },
    );
    expect(resolvedDefault.kind).toBe('dcr');
    expect(resolvedDefault.tokenEndpointAuthMethod).toBe('none');

    // Exact equality only (no trailing slash or case normalization)
    for (const nonExact of [
      'https://vscode.dev/redirect/',
      'https://VSCODE.DEV/redirect',
      'http://127.0.0.1:4321/CB',
      'https://unknown.example.com/cb',
    ]) {
      await expectResolutionError(
        resolveOAuthClient('dcr_vscode_1', nonExact, { storage, cimdValidator }),
        'invalid_redirect_uri',
      );
    }

    // Missing client
    await expectResolutionError(
      resolveOAuthClient('dcr_nonexistent', 'https://vscode.dev/redirect', {
        storage,
        cimdValidator,
      }),
      'invalid_client',
    );

    // Non-DCR rows stored in oauth_clients must never resolve via DCR branch
    await storage.upsertOAuthClient({
      clientId: 'cached_cimd_id',
      kind: 'cimd',
      redirectUris: ['https://claude.ai/cb'],
      tokenEndpointAuthMethod: 'none',
      nowIso: '2026-12-01T00:00:00.000Z',
    });
    await storage.upsertOAuthClient({
      clientId: 'rogue_static_id',
      kind: 'static',
      redirectUris: ['https://chatgpt.com/aip/g-1/oauth/callback'],
      tokenEndpointAuthMethod: 'none',
      nowIso: '2026-12-01T00:00:00.000Z',
    });
    await storage.upsertOAuthClient({
      clientId: 'dcr_confidential',
      kind: 'dcr',
      redirectUris: ['https://vscode.dev/redirect'],
      tokenEndpointAuthMethod: 'client_secret_post',
      nowIso: '2026-12-01T00:00:00.000Z',
    });

    await expectResolutionError(
      resolveOAuthClient('cached_cimd_id', 'https://claude.ai/cb', { storage, cimdValidator }),
      'invalid_client',
    );
    await expectResolutionError(
      resolveOAuthClient('rogue_static_id', 'https://chatgpt.com/aip/g-1/oauth/callback', {
        storage,
        cimdValidator,
      }),
      'invalid_client',
    );
    await expectResolutionError(
      resolveOAuthClient('dcr_confidential', 'https://vscode.dev/redirect', {
        storage,
        cimdValidator,
      }),
      'invalid_client',
    );
  });

  it('maps unexpected validator and storage failures to sanitized ClientResolutionError("server_error")', async () => {
    const storage = await createTestStorage();

    const throwingValidator: ICimdValidator = {
      resolveClient: vi
        .fn<ICimdValidator['resolveClient']>()
        .mockRejectedValueOnce(new Error('ECONNREFUSED 10.20.30.40:443 internal')),
      clearCache: vi.fn(),
    };

    const validatorErr = await expectResolutionError(
      resolveOAuthClient('https://claude.ai/client.json', 'https://claude.ai/cb', {
        storage,
        cimdValidator: throwingValidator,
      }),
      'server_error',
    );
    expect(validatorErr.message).not.toContain('10.20.30.40');
    expect(validatorErr.message).not.toContain('ECONNREFUSED');

    const throwingStorage = {
      getOAuthClient: vi
        .fn<IStorageDriver['getOAuthClient']>()
        .mockRejectedValueOnce(new Error('SQLITE_BUSY: /var/lib/mcphub/vault.sqlite')),
    } as unknown as IStorageDriver;
    const okValidator = createCimdValidator({ fetchFn: vi.fn<CimdFetchFn>() });

    const storageErr = await expectResolutionError(
      resolveOAuthClient('dcr_123', 'https://vscode.dev/redirect', {
        storage: throwingStorage,
        cimdValidator: okValidator,
      }),
      'server_error',
    );
    expect(storageErr.message).not.toContain('SQLITE_BUSY');
    expect(storageErr.message).not.toContain('/var/lib/mcphub/vault.sqlite');
  });

  it('supports RFC 8252 loopback ephemeral ports when registered CIMD/DCR loopback URI omits a port', async () => {
    const storage = await createTestStorage();
    const codexClientId = 'https://chatgpt.com/oauth/codex/DV85tNIxgjMT/client.json';
    const cimdFetch = vi.fn<CimdFetchFn>().mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          client_id: codexClientId,
          client_name: 'Codex',
          redirect_uris: [
            'http://127.0.0.1/callback/DV85tNIxgjMT',
            'http://localhost/callback/DV85tNIxgjMT',
          ],
          token_endpoint_auth_method: 'none',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
    );
    const cimdValidator = createCimdValidator({ fetchFn: cimdFetch, storage });

    const resolved127 = await resolveOAuthClient(
      codexClientId,
      'http://127.0.0.1:54321/callback/DV85tNIxgjMT',
      { storage, cimdValidator },
    );
    expect(resolved127.redirectUri).toBe('http://127.0.0.1:54321/callback/DV85tNIxgjMT');

    const resolvedLocalhost = await resolveOAuthClient(
      codexClientId,
      'http://localhost:61234/callback/DV85tNIxgjMT',
      { storage, cimdValidator },
    );
    expect(resolvedLocalhost.redirectUri).toBe('http://localhost:61234/callback/DV85tNIxgjMT');

    await storage.upsertOAuthClient({
      clientId: 'dcr_loopback_no_port',
      kind: 'dcr',
      redirectUris: ['http://[::1]/cb'],
      tokenEndpointAuthMethod: 'none',
      nowIso: '2026-12-01T00:00:00.000Z',
    });
    const resolvedIpv6 = await resolveOAuthClient('dcr_loopback_no_port', 'http://[::1]:50000/cb', {
      storage,
      cimdValidator,
    });
    expect(resolvedIpv6.redirectUri).toBe('http://[::1]:50000/cb');

    // Reject path mismatch, query mismatch, https upgrade, or non-loopback port changes
    await expectResolutionError(
      resolveOAuthClient(codexClientId, 'http://127.0.0.1:54321/callback/other', {
        storage,
        cimdValidator,
      }),
      'invalid_redirect_uri',
    );
    await expectResolutionError(
      resolveOAuthClient(codexClientId, 'http://127.0.0.1:54321/callback/DV85tNIxgjMT?x=1', {
        storage,
        cimdValidator,
      }),
      'invalid_redirect_uri',
    );
    await expectResolutionError(
      resolveOAuthClient(codexClientId, 'https://127.0.0.1:54321/callback/DV85tNIxgjMT', {
        storage,
        cimdValidator,
      }),
      'invalid_redirect_uri',
    );
    await expectResolutionError(
      resolveOAuthClient(codexClientId, 'http://127.0.0.1:0/callback/DV85tNIxgjMT', {
        storage,
        cimdValidator,
      }),
      'invalid_redirect_uri',
    );
    await expectResolutionError(
      resolveOAuthClient(codexClientId, 'not-a-valid-url', {
        storage,
        cimdValidator,
      }),
      'invalid_redirect_uri',
    );
  });

  it('keeps oauth/client-resolver.ts free of node:*, process.env, Buffer, and v8 ignore comments', () => {
    const filePath = fileURLToPath(new URL('../src/oauth/client-resolver.ts', import.meta.url));
    const source = readFileSync(filePath, 'utf8');

    expect(source).not.toMatch(/['"]node:[^'"]+['"]/);
    expect(source).not.toMatch(/\bprocess\.env\b/);
    expect(source).not.toMatch(/\bBuffer\b/);
    expect(source).not.toMatch(/v8\s+ignore/);
  });
});
