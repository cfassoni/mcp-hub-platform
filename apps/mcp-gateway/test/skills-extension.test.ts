/// <reference types="node" />
import { createHash } from 'node:crypto';
import {
  MCP_SKILLS_EXTENSION_ID,
  createStaticSkillDefinition,
  type IMcpPlugin,
  type PluginExecutionContext,
  type SkillDefinition,
} from '@mcphub/core';
import { Hono } from 'hono';
import { describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_MCP_PROTOCOL_VERSION,
  DEFAULT_SKILLS_CACHE_TTL_MS,
  DEFAULT_SKILLS_PAGE_SIZE,
  MCP_SESSION_ID_HEADER,
  McpAuthError,
  createApp,
  createPluginRegistry,
  createStreamableHttpHandler,
  registerMcpSlugRouter,
  type GetSkillResult,
  type ListSkillsResult,
} from '../src/index.js';

interface JsonRpcResponse {
  readonly jsonrpc: '2.0';
  readonly id: string | number | null;
  readonly result?: unknown;
  readonly error?: {
    readonly code: number;
    readonly message: string;
    readonly data?: unknown;
  };
}

function createNoSkillsPlugin(slug = 'noskills'): IMcpPlugin {
  return {
    metadata: {
      id: `id-${slug}`,
      slug,
      name: `Plugin ${slug}`,
      description: `No skills plugin ${slug}`,
      category: 'utilities',
      version: '1.0.0',
    },
    getAuthRequirements: () => ({ authType: 'none' }),
    registerResources: async () => [
      {
        uri: `mcp://${slug}/status`,
        name: 'Status',
        description: 'Status JSON',
        mimeType: 'application/json',
        read: async (uri) => [{ uri, mimeType: 'application/json', text: '{"ok":true}' }],
      },
    ],
    registerTools: async () => [],
    registerPrompts: async () => [],
  };
}

function createSkillsPlugin(
  slug: string,
  skillsFactory: (ctx: PluginExecutionContext) => Promise<readonly SkillDefinition[]>,
  options?: {
    readonly onRegisterResources?: (ctx: PluginExecutionContext) => void;
  },
): IMcpPlugin {
  return {
    metadata: {
      id: `id-${slug}`,
      slug,
      name: `Plugin ${slug}`,
      description: `Skills plugin ${slug}`,
      category: 'investments',
      version: '1.0.0',
    },
    getAuthRequirements: () => ({ authType: 'none' }),
    registerResources: async (ctx) => {
      options?.onRegisterResources?.(ctx);
      return [
        {
          uri: `mcp://${slug}/portfolio`,
          name: 'Portfolio',
          description: 'Portfolio data',
          mimeType: 'application/json',
          read: async (uri) => [{ uri, mimeType: 'application/json', text: '{"items":[]}' }],
        },
      ];
    },
    registerTools: async () => [],
    registerPrompts: async () => [],
    registerSkills: skillsFactory,
  };
}

function buildGatewayApp(
  plugins: readonly IMcpPlugin[],
  options?: {
    readonly skillsPageSize?: number;
    readonly skillsCacheTtlMs?: number;
  },
): Hono {
  const registry = createPluginRegistry(plugins);
  const handler = createStreamableHttpHandler({
    ...(options?.skillsPageSize !== undefined ? { skillsPageSize: options.skillsPageSize } : {}),
    ...(options?.skillsCacheTtlMs !== undefined
      ? { skillsCacheTtlMs: options.skillsCacheTtlMs }
      : {}),
    resolveExecutionContext: ({ request, slug }) => ({
      userId: 'user-1',
      pluginSlug: slug,
      credentials: null,
      updateCredentials: async () => {},
      signal: request.signal,
    }),
  });

  const app = new Hono();
  registerMcpSlugRouter(app, { registry, dispatch: handler });
  return app;
}

async function rpcCall(
  app: Hono,
  slug: string,
  body: unknown,
  options?: { readonly sessionId?: string; readonly bearer?: string },
): Promise<{ readonly status: number; readonly headers: Headers; readonly json: JsonRpcResponse }> {
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    accept: 'application/json',
  };
  if (options?.sessionId) {
    headers[MCP_SESSION_ID_HEADER] = options.sessionId;
  }
  if (options?.bearer) {
    headers.authorization = `Bearer ${options.bearer}`;
  }
  const res = await app.request(`https://hub.example.com/${slug}/mcp`, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
  });
  const text = await res.text();
  const json = text ? (JSON.parse(text) as JsonRpcResponse) : ({} as JsonRpcResponse);
  return { status: res.status, headers: res.headers, json };
}

async function initSession(
  app: Hono,
  slug: string,
  bearer?: string,
): Promise<{
  readonly sessionId: string;
  readonly result: Record<string, unknown>;
}> {
  const initRes = await rpcCall(
    app,
    slug,
    {
      jsonrpc: '2.0',
      id: 'init-1',
      method: 'initialize',
      params: { protocolVersion: DEFAULT_MCP_PROTOCOL_VERSION },
    },
    { bearer },
  );
  expect(initRes.status).toBe(200);
  const sessionId = initRes.headers.get(MCP_SESSION_ID_HEADER)!;
  expect(sessionId).toBeTruthy();

  await rpcCall(
    app,
    slug,
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { sessionId, bearer },
  );

  return { sessionId, result: initRes.json.result as Record<string, unknown> };
}

function sha256Hex(text: string): string {
  const bytes = new TextEncoder().encode(text);
  return `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
}

describe('Gateway SEP-2640 MCP Skills Extension', () => {
  it('exports default pagination and cache TTL constants', () => {
    expect(DEFAULT_SKILLS_PAGE_SIZE).toBe(50);
    expect(DEFAULT_SKILLS_CACHE_TTL_MS).toBe(300_000);
  });

  it('advertises capabilities.extensions["io.modelcontextprotocol/skills"] iff plugin implements registerSkills', async () => {
    const skill = await createStaticSkillDefinition({
      name: 'demo-skill',
      description: 'Demo skill',
      body: '# Demo',
    });
    const withSkills = createSkillsPlugin('withskills', async () => [skill]);
    const withoutSkills = createNoSkillsPlugin('noskills');

    const app = buildGatewayApp([withSkills, withoutSkills]);

    const { result: withResult } = await initSession(app, 'withskills');
    const withCaps = withResult.capabilities as Record<string, unknown>;
    expect(withCaps.extensions).toEqual({
      [MCP_SKILLS_EXTENSION_ID]: { directoryRead: false },
    });
    expect(withCaps.resources).toEqual({ listChanged: false });
    expect(withCaps.tools).toEqual({ listChanged: false });
    expect(withCaps.prompts).toEqual({ listChanged: false });

    const { result: withoutResult } = await initSession(app, 'noskills');
    const withoutCaps = withoutResult.capabilities as Record<string, unknown>;
    expect(withoutCaps.extensions).toBeUndefined();
    expect('extensions' in withoutCaps).toBe(false);
  });

  it('supports skills/list pagination, cacheScope aggregation, exact SkillEntry shape, and invalid cursor rejection', async () => {
    const s1 = await createStaticSkillDefinition({
      name: 'alpha-skill',
      description: 'Alpha skill',
      body: '# Alpha',
      cacheScope: 'public',
    });
    const s2 = await createStaticSkillDefinition({
      name: 'beta-skill',
      description: 'Beta skill',
      body: '# Beta',
      cacheScope: 'private',
      supportingFiles: [
        { path: 'references/guide.md', mimeType: 'text/markdown', text: 'Guia com ação' },
      ],
    });
    const s3 = await createStaticSkillDefinition({
      name: 'gamma-skill',
      description: 'Gamma skill',
      body: '# Gamma',
    });

    const app = buildGatewayApp([createSkillsPlugin('fiainvest', async () => [s1, s2, s3])], {
      skillsPageSize: 2,
      skillsCacheTtlMs: 60_000,
    });

    const { sessionId } = await initSession(app, 'fiainvest');

    const page1 = await rpcCall(
      app,
      'fiainvest',
      { jsonrpc: '2.0', id: 'list-1', method: 'skills/list', params: {} },
      { sessionId },
    );
    expect(page1.status).toBe(200);
    const res1 = page1.json.result as ListSkillsResult;
    expect(res1.ttlMs).toBe(60_000);
    expect(res1.cacheScope).toBe('private');
    expect(res1.skills).toHaveLength(2);
    expect(res1.skills.map((s) => s.uri)).toEqual([
      'skill://alpha-skill/SKILL.md',
      'skill://beta-skill/SKILL.md',
    ]);
    expect(res1.nextCursor).toBeTruthy();

    // Verify exact SkillEntry & SkillResourceManifest shape (no extra top-level name/description or mimeType)
    const firstEntry = res1.skills[0]! as unknown as Record<string, unknown>;
    expect(Object.keys(firstEntry).sort()).toEqual(['frontmatter', 'resources', 'uri']);
    const firstResource = res1.skills[0]!.resources[0]! as unknown as Record<string, unknown>;
    expect(Object.keys(firstResource).sort()).toEqual(['digest', 'size', 'uri']);

    const page2 = await rpcCall(
      app,
      'fiainvest',
      { jsonrpc: '2.0', id: 'list-2', method: 'skills/list', params: { cursor: res1.nextCursor } },
      { sessionId },
    );
    expect(page2.status).toBe(200);
    const res2 = page2.json.result as ListSkillsResult;
    expect(res2.skills.map((s) => s.uri)).toEqual(['skill://gamma-skill/SKILL.md']);
    expect(res2.nextCursor).toBeUndefined();
    expect(res2.cacheScope).toBe('private');
    expect(res2.ttlMs).toBe(60_000);

    // Invalid params & cursors -> -32602
    for (const badParams of [
      'not-an-object',
      [],
      123,
      { cursor: 123 },
      { cursor: '' },
      { cursor: 'a' },
      { cursor: '!!!' },
    ]) {
      const badRes = await rpcCall(
        app,
        'fiainvest',
        { jsonrpc: '2.0', id: 'bad-list', method: 'skills/list', params: badParams },
        { sessionId },
      );
      expect(badRes.json.error?.code).toBe(-32602);
    }

    const outOfRangeCursor = Buffer.from('o:99', 'utf8').toString('base64url');
    const oorRes = await rpcCall(
      app,
      'fiainvest',
      {
        jsonrpc: '2.0',
        id: 'oor-list',
        method: 'skills/list',
        params: { cursor: outOfRangeCursor },
      },
      { sessionId },
    );
    expect(oorRes.json.error?.code).toBe(-32602);

    const negativeCursor = Buffer.from('o:-1', 'utf8').toString('base64url');
    const negRes = await rpcCall(
      app,
      'fiainvest',
      { jsonrpc: '2.0', id: 'neg-list', method: 'skills/list', params: { cursor: negativeCursor } },
      { sessionId },
    );
    expect(negRes.json.error?.code).toBe(-32602);
  });

  it('returns cacheScope "public" when all skills are public or default', async () => {
    const s1 = await createStaticSkillDefinition({
      name: 'public-skill',
      description: 'Public skill',
      body: '# Public',
    });
    const app = buildGatewayApp([createSkillsPlugin('pub', async () => [s1])]);
    const { sessionId } = await initSession(app, 'pub');

    const res = await rpcCall(
      app,
      'pub',
      { jsonrpc: '2.0', id: 'pub-list', method: 'skills/list' },
      { sessionId },
    );
    const result = res.json.result as ListSkillsResult;
    expect(result.ttlMs).toBe(DEFAULT_SKILLS_CACHE_TTL_MS);
    expect(result.cacheScope).toBe('public');
  });

  it('implements skills/get and returns -32602 for invalid/unknown URIs', async () => {
    const s1 = await createStaticSkillDefinition({
      name: 'rotina-diaria',
      description: 'Rotina diária',
      body: '# Rotina',
      cacheScope: 'public',
    });
    const app = buildGatewayApp([createSkillsPlugin('fiainvest', async () => [s1])]);
    const { sessionId } = await initSession(app, 'fiainvest');

    const okRes = await rpcCall(
      app,
      'fiainvest',
      {
        jsonrpc: '2.0',
        id: 'get-ok',
        method: 'skills/get',
        params: { uri: 'skill://rotina-diaria/SKILL.md' },
      },
      { sessionId },
    );
    expect(okRes.status).toBe(200);
    const getResult = okRes.json.result as GetSkillResult;
    expect(getResult.skill.uri).toBe('skill://rotina-diaria/SKILL.md');
    expect(getResult.ttlMs).toBe(DEFAULT_SKILLS_CACHE_TTL_MS);
    expect(getResult.cacheScope).toBe('public');

    // Invalid params / malformed URIs -> -32602
    for (const badParams of [
      undefined,
      'string',
      {},
      { uri: 123 },
      { uri: 'https://example.com/SKILL.md' },
      { uri: 'skill://rotina-diaria/references/other.md' },
      { uri: 'skill://Bad_Name/SKILL.md' },
    ]) {
      const badRes = await rpcCall(
        app,
        'fiainvest',
        { jsonrpc: '2.0', id: 'get-bad', method: 'skills/get', params: badParams },
        { sessionId },
      );
      expect(badRes.json.error?.code).toBe(-32602);
    }

    // Unknown valid skill URI -> -32602 Skill not found
    const missingRes = await rpcCall(
      app,
      'fiainvest',
      {
        jsonrpc: '2.0',
        id: 'get-missing',
        method: 'skills/get',
        params: { uri: 'skill://nao-existe/SKILL.md' },
      },
      { sessionId },
    );
    expect(missingRes.json.error?.code).toBe(-32602);
    expect(missingRes.json.error?.message).toBe('Skill not found');
  });

  it('serves skill:// URIs via resources/read without calling registerResources and isolates resources/list', async () => {
    const onRegisterResources = vi.fn();
    const skill = await createStaticSkillDefinition({
      name: 'rotina-diaria',
      description: 'Rotina com acentuação',
      body: '# Rotina\nExecutar consulta de ações.',
      supportingFiles: [
        {
          path: 'references/mapa-ferramentas.md',
          mimeType: 'text/markdown',
          text: '# Mapa\nAtenção: usar parâmetro `is_applied`.',
        },
      ],
    });
    const app = buildGatewayApp([
      createSkillsPlugin('fiainvest', async () => [skill], { onRegisterResources }),
    ]);
    const { sessionId } = await initSession(app, 'fiainvest');

    // skills/list first to grab manifest
    const listRes = await rpcCall(
      app,
      'fiainvest',
      { jsonrpc: '2.0', id: 'slist', method: 'skills/list', params: {} },
      { sessionId },
    );
    const manifests = (listRes.json.result as ListSkillsResult).skills[0]!.resources;

    for (const manifest of manifests) {
      const readRes = await rpcCall(
        app,
        'fiainvest',
        {
          jsonrpc: '2.0',
          id: `read-${manifest.uri}`,
          method: 'resources/read',
          params: { uri: manifest.uri },
        },
        { sessionId },
      );
      expect(readRes.status).toBe(200);
      const contents = (
        readRes.json.result as {
          readonly contents: ReadonlyArray<{
            readonly uri: string;
            readonly mimeType: string;
            readonly text: string;
          }>;
        }
      ).contents;
      expect(contents).toHaveLength(1);
      expect(contents[0]!.uri).toBe(manifest.uri);
      expect(contents[0]!.mimeType).toBe('text/markdown');
      expect(new TextEncoder().encode(contents[0]!.text).byteLength).toBe(manifest.size);
      expect(sha256Hex(contents[0]!.text)).toBe(manifest.digest);
    }

    // registerResources must NOT have been called for skill:// reads
    expect(onRegisterResources).not.toHaveBeenCalled();

    // Unknown skill:// URI -> -32002 Resource not found
    const unknownSkillFile = await rpcCall(
      app,
      'fiainvest',
      {
        jsonrpc: '2.0',
        id: 'read-unknown-skill',
        method: 'resources/read',
        params: { uri: 'skill://rotina-diaria/references/missing.md' },
      },
      { sessionId },
    );
    expect(unknownSkillFile.json.error?.code).toBe(-32002);
    expect(unknownSkillFile.json.error?.message).toBe('Resource not found');
    expect(onRegisterResources).not.toHaveBeenCalled();

    // resources/list must NOT include skill:// URIs
    const resList = await rpcCall(
      app,
      'fiainvest',
      { jsonrpc: '2.0', id: 'rlist', method: 'resources/list', params: {} },
      { sessionId },
    );
    expect(onRegisterResources).toHaveBeenCalledTimes(1);
    const listedResources = (
      resList.json.result as { readonly resources: ReadonlyArray<{ readonly uri: string }> }
    ).resources;
    expect(listedResources.some((r) => r.uri.startsWith('skill://'))).toBe(false);
    expect(listedResources.map((r) => r.uri)).toEqual(['mcp://fiainvest/portfolio']);
  });

  it('returns -32601 on skills/list & skills/get and -32002 on skill:// resources/read when plugin lacks registerSkills', async () => {
    const app = buildGatewayApp([createNoSkillsPlugin('noskills')]);
    const { sessionId } = await initSession(app, 'noskills');

    const listRes = await rpcCall(
      app,
      'noskills',
      { jsonrpc: '2.0', id: 'l1', method: 'skills/list', params: {} },
      { sessionId },
    );
    expect(listRes.json.error?.code).toBe(-32601);

    const getRes = await rpcCall(
      app,
      'noskills',
      {
        jsonrpc: '2.0',
        id: 'g1',
        method: 'skills/get',
        params: { uri: 'skill://any/SKILL.md' },
      },
      { sessionId },
    );
    expect(getRes.json.error?.code).toBe(-32601);

    const readRes = await rpcCall(
      app,
      'noskills',
      {
        jsonrpc: '2.0',
        id: 'r1',
        method: 'resources/read',
        params: { uri: 'skill://any/SKILL.md' },
      },
      { sessionId },
    );
    expect(readRes.json.error?.code).toBe(-32002);
  });

  it('fails closed with sanitized -32603 on duplicate skill names/URIs or thrown errors', async () => {
    const dupSkill = await createStaticSkillDefinition({
      name: 'dup-skill',
      description: 'Duplicate',
      body: '# Dup',
    });
    const dupPlugin = createSkillsPlugin('dup', async () => [dupSkill, dupSkill]);
    const throwingPlugin = createSkillsPlugin('boom', async () => {
      throw new Error('Upstream failed with Bearer super-secret-jwt-token-12345');
    });

    const app = buildGatewayApp([dupPlugin, throwingPlugin]);

    const { sessionId: dupSid } = await initSession(app, 'dup');
    const dupList = await rpcCall(
      app,
      'dup',
      { jsonrpc: '2.0', id: 'dup-list', method: 'skills/list', params: {} },
      { sessionId: dupSid },
    );
    expect(dupList.json.error?.code).toBe(-32603);

    const dupGet = await rpcCall(
      app,
      'dup',
      {
        jsonrpc: '2.0',
        id: 'dup-get',
        method: 'skills/get',
        params: { uri: 'skill://dup-skill/SKILL.md' },
      },
      { sessionId: dupSid },
    );
    expect(dupGet.json.error?.code).toBe(-32603);

    const { sessionId: boomSid } = await initSession(app, 'boom');
    const boomList = await rpcCall(
      app,
      'boom',
      { jsonrpc: '2.0', id: 'boom-list', method: 'skills/list', params: {} },
      { sessionId: boomSid },
    );
    expect(boomList.json.error?.code).toBe(-32603);
    expect(boomList.json.error?.message).not.toContain('super-secret-jwt-token-12345');

    const boomRead = await rpcCall(
      app,
      'boom',
      {
        jsonrpc: '2.0',
        id: 'boom-read',
        method: 'resources/read',
        params: { uri: 'skill://any/SKILL.md' },
      },
      { sessionId: boomSid },
    );
    expect(boomRead.json.error?.code).toBe(-32603);
    expect(boomRead.json.error?.message).not.toContain('super-secret-jwt-token-12345');
  });

  it('enforces authentication and MCP-Session-Id on skills/list and skills/get via createApp', async () => {
    const skill = await createStaticSkillDefinition({
      name: 'auth-skill',
      description: 'Auth skill',
      body: '# Auth',
    });
    const app = createApp({
      appBaseUrl: 'https://hub.example.com',
      plugins: [createSkillsPlugin('fiainvest', async () => [skill])],
      streamableHttp: true,
      resolveExecutionContext: ({ request, slug }) => {
        if (request.headers.get('authorization') !== 'Bearer valid-token') {
          throw new McpAuthError(
            'invalid_token',
            401,
            new Response(JSON.stringify({ error: 'invalid_token' }), { status: 401 }),
            'Unauthorized',
          );
        }
        return {
          userId: 'user-auth',
          pluginSlug: slug,
          credentials: null,
          updateCredentials: async () => {},
          signal: request.signal,
        };
      },
    });

    // Unauthenticated -> 401
    const unauthList = await app.request('https://hub.example.com/fiainvest/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'skills/list', params: {} }),
    });
    expect(unauthList.status).toBe(401);

    const unauthGet = await app.request('https://hub.example.com/fiainvest/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'skills/get',
        params: { uri: 'skill://auth-skill/SKILL.md' },
      }),
    });
    expect(unauthGet.status).toBe(401);

    // Missing MCP-Session-Id -> 400
    const missingSid = await app.request('https://hub.example.com/fiainvest/mcp', {
      method: 'POST',
      headers: {
        authorization: 'Bearer valid-token',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'skills/list', params: {} }),
    });
    expect(missingSid.status).toBe(400);

    // Unknown MCP-Session-Id -> 404
    const unknownSid = await app.request('https://hub.example.com/fiainvest/mcp', {
      method: 'POST',
      headers: {
        authorization: 'Bearer valid-token',
        'content-type': 'application/json',
        [MCP_SESSION_ID_HEADER]: 'unknown-session-id',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'skills/get',
        params: { uri: 'skill://auth-skill/SKILL.md' },
      }),
    });
    expect(unknownSid.status).toBe(404);
  });
});
