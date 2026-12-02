/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { IMcpPlugin } from '@mcphub/core';
import { Hono } from 'hono';
import { describe, expect, it, vi } from 'vitest';
import {
  createApp,
  createPluginRegistry as indexCreatePluginRegistry,
  registerMcpSlugRouter as indexRegisterMcpSlugRouter,
  type McpPluginDispatchHandler,
  type PluginRegistry,
} from '../src/index.js';
import { createPluginRegistry, registerMcpSlugRouter } from '../src/mcp/slug-router.js';

function createStubPlugin(slug: string, name = `Plugin ${slug}`): IMcpPlugin {
  return {
    metadata: {
      id: `id-${slug}`,
      slug,
      name,
      description: `Stub plugin for ${slug}`,
      category: 'utilities',
      version: '1.0.0',
    },
    getAuthRequirements: () => ({ authType: 'none' }),
    registerResources: () => Promise.resolve([]),
    registerTools: () => Promise.resolve([]),
    registerPrompts: () => Promise.resolve([]),
  };
}

describe('TSK-03.1 Multi-Tenant Slug Router (/:slug/mcp)', () => {
  it('re-exports createPluginRegistry and registerMcpSlugRouter from src/index.ts', () => {
    expect(indexCreatePluginRegistry).toBe(createPluginRegistry);
    expect(indexRegisterMcpSlugRouter).toBe(registerMcpSlugRouter);
  });

  it('validates slugs at registration time and rejects duplicates', () => {
    const pluginA = createStubPlugin('fiainvest', 'FIA Invest');
    const pluginB = createStubPlugin('notes-app', 'Notes App');
    const registry: PluginRegistry = createPluginRegistry([pluginA, pluginB]);

    expect(registry.has('fiainvest')).toBe(true);
    expect(registry.has('notes-app')).toBe(true);
    expect(registry.has('missing')).toBe(false);
    expect(registry.get('fiainvest')).toBe(pluginA);
    expect(registry.get('missing')).toBeUndefined();
    expect(registry.slugs()).toEqual(['fiainvest', 'notes-app']);
    expect(registry.list()).toEqual([pluginA, pluginB]);

    expect(() => createPluginRegistry([createStubPlugin('Invalid_Slug')])).toThrow();
    expect(() =>
      createPluginRegistry([createStubPlugin('fiainvest'), createStubPlugin('fiainvest')]),
    ).toThrow(/duplicate/i);
  });

  it('dispatches GET, POST, and DELETE /:slug/mcp to the matching plugin and returns 404 for unknown/invalid slugs', async () => {
    const pluginA = createStubPlugin('fiainvest');
    const pluginB = createStubPlugin('calendar');
    const dispatch = vi.fn<McpPluginDispatchHandler>(({ plugin, slug, request }) =>
      Response.json(
        {
          slug,
          pluginId: plugin.metadata.id,
          method: request.method,
        },
        { status: 200 },
      ),
    );

    const app = createApp({
      appBaseUrl: 'https://hub.example.com',
      plugins: [pluginA, pluginB],
      mcpDispatch: dispatch,
    });

    // Anonymous requests still hit 401 WWW-Authenticate challenge middleware first
    const anonRes = await app.request('/fiainvest/mcp', { method: 'POST' });
    expect(anonRes.status).toBe(401);
    expect(dispatch).not.toHaveBeenCalled();

    // Authenticated requests dispatch across GET, POST, DELETE
    for (const method of ['GET', 'POST', 'DELETE'] as const) {
      const res = await app.request('/fiainvest/mcp', {
        method,
        headers: { authorization: 'Bearer test_token_123' },
      });
      expect(res.status).toBe(200);
      await expect(res.json()).resolves.toEqual({
        slug: 'fiainvest',
        pluginId: 'id-fiainvest',
        method,
      });
    }

    const calRes = await app.request('/calendar/mcp', {
      method: 'POST',
      headers: { authorization: 'Bearer test_token_123' },
    });
    expect(calRes.status).toBe(200);
    await expect(calRes.json()).resolves.toEqual({
      slug: 'calendar',
      pluginId: 'id-calendar',
      method: 'POST',
    });

    // Unknown valid slug -> 404
    const unknownRes = await app.request('/unknown-plugin/mcp', {
      method: 'POST',
      headers: { authorization: 'Bearer test_token_123' },
    });
    expect(unknownRes.status).toBe(404);
    expect(unknownRes.headers.get('cache-control')).toBe('no-store');
    await expect(unknownRes.json()).resolves.toEqual({
      error: 'not_found',
      error_description: 'Plugin not found',
    });

    // Invalid slug directly on router -> 404
    const bareApp = new Hono();
    registerMcpSlugRouter(bareApp, { registry: createPluginRegistry([pluginA]), dispatch });
    const invalidRes = await bareApp.request('/INVALID_SLUG/mcp', { method: 'POST' });
    expect(invalidRes.status).toBe(404);

    // Unsupported HTTP method -> 404
    const putRes = await app.request('/fiainvest/mcp', {
      method: 'PUT',
      headers: { authorization: 'Bearer test_token_123' },
    });
    expect(putRes.status).toBe(404);
  });

  it('returns 501 not_implemented when dispatch is unconfigured and 500 server_error without leakage when dispatch throws', async () => {
    const registry = createPluginRegistry([createStubPlugin('fiainvest')]);

    const unconfiguredApp = createApp({
      appBaseUrl: 'https://hub.example.com',
      plugins: registry,
    });
    const res501 = await unconfiguredApp.request('/fiainvest/mcp', {
      method: 'POST',
      headers: { authorization: 'Bearer test_token_123' },
    });
    expect(res501.status).toBe(501);
    expect(res501.headers.get('cache-control')).toBe('no-store');
    await expect(res501.json()).resolves.toEqual({
      error: 'not_implemented',
      error_description: 'MCP transport handler is not configured',
    });

    const failingApp = createApp({
      appBaseUrl: 'https://hub.example.com',
      plugins: registry,
      mcpDispatch: () => Promise.reject(new Error('INTERNAL_SECRET_CRASH: /var/run/secret.sock')),
    });
    const res500 = await failingApp.request('/fiainvest/mcp', {
      method: 'POST',
      headers: { authorization: 'Bearer test_token_123' },
    });
    expect(res500.status).toBe(500);
    expect(res500.headers.get('cache-control')).toBe('no-store');
    const body500 = (await res500.json()) as { error: string; error_description: string };
    expect(body500).toEqual({
      error: 'server_error',
      error_description: 'Plugin dispatch failed',
    });
    expect(JSON.stringify(body500)).not.toContain('INTERNAL_SECRET_CRASH');
  });

  it('keeps mcp/slug-router.ts free of node:*, process.env, and Buffer', () => {
    const routerPath = fileURLToPath(new URL('../src/mcp/slug-router.ts', import.meta.url));
    const source = readFileSync(routerPath, 'utf8');

    expect(source).not.toMatch(/['"]node:[^'"]+['"]/);
    expect(source).not.toMatch(/\bprocess\.env\b/);
    expect(source).not.toMatch(/\bBuffer\b/);
  });
});
