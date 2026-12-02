import { assertValidPluginSlug, isValidPluginSlug, type IMcpPlugin } from '@mcphub/core';
import type { Hono } from 'hono';

/** Immutable registry of validated `IMcpPlugin` instances keyed by slug. */
export interface PluginRegistry {
  get(slug: string): IMcpPlugin | undefined;
  has(slug: string): boolean;
  list(): readonly IMcpPlugin[];
  slugs(): readonly string[];
}

/** Context passed to an MCP transport/auth dispatcher for a resolved plugin slug. */
export interface McpPluginDispatchContext {
  readonly request: Request;
  readonly plugin: IMcpPlugin;
  readonly slug: string;
}

/** Handler invoked for authenticated `/:slug/mcp` requests targeting a registered plugin. */
export type McpPluginDispatchHandler = (
  ctx: McpPluginDispatchContext,
) => Promise<Response> | Response;

/** Options for mounting the dynamic `/:slug/mcp` multi-tenant router. */
export interface McpSlugRouterOptions {
  readonly registry: PluginRegistry;
  readonly dispatch?: McpPluginDispatchHandler;
}

const MCP_HTTP_METHODS = ['GET', 'POST', 'DELETE'] as const;

/**
 * Builds an immutable `PluginRegistry` from `plugins`, validating every slug via
 * `assertValidPluginSlug` and rejecting duplicate registrations.
 */
export function createPluginRegistry(plugins: readonly IMcpPlugin[] = []): PluginRegistry {
  const bySlug = new Map<string, IMcpPlugin>();

  for (const plugin of plugins) {
    const slug = assertValidPluginSlug(plugin.metadata.slug);
    if (bySlug.has(slug)) {
      throw new Error(`Duplicate plugin slug: "${slug}"`);
    }
    bySlug.set(slug, plugin);
  }

  const orderedPlugins = Object.freeze([...bySlug.values()]);
  const orderedSlugs = Object.freeze([...bySlug.keys()]);

  return {
    get: (slug: string) => bySlug.get(slug),
    has: (slug: string) => bySlug.has(slug),
    list: () => orderedPlugins,
    slugs: () => orderedSlugs,
  };
}

/** Type guard distinguishing a `PluginRegistry` instance from a raw plugin array. */
export function isPluginRegistry(
  value: readonly IMcpPlugin[] | PluginRegistry,
): value is PluginRegistry {
  return !Array.isArray(value);
}

function noStoreJson(payload: Readonly<Record<string, string>>, status: 404 | 500 | 501): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

/**
 * Registers the dynamic `/:slug/mcp` multi-tenant router on `app` for `GET`, `POST`,
 * and `DELETE` requests, returning `404` for invalid or unknown slugs, `501` when
 * no transport `dispatch` is configured, and `500` without detail leakage on failure.
 */
export function registerMcpSlugRouter(app: Hono, options: McpSlugRouterOptions): void {
  app.on([...MCP_HTTP_METHODS], '/:slug/mcp', async (c) => {
    const slug = c.req.param('slug');
    if (!isValidPluginSlug(slug)) {
      return noStoreJson(
        {
          error: 'not_found',
          error_description: 'Plugin not found',
        },
        404,
      );
    }

    const plugin = options.registry.get(slug);
    if (plugin === undefined) {
      return noStoreJson(
        {
          error: 'not_found',
          error_description: 'Plugin not found',
        },
        404,
      );
    }

    if (options.dispatch === undefined) {
      return noStoreJson(
        {
          error: 'not_implemented',
          error_description: 'MCP transport handler is not configured',
        },
        501,
      );
    }

    try {
      return await options.dispatch({
        request: c.req.raw,
        plugin,
        slug,
      });
    } catch {
      return noStoreJson(
        {
          error: 'server_error',
          error_description: 'Plugin dispatch failed',
        },
        500,
      );
    }
  });
}
