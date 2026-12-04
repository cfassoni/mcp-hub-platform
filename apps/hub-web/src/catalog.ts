import { assertValidPluginSlug, type IMcpPlugin, type PluginCategory } from '@mcphub/core';

/** Public connector catalog entry rendered on the Hub landing page. */
export interface ConnectorCatalogEntry {
  readonly slug: string;
  readonly name: string;
  readonly version: string;
  readonly description: string;
  readonly category: PluginCategory;
  readonly locale?: string | undefined;
  readonly mcpUrl: string;
}

/** Validates an optional public HTTPS base URL and returns its normalized origin. */
export function normalizeHubBaseUrl(appBaseUrl: string): string {
  const parsed = new URL(appBaseUrl.trim());
  if (parsed.protocol !== 'https:') {
    throw new Error('APP_BASE_URL must use https: protocol');
  }
  return parsed.origin;
}

/** Builds a deterministically sorted catalog of active MCP connectors. */
export function buildConnectorCatalog(
  plugins: readonly IMcpPlugin[],
  appBaseUrl?: string,
): readonly ConnectorCatalogEntry[] {
  const baseOrigin = appBaseUrl !== undefined ? normalizeHubBaseUrl(appBaseUrl) : undefined;
  const seenSlugs = new Set<string>();
  const entries: ConnectorCatalogEntry[] = [];

  for (const plugin of plugins) {
    const { slug, name, version, description, category, locale } = plugin.metadata;
    assertValidPluginSlug(slug);
    if (seenSlugs.has(slug)) {
      throw new Error(`Duplicate plugin slug in catalog: ${slug}`);
    }
    seenSlugs.add(slug);

    const path = `/${slug}/mcp`;
    const mcpUrl = baseOrigin !== undefined ? new URL(path, baseOrigin).toString() : path;

    entries.push({
      slug,
      name,
      version,
      description,
      category,
      ...(locale !== undefined ? { locale } : {}),
      mcpUrl,
    });
  }

  entries.sort((a, b) => a.name.localeCompare(b.name, 'pt-BR'));
  return entries;
}
