import type { IMcpPlugin } from '@mcphub/core';
import { Hono } from 'hono';
import { buildConnectorCatalog } from './catalog.js';
import { HUB_WEB_SECURITY_HEADERS, renderHubLandingPage } from './landing-page.js';

/** Configuration options for mounting the Hub Web portal routes. */
export interface HubWebOptions {
  readonly plugins?: readonly IMcpPlugin[] | undefined;
  readonly appBaseUrl?: string | undefined;
  readonly platformName?: string | undefined;
}

/** Registers the Hub Web landing page and connector catalog routes on a Hono instance. */
export function registerHubWebRoutes(app: Hono, options?: HubWebOptions): void {
  const plugins = options?.plugins ?? [];
  const connectors = buildConnectorCatalog(plugins, options?.appBaseUrl);
  const html = renderHubLandingPage({
    connectors,
    appBaseUrl: options?.appBaseUrl,
    platformName: options?.platformName,
  });

  app.get('/', (c) => {
    for (const [header, value] of Object.entries(HUB_WEB_SECURITY_HEADERS)) {
      c.header(header, value);
    }
    return c.html(html, 200);
  });
}

/** Creates a standalone Hono application serving the Hub Web portal. */
export function createHubWebApp(options?: HubWebOptions): Hono {
  const app = new Hono();
  registerHubWebRoutes(app, options);
  return app;
}
