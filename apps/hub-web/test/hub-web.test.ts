import { describe, expect, it } from 'vitest';
import type { IMcpPlugin } from '@mcphub/core';
import {
  buildConnectorCatalog,
  createHubWebApp,
  HUB_WEB_SECURITY_HEADERS,
  renderHubLandingPage,
} from '../src/index.js';

function createStubPlugin(overrides: Partial<IMcpPlugin['metadata']> = {}): IMcpPlugin {
  return {
    metadata: {
      id: overrides.slug ?? 'fiainvest',
      slug: 'fiainvest',
      name: 'FIA Invest',
      version: '1.0.0',
      description: 'Análise de carteiras e opções na B3.',
      category: 'investments',
      locale: 'pt-BR',
      ...overrides,
    },
    getAuthRequirements: () => ({
      authType: 'credentials',
      loginPrompt: {
        title: 'Conectar',
        description: 'Informe suas credenciais.',
        fields: [],
        submitLabel: 'Entrar',
      },
      validateUpstream: async () => ({
        valid: true,
        upstreamAccountId: 'acct-1',
        credentials: {},
      }),
    }),
    registerResources: async () => [],
    registerTools: async () => [],
    registerPrompts: async () => [],
  };
}

describe('TSK-05.1 Hub Landing Page & Connector Catalog', () => {
  it('builds a deterministically sorted connector catalog with HTTPS APP_BASE_URL endpoints', () => {
    const plugins = [
      createStubPlugin({ slug: 'zeta', name: 'Zeta Conector', category: 'utilities' }),
      createStubPlugin({ slug: 'alpha', name: 'Alpha Conector', category: 'productivity' }),
    ];

    const catalog = buildConnectorCatalog(plugins, 'https://hub.example.com/');

    expect(catalog).toEqual([
      {
        slug: 'alpha',
        name: 'Alpha Conector',
        version: '1.0.0',
        description: 'Análise de carteiras e opções na B3.',
        category: 'productivity',
        locale: 'pt-BR',
        mcpUrl: 'https://hub.example.com/alpha/mcp',
      },
      {
        slug: 'zeta',
        name: 'Zeta Conector',
        version: '1.0.0',
        description: 'Análise de carteiras e opções na B3.',
        category: 'utilities',
        locale: 'pt-BR',
        mcpUrl: 'https://hub.example.com/zeta/mcp',
      },
    ]);
  });

  it('uses relative /:slug/mcp URLs when appBaseUrl is omitted and rejects non-HTTPS appBaseUrl', () => {
    const catalog = buildConnectorCatalog([createStubPlugin()]);
    expect(catalog[0]?.mcpUrl).toBe('/fiainvest/mcp');

    expect(() =>
      buildConnectorCatalog([createStubPlugin()], 'http://insecure.example.com'),
    ).toThrow(/HTTPS/i);
    expect(() => buildConnectorCatalog([createStubPlugin()], 'not-a-url')).toThrow();
  });

  it('rejects duplicate or invalid plugin slugs in buildConnectorCatalog', () => {
    expect(() => buildConnectorCatalog([createStubPlugin({ slug: 'Invalid_Slug' })])).toThrow();

    expect(() =>
      buildConnectorCatalog([
        createStubPlugin({ slug: 'dup', name: 'First' }),
        createStubPlugin({ slug: 'dup', name: 'Second' }),
      ]),
    ).toThrow(/Duplicate/i);
  });

  it('renders responsive pt-BR HTML with escaped metadata and empty state', () => {
    const emptyHtml = renderHubLandingPage({ connectors: [] });
    expect(emptyHtml).toContain('lang="pt-BR"');
    expect(emptyHtml).toContain('name="viewport"');
    expect(emptyHtml).toContain('Nenhum conector ativo no momento.');

    const xssCatalog = buildConnectorCatalog(
      [
        createStubPlugin({
          name: '<script>alert(1)</script>',
          description: 'Teste "XSS" & <tag>',
        }),
      ],
      'https://hub.example.com',
    );
    const html = renderHubLandingPage({
      connectors: xssCatalog,
      appBaseUrl: 'https://hub.example.com',
      platformName: 'MCP Hub',
    });

    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(html).toContain('Teste &quot;XSS&quot; &amp; &lt;tag&gt;');
    expect(html).toContain('https://hub.example.com/fiainvest/mcp');
    expect(html).toContain('1 conector ativo');
    expect(html).toContain('Claude Desktop e Claude Web');
    expect(html).toContain('ChatGPT');
    expect(html).toContain('~/.cursor/mcp.json');
    expect(html).toContain('&quot;mcpServers&quot;');
    expect(html).toContain('&quot;url&quot;: &quot;https://hub.example.com/fiainvest/mcp&quot;');

    const noLocaleCatalog = buildConnectorCatalog([
      {
        ...createStubPlugin({ slug: 'plain', name: 'Plain', category: 'productivity' }),
        metadata: {
          id: 'plain',
          slug: 'plain',
          name: 'Plain',
          version: '1.0.0',
          description: 'Sem idioma explícito.',
          category: 'productivity',
        },
      },
      createStubPlugin({ slug: 'extra', name: 'Extra', category: 'utilities' }),
    ]);
    const multiHtml = renderHubLandingPage({ connectors: noLocaleCatalog });
    expect(multiHtml).toContain('2 conectores ativos');
  });

  it('serves GET / with security headers and ignores untrusted Host headers', async () => {
    const app = createHubWebApp({
      plugins: [createStubPlugin()],
      appBaseUrl: 'https://hub.example.com',
    });

    const res = await app.request('http://internal.local/', {
      headers: {
        Host: 'evil.attacker.test',
        'X-Forwarded-Host': 'evil.attacker.test',
      },
    });

    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('text/html');
    for (const [header, value] of Object.entries(HUB_WEB_SECURITY_HEADERS)) {
      expect(res.headers.get(header)).toBe(value);
    }

    const body = await res.text();
    expect(body).toContain('FIA Invest');
    expect(body).toContain('https://hub.example.com/fiainvest/mcp');
    expect(body).not.toContain('evil.attacker.test');
  });
});
