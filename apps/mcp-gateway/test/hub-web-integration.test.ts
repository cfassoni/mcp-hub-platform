import { describe, expect, it } from 'vitest';
import type { IMcpPlugin } from '@mcphub/core';
import { createApp } from '../src/index.js';

function createSamplePlugin(): IMcpPlugin {
  return {
    metadata: {
      id: 'fiainvest',
      slug: 'fiainvest',
      name: 'FIA Invest',
      version: '1.0.0',
      description: 'Conector FIA Invest para carteiras e opções.',
      category: 'investments',
      locale: 'pt-BR',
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

describe('Gateway GET / Hub Web integration', () => {
  it('serves the pt-BR Hub landing page with registered plugins', async () => {
    const app = createApp({
      appBaseUrl: 'https://hub.example.com',
      plugins: [createSamplePlugin()],
    });

    const res = await app.request('http://localhost/');
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('text/html');
    const html = await res.text();
    expect(html).toContain('FIA Invest');
    expect(html).toContain('https://hub.example.com/fiainvest/mcp');
  });
});
