/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { createNodeGatewayServer, type NodeGatewayServerHandle } from '../src/node-server.js';

const SYNTHETIC_KEY_HEX = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');

const activeHandles: NodeGatewayServerHandle[] = [];

afterEach(async () => {
  while (activeHandles.length > 0) {
    const handle = activeHandles.pop();
    if (handle) {
      await handle.stop();
    }
  }
});

describe('Gateway runtime & Containerfile plugin wiring (TSK-06.0)', () => {
  it('registers fiainvest, Streamable HTTP, and plugin login prompt in createNodeGatewayServer by default', async () => {
    const handle = await createNodeGatewayServer({
      env: {
        HOST: '127.0.0.1',
        PORT: '0',
        APP_BASE_URL: 'https://mcphub.example.com',
        SQLITE_PATH: ':memory:',
        ENCRYPTION_MASTER_KEY: SYNTHETIC_KEY_HEX,
      },
    });
    activeHandles.push(handle);

    const landingRes = await fetch(`http://127.0.0.1:${handle.port}/`);
    expect(landingRes.status).toBe(200);
    const landingHtml = await landingRes.text();
    expect(landingHtml).toContain('FIA Invest');
    expect(landingHtml).toContain('https://mcphub.example.com/fiainvest/mcp');

    const authorizeParams = new URLSearchParams({
      response_type: 'code',
      client_id: 'chatgpt',
      redirect_uri: 'https://chatgpt.com/aip/g-test/oauth/callback',
      code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
      code_challenge_method: 'S256',
      resource: 'https://mcphub.example.com/fiainvest/mcp',
    });
    const authRes = await fetch(
      `http://127.0.0.1:${handle.port}/oauth/authorize?${authorizeParams.toString()}`,
    );
    expect(authRes.status).toBe(200);
    const authHtml = await authRes.text();
    expect(authHtml).toContain('Conectar sua conta FIA Invest');

    const rootResourceParams = new URLSearchParams(authorizeParams);
    rootResourceParams.set('resource', 'https://mcphub.example.com');
    const rootResourceAuthRes = await fetch(
      `http://127.0.0.1:${handle.port}/oauth/authorize?${rootResourceParams.toString()}`,
    );
    expect(rootResourceAuthRes.status).toBe(200);
    expect(await rootResourceAuthRes.text()).toContain('Conectar sua conta FIA Invest');

    const mcpChallengeRes = await fetch(`http://127.0.0.1:${handle.port}/fiainvest/mcp`, {
      method: 'POST',
    });
    expect(mcpChallengeRes.status).toBe(401);
    expect(mcpChallengeRes.headers.get('www-authenticate')).toContain(
      'resource_metadata="https://mcphub.example.com/.well-known/oauth-protected-resource"',
    );

    const unknownPluginAuthorizeParams = new URLSearchParams({
      response_type: 'code',
      client_id: 'chatgpt',
      redirect_uri: 'https://chatgpt.com/aip/g-test/oauth/callback',
      code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
      code_challenge_method: 'S256',
      resource: 'https://mcphub.example.com/unknown-plugin/mcp',
    });
    const unknownAuthRes = await fetch(
      `http://127.0.0.1:${handle.port}/oauth/authorize?${unknownPluginAuthorizeParams.toString()}`,
    );
    expect(unknownAuthRes.status).toBe(200);
    expect(await unknownAuthRes.text()).toContain('Conectar Conta');
  });

  it('includes plugins/fiainvest in Containerfile builder and runtime stages', () => {
    const containerfile = readFileSync(resolve(REPO_ROOT, 'Containerfile'), 'utf8');
    expect(containerfile).toContain(
      'COPY plugins/fiainvest/package.json ./plugins/fiainvest/package.json',
    );
    expect(containerfile).toContain('COPY plugins/fiainvest ./plugins/fiainvest');
    expect(containerfile).toContain(
      'COPY --from=builder /app/plugins/fiainvest/package.json ./plugins/fiainvest/package.json',
    );
    expect(containerfile).toContain(
      'COPY --from=builder /app/plugins/fiainvest/dist ./plugins/fiainvest/dist',
    );
  });
});
