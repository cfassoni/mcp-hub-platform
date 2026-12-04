/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { PluginExecutionContext } from '@mcphub/core';
import { describe, expect, it, vi } from 'vitest';
import {
  FIAINVEST_PROMPT_NAMES,
  createFiaInvestPlugin,
  createFiaInvestPrompts,
  type FiaInvestFetchFn,
} from '../src/index.js';

function loadFixture(name: string): unknown {
  const path = fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
  return JSON.parse(readFileSync(path, 'utf8')) as unknown;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('TSK-04.5 Guided Prompts & IMcpPlugin Assembly', () => {
  it('exposes rotina-diaria-fia and analise-cenario-vencimento guided prompts in pt-BR', async () => {
    expect(FIAINVEST_PROMPT_NAMES).toEqual(['rotina-diaria-fia', 'analise-cenario-vencimento']);

    const prompts = createFiaInvestPrompts();
    expect(prompts).toHaveLength(2);
    expect(prompts.map((p) => p.name)).toEqual([...FIAINVEST_PROMPT_NAMES]);

    const rotina = prompts.find((p) => p.name === 'rotina-diaria-fia')!;
    const rotinaDefault = await rotina.get({});
    expect(rotinaDefault.messages).toHaveLength(1);
    const rotinaDefaultText = (rotinaDefault.messages[0]!.content as { text: string }).text;
    expect(rotinaDefaultText).toContain('consultar_notificacoes');
    expect(rotinaDefaultText).toContain('obter_acoes_a_realizar');
    expect(rotinaDefaultText).toContain('consultar_honrar_puts');

    const rotinaWallet = await rotina.get({ nome_carteira: 'BTG Ações' });
    const rotinaWalletText = (rotinaWallet.messages[0]!.content as { text: string }).text;
    expect(rotinaWalletText).toContain('BTG Ações');

    const vencimento = prompts.find((p) => p.name === 'analise-cenario-vencimento')!;
    const vencimentoDefault = await vencimento.get({});
    const vencDefaultText = (vencimentoDefault.messages[0]!.content as { text: string }).text;
    expect(vencDefaultText).toContain('consultar_exercicio_opcoes');

    const vencimentoFiltered = await vencimento.get({
      base_ticker: 'PETR4',
      expiration_date: '2026-12-18',
    });
    const vencFilteredText = (vencimentoFiltered.messages[0]!.content as { text: string }).text;
    expect(vencFilteredText).toContain('consultar_monitor_opcoes');
    expect(vencFilteredText).toContain('PETR4');
    expect(vencFilteredText).toContain('2026-12-18');
  });

  it('assembles IMcpPlugin metadata and validates/refreshes upstream credentials safely', async () => {
    const loginFixture = loadFixture('auth-login.json');
    const refreshFixture = loadFixture('auth-refresh.json');

    const plugin = createFiaInvestPlugin({
      fetchFn: vi.fn<FiaInvestFetchFn>((input, init) => {
        const url = new URL(
          typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
        );
        const body =
          typeof init?.body === 'string' ? (JSON.parse(init.body) as Record<string, string>) : {};
        if (url.pathname === '/api/auth/login/') {
          if (body.password === 'wrong-pass') {
            return Promise.resolve(
              jsonResponse({ detail: 'Invalid credentials', password: 'wrong-pass' }, 401),
            );
          }
          return Promise.resolve(jsonResponse(loginFixture));
        }
        if (url.pathname === '/api/auth/token/refresh/') {
          if (body.refresh === 'bad-refresh') {
            return Promise.resolve(jsonResponse({ detail: 'Token expired' }, 401));
          }
          return Promise.resolve(jsonResponse(refreshFixture));
        }
        return Promise.resolve(jsonResponse({ detail: 'Not found' }, 404));
      }),
    });

    expect(plugin.metadata).toMatchObject({
      id: 'fiainvest',
      slug: 'fiainvest',
      category: 'investments',
      locale: 'pt-BR',
    });

    const auth = plugin.getAuthRequirements();
    expect(auth.authType).toBe('credentials');
    expect(auth.loginPrompt?.fields.map((f) => f.name)).toEqual(['email', 'password']);

    // Missing input -> sanitized invalid
    expect(await auth.validateUpstream!({ email: '', password: '' })).toMatchObject({
      valid: false,
    });

    // Wrong password -> sanitized invalid without leaking password
    const badLogin = await auth.validateUpstream!({
      email: 'investor@example.com',
      password: 'wrong-pass',
    });
    expect(badLogin.valid).toBe(false);
    if (!badLogin.valid) {
      expect(badLogin.error).not.toContain('wrong-pass');
    }

    // Valid login
    const okLogin = await auth.validateUpstream!({
      email: 'investor@example.com',
      password: 'correct-password',
    });
    expect(okLogin).toEqual({
      valid: true,
      upstreamAccountId: 'usr_synthetic_001',
      email: 'investor@example.com',
      credentials: {
        access: 'synthetic-access-token-v1',
        refresh: 'synthetic-refresh-token-v1',
      },
    });

    // Missing refresh token -> invalid
    expect(await auth.refreshUpstream!({ access: 'a' })).toMatchObject({ valid: false });

    // Bad refresh -> invalid
    expect(await auth.refreshUpstream!({ refresh: 'bad-refresh' })).toMatchObject({ valid: false });

    // Valid refresh
    expect(
      await auth.refreshUpstream!({
        access: 'old-access',
        refresh: 'synthetic-refresh-token-v1',
        upstreamAccountId: 'usr_synthetic_001',
      }),
    ).toEqual({
      valid: true,
      upstreamAccountId: 'usr_synthetic_001',
      credentials: {
        access: 'synthetic-access-token-v2',
        refresh: 'synthetic-refresh-token-v2',
      },
    });
  });

  it('wires registerResources, registerTools, and registerPrompts with fail-closed credentials and 401 refresh persistence', async () => {
    const refreshFixture = loadFixture('auth-refresh.json');
    const calendarFixture = loadFixture('calendar.json');
    const optionsExerciseFixture = loadFixture('options-exercise.json');

    const plugin = createFiaInvestPlugin({
      fetchFn: vi.fn<FiaInvestFetchFn>((input, init) => {
        const url = new URL(
          typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
        );
        const auth = new Headers(init?.headers).get('authorization');

        if (url.pathname === '/api/auth/token/refresh/') {
          return Promise.resolve(jsonResponse(refreshFixture));
        }
        if (auth === 'Bearer expired-access') {
          return Promise.resolve(jsonResponse({ detail: 'expired' }, 401));
        }
        if (url.pathname === '/api/resources/calendar/') {
          return Promise.resolve(jsonResponse(calendarFixture));
        }
        if (url.pathname === '/api/wallet/account_options_exercise/') {
          return Promise.resolve(jsonResponse(optionsExerciseFixture));
        }
        return Promise.resolve(jsonResponse({ detail: 'Not found' }, 404));
      }),
    });

    const missingCtx: PluginExecutionContext = {
      userId: 'u1',
      pluginSlug: 'fiainvest',
      credentials: null,
      updateCredentials: () => Promise.resolve(),
    };
    await expect(plugin.registerResources(missingCtx)).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 401,
    });
    await expect(plugin.registerTools(missingCtx)).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 401,
    });

    // registerPrompts does not require upstream credentials
    expect(await plugin.registerPrompts(missingCtx)).toHaveLength(2);

    const updateCredentials = vi.fn<PluginExecutionContext['updateCredentials']>(() =>
      Promise.resolve(),
    );
    const validCtx: PluginExecutionContext = {
      userId: 'u1',
      pluginSlug: 'fiainvest',
      credentials: { access: 'expired-access', refresh: 'valid-refresh' },
      updateCredentials,
    };

    const resources = await plugin.registerResources(validCtx);
    expect(resources).toHaveLength(8);
    const calendar = resources.find((r) => r.uri === 'fiainvest://mercado/calendario')!;
    const readRes = await calendar.read(calendar.uri);
    expect(JSON.parse((readRes[0] as { text: string }).text)).toEqual(calendarFixture);
    expect(updateCredentials).toHaveBeenCalledWith({
      access: 'synthetic-access-token-v2',
      refresh: 'synthetic-refresh-token-v2',
    });

    const tools = await plugin.registerTools({
      ...validCtx,
      credentials: { access: 'synthetic-access-token-v2', refresh: 'synthetic-refresh-token-v2' },
    });
    expect(tools).toHaveLength(13);
    const exerciseTool = tools.find((t) => t.name === 'consultar_exercicio_opcoes')!;
    const toolRes = await exerciseTool.execute({});
    expect(toolRes.isError).toBeUndefined();
    expect(toolRes.structuredContent).toEqual({ data: optionsExerciseFixture });

    // Real FIA Invest logins may return refresh: '' alongside a valid access JWT
    const emptyRefreshTools = await plugin.registerTools({
      ...validCtx,
      credentials: { access: 'synthetic-access-token-v2', refresh: '' },
    });
    expect(emptyRefreshTools).toHaveLength(13);
  });

  it('keeps plugins/fiainvest/src/{prompts,plugin}.ts free of node:*, process.env, Buffer, and /* v8 ignore */', () => {
    const promptsPath = fileURLToPath(new URL('../src/prompts.ts', import.meta.url));
    const pluginPath = fileURLToPath(new URL('../src/plugin.ts', import.meta.url));
    for (const filePath of [promptsPath, pluginPath]) {
      const source = readFileSync(filePath, 'utf8');
      expect(source).not.toMatch(/['"]node:[^'"]+['"]/);
      expect(source).not.toMatch(/\bprocess\.env\b/);
      expect(source).not.toMatch(/\bBuffer\b/);
      expect(source).not.toMatch(/v8 ignore/);
    }
  });
});
