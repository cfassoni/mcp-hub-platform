/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { UpstreamClientError } from '@mcphub/core';
import { describe, expect, it, vi } from 'vitest';
import {
  FIAINVEST_TOOL_NAMES,
  createFiaInvestClient,
  createFiaInvestDiscovery,
  createFiaInvestTools,
  createUpstreamOriginGuard,
  type FiaInvestFetchFn,
  type FiaInvestToolName,
} from '../src/index.js';
import { UPSTREAM_FIDELITY_NOTICE } from '../src/tools.js';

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

function createHarness(
  handler: (url: URL, init?: RequestInit) => Response | Promise<Response>,
  options: { nowMs?: number } = {},
) {
  const fetchFn = vi.fn<FiaInvestFetchFn>((input, init) => {
    const url = new URL(
      typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
    );
    return Promise.resolve(handler(url, init));
  });

  const client = createFiaInvestClient({
    tokens: { access: 'tok-synthetic', refresh: 'ref-synthetic' },
    fetchFn,
    originGuard: createUpstreamOriginGuard({
      minDelayMs: 0,
      maxDelayMs: 0,
      sleep: async () => {},
    }),
  });

  const discovery = createFiaInvestDiscovery(client, {
    now: () => options.nowMs ?? Date.parse('2026-12-01T12:00:00Z'),
  });

  return { fetchFn, client, discovery };
}

function getTool(tools: ReturnType<typeof createFiaInvestTools>, name: FiaInvestToolName) {
  const tool = tools.find((t) => t.name === name);
  if (!tool) {
    throw new Error(`Missing tool: ${name}`);
  }
  return tool;
}

describe('TSK-04.4 / TSK-04.13 14 Operational & Analytical Tools (plugins/fiainvest/src/tools.ts)', () => {
  it('exports exact 14 FIAINVEST_TOOL_NAMES with pt-BR metadata, strict schemas, and readOnly annotations', () => {
    expect(FIAINVEST_TOOL_NAMES).toEqual([
      'obter_acoes_a_realizar',
      'consultar_notificacoes',
      'consultar_honrar_puts',
      'consultar_ranking_ia',
      'consultar_sugestoes_aporte',
      'consultar_monitor_opcoes',
      'consultar_exercicio_opcoes',
      'consultar_pnl_e_renda',
      'calcular_hedge_beta',
      'consultar_eventos_posicao',
      'consultar_historico_operacoes',
      'consultar_alocacao_carteiras',
      'simular_estrutura_opcoes',
      'consultar_posicoes_carteira',
    ]);

    const { client, discovery } = createHarness(() => jsonResponse({}));
    const tools = createFiaInvestTools(client, discovery);

    expect(tools).toHaveLength(14);
    expect(tools.map((t) => t.name)).toEqual([...FIAINVEST_TOOL_NAMES]);

    for (const tool of tools) {
      expect(tool.title).toBeDefined();
      expect(tool.title!.length).toBeGreaterThan(5);
      expect(tool.description.length).toBeGreaterThan(15);
      expect(tool.inputSchema.type).toBe('object');
      expect(tool.inputSchema.additionalProperties).toBe(false);
      expect(tool.annotations).toEqual({
        title: tool.title,
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      });
    }
  });

  it('aligns pt-BR descriptions with upstream scope and pagination guidance (TSK-04.17 / #113)', () => {
    const { client, discovery } = createHarness(() => jsonResponse({}));
    const tools = createFiaInvestTools(client, discovery);

    const actions = getTool(tools, 'obter_acoes_a_realizar');
    expect(actions.description).not.toContain('aportes, vendas, travas ou ajustes');
    expect(actions.description).toContain('Ações a serem executadas');
    expect(actions.description).toContain('consultar_sugestoes_aporte');
    expect(actions.description).toContain('consultar_alocacao_carteiras');

    const notifications = getTool(tools, 'consultar_notificacoes');
    expect(notifications.description).not.toContain('80%');
    expect(notifications.description).toContain('servidor');

    const ranking = getTool(tools, 'consultar_ranking_ia');
    expect(ranking.description).toContain('MID_DAY');
    expect(ranking.description).toContain('OPEN');
    expect(ranking.description).toContain('status');
    expect(ranking.description).toContain('date');
    expect(ranking.description).toContain('mais recente');
    expect(ranking.description).toContain('dia útil seguinte');
    expect(ranking.description).toContain('pregão anterior');
    expect(ranking.inputSchema.properties?.status?.description).toContain('dia útil seguinte');

    const pnl = getTool(tools, 'consultar_pnl_e_renda');
    expect(pnl.description).toContain('account_monthly_income');
    expect(pnl.description).toContain('anual');
    expect(pnl.description).toContain('pnl_chart_data');
    expect(pnl.description).toContain('renda');
    expect(pnl.inputSchema.properties?.granularidade?.description).toContain(
      'account_monthly_income',
    );
    expect(pnl.inputSchema.properties?.meses?.description).toContain('exclusivamente');
    expect(pnl.inputSchema.properties?.meses?.description).toContain('pnl_chart_data');

    const paginatedTools: readonly FiaInvestToolName[] = [
      'consultar_notificacoes',
      'consultar_ranking_ia',
      'consultar_eventos_posicao',
      'consultar_historico_operacoes',
      'consultar_pnl_e_renda',
      'consultar_posicoes_carteira',
    ];
    for (const toolName of paginatedTools) {
      const pageDesc = getTool(tools, toolName).inputSchema.properties?.page?.description ?? '';
      expect(pageDesc).toContain('next');
      expect(pageDesc).toContain('null');
      expect(pageDesc).toContain('nunca acesse diretamente a URL do campo next');
    }
  });

  it('executes wallet-scoped tools with dynamic wallet resolution and pass-through fidelity', async () => {
    const simplifiedList = loadFixture('simplified-list.json');
    const walletActions = loadFixture('wallet-actions.json');
    const putHonoring = loadFixture('put-honoring.json');
    const purchaseList = loadFixture('purchase-list.json');
    const financialDelta = loadFixture('financial-delta.json');
    const nonOptionTickers = loadFixture('non-option-tickers.json');

    const requested: string[] = [];
    const { client, discovery } = createHarness((url) => {
      requested.push(url.pathname + url.search);
      switch (url.pathname) {
        case '/api/wallet/wallets/simplified_list/':
          return jsonResponse(simplifiedList);
        case '/api/wallet/wallets/201a2745-be0d-4c73-9a86-6c1468aa2a80/actions/':
          return jsonResponse(walletActions);
        case '/api/wallet/wallets/61707c0c-4a3c-4bdd-8e0c-57e709c7d052/actions/':
          return jsonResponse(walletActions);
        case '/api/wallet/wallets/201a2745-be0d-4c73-9a86-6c1468aa2a80/put_honoring_capital_distribution/':
          return jsonResponse(putHonoring);
        case '/api/plurii_ia/ai_ranking_purchase_list/':
          return jsonResponse(purchaseList);
        case '/api/wallet/wallets/201a2745-be0d-4c73-9a86-6c1468aa2a80/financial_delta/':
          return jsonResponse(financialDelta);
        case '/api/wallet/wallets/201a2745-be0d-4c73-9a86-6c1468aa2a80/get_wallet_non_option_tickers/':
          return jsonResponse(nonOptionTickers);
        default:
          return jsonResponse({ detail: 'Not found' }, 404);
      }
    });

    const tools = createFiaInvestTools(client, discovery);

    // 1. obter_acoes_a_realizar (default first active wallet, array payload wrapped in { data })
    const resActionsDefault = await getTool(tools, 'obter_acoes_a_realizar').execute({});
    expect(resActionsDefault.isError).toBeUndefined();
    expect(resActionsDefault.content).toEqual([
      { type: 'text', text: JSON.stringify(walletActions) },
    ]);
    expect(resActionsDefault.structuredContent).toEqual({ data: walletActions });

    // 1b. obter_acoes_a_realizar (explicit nome_carteira)
    const resActionsNamed = await getTool(tools, 'obter_acoes_a_realizar').execute({
      nome_carteira: 'XP Dividendos',
    });
    expect(resActionsNamed.isError).toBeUndefined();
    expect(requested).toContain(
      '/api/wallet/wallets/61707c0c-4a3c-4bdd-8e0c-57e709c7d052/actions/',
    );

    // 3. consultar_honrar_puts (object payload directly in structuredContent)
    const resPuts = await getTool(tools, 'consultar_honrar_puts').execute({
      nome_carteira: 'BTG_ACOES',
    });
    expect(resPuts.isError).toBeUndefined();
    expect(resPuts.content).toEqual([{ type: 'text', text: JSON.stringify(putHonoring) }]);
    expect(resPuts.structuredContent).toEqual(putHonoring);

    // 5. consultar_sugestoes_aporte
    const resAporte = await getTool(tools, 'consultar_sugestoes_aporte').execute({
      nome_carteira: 'BTG Caixa',
    });
    expect(resAporte.isError).toBeUndefined();
    expect(requested).toContain(
      '/api/plurii_ia/ai_ranking_purchase_list/?wallet_id=2bdb4b9d-ec6a-4faf-8863-4d76e484612d',
    );
    expect(resAporte.structuredContent).toEqual({ data: purchaseList });

    // 9. calcular_hedge_beta
    const resHedge = await getTool(tools, 'calcular_hedge_beta').execute({});
    expect(resHedge.isError).toBeUndefined();
    const expectedHedge = {
      wallet_id: '201a2745-be0d-4c73-9a86-6c1468aa2a80',
      wallet_name: 'BTG Ações',
      financial_delta: financialDelta,
      non_option_tickers: nonOptionTickers,
    };
    expect(resHedge.content).toEqual([{ type: 'text', text: JSON.stringify(expectedHedge) }]);
    expect(resHedge.structuredContent).toEqual(expectedHedge);
  });

  it('executes account, ranking, events, operations, and notifications tools with query forwarding', async () => {
    const communications = loadFixture('communications-unread.json');
    const ranking = loadFixture('ranking-ia-sharpe.json');
    const exercise = loadFixture('options-exercise.json');
    const events = loadFixture('position-events.json');
    const operations = loadFixture('stock-operations.json');

    const requested: string[] = [];
    const { client, discovery } = createHarness((url) => {
      requested.push(url.pathname + url.search);
      switch (url.pathname) {
        case '/api/user/communications/':
          return jsonResponse(communications);
        case '/api/plurii_ia/ranking_ia_sharpe/':
          return jsonResponse(ranking);
        case '/api/wallet/account_options_exercise/':
          return jsonResponse(exercise);
        case '/api/wallet/position_events/':
          return jsonResponse(events);
        case '/api/wallet/stock_operations/':
          return jsonResponse(operations);
        default:
          return jsonResponse({ detail: 'Not found' }, 404);
      }
    });

    const tools = createFiaInvestTools(client, discovery);

    // 2. consultar_notificacoes defaults + explicit
    const resNotifDefault = await getTool(tools, 'consultar_notificacoes').execute({});
    expect(resNotifDefault.isError).toBeUndefined();
    expect(requested).toContain('/api/user/communications/?page_size=10&type=unread');

    await getTool(tools, 'consultar_notificacoes').execute({
      apenas_nao_lidas: false,
      limite: 25,
      page: 2,
    });
    expect(requested).toContain('/api/user/communications/?page_size=25&page=2');

    // 4. consultar_ranking_ia defaults + filters
    await getTool(tools, 'consultar_ranking_ia').execute({});
    expect(requested).toContain('/api/plurii_ia/ranking_ia_sharpe/');

    const resRankFiltered = await getTool(tools, 'consultar_ranking_ia').execute({
      idiv: true,
      market_maker: false,
      ibov: true,
      smll: false,
      ticker: ' PETR4 ',
    });
    expect(resRankFiltered.isError).toBeUndefined();
    expect(requested).toContain(
      '/api/plurii_ia/ranking_ia_sharpe/?idiv=1&market_maker=0&ibov=1&smll=0&code=PETR4',
    );

    const resRankVale = await getTool(tools, 'consultar_ranking_ia').execute({
      idiv: true,
      market_maker: true,
      ibov: false,
      smll: false,
      ticker: 'VALE3',
      page: 2,
      limite: 50,
    });
    expect(resRankVale.isError).toBeUndefined();
    expect(requested).toContain(
      '/api/plurii_ia/ranking_ia_sharpe/?idiv=1&market_maker=1&ibov=0&smll=0&code=VALE3&page=2&page_size=50',
    );

    const rankingTool = getTool(tools, 'consultar_ranking_ia');
    expect(rankingTool.inputSchema.properties?.status).toEqual({
      type: 'string',
      enum: ['MID_DAY', 'OPEN'],
      description: expect.stringMatching(/MID_DAY.*OPEN/),
    });
    expect(rankingTool.inputSchema.properties?.status).not.toHaveProperty('default');
    expect(rankingTool.inputSchema.properties?.date).toEqual({
      type: 'string',
      pattern: '^\\d{4}-\\d{2}-\\d{2}$',
      description: expect.stringContaining('YYYY-MM-DD'),
    });
    expect(rankingTool.inputSchema.properties?.date).not.toHaveProperty('default');

    const resRankOpen = await rankingTool.execute({ status: 'OPEN' });
    expect(resRankOpen.isError).toBeUndefined();
    expect(requested).toContain('/api/plurii_ia/ranking_ia_sharpe/?status=OPEN');

    const resRankMidDate = await rankingTool.execute({
      status: 'MID_DAY',
      date: '2026-12-09',
    });
    expect(resRankMidDate.isError).toBeUndefined();
    expect(requested).toContain('/api/plurii_ia/ranking_ia_sharpe/?status=MID_DAY&date=2026-12-09');

    const resRankCombined = await rankingTool.execute({
      ticker: 'VALE3',
      status: 'OPEN',
      date: '2026-12-09',
      page: 1,
      limite: 20,
    });
    expect(resRankCombined.isError).toBeUndefined();
    expect(requested).toContain(
      '/api/plurii_ia/ranking_ia_sharpe/?code=VALE3&status=OPEN&date=2026-12-09&page=1&page_size=20',
    );

    // 7. consultar_exercicio_opcoes
    const resEx = await getTool(tools, 'consultar_exercicio_opcoes').execute({});
    expect(resEx.isError).toBeUndefined();
    expect(resEx.structuredContent).toEqual({ data: exercise });

    // 10. consultar_eventos_posicao
    const eventsTool = getTool(tools, 'consultar_eventos_posicao');
    expect(eventsTool.inputSchema.properties).not.toHaveProperty('apenas_pendentes');
    expect(eventsTool.description).toContain('is_applied');

    await eventsTool.execute({});
    expect(requested).toContain('/api/wallet/position_events/');

    await eventsTool.execute({
      ticker: ' BBAS3 ',
      page: 2,
      limite: 50,
    });
    expect(requested).toContain('/api/wallet/position_events/?ticker=BBAS3&page=2&page_size=50');

    // 11. consultar_historico_operacoes
    await getTool(tools, 'consultar_historico_operacoes').execute({});
    expect(requested).toContain('/api/wallet/stock_operations/?page_size=20');

    const resOps = await getTool(tools, 'consultar_historico_operacoes').execute({
      ticker: ' ITUB4 ',
      limite: 50,
      page: 2,
    });
    expect(resOps.isError).toBeUndefined();
    expect(requested).toContain('/api/wallet/stock_operations/?page_size=50&ticker=ITUB4&page=2');
    expect(resOps.structuredContent).toEqual(operations);
  });

  it('dispatches all tipo x granularidade combinations in consultar_pnl_e_renda', async () => {
    const fixtures: Readonly<Record<string, unknown>> = {
      '/api/pnl/pnl_chart_data/': loadFixture('pnl-chart-data.json'),
      '/api/pnl/monthly_income_chart_data/': loadFixture('monthly-income-chart-data.json'),
      '/api/pnl/account_daily/': loadFixture('account-daily.json'),
      '/api/pnl/account_monthly/': loadFixture('account-monthly.json'),
      '/api/pnl/account_yearly/': loadFixture('account-yearly.json'),
      '/api/pnl/account_monthly_income/': loadFixture('account-monthly-income.json'),
      '/api/pnl/account_proportional_income/': loadFixture('account-proportional-income.json'),
    };

    const requested: string[] = [];
    const { client, discovery } = createHarness((url) => {
      requested.push(url.pathname + url.search);
      const data = fixtures[url.pathname];
      return data !== undefined ? jsonResponse(data) : jsonResponse({ detail: 'Not found' }, 404);
    });

    const pnlTool = getTool(createFiaInvestTools(client, discovery), 'consultar_pnl_e_renda');

    // Default: tipo='ambos', granularidade='resumo', meses=6
    const resDefault = await pnlTool.execute({});
    expect(resDefault.isError).toBeUndefined();
    expect(resDefault.structuredContent).toEqual({
      tipo: 'ambos',
      granularidade: 'resumo',
      meses: 6,
      pnl: fixtures['/api/pnl/pnl_chart_data/'],
      renda: fixtures['/api/pnl/monthly_income_chart_data/'],
    });
    expect(requested).toContain('/api/pnl/pnl_chart_data/?period=monthly&period_count=6');
    expect(requested).toContain('/api/pnl/monthly_income_chart_data/');
    expect(requested.some((r) => r.includes('months='))).toBe(false);

    const stripEmail = (payload: unknown): unknown =>
      Array.isArray(payload)
        ? payload.map((item) => {
            const copy = { ...(item as Record<string, unknown>) };
            delete copy.account_user_email;
            return copy;
          })
        : payload;

    const matrix: ReadonlyArray<{
      granularidade: 'resumo' | 'diario' | 'mensal' | 'anual';
      pnlPath: string;
      rendaPath: string;
    }> = [
      {
        granularidade: 'resumo',
        pnlPath: '/api/pnl/pnl_chart_data/',
        rendaPath: '/api/pnl/monthly_income_chart_data/',
      },
      {
        granularidade: 'diario',
        pnlPath: '/api/pnl/account_daily/',
        rendaPath: '/api/pnl/account_proportional_income/',
      },
      {
        granularidade: 'mensal',
        pnlPath: '/api/pnl/account_monthly/',
        rendaPath: '/api/pnl/account_monthly_income/',
      },
      {
        granularidade: 'anual',
        pnlPath: '/api/pnl/account_yearly/',
        rendaPath: '/api/pnl/account_monthly_income/',
      },
    ];

    for (const entry of matrix) {
      const resPnl = await pnlTool.execute({
        tipo: 'pnl',
        granularidade: entry.granularidade,
        meses: 12,
        ...(entry.granularidade !== 'resumo' ? { page: 2 } : {}),
      });
      expect(resPnl.isError).toBeUndefined();
      expect(requested).toContain(
        entry.granularidade === 'resumo'
          ? `${entry.pnlPath}?period=monthly&period_count=12`
          : `${entry.pnlPath}?page=2`,
      );
      const expectedPnl = stripEmail(fixtures[entry.pnlPath]);
      expect(resPnl.structuredContent).toEqual(
        Array.isArray(expectedPnl) ? { data: expectedPnl } : expectedPnl,
      );
      expect((resPnl.content[0] as { text: string }).text).not.toContain('account_user_email');

      const resRenda = await pnlTool.execute({
        tipo: 'renda',
        granularidade: entry.granularidade,
        meses: 12,
        ...(entry.granularidade !== 'resumo' ? { page: 2 } : {}),
      });
      expect(resRenda.isError).toBeUndefined();
      expect(requested).toContain(
        entry.granularidade === 'resumo' ? entry.rendaPath : `${entry.rendaPath}?page=2`,
      );
      const expectedRenda = fixtures[entry.rendaPath];
      expect(resRenda.structuredContent).toEqual(
        Array.isArray(expectedRenda) ? { data: expectedRenda } : expectedRenda,
      );

      const resAmbos = await pnlTool.execute({
        tipo: 'ambos',
        granularidade: entry.granularidade,
        meses: 3,
      });
      expect(resAmbos.isError).toBeUndefined();
      expect(resAmbos.structuredContent).toEqual({
        tipo: 'ambos',
        granularidade: entry.granularidade,
        meses: 3,
        pnl: expectedPnl,
        renda: expectedRenda,
      });
      expect((resAmbos.content[0] as { text: string }).text).not.toContain('account_user_email');
    }

    // Paginated DRF { results: [...] } shape also strips account_user_email
    const { client: pagedClient, discovery: pagedDiscovery } = createHarness(() =>
      jsonResponse({
        count: 1,
        next: null,
        previous: null,
        results: [{ date: '2026-11-29', daily_pnl: 350.75, account_user_email: 'a@b.com' }],
      }),
    );
    const pagedRes = await getTool(
      createFiaInvestTools(pagedClient, pagedDiscovery),
      'consultar_pnl_e_renda',
    ).execute({ tipo: 'pnl', granularidade: 'diario', page: 1 });
    expect(pagedRes.structuredContent).toEqual({
      count: 1,
      next: null,
      previous: null,
      results: [{ date: '2026-11-29', daily_pnl: 350.75 }],
    });
  });

  it('resolves nearest expiration_date dynamically and forwards monitor & strategy builder payloads', async () => {
    const expirationDates = loadFixture('option-expiration-dates.json');
    const monitor = loadFixture('options-monitor.json');
    const strategyResult = loadFixture('option-strategy-builder.json');

    const requested: string[] = [];
    const postBodies: unknown[] = [];
    const { client, discovery } = createHarness((url, init) => {
      requested.push(`${init?.method ?? 'GET'} ${url.pathname}${url.search}`);
      if (init?.method === 'POST' && typeof init.body === 'string') {
        postBodies.push(JSON.parse(init.body));
      }

      switch (url.pathname) {
        case '/api/options_income/option_expiration_dates/':
          return jsonResponse(expirationDates);
        case '/api/options_income/options_monitor_builder/':
          return jsonResponse(monitor);
        case '/api/options_income/option_strategy_builder/':
          return jsonResponse(strategyResult);
        default:
          return jsonResponse({ detail: 'Not found' }, 404);
      }
    });

    const tools = createFiaInvestTools(client, discovery);

    // 6. consultar_monitor_opcoes (omitted expiration_date -> '2026-12-18')
    const resMonitorAuto = await getTool(tools, 'consultar_monitor_opcoes').execute({
      base_ticker: ' PETR4 ',
    });
    expect(resMonitorAuto.isError).toBeUndefined();
    expect(requested).toContain('GET /api/options_income/option_expiration_dates/');
    expect(requested).toContain(
      'GET /api/options_income/options_monitor_builder/?base_ticker=PETR4&expiration_date=2026-12-18',
    );
    expect(resMonitorAuto.structuredContent).toEqual(monitor);

    // 6b. consultar_monitor_opcoes (explicit expiration_date & low-delta 0.5–1 pass-through)
    const resMonitorExplicit = await getTool(tools, 'consultar_monitor_opcoes').execute({
      base_ticker: 'VALE3',
      expiration_date: '2027-01-15',
      lower_delta: 0.5,
      upper_delta: 1,
    });
    expect(resMonitorExplicit.isError).toBeUndefined();
    expect(requested).toContain(
      'GET /api/options_income/options_monitor_builder/?base_ticker=VALE3&expiration_date=2027-01-15&lower_delta=0.5&upper_delta=1',
    );

    // 13. simular_estrutura_opcoes (omitted expiration_date + default amount/asset_ratio/consider_base_ticker_cost)
    const simTool = getTool(tools, 'simular_estrutura_opcoes');
    expect(simTool.inputSchema.properties?.amount).toMatchObject({
      type: 'number',
      minimum: 0,
      default: 100,
    });
    expect(simTool.inputSchema.properties?.asset_ratio).toMatchObject({
      type: 'number',
      default: 0,
    });
    expect(simTool.inputSchema.properties?.consider_base_ticker_cost).toMatchObject({
      type: 'boolean',
      default: false,
    });
    expect(simTool.inputSchema.properties?.options_list?.items).toEqual({
      type: 'object',
      properties: {
        ticker: {
          type: 'string',
          minLength: 1,
          description: 'Código da opção na B3 (ex.: PETRL501).',
        },
        ratio: {
          type: 'number',
          description:
            'Proporção/sentido da perna (positivo = compra, negativo = venda; ex.: 1 ou -1).',
        },
      },
      required: ['ticker', 'ratio'],
      additionalProperties: false,
    });

    const legs = [{ ticker: ' PETRL380 ', ratio: -1 }];
    const resSimAuto = await simTool.execute({
      base_ticker: ' PETR4 ',
      options_list: legs,
    });
    expect(resSimAuto.isError).toBeUndefined();
    expect(postBodies[0]).toEqual({
      base_ticker: 'PETR4',
      expiration_date: '2026-12-18',
      amount: 100,
      asset_ratio: 0,
      consider_base_ticker_cost: false,
      options_list: [{ ticker: 'PETRL380', ratio: -1 }],
    });
    expect(resSimAuto.structuredContent).toEqual(strategyResult);

    // 13b. simular_estrutura_opcoes (explicit expiration_date + amount + asset_ratio + consider_base_ticker_cost)
    const resSimExplicit = await simTool.execute({
      base_ticker: 'PETR4',
      expiration_date: '2027-02-19',
      options_list: [{ ticker: 'PETRL380', ratio: -1 }],
      amount: 500,
      asset_ratio: 1,
      consider_base_ticker_cost: true,
    });
    expect(resSimExplicit.isError).toBeUndefined();
    expect(postBodies[1]).toEqual({
      base_ticker: 'PETR4',
      expiration_date: '2027-02-19',
      amount: 500,
      asset_ratio: 1,
      consider_base_ticker_cost: true,
      options_list: [{ ticker: 'PETRL380', ratio: -1 }],
    });
  });

  it('resolves account_id dynamically for consultar_alocacao_carteiras (array & paginated DRF)', async () => {
    const walletAllocations = loadFixture('wallet-allocations.json');
    const externalWallets = loadFixture('external-wallets.json');
    const walletTargets = loadFixture('wallet-targets.json');

    for (const accountsPayload of [
      [{ id: '1001', account_number: '000000-0' }],
      {
        count: 1,
        next: null,
        previous: null,
        results: [{ id: '1001', account_number: '000000-0' }],
      },
    ]) {
      const requested: string[] = [];
      const { client, discovery } = createHarness((url) => {
        requested.push(url.pathname);
        switch (url.pathname) {
          case '/api/wallet/wallet_allocations/':
            return jsonResponse(walletAllocations);
          case '/api/allocation/external-wallets/':
            return jsonResponse(externalWallets);
          case '/api/user/accounts/':
            return jsonResponse(accountsPayload);
          case '/api/user/accounts/1001/wallet_targets/':
            return jsonResponse(walletTargets);
          default:
            return jsonResponse({ detail: 'Not found' }, 404);
        }
      });

      const tool = getTool(createFiaInvestTools(client, discovery), 'consultar_alocacao_carteiras');
      const result = await tool.execute({});
      expect(result.isError).toBeUndefined();
      expect(requested).toContain('/api/user/accounts/1001/wallet_targets/');
      expect(result.structuredContent).toEqual({
        wallet_allocations: walletAllocations,
        external_wallets: externalWallets,
        account_id: '1001',
        wallet_targets: walletTargets,
      });
    }
  });

  it('forwards AbortSignal to upstream client and discovery calls', async () => {
    const controller = new AbortController();
    const receivedSignals: Array<AbortSignal | null | undefined> = [];

    const { client, discovery } = createHarness((url, init) => {
      receivedSignals.push(init?.signal);
      if (url.pathname === '/api/wallet/wallets/simplified_list/') {
        return jsonResponse(loadFixture('simplified-list.json'));
      }
      return jsonResponse(loadFixture('wallet-actions.json'));
    });

    const tools = createFiaInvestTools(client, discovery, controller.signal);
    const spyClientGet = vi.spyOn(client, 'get');
    const spyResolveWallet = vi.spyOn(discovery, 'resolveWallet');

    await getTool(tools, 'obter_acoes_a_realizar').execute({});

    expect(spyResolveWallet).toHaveBeenCalledWith(undefined, { signal: controller.signal });
    expect(spyClientGet).toHaveBeenCalledWith(
      '/api/wallet/wallets/201a2745-be0d-4c73-9a86-6c1468aa2a80/actions/',
      undefined,
      controller.signal,
    );
    expect(receivedSignals.every((s) => s instanceof AbortSignal)).toBe(true);
  });

  it('rejects invalid runtime arguments with isError: true without calling upstream fetch', async () => {
    const { fetchFn, client, discovery } = createHarness(() => jsonResponse({}));
    const tools = createFiaInvestTools(client, discovery);

    const invalidCases: Array<{
      tool: FiaInvestToolName;
      args: Readonly<Record<string, unknown>>;
    }> = [
      {
        tool: 'obter_acoes_a_realizar',
        args: null as unknown as Readonly<Record<string, unknown>>,
      },
      { tool: 'obter_acoes_a_realizar', args: [] as unknown as Readonly<Record<string, unknown>> },
      { tool: 'consultar_exercicio_opcoes', args: { extra: true } },
      { tool: 'obter_acoes_a_realizar', args: { nome_carteira: '   ' } },
      { tool: 'consultar_notificacoes', args: { apenas_nao_lidas: 'true' } },
      { tool: 'consultar_notificacoes', args: { limite: 0 } },
      { tool: 'consultar_notificacoes', args: { limite: 101 } },
      { tool: 'consultar_notificacoes', args: { limite: 5.5 } },
      { tool: 'consultar_notificacoes', args: { page: 0 } },
      { tool: 'consultar_ranking_ia', args: { idiv: 1 } },
      { tool: 'consultar_ranking_ia', args: { ticker: '' } },
      { tool: 'consultar_ranking_ia', args: { page: 0 } },
      { tool: 'consultar_ranking_ia', args: { limite: 101 } },
      { tool: 'consultar_ranking_ia', args: { status: 'CLOSED' } },
      { tool: 'consultar_ranking_ia', args: { status: 123 } },
      { tool: 'consultar_ranking_ia', args: { date: '11-12-2026' } },
      { tool: 'consultar_ranking_ia', args: { date: '2026/12/11' } },
      { tool: 'consultar_monitor_opcoes', args: {} },
      { tool: 'consultar_monitor_opcoes', args: { base_ticker: '  ' } },
      {
        tool: 'consultar_monitor_opcoes',
        args: { base_ticker: 'PETR4', expiration_date: '18-12-2026' },
      },
      {
        tool: 'consultar_monitor_opcoes',
        args: { base_ticker: 'PETR4', lower_delta: Number.NaN },
      },
      {
        tool: 'consultar_monitor_opcoes',
        args: { base_ticker: 'PETR4', upper_delta: Number.POSITIVE_INFINITY },
      },
      {
        tool: 'consultar_monitor_opcoes',
        args: { base_ticker: 'PETR4', lower_delta: -0.4 },
      },
      {
        tool: 'consultar_monitor_opcoes',
        args: { base_ticker: 'PETR4', upper_delta: 101 },
      },
      {
        tool: 'consultar_monitor_opcoes',
        args: { base_ticker: 'PETR4', lower_delta: 60, upper_delta: 20 },
      },
      { tool: 'consultar_pnl_e_renda', args: { tipo: 'invalido' } },
      { tool: 'consultar_pnl_e_renda', args: { granularidade: 'semanal' } },
      { tool: 'consultar_pnl_e_renda', args: { meses: 0 } },
      { tool: 'consultar_pnl_e_renda', args: { meses: 121 } },
      { tool: 'consultar_pnl_e_renda', args: { page: 0 } },
      { tool: 'consultar_eventos_posicao', args: { apenas_pendentes: true } },
      { tool: 'consultar_eventos_posicao', args: { ticker: '' } },
      { tool: 'consultar_eventos_posicao', args: { page: 0 } },
      { tool: 'consultar_eventos_posicao', args: { limite: 0 } },
      { tool: 'consultar_historico_operacoes', args: { limite: 200 } },
      { tool: 'consultar_historico_operacoes', args: { page: 1.5 } },
      { tool: 'simular_estrutura_opcoes', args: { base_ticker: 'PETR4' } },
      {
        tool: 'simular_estrutura_opcoes',
        args: { base_ticker: 'PETR4', options_list: [] },
      },
      {
        tool: 'simular_estrutura_opcoes',
        args: { base_ticker: 'PETR4', options_list: ['invalid-leg'] },
      },
      {
        tool: 'simular_estrutura_opcoes',
        args: { base_ticker: 'PETR4', options_list: [{ ticker: 'PETRL380' }] },
      },
      {
        tool: 'simular_estrutura_opcoes',
        args: { base_ticker: 'PETR4', options_list: [{ ticker: '   ', ratio: 1 }] },
      },
      {
        tool: 'simular_estrutura_opcoes',
        args: { base_ticker: 'PETR4', options_list: [{ ticker: 'PETRL380', ratio: 'bad' }] },
      },
      {
        tool: 'simular_estrutura_opcoes',
        args: { base_ticker: 'PETR4', options_list: [{ ticker: 'PETRL380', ratio: -1, extra: 1 }] },
      },
      {
        tool: 'simular_estrutura_opcoes',
        args: {
          base_ticker: 'PETR4',
          options_list: [{ ticker: 'PETRL380', ratio: -1 }],
          amount: -1,
        },
      },
      {
        tool: 'simular_estrutura_opcoes',
        args: {
          base_ticker: 'PETR4',
          options_list: [{ ticker: 'PETRL380', ratio: -1 }],
          asset_ratio: 'bad',
        },
      },
      {
        tool: 'simular_estrutura_opcoes',
        args: {
          base_ticker: 'PETR4',
          options_list: [{ ticker: 'PETRL380', ratio: -1 }],
          consider_base_ticker_cost: 'yes',
        },
      },
    ];

    for (const testCase of invalidCases) {
      const result = await getTool(tools, testCase.tool).execute(testCase.args);
      expect(result.isError).toBe(true);
      expect(result.content).toHaveLength(1);
      expect(result.content[0]).toMatchObject({ type: 'text' });
      expect((result.content[0] as { text: string }).text).toMatch(/^Argumentos inválidos:/);
    }

    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('catches UpstreamClientError and unexpected errors with sanitized isError: true responses', async () => {
    // 1. Missing/invalid account ID in consultar_alocacao_carteiras
    for (const badAccounts of [[], { results: [] }, loadFixture('user-accounts.json')]) {
      const { client, discovery } = createHarness((url) => {
        switch (url.pathname) {
          case '/api/wallet/wallet_allocations/':
            return jsonResponse([]);
          case '/api/allocation/external-wallets/':
            return jsonResponse([]);
          case '/api/user/accounts/':
            return jsonResponse(badAccounts);
          default:
            return jsonResponse({}, 404);
        }
      });

      const res = await getTool(
        createFiaInvestTools(client, discovery),
        'consultar_alocacao_carteiras',
      ).execute({});
      expect(res.isError).toBe(true);
      expect((res.content[0] as { text: string }).text).toContain(
        'No FIA Invest account found for wallet targets',
      );
    }

    // 2. UpstreamClientError with secret material in message is sanitized
    const { client: errClient, discovery: errDiscovery } = createHarness(() =>
      jsonResponse({ detail: 'bad' }, 500),
    );
    vi.spyOn(errClient, 'get').mockRejectedValueOnce(
      new UpstreamClientError({
        message:
          'Failed with Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig and password=supersecretvalue',
        status: 502,
        pluginSlug: 'fiainvest',
        upstreamEndpoint: '/api/wallet/account_options_exercise/',
      }),
    );

    const errTools = createFiaInvestTools(errClient, errDiscovery);
    const errRes = await getTool(errTools, 'consultar_exercicio_opcoes').execute({});
    expect(errRes.isError).toBe(true);
    const errText = (errRes.content[0] as { text: string }).text;
    expect(errText).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(errText).not.toContain('supersecretvalue');
    expect(errText).toContain('[REDACTED]');

    // 3. Unexpected non-UpstreamClientError returns generic pt-BR error without leaking secrets
    vi.spyOn(errClient, 'get').mockRejectedValueOnce(
      new Error('Unexpected crash with password=raw-secret-123'),
    );
    const unexpectedRes = await getTool(errTools, 'consultar_exercicio_opcoes').execute({});
    expect(unexpectedRes.isError).toBe(true);
    expect(unexpectedRes.content).toEqual([
      { type: 'text', text: 'Erro interno ao executar ferramenta FIA Invest.' },
    ]);
  });

  it('surfaces bounded, sanitized non-HTML 4xx bodies while suppressing HTML and 5xx bodies (TSK-04.7)', async () => {
    const { client, discovery } = createHarness(() => jsonResponse({}));
    const tools = createFiaInvestTools(client, discovery);
    const tool = getTool(tools, 'consultar_exercicio_opcoes');

    // 1. JSON 400 body is surfaced after em-dash
    vi.spyOn(client, 'get').mockRejectedValueOnce(
      new UpstreamClientError({
        message: 'FIA Invest API error 400 on /api/options_income/option_strategy_builder/',
        status: 400,
        pluginSlug: 'fiainvest',
        upstreamEndpoint: '/api/options_income/option_strategy_builder/',
        sanitizedBody: '  {"options_list":["Field is required."]}  ',
      }),
    );
    const res400 = await tool.execute({});
    expect(res400.isError).toBe(true);
    expect((res400.content[0] as { text: string }).text).toBe(
      'FIA Invest API error 400 on /api/options_income/option_strategy_builder/ — {"options_list":["Field is required."]}',
    );

    // 2. Secret material inside 4xx sanitizedBody is redacted
    vi.spyOn(client, 'get').mockRejectedValueOnce(
      new UpstreamClientError({
        message: 'FIA Invest API error 401',
        status: 401,
        pluginSlug: 'fiainvest',
        upstreamEndpoint: '/api/wallet/account_options_exercise/',
        sanitizedBody: 'Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig password=topsecret',
      }),
    );
    const res401 = await tool.execute({});
    const text401 = (res401.content[0] as { text: string }).text;
    expect(text401).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(text401).not.toContain('topsecret');
    expect(text401).toContain('FIA Invest API error 401 — ');
    expect(text401).toContain('[REDACTED]');

    // 3. >1000 char 4xx body is truncated to 1000 chars + '...'
    const longBody = 'x'.repeat(1200);
    vi.spyOn(client, 'get').mockRejectedValueOnce(
      new UpstreamClientError({
        message: 'FIA Invest API error 422',
        status: 422,
        pluginSlug: 'fiainvest',
        upstreamEndpoint: '/api/wallet/account_options_exercise/',
        sanitizedBody: longBody,
      }),
    );
    const res422 = await tool.execute({});
    expect((res422.content[0] as { text: string }).text).toBe(
      `FIA Invest API error 422 — ${'x'.repeat(1000)}...`,
    );

    // 4. HTML 404 body and whitespace-only 400 body are suppressed
    for (const suppressedBody of [
      '  <!DOCTYPE html><html><body>Not Found</body></html>',
      '<html><body>404</body></html>',
      '   ',
    ]) {
      vi.spyOn(client, 'get').mockRejectedValueOnce(
        new UpstreamClientError({
          message: 'FIA Invest API error 404',
          status: 404,
          pluginSlug: 'fiainvest',
          upstreamEndpoint: '/api/wallet/account_options_exercise/',
          sanitizedBody: suppressedBody,
        }),
      );
      const resHtml = await tool.execute({});
      expect((resHtml.content[0] as { text: string }).text).toBe('FIA Invest API error 404');
    }

    // 5. 5xx body is suppressed
    vi.spyOn(client, 'get').mockRejectedValueOnce(
      new UpstreamClientError({
        message: 'FIA Invest API error 500',
        status: 500,
        pluginSlug: 'fiainvest',
        upstreamEndpoint: '/api/wallet/account_options_exercise/',
        sanitizedBody: '{"traceback":"internal stack"}',
      }),
    );
    const res500 = await tool.execute({});
    expect((res500.content[0] as { text: string }).text).toBe('FIA Invest API error 500');
  });

  it('keeps plugins/fiainvest/src/tools.ts free of node:*, process.env, Buffer, and /* v8 ignore */', () => {
    const toolsPath = fileURLToPath(new URL('../src/tools.ts', import.meta.url));
    const source = readFileSync(toolsPath, 'utf8');
    expect(source).not.toMatch(/['"]node:[^'"]+['"]/);
    expect(source).not.toMatch(/\bprocess\.env\b/);
    expect(source).not.toMatch(/\bBuffer\b/);
    expect(source).not.toMatch(/v8 ignore/);
  });
});

describe('TSK-04.13 consultar_posicoes_carteira Custody Tool', () => {
  it('defines pt-BR metadata, strict inputSchema, and readOnly ToolAnnotations', () => {
    const { client, discovery } = createHarness(() => jsonResponse({}));
    const tools = createFiaInvestTools(client, discovery);
    const tool = getTool(tools, 'consultar_posicoes_carteira' as FiaInvestToolName);

    expect(tool.title).toBe('Consultar Posições e Custódia da Carteira');
    expect(tool.description).toBe(
      `Consulta posições em custódia (ações, opções e caixa) de uma carteira específica ou o consolidado da conta FIA Invest. ${UPSTREAM_FIDELITY_NOTICE}`,
    );
    expect(tool.annotations).toEqual({
      title: 'Consultar Posições e Custódia da Carteira',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    });
    expect(tool.inputSchema).toEqual({
      type: 'object',
      properties: {
        nome_carteira: {
          type: 'string',
          minLength: 1,
          description:
            'Nome, código ou ID da carteira ativa (ações ou caixa). Se omitido, retorna a visão consolidada da conta.',
        },
        page: {
          type: 'integer',
          minimum: 1,
          description:
            'Número da página para posições atuais em custódia no modo consolidado (inicia em 1; não usar com nome_carteira). Interrompa a paginação quando next for null; avance incrementando o argumento page e nunca acesse diretamente a URL do campo next.',
        },
        limite: {
          type: 'integer',
          minimum: 1,
          maximum: 100,
          description:
            'Quantidade máxima de posições retornadas por página no modo consolidado (1 a 100; não usar com nome_carteira).',
        },
      },
      required: [],
      additionalProperties: false,
    });
    expect(tool.inputSchema.properties?.page).not.toHaveProperty('default');
    expect(getTool(tools, 'consultar_notificacoes').inputSchema.properties?.page?.default).toBe(1);
  });

  it('executes account-wide consolidated mode without args and with pagination', async () => {
    const simplifiedList = loadFixture('simplified-list.json');
    const currentPositions = loadFixture('current-positions.json');
    const accountOpenOptions = loadFixture('account-open-options.json');

    const requested: string[] = [];
    const { client, discovery } = createHarness((url) => {
      requested.push(url.pathname + url.search);
      switch (url.pathname) {
        case '/api/wallet/wallets/simplified_list/':
          return jsonResponse(simplifiedList);
        case '/api/wallet/current_positions/':
          return jsonResponse(currentPositions);
        case '/api/wallet/account_open_options_positions/':
          return jsonResponse(accountOpenOptions);
        default:
          return jsonResponse({ detail: 'Not found' }, 404);
      }
    });

    const tools = createFiaInvestTools(client, discovery);
    const tool = getTool(tools, 'consultar_posicoes_carteira' as FiaInvestToolName);

    // 1. No args -> no query params on any of the 3 parallel endpoints
    const resDefault = await tool.execute({});
    expect(resDefault.isError).toBeUndefined();
    expect(resDefault.structuredContent).toEqual({
      mode: 'account',
      simplified_list: simplifiedList,
      current_positions: currentPositions,
      account_open_options_positions: accountOpenOptions,
    });
    expect(JSON.parse((resDefault.content[0] as { text: string }).text)).toEqual(
      resDefault.structuredContent,
    );
    expect(requested).toEqual([
      '/api/wallet/wallets/simplified_list/',
      '/api/wallet/current_positions/',
      '/api/wallet/account_open_options_positions/',
    ]);

    // 2. With pagination -> forwards page & page_size to current_positions only
    requested.length = 0;
    const resPaged = await tool.execute({ page: 2, limite: 50 });
    expect(resPaged.isError).toBeUndefined();
    expect(resPaged.structuredContent).toEqual({
      mode: 'account',
      simplified_list: simplifiedList,
      current_positions: currentPositions,
      account_open_options_positions: accountOpenOptions,
    });
    expect(requested).toEqual(['/api/wallet/current_positions/?page=2&page_size=50']);
  });

  it('executes wallet-scoped mode for both stock and cash wallets via discovery.resolveWallet', async () => {
    const simplifiedList = loadFixture('simplified-list.json');
    const walletDetail = loadFixture('wallet-detail.json');
    const hierarchicalPositions = loadFixture('hierarchical-positions.json');

    const cashWalletDetail = {
      ...(walletDetail as Record<string, unknown>),
      id: '2bdb4b9d-ec6a-4faf-8863-4d76e484612d',
      name: 'BTG Caixa',
      code: 'BTG_CAIXA',
      wallet_automation_algorithm: 'caixa',
      wallet_details: { wallet_type: 'cash' },
    };
    const cashHierarchical = {
      wallet_id: '2bdb4b9d-ec6a-4faf-8863-4d76e484612d',
      wallet_name: 'BTG Caixa',
      total_value: 50000.0,
      cash_balance: 50000.0,
      assets: [],
    };

    const requested: string[] = [];
    const { client, discovery } = createHarness((url) => {
      requested.push(url.pathname + url.search);
      switch (url.pathname) {
        case '/api/wallet/wallets/simplified_list/':
          return jsonResponse(simplifiedList);
        case '/api/wallet/wallets/201a2745-be0d-4c73-9a86-6c1468aa2a80/':
          return jsonResponse(walletDetail);
        case '/api/wallet/hierarchical_positions/201a2745-be0d-4c73-9a86-6c1468aa2a80/':
          return jsonResponse(hierarchicalPositions);
        case '/api/wallet/wallets/2bdb4b9d-ec6a-4faf-8863-4d76e484612d/':
          return jsonResponse(cashWalletDetail);
        case '/api/wallet/hierarchical_positions/2bdb4b9d-ec6a-4faf-8863-4d76e484612d/':
          return jsonResponse(cashHierarchical);
        default:
          return jsonResponse({ detail: 'Not found' }, 404);
      }
    });

    const spyResolveWallet = vi.spyOn(discovery, 'resolveWallet');
    const tools = createFiaInvestTools(client, discovery);
    const tool = getTool(tools, 'consultar_posicoes_carteira' as FiaInvestToolName);

    // Stock wallet (with surrounding whitespace trimmed)
    const stockRes = await tool.execute({ nome_carteira: '  BTG Ações  ' });
    expect(stockRes.isError).toBeUndefined();
    expect(stockRes.structuredContent).toEqual({
      mode: 'wallet',
      wallet_id: '201a2745-be0d-4c73-9a86-6c1468aa2a80',
      wallet_name: 'BTG Ações',
      wallet: walletDetail,
      hierarchical_positions: hierarchicalPositions,
    });
    expect(JSON.parse((stockRes.content[0] as { text: string }).text)).toEqual(
      stockRes.structuredContent,
    );
    expect(spyResolveWallet).toHaveBeenCalledWith('BTG Ações', { signal: undefined });
    expect(requested).toEqual([
      '/api/wallet/wallets/simplified_list/',
      '/api/wallet/wallets/201a2745-be0d-4c73-9a86-6c1468aa2a80/',
      '/api/wallet/hierarchical_positions/201a2745-be0d-4c73-9a86-6c1468aa2a80/',
    ]);

    // Cash wallet (no walletType restriction)
    requested.length = 0;
    const cashRes = await tool.execute({ nome_carteira: 'BTG Caixa' });
    expect(cashRes.isError).toBeUndefined();
    expect(cashRes.structuredContent).toEqual({
      mode: 'wallet',
      wallet_id: '2bdb4b9d-ec6a-4faf-8863-4d76e484612d',
      wallet_name: 'BTG Caixa',
      wallet: cashWalletDetail,
      hierarchical_positions: cashHierarchical,
    });
    expect(spyResolveWallet).toHaveBeenCalledWith('BTG Caixa', { signal: undefined });
    expect(requested).toEqual([
      '/api/wallet/wallets/2bdb4b9d-ec6a-4faf-8863-4d76e484612d/',
      '/api/wallet/hierarchical_positions/2bdb4b9d-ec6a-4faf-8863-4d76e484612d/',
    ]);
  });

  it('rejects invalid arguments and cross-field pagination combinations without calling fetch', async () => {
    const { fetchFn, client, discovery } = createHarness(() => jsonResponse({}));
    const tools = createFiaInvestTools(client, discovery);
    const tool = getTool(tools, 'consultar_posicoes_carteira' as FiaInvestToolName);

    const invalidCases: Array<{
      args: Readonly<Record<string, unknown>>;
      expectedText?: string;
    }> = [
      { args: { unknownKey: true } },
      { args: { nome_carteira: '   ' } },
      { args: { page: 0 } },
      { args: { page: 1.5 } },
      { args: { limite: 0 } },
      { args: { limite: 101 } },
      {
        args: { nome_carteira: 'BTG Ações', page: 1 },
        expectedText:
          'Argumentos inválidos: page e limite só se aplicam ao modo consolidado (sem nome_carteira)',
      },
      {
        args: { nome_carteira: 'BTG Ações', limite: 10 },
        expectedText:
          'Argumentos inválidos: page e limite só se aplicam ao modo consolidado (sem nome_carteira)',
      },
      {
        args: { nome_carteira: 'BTG Ações', page: 2, limite: 50 },
        expectedText:
          'Argumentos inválidos: page e limite só se aplicam ao modo consolidado (sem nome_carteira)',
      },
    ];

    for (const testCase of invalidCases) {
      const result = await tool.execute(testCase.args);
      expect(result.isError).toBe(true);
      const text = (result.content[0] as { text: string }).text;
      expect(text).toMatch(/^Argumentos inválidos:/);
      if (testCase.expectedText) {
        expect(text).toBe(testCase.expectedText);
      }
    }

    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('handles 404 wallet not found, parallel 4xx/5xx upstream failures, and AbortSignal forwarding', async () => {
    const simplifiedList = loadFixture('simplified-list.json');
    const walletDetail = loadFixture('wallet-detail.json');
    const hierarchicalPositions = loadFixture('hierarchical-positions.json');
    const currentPositions = loadFixture('current-positions.json');
    const accountOpenOptions = loadFixture('account-open-options.json');

    // 1. Wallet not found (404)
    const { client: notFoundClient, discovery: notFoundDiscovery } = createHarness((url) => {
      if (url.pathname === '/api/wallet/wallets/simplified_list/') {
        return jsonResponse(simplifiedList);
      }
      return jsonResponse({ detail: 'Not found' }, 404);
    });
    const notFoundTool = getTool(
      createFiaInvestTools(notFoundClient, notFoundDiscovery),
      'consultar_posicoes_carteira' as FiaInvestToolName,
    );
    const notFoundRes = await notFoundTool.execute({ nome_carteira: 'Carteira Inexistente' });
    expect(notFoundRes.isError).toBe(true);
    expect((notFoundRes.content[0] as { text: string }).text).toContain('Carteira Inexistente');

    // 2. Parallel 4xx in wallet-scoped mode returns sanitized error
    const { client: err4xxClient, discovery: err4xxDiscovery } = createHarness((url) => {
      if (url.pathname === '/api/wallet/wallets/simplified_list/') {
        return jsonResponse(simplifiedList);
      }
      if (url.pathname === '/api/wallet/wallets/201a2745-be0d-4c73-9a86-6c1468aa2a80/') {
        return jsonResponse(walletDetail);
      }
      return jsonResponse({ detail: 'Carteira bloqueada' }, 403);
    });
    const err4xxTool = getTool(
      createFiaInvestTools(err4xxClient, err4xxDiscovery),
      'consultar_posicoes_carteira' as FiaInvestToolName,
    );
    const err4xxRes = await err4xxTool.execute({ nome_carteira: 'BTG Ações' });
    expect(err4xxRes.isError).toBe(true);
    expect((err4xxRes.content[0] as { text: string }).text).toContain('Carteira bloqueada');

    // 3. Parallel 5xx in account-wide mode suppresses internal body
    const { client: err5xxClient, discovery: err5xxDiscovery } = createHarness((url) => {
      if (url.pathname === '/api/wallet/wallets/simplified_list/') {
        return jsonResponse(simplifiedList);
      }
      if (url.pathname === '/api/wallet/current_positions/') {
        return jsonResponse({ traceback: 'secret internal stack' }, 500);
      }
      return jsonResponse(accountOpenOptions);
    });
    const err5xxTool = getTool(
      createFiaInvestTools(err5xxClient, err5xxDiscovery),
      'consultar_posicoes_carteira' as FiaInvestToolName,
    );
    const err5xxRes = await err5xxTool.execute({});
    expect(err5xxRes.isError).toBe(true);
    expect((err5xxRes.content[0] as { text: string }).text).not.toContain('secret internal stack');

    // 4. AbortSignal forwarding in both modes
    const controller = new AbortController();
    const receivedSignals: Array<AbortSignal | null | undefined> = [];
    const { client: sigClient, discovery: sigDiscovery } = createHarness((url, init) => {
      receivedSignals.push(init?.signal);
      switch (url.pathname) {
        case '/api/wallet/wallets/simplified_list/':
          return jsonResponse(simplifiedList);
        case '/api/wallet/current_positions/':
          return jsonResponse(currentPositions);
        case '/api/wallet/account_open_options_positions/':
          return jsonResponse(accountOpenOptions);
        case '/api/wallet/wallets/201a2745-be0d-4c73-9a86-6c1468aa2a80/':
          return jsonResponse(walletDetail);
        case '/api/wallet/hierarchical_positions/201a2745-be0d-4c73-9a86-6c1468aa2a80/':
          return jsonResponse(hierarchicalPositions);
        default:
          return jsonResponse({}, 404);
      }
    });

    const spyClientGet = vi.spyOn(sigClient, 'get');
    const spyResolveWallet = vi.spyOn(sigDiscovery, 'resolveWallet');
    const sigTool = getTool(
      createFiaInvestTools(sigClient, sigDiscovery, controller.signal),
      'consultar_posicoes_carteira' as FiaInvestToolName,
    );

    await sigTool.execute({});
    await sigTool.execute({ nome_carteira: 'BTG Ações' });

    expect(spyResolveWallet).toHaveBeenCalledWith('BTG Ações', { signal: controller.signal });
    expect(spyClientGet).toHaveBeenCalledWith(
      '/api/wallet/current_positions/',
      undefined,
      controller.signal,
    );
    expect(spyClientGet).toHaveBeenCalledWith(
      '/api/wallet/hierarchical_positions/201a2745-be0d-4c73-9a86-6c1468aa2a80/',
      undefined,
      controller.signal,
    );
    expect(receivedSignals.length).toBeGreaterThan(0);
    expect(receivedSignals.every((s) => s instanceof AbortSignal)).toBe(true);
  });
});

describe('TSK-04.18 pricing_account_source numeric identifier stripping (#116)', () => {
  it('strips purely numeric pricing_account_source while preserving Black-Scholes, yfinance, B3 close price, and null', async () => {
    const monitorFixture = loadFixture('options-monitor-pricing-sources.json');
    const expirationDates = loadFixture('option-expiration-dates.json');
    const { client, discovery } = createHarness((url) => {
      switch (url.pathname) {
        case '/api/options_income/option_expiration_dates/':
          return jsonResponse(expirationDates);
        case '/api/options_income/options_monitor_builder/':
          return jsonResponse(monitorFixture);
        default:
          return jsonResponse({}, 404);
      }
    });

    const tools = createFiaInvestTools(client, discovery);
    const res = await getTool(tools, 'consultar_monitor_opcoes').execute({
      base_ticker: 'PETR4',
      expiration_date: '2026-12-18',
    });

    expect(res.isError).toBeUndefined();
    const rawText = (res.content[0] as { text: string }).text;
    expect(rawText).not.toContain('7654321');
    expect(JSON.parse(rawText)).toEqual(res.structuredContent);

    const structured = res.structuredContent as {
      base_ticker: string;
      spot_price: number;
      calls: Array<Record<string, unknown>>;
      puts: Array<Record<string, unknown>>;
      records: Array<Record<string, unknown>>;
    };
    expect(structured.base_ticker).toBe('PETR4');
    expect(structured.spot_price).toBe(37.85);
    expect(structured.calls[0]).not.toHaveProperty('pricing_account_source');
    expect(Object.keys(structured.calls[0]!)).toEqual([
      'ticker',
      'strike',
      'delta',
      'bid',
      'ask',
      'iv',
    ]);
    expect(structured.puts[0]?.pricing_account_source).toBe('Black-Scholes');
    expect(structured.records).toEqual([
      { ticker: 'PETRL380', price_status: 'UPDATED' },
      { ticker: 'PETRL390', price_status: 'ESTIMATED', pricing_account_source: 'Black-Scholes' },
      { ticker: 'PETRX370', price_status: 'DELAYED', pricing_account_source: 'yfinance' },
      { ticker: 'PETRX380', price_status: 'OUTDATED', pricing_account_source: 'B3 close price' },
      { ticker: 'PETRX390', price_status: 'UNKNOWN', pricing_account_source: null },
    ]);
  });

  it('recursively strips top-level, array, nested, and *_pricing_account_source numeric ids while preserving key order', async () => {
    const simplifiedList = loadFixture('simplified-list.json');
    const positionsFixture = loadFixture('positions-pricing-sources.json');
    const accountOpenOptions = loadFixture('account-open-options.json');

    const { client, discovery } = createHarness((url) => {
      switch (url.pathname) {
        case '/api/wallet/wallets/simplified_list/':
          return jsonResponse(simplifiedList);
        case '/api/wallet/current_positions/':
          return jsonResponse(positionsFixture);
        case '/api/wallet/account_open_options_positions/':
          return jsonResponse(accountOpenOptions);
        default:
          return jsonResponse({}, 404);
      }
    });

    const tools = createFiaInvestTools(client, discovery);
    const res = await getTool(tools, 'consultar_posicoes_carteira').execute({});

    expect(res.isError).toBeUndefined();
    const rawText = (res.content[0] as { text: string }).text;
    for (const forbidden of ['1234567', '7654321', '9876543']) {
      expect(rawText).not.toContain(forbidden);
    }
    expect(JSON.parse(rawText)).toEqual(res.structuredContent);

    const structured = res.structuredContent as {
      current_positions: {
        results: Array<Record<string, unknown>>;
      } & Record<string, unknown>;
    };
    const cp = structured.current_positions;
    expect(cp).not.toHaveProperty('pricing_account_source');
    expect(Object.keys(cp)).toEqual(['count', 'next', 'previous', 'results']);

    const firstResult = cp.results[0]!;
    expect(firstResult).not.toHaveProperty('last_market_price_pricing_account_source');
    expect(Object.keys(firstResult)).toEqual([
      'id',
      'ticker',
      'last_market_price',
      'price_details',
    ]);
    expect(Object.keys(firstResult.price_details as Record<string, unknown>)).toEqual([
      'last_price',
    ]);
    expect((firstResult.price_details as Record<string, unknown>).last_price).toBe(36.8);

    const secondResult = cp.results[1]!;
    expect(secondResult).not.toHaveProperty('last_market_price_pricing_account_source');
    expect((secondResult.price as Record<string, unknown>).pricing_account_source).toBe('yfinance');

    const thirdResult = cp.results[2]!;
    expect(thirdResult.last_market_price_pricing_account_source).toBe('B3 close price');
  });

  it('strips account_user_email recursively from renda and nested tool responses', async () => {
    const { client, discovery } = createHarness((url) => {
      if (url.pathname === '/api/pnl/account_monthly_income/') {
        return jsonResponse({
          count: 1,
          next: null,
          previous: null,
          results: [
            {
              month: '2026-11',
              total_income: 120.5,
              account_user_email: 'renda-user@example.com',
            },
          ],
        });
      }
      if (url.pathname === '/api/user/communications/') {
        return jsonResponse({
          count: 1,
          next: null,
          previous: null,
          results: [
            {
              id: 42,
              message: 'Dividend credited',
              meta: { account_user_email: 'x@example.com' },
            },
          ],
        });
      }
      return jsonResponse({}, 404);
    });

    const tools = createFiaInvestTools(client, discovery);

    const rendaRes = await getTool(tools, 'consultar_pnl_e_renda').execute({
      tipo: 'renda',
      granularidade: 'mensal',
      page: 1,
    });
    expect(rendaRes.isError).toBeUndefined();
    expect((rendaRes.content[0] as { text: string }).text).not.toContain('account_user_email');
    expect(rendaRes.structuredContent).toEqual({
      count: 1,
      next: null,
      previous: null,
      results: [{ month: '2026-11', total_income: 120.5 }],
    });

    const notifRes = await getTool(tools, 'consultar_notificacoes').execute({ page: 1 });
    expect(notifRes.isError).toBeUndefined();
    expect((notifRes.content[0] as { text: string }).text).not.toContain('account_user_email');
    expect(notifRes.structuredContent).toEqual({
      count: 1,
      next: null,
      previous: null,
      results: [{ id: 42, message: 'Dividend credited', meta: {} }],
    });
  });

  it('uses authentic upstream wallet-mode fixture shapes and type quirks (TSK-04.21 / #124)', async () => {
    const simplifiedList = loadFixture('simplified-list.json');
    const walletDetail = loadFixture('wallet-detail.json') as Record<string, unknown>;
    const hierarchicalPositions = loadFixture('hierarchical-positions.json') as Record<
      string,
      unknown
    >;

    const { client, discovery } = createHarness((url) => {
      switch (url.pathname) {
        case '/api/wallet/wallets/simplified_list/':
          return jsonResponse(simplifiedList);
        case '/api/wallet/wallets/201a2745-be0d-4c73-9a86-6c1468aa2a80/':
          return jsonResponse(walletDetail);
        case '/api/wallet/hierarchical_positions/201a2745-be0d-4c73-9a86-6c1468aa2a80/':
          return jsonResponse(hierarchicalPositions);
        default:
          return jsonResponse({}, 404);
      }
    });

    const tools = createFiaInvestTools(client, discovery);
    const res = await getTool(tools, 'consultar_posicoes_carteira').execute({
      nome_carteira: 'BTG Ações',
    });
    expect(res.isError).toBeUndefined();

    const structured = res.structuredContent as {
      wallet: {
        positions: Array<Record<string, unknown>>;
        strategies: Array<Record<string, unknown>>;
      };
      hierarchical_positions: {
        count: number;
        page_count: number;
        results: Array<Record<string, unknown>>;
      };
    };

    expect(Array.isArray(structured.wallet.positions)).toBe(true);
    expect(structured.wallet.positions).toHaveLength(2);
    expect(Array.isArray(structured.wallet.strategies)).toBe(true);
    expect(structured.wallet.strategies).toHaveLength(2);

    expect(structured.hierarchical_positions.count).toBeGreaterThan(0);
    expect(structured.hierarchical_positions.page_count).toBe(0);
    expect(Array.isArray(structured.hierarchical_positions.results)).toBe(true);
    for (const item of structured.hierarchical_positions.results) {
      expect(Array.isArray(item.children)).toBe(true);
      expect(typeof item.ml_percentile).toBe('number');
    }

    const pos0 = structured.wallet.positions[0]!;
    const strat0 = structured.wallet.strategies[0]!;
    const primary0 = strat0.primary_position as Record<string, unknown>;
    const hier0 = structured.hierarchical_positions.results[0]!;
    expect(pos0.id).toBe(primary0.id);
    expect(pos0.id).toBe(hier0.id);
    expect(typeof pos0.ml_percentile).toBe('string');
    expect(typeof primary0.ml_percentile).toBe('string');
    expect(typeof strat0.ml_percentile).toBe('number');
    expect(typeof pos0.last_price).toBe('string');
    expect(typeof pos0.average_price).toBe('string');
    expect(res.structuredContent).toEqual({
      mode: 'wallet',
      wallet_id: '201a2745-be0d-4c73-9a86-6c1468aa2a80',
      wallet_name: 'BTG Ações',
      wallet: walletDetail,
      hierarchical_positions: hierarchicalPositions,
    });
  });

  it('appends UPSTREAM_FIDELITY_NOTICE once to every tool description (TSK-04.22 / #126)', () => {
    const { client, discovery } = createHarness(() => jsonResponse({}));
    const tools = createFiaInvestTools(client, discovery);

    expect(tools).toHaveLength(14);
    for (const tool of tools) {
      expect(tool.description.endsWith(` ${UPSTREAM_FIDELITY_NOTICE}`)).toBe(true);
      expect(tool.description.split(UPSTREAM_FIDELITY_NOTICE)).toHaveLength(2);
    }
  });
});
