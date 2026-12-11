import {
  UpstreamClientError,
  sanitizeUpstreamText,
  type JsonSchema,
  type ToolDefinition,
  type ToolInputSchema,
  type ToolResult,
} from '@mcphub/core';
import {
  FIAINVEST_PLUGIN_SLUG,
  type FiaInvestClient,
  type FiaInvestQueryParams,
} from './client.js';
import type { FiaInvestDiscovery } from './discovery.js';

/** Canonical ordered list of the 14 operational & analytical FIA Invest MCP tool names. */
export const FIAINVEST_TOOL_NAMES = [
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
] as const;

/** Union of the 14 canonical FIA Invest MCP tool names. */
export type FiaInvestToolName = (typeof FIAINVEST_TOOL_NAMES)[number];

type PnlType = 'pnl' | 'renda' | 'ambos';
type PnlGranularity = 'resumo' | 'diario' | 'mensal' | 'anual';

interface ToolContext {
  readonly client: FiaInvestClient;
  readonly discovery: FiaInvestDiscovery;
  readonly signal?: AbortSignal;
}

interface ToolSpec {
  readonly name: FiaInvestToolName;
  readonly title: string;
  readonly description: string;
  readonly inputSchema: ToolInputSchema;
  readonly validate?: (args: Readonly<Record<string, unknown>>) => string | null;
  readonly run: (ctx: ToolContext, args: Readonly<Record<string, unknown>>) => Promise<unknown>;
}

const WALLET_NAME_SCHEMA: JsonSchema = {
  type: 'string',
  minLength: 1,
  description:
    'Nome, código ou ID da carteira ativa. Se omitido, utiliza a primeira carteira ativa encontrada.',
};

const EXPIRATION_DATE_SCHEMA: JsonSchema = {
  type: 'string',
  pattern: '^\\d{4}-\\d{2}-\\d{2}$',
  description:
    'Data de vencimento no formato YYYY-MM-DD. Se omitida, resolve automaticamente o próximo vencimento oficial na B3.',
};

const PAGINATION_GUIDANCE =
  'Interrompa a paginação quando next for null; avance incrementando o argumento page e nunca acesse diretamente a URL do campo next.';

const PAGE_SCHEMA: JsonSchema = {
  type: 'integer',
  minimum: 1,
  default: 1,
  description: `Número da página para resultados paginados (inicia em 1). ${PAGINATION_GUIDANCE}`,
};

const LIMITE_SCHEMA: JsonSchema = {
  type: 'integer',
  minimum: 1,
  maximum: 100,
  description: 'Quantidade máxima de itens retornados por página (1 a 100).',
};

const PNL_ENDPOINTS: Readonly<
  Record<PnlGranularity, { readonly pnl: string; readonly renda: string }>
> = {
  resumo: {
    pnl: '/api/pnl/pnl_chart_data/',
    renda: '/api/pnl/monthly_income_chart_data/',
  },
  diario: {
    pnl: '/api/pnl/account_daily/',
    renda: '/api/pnl/account_proportional_income/',
  },
  mensal: {
    pnl: '/api/pnl/account_monthly/',
    renda: '/api/pnl/account_monthly_income/',
  },
  anual: {
    pnl: '/api/pnl/account_yearly/',
    renda: '/api/pnl/account_monthly_income/',
  },
};

function isPlainRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function validateField(key: string, schema: JsonSchema, value: unknown): string | null {
  switch (schema.type) {
    case 'boolean':
      return typeof value === 'boolean' ? null : `campo "${key}" deve ser booleano`;
    case 'integer':
      return typeof value === 'number' &&
        Number.isInteger(value) &&
        (schema.minimum === undefined || value >= schema.minimum) &&
        (schema.maximum === undefined || value <= schema.maximum)
        ? null
        : `campo "${key}" deve ser um inteiro válido`;
    case 'number':
      return typeof value === 'number' &&
        Number.isFinite(value) &&
        (schema.minimum === undefined || value >= schema.minimum) &&
        (schema.maximum === undefined || value <= schema.maximum)
        ? null
        : `campo "${key}" deve ser um número finito válido`;
    case 'array': {
      if (!Array.isArray(value) || value.length === 0 || !value.every(isPlainRecord)) {
        return `campo "${key}" deve ser uma lista não vazia de objetos`;
      }
      const itemSchema = schema.items;
      if (itemSchema?.properties !== undefined) {
        const objectSchema: ToolInputSchema = { ...itemSchema, type: 'object' };
        for (let i = 0; i < value.length; i += 1) {
          const itemError = validateArgs(objectSchema, value[i]);
          if (itemError !== null) {
            return `${key}[${String(i)}]: ${itemError}`;
          }
        }
      }
      return null;
    }
    default:
      if (
        typeof value !== 'string' ||
        (schema.enum !== undefined && !schema.enum.includes(value)) ||
        (schema.minLength !== undefined && value.trim().length < schema.minLength) ||
        (schema.pattern !== undefined && !new RegExp(schema.pattern).test(value))
      ) {
        return `campo "${key}" inválido`;
      }
      return null;
  }
}

function validateArgs(schema: ToolInputSchema, args: unknown): string | null {
  if (!isPlainRecord(args)) {
    return 'esperado objeto JSON';
  }

  const properties = schema.properties ?? {};
  for (const key of Object.keys(args)) {
    if (!Object.hasOwn(properties, key)) {
      return `parâmetro inesperado "${key}"`;
    }
  }

  for (const reqKey of schema.required ?? []) {
    if (args[reqKey] === undefined) {
      return `parâmetro obrigatório "${reqKey}" ausente`;
    }
  }

  for (const [key, propSchema] of Object.entries(properties)) {
    const value = args[key];
    if (value !== undefined) {
      const error = validateField(key, propSchema, value);
      if (error !== null) {
        return error;
      }
    }
  }

  return null;
}

const PURELY_NUMERIC_ID_RE = /^\d+$/;

function isPricingAccountSourceKey(key: string): boolean {
  return key === 'pricing_account_source' || key.endsWith('_pricing_account_source');
}

function isInternalPricingAccountSourceValue(value: unknown): boolean {
  if (typeof value === 'string') {
    return PURELY_NUMERIC_ID_RE.test(value);
  }
  if (typeof value === 'number') {
    return Number.isInteger(value) && value >= 0;
  }
  return false;
}

function stripInternalPricingAccountSource(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(stripInternalPricingAccountSource);
  }
  if (!isPlainRecord(value)) {
    return value;
  }
  const sanitized: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (isPricingAccountSourceKey(key) && isInternalPricingAccountSourceValue(entry)) {
      continue;
    }
    sanitized[key] = stripInternalPricingAccountSource(entry);
  }
  return sanitized;
}

function toPassThroughResult(payload: unknown): ToolResult {
  const sanitized = stripInternalPricingAccountSource(payload);
  return {
    content: [{ type: 'text', text: JSON.stringify(sanitized) }],
    structuredContent: isPlainRecord(sanitized) ? sanitized : { data: sanitized },
  };
}

const MAX_4XX_ERROR_DETAIL_CHARS = 1000;
const HTML_BODY_PREFIX_RE = /^\s*<(?:!doctype|html)\b/i;

function toExecutionErrorResult(error: unknown): ToolResult {
  if (!(error instanceof UpstreamClientError)) {
    return {
      content: [{ type: 'text', text: 'Erro interno ao executar ferramenta FIA Invest.' }],
      isError: true,
    };
  }

  const baseMessage = sanitizeUpstreamText(error.message);
  const trimmedBody = error.sanitizedBody?.trim();
  if (
    error.status < 400 ||
    error.status >= 500 ||
    !trimmedBody ||
    HTML_BODY_PREFIX_RE.test(trimmedBody)
  ) {
    return {
      content: [{ type: 'text', text: baseMessage }],
      isError: true,
    };
  }

  const sanitizedDetail = sanitizeUpstreamText(trimmedBody);
  const detail =
    sanitizedDetail.length > MAX_4XX_ERROR_DETAIL_CHARS
      ? `${sanitizedDetail.slice(0, MAX_4XX_ERROR_DETAIL_CHARS)}...`
      : sanitizedDetail;

  return {
    content: [{ type: 'text', text: `${baseMessage} — ${detail}` }],
    isError: true,
  };
}

function extractFirstAccountId(payload: unknown): string | null {
  const items = Array.isArray(payload)
    ? payload
    : isPlainRecord(payload) && Array.isArray(payload.results)
      ? payload.results
      : [];
  const first = items[0];
  return isPlainRecord(first) && typeof first.id === 'string' && first.id.length > 0
    ? first.id
    : null;
}

function omitAccountUserEmail(record: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const copy: Record<string, unknown> = { ...record };
  delete copy.account_user_email;
  return copy;
}

function stripAccountUserEmail(payload: unknown): unknown {
  if (Array.isArray(payload)) {
    return payload.map((item) => (isPlainRecord(item) ? omitAccountUserEmail(item) : item));
  }
  if (isPlainRecord(payload) && Array.isArray(payload.results)) {
    return {
      ...payload,
      results: payload.results.map((item) =>
        isPlainRecord(item) ? omitAccountUserEmail(item) : item,
      ),
    };
  }
  return payload;
}

function optionalTrimmedString(value: unknown): string | undefined {
  return typeof value === 'string' ? value.trim() : undefined;
}

const TOOL_SPECS: readonly ToolSpec[] = [
  {
    name: 'obter_acoes_a_realizar',
    title: 'Obter Ações a Realizar na Carteira',
    description:
      'Lista as ações pendentes geradas pela plataforma por ativo no painel "Ações a serem executadas" de uma carteira FIA Invest (ticker + description; lista vazia é comportamento esperado quando não há pendências). Para sugestões de compra ou desvios de alocação, use consultar_sugestoes_aporte e consultar_alocacao_carteiras.',
    inputSchema: {
      type: 'object',
      properties: {
        nome_carteira: WALLET_NAME_SCHEMA,
      },
      required: [],
      additionalProperties: false,
    },
    run: async ({ client, discovery, signal }, args) => {
      const wallet = await discovery.resolveWallet(optionalTrimmedString(args.nome_carteira), {
        signal,
      });
      return client.get(
        `/api/wallet/wallets/${encodeURIComponent(wallet.id)}/actions/`,
        undefined,
        signal,
      );
    },
  },
  {
    name: 'consultar_notificacoes',
    title: 'Consultar Notificações e Alertas',
    description:
      'Consulta notificações e alertas gerados pela plataforma FIA Invest (como delta hedge, alertas de percentil e vencimentos de opções; limiares e textos são definidos pelo servidor).',
    inputSchema: {
      type: 'object',
      properties: {
        apenas_nao_lidas: {
          type: 'boolean',
          default: true,
          description: 'Quando verdadeiro, retorna apenas notificações não lidas.',
        },
        limite: {
          type: 'integer',
          minimum: 1,
          maximum: 100,
          default: 10,
          description: 'Quantidade máxima de notificações retornadas por página.',
        },
        page: PAGE_SCHEMA,
      },
      required: [],
      additionalProperties: false,
    },
    run: ({ client, signal }, args) => {
      const apenasNaoLidas = (args.apenas_nao_lidas as boolean | undefined) ?? true;
      const limite = (args.limite as number | undefined) ?? 10;
      const query: FiaInvestQueryParams = {
        page_size: limite,
        ...(apenasNaoLidas ? { type: 'unread' } : {}),
        ...(args.page !== undefined ? { page: args.page as number } : {}),
      };
      return client.get('/api/user/communications/', query, signal);
    },
  },
  {
    name: 'consultar_honrar_puts',
    title: 'Consultar Capital para Honrar Puts',
    description:
      'Verifica a distribuição de capital e reservas necessárias para honrar puts vendidas em aberto na carteira.',
    inputSchema: {
      type: 'object',
      properties: {
        nome_carteira: WALLET_NAME_SCHEMA,
      },
      required: [],
      additionalProperties: false,
    },
    run: async ({ client, discovery, signal }, args) => {
      const wallet = await discovery.resolveWallet(optionalTrimmedString(args.nome_carteira), {
        signal,
      });
      return client.get(
        `/api/wallet/wallets/${encodeURIComponent(wallet.id)}/put_honoring_capital_distribution/`,
        undefined,
        signal,
      );
    },
  },
  {
    name: 'consultar_ranking_ia',
    title: 'Consultar Ranking IA (Sharpe)',
    description:
      'Consulta o ranking preditivo Plurii IA (Sharpe) com filtros opcionais por índices (IDIV, IBOV, SMLL), market maker, ticker, período de cálculo (status) ou data (date). O endpoint publica dois períodos por data de referência — MID_DAY (meio do dia) e OPEN (fechamento, cálculo mais recente para a data) — portanto cada ativo pode aparecer uma vez por status quando status/date são omitidos.',
    inputSchema: {
      type: 'object',
      properties: {
        idiv: {
          type: 'boolean',
          description: 'Filtrar ativos pertencentes ao índice IDIV.',
        },
        market_maker: {
          type: 'boolean',
          description: 'Filtrar ativos com formador de mercado (market maker) em opções.',
        },
        ibov: {
          type: 'boolean',
          description: 'Filtrar ativos pertencentes ao índice IBOV.',
        },
        smll: {
          type: 'boolean',
          description: 'Filtrar ativos pertencentes ao índice SMLL.',
        },
        ticker: {
          type: 'string',
          minLength: 1,
          description: 'Filtrar por código do ativo (ex.: PETR4).',
        },
        status: {
          type: 'string',
          enum: ['MID_DAY', 'OPEN'],
          description:
            'Período de cálculo do ranking: "MID_DAY" (meio do dia) ou "OPEN" (fechamento, cálculo mais recente para uma data). Se omitido, usa o comportamento padrão da API.',
        },
        date: {
          type: 'string',
          pattern: '^\\d{4}-\\d{2}-\\d{2}$',
          description:
            'Data de referência do ranking no formato YYYY-MM-DD (ex.: 2026-12-09). Se omitida, usa a data padrão da API.',
        },
        page: PAGE_SCHEMA,
        limite: LIMITE_SCHEMA,
      },
      required: [],
      additionalProperties: false,
    },
    run: ({ client, signal }, args) => {
      const ticker = optionalTrimmedString(args.ticker);
      const query: FiaInvestQueryParams = {
        ...(args.idiv !== undefined ? { idiv: (args.idiv as boolean) ? 1 : 0 } : {}),
        ...(args.market_maker !== undefined
          ? { market_maker: (args.market_maker as boolean) ? 1 : 0 }
          : {}),
        ...(args.ibov !== undefined ? { ibov: (args.ibov as boolean) ? 1 : 0 } : {}),
        ...(args.smll !== undefined ? { smll: (args.smll as boolean) ? 1 : 0 } : {}),
        ...(ticker !== undefined ? { code: ticker } : {}),
        ...(args.status !== undefined ? { status: args.status as string } : {}),
        ...(args.date !== undefined ? { date: args.date as string } : {}),
        ...(args.page !== undefined ? { page: args.page as number } : {}),
        ...(args.limite !== undefined ? { page_size: args.limite as number } : {}),
      };
      return client.get('/api/plurii_ia/ranking_ia_sharpe/', query, signal);
    },
  },
  {
    name: 'consultar_sugestoes_aporte',
    title: 'Consultar Sugestões de Aporte IA',
    description:
      'Obtém a lista de sugestões de compra e alocação de aporte ranqueadas pela IA para uma carteira específica.',
    inputSchema: {
      type: 'object',
      properties: {
        nome_carteira: WALLET_NAME_SCHEMA,
      },
      required: [],
      additionalProperties: false,
    },
    run: async ({ client, discovery, signal }, args) => {
      const wallet = await discovery.resolveWallet(optionalTrimmedString(args.nome_carteira), {
        signal,
      });
      return client.get(
        '/api/plurii_ia/ai_ranking_purchase_list/',
        { wallet_id: wallet.id },
        signal,
      );
    },
  },
  {
    name: 'consultar_monitor_opcoes',
    title: 'Consultar Monitor de Opções',
    description:
      'Consulta a grade de opções (calls e puts) de um ativo-objeto para uma data de vencimento e faixa de delta.',
    inputSchema: {
      type: 'object',
      properties: {
        base_ticker: {
          type: 'string',
          minLength: 1,
          description: 'Código do ativo-objeto na B3 (ex.: PETR4, VALE3).',
        },
        expiration_date: EXPIRATION_DATE_SCHEMA,
        lower_delta: {
          type: 'number',
          minimum: 0,
          maximum: 100,
          description:
            'Limite inferior de delta em pontos percentuais (0 a 100; ex.: 20 equivale a 0.20 no campo delta retornado).',
        },
        upper_delta: {
          type: 'number',
          minimum: 0,
          maximum: 100,
          description:
            'Limite superior de delta em pontos percentuais (0 a 100; ex.: 60 equivale a 0.60 no campo delta retornado).',
        },
      },
      required: ['base_ticker'],
      additionalProperties: false,
    },
    validate: (args) =>
      typeof args.lower_delta === 'number' &&
      typeof args.upper_delta === 'number' &&
      args.lower_delta > args.upper_delta
        ? 'campo "lower_delta" não pode ser maior que "upper_delta"'
        : null,
    run: async ({ client, discovery, signal }, args) => {
      const expirationDate =
        (args.expiration_date as string | undefined) ??
        (await discovery.resolveNearestExpirationDate(undefined, { signal }));
      const query: FiaInvestQueryParams = {
        base_ticker: (args.base_ticker as string).trim(),
        expiration_date: expirationDate,
        ...(args.lower_delta !== undefined ? { lower_delta: args.lower_delta as number } : {}),
        ...(args.upper_delta !== undefined ? { upper_delta: args.upper_delta as number } : {}),
      };
      return client.get('/api/options_income/options_monitor_builder/', query, signal);
    },
  },
  {
    name: 'consultar_exercicio_opcoes',
    title: 'Consultar Exercício de Opções',
    description:
      'Consulta as posições de opções sujeitas a exercício ou monitoramento de vencimento na conta.',
    inputSchema: {
      type: 'object',
      properties: {},
      required: [],
      additionalProperties: false,
    },
    run: ({ client, signal }) =>
      client.get('/api/wallet/account_options_exercise/', undefined, signal),
  },
  {
    name: 'consultar_pnl_e_renda',
    title: 'Consultar PnL e Renda da Conta',
    description:
      'Consulta lucros/perdas (PnL) e geração de renda da conta. O parâmetro meses filtra apenas o resumo de PnL (granularidade "resumo", pnl_chart_data); renda retorna o histórico completo sem filtro por meses, e em granularidade "anual" o bloco renda corresponde a account_monthly_income (registros mensais).',
    inputSchema: {
      type: 'object',
      properties: {
        tipo: {
          type: 'string',
          enum: ['pnl', 'renda', 'ambos'],
          default: 'ambos',
          description: "Tipo de métrica desejada: 'pnl', 'renda' ou 'ambos'.",
        },
        granularidade: {
          type: 'string',
          enum: ['resumo', 'diario', 'mensal', 'anual'],
          default: 'resumo',
          description:
            "Granularidade da série: 'resumo', 'diario' (renda retorna account_proportional_income em % mensal), 'mensal' ou 'anual' (renda retorna account_monthly_income em registros mensais).",
        },
        meses: {
          type: 'integer',
          minimum: 1,
          maximum: 120,
          default: 6,
          description:
            'Janela de histórico em meses aplicada exclusivamente ao resumo de PnL (granularidade "resumo", pnl_chart_data); não filtra renda nem tabelas paginadas.',
        },
        page: {
          type: 'integer',
          minimum: 1,
          description: `Número da página para tabelas paginadas (account_daily, account_monthly, account_yearly e renda). ${PAGINATION_GUIDANCE}`,
        },
      },
      required: [],
      additionalProperties: false,
    },
    run: async ({ client, signal }, args) => {
      const tipo = (args.tipo as PnlType | undefined) ?? 'ambos';
      const granularidade = (args.granularidade as PnlGranularity | undefined) ?? 'resumo';
      const meses = (args.meses as number | undefined) ?? 6;
      const endpoints = PNL_ENDPOINTS[granularidade];
      const pageQuery: FiaInvestQueryParams | undefined =
        args.page !== undefined ? { page: args.page as number } : undefined;
      const pnlQuery: FiaInvestQueryParams | undefined =
        granularidade === 'resumo' ? { period: 'monthly', period_count: meses } : pageQuery;
      const rendaQuery: FiaInvestQueryParams | undefined =
        granularidade === 'resumo' ? undefined : pageQuery;

      const fetchPnl = async (): Promise<unknown> =>
        stripAccountUserEmail(await client.get(endpoints.pnl, pnlQuery, signal));

      if (tipo === 'pnl') {
        return fetchPnl();
      }
      if (tipo === 'renda') {
        return client.get(endpoints.renda, rendaQuery, signal);
      }

      const [pnl, renda] = await Promise.all([
        fetchPnl(),
        client.get(endpoints.renda, rendaQuery, signal),
      ]);
      return { tipo, granularidade, meses, pnl, renda };
    },
  },
  {
    name: 'calcular_hedge_beta',
    title: 'Calcular Delta Financeiro e Hedge Beta',
    description:
      'Obtém o delta financeiro da carteira e os ativos elegíveis sem opções para análise e cálculo de hedge beta.',
    inputSchema: {
      type: 'object',
      properties: {
        nome_carteira: WALLET_NAME_SCHEMA,
      },
      required: [],
      additionalProperties: false,
    },
    run: async ({ client, discovery, signal }, args) => {
      const wallet = await discovery.resolveWallet(optionalTrimmedString(args.nome_carteira), {
        signal,
      });
      const encodedId = encodeURIComponent(wallet.id);
      const [financial_delta, non_option_tickers] = await Promise.all([
        client.get(`/api/wallet/wallets/${encodedId}/financial_delta/`, undefined, signal),
        client.get(
          `/api/wallet/wallets/${encodedId}/get_wallet_non_option_tickers/`,
          undefined,
          signal,
        ),
      ]);
      return {
        wallet_id: wallet.id,
        wallet_name: wallet.name,
        financial_delta,
        non_option_tickers,
      };
    },
  },
  {
    name: 'consultar_eventos_posicao',
    title: 'Consultar Eventos e Proventos de Posição',
    description:
      'Consulta eventos corporativos, dividendos, JCP e proventos das posições em custódia (com filtro opcional por ticker e paginação). O endpoint não filtra por pendência no servidor; inspecione o campo is_applied (false = pendente, true = aplicado/liquidado) nos resultados.',
    inputSchema: {
      type: 'object',
      properties: {
        ticker: {
          type: 'string',
          minLength: 1,
          description: 'Filtrar eventos por código do ativo (ex.: BBAS3).',
        },
        page: PAGE_SCHEMA,
        limite: LIMITE_SCHEMA,
      },
      required: [],
      additionalProperties: false,
    },
    run: ({ client, signal }, args) => {
      const ticker = optionalTrimmedString(args.ticker);
      const query: FiaInvestQueryParams = {
        ...(ticker !== undefined ? { ticker } : {}),
        ...(args.page !== undefined ? { page: args.page as number } : {}),
        ...(args.limite !== undefined ? { page_size: args.limite as number } : {}),
      };
      return client.get('/api/wallet/position_events/', query, signal);
    },
  },
  {
    name: 'consultar_historico_operacoes',
    title: 'Consultar Histórico de Operações',
    description:
      'Consulta o histórico de operações de compra e venda de ações registradas na conta.',
    inputSchema: {
      type: 'object',
      properties: {
        ticker: {
          type: 'string',
          minLength: 1,
          description: 'Filtrar operações por código do ativo (ex.: ITUB4).',
        },
        limite: {
          type: 'integer',
          minimum: 1,
          maximum: 100,
          default: 20,
          description: 'Quantidade máxima de operações retornadas por página.',
        },
        page: PAGE_SCHEMA,
      },
      required: [],
      additionalProperties: false,
    },
    run: ({ client, signal }, args) => {
      const limite = (args.limite as number | undefined) ?? 20;
      const ticker = optionalTrimmedString(args.ticker);
      const query: FiaInvestQueryParams = {
        page_size: limite,
        ...(ticker !== undefined ? { ticker } : {}),
        ...(args.page !== undefined ? { page: args.page as number } : {}),
      };
      return client.get('/api/wallet/stock_operations/', query, signal);
    },
  },
  {
    name: 'consultar_alocacao_carteiras',
    title: 'Consultar Alocação e Metas das Carteiras',
    description:
      'Consulta a alocação atual das carteiras internas, carteiras externas e metas de alocação configuradas na conta.',
    inputSchema: {
      type: 'object',
      properties: {},
      required: [],
      additionalProperties: false,
    },
    run: async ({ client, signal }) => {
      const [wallet_allocations, external_wallets, accounts] = await Promise.all([
        client.get('/api/wallet/wallet_allocations/', undefined, signal),
        client.get('/api/allocation/external-wallets/', undefined, signal),
        client.get('/api/user/accounts/', undefined, signal),
      ]);

      const accountId = extractFirstAccountId(accounts);
      if (accountId === null) {
        throw new UpstreamClientError({
          message: 'No FIA Invest account found for wallet targets',
          status: 404,
          pluginSlug: FIAINVEST_PLUGIN_SLUG,
          upstreamEndpoint: '/api/user/accounts/',
          retryable: false,
        });
      }

      const wallet_targets = await client.get(
        `/api/user/accounts/${encodeURIComponent(accountId)}/wallet_targets/`,
        undefined,
        signal,
      );
      return {
        wallet_allocations,
        external_wallets,
        account_id: accountId,
        wallet_targets,
      };
    },
  },
  {
    name: 'simular_estrutura_opcoes',
    title: 'Simular Estrutura de Opções',
    description:
      'Simula uma estrutura ou trava de opções (payoff, gregas e risco/retorno) sem executar ordens reais.',
    inputSchema: {
      type: 'object',
      properties: {
        base_ticker: {
          type: 'string',
          minLength: 1,
          description: 'Código do ativo-objeto na B3 (ex.: PETR4).',
        },
        options_list: {
          type: 'array',
          items: {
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
          },
          description: 'Lista de pernas da estrutura de opções a simular.',
        },
        expiration_date: EXPIRATION_DATE_SCHEMA,
        amount: {
          type: 'number',
          minimum: 0,
          default: 100,
          description: 'Quantidade base de ações/opções da estrutura (padrão: 100).',
        },
        asset_ratio: {
          type: 'number',
          default: 0,
          description:
            'Proporção do ativo-objeto na estrutura (ex.: 0 sem ação, 1 comprado, -1 vendido; padrão: 0).',
        },
        consider_base_ticker_cost: {
          type: 'boolean',
          default: false,
          description:
            'Se verdadeiro, inclui o custo do ativo-objeto no cálculo da estrutura (padrão: false).',
        },
      },
      required: ['base_ticker', 'options_list'],
      additionalProperties: false,
    },
    run: async ({ client, discovery, signal }, args) => {
      const expirationDate =
        (args.expiration_date as string | undefined) ??
        (await discovery.resolveNearestExpirationDate(undefined, { signal }));
      const rawLegs = args.options_list as readonly Readonly<Record<string, unknown>>[];
      const optionsList = rawLegs.map((leg) => ({
        ticker: (leg.ticker as string).trim(),
        ratio: leg.ratio as number,
      }));
      const body = {
        base_ticker: (args.base_ticker as string).trim(),
        expiration_date: expirationDate,
        amount: (args.amount as number | undefined) ?? 100,
        asset_ratio: (args.asset_ratio as number | undefined) ?? 0,
        consider_base_ticker_cost: (args.consider_base_ticker_cost as boolean | undefined) ?? false,
        options_list: optionsList,
      };
      return client.post('/api/options_income/option_strategy_builder/', body, signal);
    },
  },
  {
    name: 'consultar_posicoes_carteira',
    title: 'Consultar Posições e Custódia da Carteira',
    description:
      'Consulta posições em custódia (ações, opções e caixa) de uma carteira específica ou o consolidado da conta FIA Invest.',
    inputSchema: {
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
          description: `Número da página para posições atuais em custódia no modo consolidado (inicia em 1; não usar com nome_carteira). ${PAGINATION_GUIDANCE}`,
        },
        limite: {
          ...LIMITE_SCHEMA,
          description:
            'Quantidade máxima de posições retornadas por página no modo consolidado (1 a 100; não usar com nome_carteira).',
        },
      },
      required: [],
      additionalProperties: false,
    },
    validate: (args) =>
      args.nome_carteira !== undefined && (args.page !== undefined || args.limite !== undefined)
        ? 'page e limite só se aplicam ao modo consolidado (sem nome_carteira)'
        : null,
    run: async ({ client, discovery, signal }, args) => {
      if (args.nome_carteira !== undefined) {
        const trimmedName = (args.nome_carteira as string).trim();
        const wallet = await discovery.resolveWallet(trimmedName, { signal });
        const encodedId = encodeURIComponent(wallet.id);
        const [walletDetail, hierarchical_positions] = await Promise.all([
          client.get(`/api/wallet/wallets/${encodedId}/`, undefined, signal),
          client.get(`/api/wallet/hierarchical_positions/${encodedId}/`, undefined, signal),
        ]);
        return {
          mode: 'wallet',
          wallet_id: wallet.id,
          wallet_name: wallet.name,
          wallet: walletDetail,
          hierarchical_positions,
        };
      }

      const currentPositionsQuery: FiaInvestQueryParams = {
        ...(args.page !== undefined ? { page: args.page as number } : {}),
        ...(args.limite !== undefined ? { page_size: args.limite as number } : {}),
      };
      const hasQuery = Object.keys(currentPositionsQuery).length > 0;
      const [simplified_list, current_positions, account_open_options_positions] =
        await Promise.all([
          client.get('/api/wallet/wallets/simplified_list/', undefined, signal),
          client.get(
            '/api/wallet/current_positions/',
            hasQuery ? currentPositionsQuery : undefined,
            signal,
          ),
          client.get('/api/wallet/account_open_options_positions/', undefined, signal),
        ]);
      return {
        mode: 'account',
        simplified_list,
        current_positions,
        account_open_options_positions,
      };
    },
  },
];

/**
 * Creates the 14 operational and analytical `pt-BR` MCP {@link ToolDefinition}
 * handlers for `@mcphub/plugin-fiainvest` with strict runtime validation,
 * dynamic discovery, pass-through upstream fidelity, and sanitized error boundaries.
 */
export function createFiaInvestTools(
  client: FiaInvestClient,
  discovery: FiaInvestDiscovery,
  signal?: AbortSignal,
): readonly ToolDefinition[] {
  const ctx: ToolContext = { client, discovery, ...(signal !== undefined ? { signal } : {}) };

  return TOOL_SPECS.map((spec) => ({
    name: spec.name,
    title: spec.title,
    description: spec.description,
    inputSchema: spec.inputSchema,
    annotations: {
      title: spec.title,
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    execute: async (args: Readonly<Record<string, unknown>>) => {
      const validationError = validateArgs(spec.inputSchema, args) ?? spec.validate?.(args) ?? null;
      if (validationError !== null) {
        return {
          content: [{ type: 'text', text: `Argumentos inválidos: ${validationError}` }],
          isError: true,
        };
      }

      try {
        const payload = await spec.run(ctx, args);
        return toPassThroughResult(payload);
      } catch (error) {
        return toExecutionErrorResult(error);
      }
    },
  }));
}
