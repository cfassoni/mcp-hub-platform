# Architecture & Contract Specification: FIA Invest 14 Operational & Analytical Tools (`TSK-04.4` / #50, `TSK-04.13` / #81)

- **Task:** `TSK-04.4` (GitHub Issue `#50`), extended by `TSK-04.13` (GitHub Issue `#81`)
- **Tier:** Complex (`AGENTS.md §0`)
- **Status:** Accepted (Approved by PO on 2026-12-02)
- **Target Workspace:** `plugins/fiainvest` (`@mcphub/plugin-fiainvest`)
- **Canonical Standards & References:**
  - `AGENTS.md` (Protocol Fidelity, Upstream Contract Inviolability, User-Facing Surface Exception `pt-BR`, Isomorphic Runtime Portability)
  - `docs/rules/core-invariants.md` §§4, 5, 6
  - `packages/mcp-core/src/contracts/plugin.ts` (`ToolDefinition`, `ToolInputSchema`, `ToolResult`, `ToolAnnotations`, `ToolContentBlock`, `JsonSchema`)
  - `packages/mcp-core/src/errors/upstream-client-error.ts` (`UpstreamClientError`, `sanitizeUpstreamText`)
  - `plugins/fiainvest/src/client.ts` (`FiaInvestClient`, `FIAINVEST_PLUGIN_SLUG`)
  - `plugins/fiainvest/src/discovery.ts` (`FiaInvestDiscovery`, `resolveWallet`, `resolveNearestExpirationDate`)
  - `tsconfig.base.json` (`strict`, `noUncheckedIndexedAccess`, `noImplicitOverride`, `isolatedModules`, `verbatimModuleSyntax`, `NodeNext` ESM)
  - `eslint.config.js` (`typescript-eslint` recommended — zero `any`, zero `{}` empty object types)
  - [MCP Core Protocol & Streamable HTTP (`2026-07-28`)](https://modelcontextprotocol.io/specification/2025-03-26/server/tools)

---

## 1. Scope & Explicit Non-Scope

### 1.1 Scope

Defines the 14 operational and analytical MCP tools for `@mcphub/plugin-fiainvest` in `plugins/fiainvest/src/tools.ts` (and re-exported from `plugins/fiainvest/src/index.ts`) using strictly Web Standards (`URL`, `AbortSignal`, `JSON`, `RegExp`) with zero `node:*`, zero `process.env`, zero `Buffer`, and zero `/* v8 ignore */`:

1. **Tool Registry & Factory (`plugins/fiainvest/src/tools.ts`):**
   - Exports `FIAINVEST_TOOL_NAMES` (ordered `readonly` tuple of all 14 `pt-BR` tool names), `FiaInvestToolName`, and `createFiaInvestTools(client, discovery, signal?)`.
   - Implements all 14 read-only/analytical `ToolDefinition`s with `pt-BR` titles, descriptions, and JSON Schema property descriptions (`AGENTS.md` User-Facing Surface Exception).
2. **Dynamic Discovery Integration:**
   - Resolves optional `nome_carteira` via `discovery.resolveWallet(nome_carteira, { signal })`.
   - Resolves optional `expiration_date` via `discovery.resolveNearestExpirationDate(undefined, { signal })`.
   - Resolves account ID dynamically via `GET /api/user/accounts/` for `consultar_alocacao_carteiras`.
3. **Runtime Validation & Sanitized Error Boundaries:**
   - Validates all tool arguments at runtime against each tool's `inputSchema`, returning `ToolResult` with `isError: true` on invalid inputs without issuing upstream requests.
   - Catches `UpstreamClientError` and unexpected errors inside `execute(args)`, returning sanitized `ToolResult { content: [{ type: 'text', text }], isError: true }` with zero secret or credential leakage.
4. **Barrel Exports (`plugins/fiainvest/src/index.ts`):**
   - Re-exports `FIAINVEST_TOOL_NAMES`, `createFiaInvestTools`, and `type FiaInvestToolName`.

### 1.2 Explicit Non-Scope

- 2 guided prompts (`rotina-diaria-fia`, `analise-cenario-vencimento`) and full `IMcpPlugin` factory assembly (`TSK-04.5`).
- 8 passive context `fiainvest://*` resources (`TSK-04.3`, already implemented in `plugins/fiainvest/src/resources.ts`).
- Modifications to `FiaInvestClient` (`plugins/fiainvest/src/client.ts`), `FiaInvestDiscovery` (`plugins/fiainvest/src/discovery.ts`), or `@mcphub/core` contracts (`packages/mcp-core`).
- Gateway Streamable HTTP transport, Bearer token validation, or credential vaulting (`apps/mcp-gateway`).
- Third-party runtime dependencies (`plugins/fiainvest/package.json` adds zero new dependencies).

---

## 2. Module Contract & Barrel Exports (`plugins/fiainvest/src/tools.ts`)

### 2.1 Public Signatures

```ts
import type { ToolDefinition } from '@mcphub/core';
import type { FiaInvestClient } from './client.js';
import type { FiaInvestDiscovery } from './discovery.js';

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

export type FiaInvestToolName = (typeof FIAINVEST_TOOL_NAMES)[number];

export function createFiaInvestTools(
  client: FiaInvestClient,
  discovery: FiaInvestDiscovery,
  signal?: AbortSignal,
): readonly ToolDefinition[];
```

### 2.2 Barrel Re-Exports (`plugins/fiainvest/src/index.ts`)

`plugins/fiainvest/src/index.ts` MUST export:

```ts
export { FIAINVEST_TOOL_NAMES, createFiaInvestTools } from './tools.js';
export type { FiaInvestToolName } from './tools.js';
```

### 2.3 Shared Tool Result & Annotation Invariants

1. **MCP `ToolAnnotations`:** Every one of the 14 tools MUST declare:
   ```ts
   annotations: {
     title: '<pt-BR title>',
     readOnlyHint: true,
     destructiveHint: false,
     idempotentHint: true,
     openWorldHint: true,
   }
   ```
   - *Rationale:* `simular_estrutura_opcoes` executes an HTTP `POST` to `/api/options_income/option_strategy_builder/` strictly as a stateless analytical simulation with zero database writes or side effects; therefore `readOnlyHint: true` and `idempotentHint: true` apply to all 14 tools.
2. **Pass-Through `ToolResult` Formatting:**
   - `content`: `[{ type: 'text', text: JSON.stringify(payload) }]` preserving every upstream field, key, and numerical value verbatim without rounding, renaming, or synthesizing ghost fields.
   - `structuredContent`:
     - When `payload` is a plain JSON object (`typeof payload === 'object' && payload !== null && !Array.isArray(payload)`), `structuredContent` MUST be `payload` directly.
     - When `payload` is a JSON array or primitive, `structuredContent` MUST wrap it as `{ data: payload }` so `ToolResult.structuredContent` always satisfies `Readonly<Record<string, unknown>>` without mutating upstream values.
3. **AbortSignal Propagation:** Every `client.get`, `client.post`, `discovery.resolveWallet`, and `discovery.resolveNearestExpirationDate` call inside `execute(args)` MUST forward the optional `signal` passed to `createFiaInvestTools`.

---

## 3. Exact Contract for the 14 Operational & Analytical Tools

All `inputSchema` objects MUST set `type: 'object'` and `additionalProperties: false` so unexpected client parameters are rejected deterministically.

### 3.1 `obter_acoes_a_realizar`

- **Title (`pt-BR`):** `Obter Ações a Realizar na Carteira`
- **Description (`pt-BR`):** `Lista as ações pendentes geradas pela plataforma por ativo no painel "Ações a serem executadas" de uma carteira FIA Invest (ticker + description; lista vazia é comportamento esperado quando não há pendências). Para sugestões de compra ou desvios de alocação, use consultar_sugestoes_aporte e consultar_alocacao_carteiras.`
- **`inputSchema`:**
  - `nome_carteira` (`string`, optional): `Nome, código ou ID da carteira ativa. Se omitido, utiliza a primeira carteira ativa encontrada.`
  - `required`: `[]`
- **Execution Flow:**
  1. `const wallet = await discovery.resolveWallet(nome_carteira, { signal });`
  2. `const data = await client.get(\`/api/wallet/wallets/\${encodeURIComponent(wallet.id)}/actions/\`, undefined, signal);`
  3. Return pass-through `ToolResult`.

### 3.2 `consultar_notificacoes`

- **Title (`pt-BR`):** `Consultar Notificações e Alertas`
- **Description (`pt-BR`):** `Consulta notificações e alertas gerados pela plataforma FIA Invest (como delta hedge, alertas de percentil e vencimentos de opções; limiares e textos são definidos pelo servidor).`
- **`inputSchema`:**
  - `apenas_nao_lidas` (`boolean`, optional, default `true`): `Quando verdadeiro, retorna apenas notificações não lidas.`
  - `limite` (`integer`, optional, `minimum: 1`, `maximum: 100`, default `10`): `Quantidade máxima de notificações retornadas por página.`
  - `page` (`integer`, optional, `minimum: 1`, default `1`): `Número da página para resultados paginados (inicia em 1). Interrompa a paginação quando next for null; avance incrementando o argumento page e nunca acesse diretamente a URL do campo next.`
  - `required`: `[]`
- **Execution Flow:**
  1. Resolve `apenasNaoLidas = args.apenas_nao_lidas ?? true` and `limite = args.limite ?? 10`.
  2. Build query: `{ page_size: limite, ...(apenasNaoLidas ? { type: 'unread' } : {}), ...(page !== undefined ? { page } : {}) }`.
  3. `const data = await client.get('/api/user/communications/', query, signal);`
  4. Return pass-through `ToolResult`.

### 3.3 `consultar_honrar_puts`

- **Title (`pt-BR`):** `Consultar Capital para Honrar Puts`
- **Description (`pt-BR`):** `Verifica a distribuição de capital e reservas necessárias para honrar puts vendidas em aberto na carteira.`
- **`inputSchema`:**
  - `nome_carteira` (`string`, optional): `Nome, código ou ID da carteira ativa. Se omitido, utiliza a primeira carteira ativa encontrada.`
  - `required`: `[]`
- **Execution Flow:**
  1. `const wallet = await discovery.resolveWallet(nome_carteira, { signal });`
  2. `const data = await client.get(\`/api/wallet/wallets/\${encodeURIComponent(wallet.id)}/put_honoring_capital_distribution/\`, undefined, signal);`
  3. Return pass-through `ToolResult`.

### 3.4 `consultar_ranking_ia`

- **Title (`pt-BR`):** `Consultar Ranking IA (Sharpe)`
- **Description (`pt-BR`):** `Consulta o ranking preditivo Plurii IA (Sharpe) com filtros opcionais por índices (IDIV, IBOV, SMLL), market maker, ticker, período de cálculo (status) ou data (date). O endpoint publica dois períodos por data de referência — MID_DAY (meio do dia) e OPEN (fechamento, cálculo mais recente para a data) — portanto cada ativo pode aparecer uma vez por status quando status/date são omitidos. O cálculo OPEN de uma data é publicado somente na madrugada do dia útil seguinte; até lá, status="OPEN" sem date pode retornar lista vazia — nesse caso, informe date com o pregão anterior.`
- **`inputSchema`:**
  - `idiv` (`boolean`, optional): `Filtrar ativos pertencentes ao índice IDIV.`
  - `market_maker` (`boolean`, optional): `Filtrar ativos com formador de mercado (market maker) em opções.`
  - `ibov` (`boolean`, optional): `Filtrar ativos pertencentes ao índice IBOV.`
  - `smll` (`boolean`, optional): `Filtrar ativos pertencentes ao índice SMLL.`
  - `ticker` (`string`, optional, `minLength: 1`): `Filtrar por código do ativo (ex.: PETR4).`
  - `status` (`string`, optional, `enum: ['MID_DAY', 'OPEN']`): `Período de cálculo do ranking: "MID_DAY" (meio do dia) ou "OPEN" (fechamento, cálculo mais recente para uma data; OPEN de uma data é publicado na madrugada do dia útil seguinte). Se omitido, usa o comportamento padrão da API.`
  - `date` (`string`, optional, `pattern: '^\\d{4}-\\d{2}-\\d{2}$'`): `Data de referência do ranking no formato YYYY-MM-DD (ex.: 2026-12-09). Se omitida, usa a data padrão da API.`
  - `page` (`integer`, optional, `minimum: 1`, default `1`): `Número da página para resultados paginados (inicia em 1). Interrompa a paginação quando next for null; avance incrementando o argumento page e nunca acesse diretamente a URL do campo next.`
  - `limite` (`integer`, optional, `minimum: 1`, `maximum: 100`): `Quantidade máxima de itens retornados por página (1 a 100).`
  - `required`: `[]`
- **Execution Flow:**
  1. Build query including only defined filters: serialize boolean `idiv`, `market_maker`, `ibov`, `smll` to `1` / `0`, map trimmed `ticker` to `code`, pass through `status` (`MID_DAY` | `OPEN`) and `date` (`YYYY-MM-DD`) verbatim (confirmed via live upstream probe on 2026-12-11), forward `page`, and map `limite` to `page_size`.
  2. `const data = await client.get('/api/plurii_ia/ranking_ia_sharpe/', query, signal);`
  3. Return pass-through `ToolResult`.

### 3.5 `consultar_sugestoes_aporte`

- **Title (`pt-BR`):** `Consultar Sugestões de Aporte IA`
- **Description (`pt-BR`):** `Obtém a lista de sugestões de compra e alocação de aporte ranqueadas pela IA para uma carteira específica.`
- **`inputSchema`:**
  - `nome_carteira` (`string`, optional): `Nome, código ou ID da carteira ativa. Se omitido, utiliza a primeira carteira ativa encontrada.`
  - `required`: `[]`
- **Execution Flow:**
  1. `const wallet = await discovery.resolveWallet(nome_carteira, { signal });`
  2. `const data = await client.get('/api/plurii_ia/ai_ranking_purchase_list/', { wallet_id: wallet.id }, signal);`
  3. Return pass-through `ToolResult`.

### 3.6 `consultar_monitor_opcoes`

- **Title (`pt-BR`):** `Consultar Monitor de Opções`
- **Description (`pt-BR`):** `Consulta a grade de opções (calls e puts) de um ativo-objeto para uma data de vencimento e faixa de delta.`
- **`inputSchema`:**
  - `base_ticker` (`string`, required, `minLength: 1`): `Código do ativo-objeto na B3 (ex.: PETR4, VALE3).`
  - `expiration_date` (`string`, optional, `pattern: '^\\d{4}-\\d{2}-\\d{2}$'`): `Data de vencimento no formato YYYY-MM-DD. Se omitida, resolve automaticamente o próximo vencimento oficial na B3.`
  - `lower_delta` (`number`, optional, `minimum: 0`, `maximum: 100`): `Limite inferior de delta em pontos percentuais (0 a 100; ex.: 20 equivale a 0.20 no campo delta retornado).`
  - `upper_delta` (`number`, optional, `minimum: 0`, `maximum: 100`): `Limite superior de delta em pontos percentuais (0 a 100; ex.: 60 equivale a 0.60 no campo delta retornado).`
  - `required`: `['base_ticker']`
- **Execution Flow:**
  1. Resolve `expirationDate = args.expiration_date ?? await discovery.resolveNearestExpirationDate(undefined, { signal })`.
  2. Build query `{ base_ticker: trimmedBaseTicker, expiration_date: expirationDate, ...(lower_delta !== undefined ? { lower_delta } : {}), ...(upper_delta !== undefined ? { upper_delta } : {}) }`.
  3. `const data = await client.get('/api/options_income/options_monitor_builder/', query, signal);`
  4. Return pass-through `ToolResult`.

### 3.7 `consultar_exercicio_opcoes`

- **Title (`pt-BR`):** `Consultar Exercício de Opções`
- **Description (`pt-BR`):** `Consulta as posições de opções sujeitas a exercício ou monitoramento de vencimento na conta.`
- **`inputSchema`:**
  - `properties`: `{}`
  - `required`: `[]`
- **Execution Flow:**
  1. `const data = await client.get('/api/wallet/account_options_exercise/', undefined, signal);`
  2. Return pass-through `ToolResult`.

### 3.8 `consultar_pnl_e_renda`

- **Title (`pt-BR`):** `Consultar PnL e Renda da Conta`
- **Description (`pt-BR`):** `Consulta lucros/perdas (PnL) e geração de renda da conta. O parâmetro meses filtra apenas o resumo de PnL (granularidade "resumo", pnl_chart_data); renda retorna o histórico completo sem filtro por meses, e em granularidade "anual" o bloco renda corresponde a account_monthly_income (registros mensais).`
- **`inputSchema`:**
  - `tipo` (`string`, optional, `enum: ['pnl', 'renda', 'ambos']`, default `'ambos'`): `Tipo de métrica desejada: 'pnl', 'renda' ou 'ambos'.`
  - `granularidade` (`string`, optional, `enum: ['resumo', 'diario', 'mensal', 'anual']`, default `'resumo'`): `Granularidade da série: 'resumo', 'diario' (renda retorna account_proportional_income em % mensal), 'mensal' ou 'anual' (renda retorna account_monthly_income em registros mensais).`
  - `meses` (`integer`, optional, `minimum: 1`, `maximum: 120`, default `6`): `Janela de histórico em meses aplicada exclusivamente ao resumo de PnL (granularidade "resumo", pnl_chart_data); não filtra renda nem tabelas paginadas.`
  - `page` (`integer`, optional, `minimum: 1`): `Número da página para tabelas paginadas (account_daily, account_monthly, account_yearly e renda). Interrompa a paginação quando next for null; avance incrementando o argumento page e nunca acesse diretamente a URL do campo next.`
  - `required`: `[]`
- **Endpoint Dispatch Matrix:**

| `granularidade` | `tipo = 'pnl'` | `tipo = 'renda'` | `tipo = 'ambos'` (`Promise.all`) |
| :--- | :--- | :--- | :--- |
| `'resumo'` | `GET /api/pnl/pnl_chart_data/` | `GET /api/pnl/monthly_income_chart_data/` | `{ pnl: pnl_chart_data, renda: monthly_income_chart_data }` |
| `'diario'` | `GET /api/pnl/account_daily/` | `GET /api/pnl/account_proportional_income/` | `{ pnl: account_daily, renda: account_proportional_income }` |
| `'mensal'` | `GET /api/pnl/account_monthly/` | `GET /api/pnl/account_monthly_income/` | `{ pnl: account_monthly, renda: account_monthly_income }` |
| `'anual'` | `GET /api/pnl/account_yearly/` | `GET /api/pnl/account_monthly_income/` | `{ pnl: account_yearly, renda: account_monthly_income }` |

- **Query Parameters & PII Stripping:**
  - `GET /api/pnl/pnl_chart_data/`: pass `{ period: 'monthly', period_count: meses }` (default `meses = 6`).
  - `GET /api/pnl/monthly_income_chart_data/`: no query parameters.
  - `GET /api/pnl/account_*`: forward `{ page }` when `page` is provided (never `?months=`).
  - Strip `account_user_email` PII recursively, from every tool response (including `account_daily`, `account_monthly`, `account_yearly`, and `renda` payloads) without mutating numeric values.
- When `tipo === 'pnl'` or `tipo === 'renda'`, return the raw upstream payload directly; when `tipo === 'ambos'`, return `{ tipo, granularidade, meses, pnl, renda }`.

### 3.9 `calcular_hedge_beta`

- **Title (`pt-BR`):** `Calcular Delta Financeiro e Hedge Beta`
- **Description (`pt-BR`):** `Obtém o delta financeiro da carteira e os ativos elegíveis sem opções para análise e cálculo de hedge beta.`
- **`inputSchema`:**
  - `nome_carteira` (`string`, optional): `Nome, código ou ID da carteira ativa. Se omitido, utiliza a primeira carteira ativa encontrada.`
  - `required`: `[]`
- **Execution Flow:**
  1. `const wallet = await discovery.resolveWallet(nome_carteira, { signal });`
  2. Execute in parallel via `Promise.all`:
     - `client.get(\`/api/wallet/wallets/\${encodeURIComponent(wallet.id)}/financial_delta/\`, undefined, signal)`
     - `client.get(\`/api/wallet/wallets/\${encodeURIComponent(wallet.id)}/get_wallet_non_option_tickers/\`, undefined, signal)`
  3. Return `{ wallet_id: wallet.id, wallet_name: wallet.name, financial_delta, non_option_tickers }`.

### 3.10 `consultar_eventos_posicao`

- **Title (`pt-BR`):** `Consultar Eventos e Proventos de Posição`
- **Description (`pt-BR`):** `Consulta eventos corporativos, dividendos, JCP e proventos das posições em custódia (com filtro opcional por ticker e paginação). O endpoint não filtra por pendência no servidor; inspecione o campo is_applied (false = pendente, true = aplicado/liquidado) nos resultados.`
- **`inputSchema`:**
  - `ticker` (`string`, optional, `minLength: 1`): `Filtrar eventos por código do ativo (ex.: BBAS3).`
  - `page` (`integer`, optional, `minimum: 1`, default `1`): `Número da página para resultados paginados (inicia em 1). Interrompa a paginação quando next for null; avance incrementando o argumento page e nunca acesse diretamente a URL do campo next.`
  - `limite` (`integer`, optional, `minimum: 1`, `maximum: 100`): `Quantidade máxima de itens retornados por página (1 a 100).`
  - `required`: `[]`
- **Execution Flow:**
  1. Build query: `{ ...(trimmedTicker ? { ticker: trimmedTicker } : {}), ...(page !== undefined ? { page } : {}), ...(limite !== undefined ? { page_size: limite } : {}) }`.
  2. `const data = await client.get('/api/wallet/position_events/', query, signal);`
  3. Return pass-through `ToolResult`.

### 3.11 `consultar_historico_operacoes`

- **Title (`pt-BR`):** `Consultar Histórico de Operações`
- **Description (`pt-BR`):** `Consulta o histórico de operações de compra e venda de ações registradas na conta.`
- **`inputSchema`:**
  - `ticker` (`string`, optional, `minLength: 1`): `Filtrar operações por código do ativo (ex.: ITUB4).`
  - `limite` (`integer`, optional, `minimum: 1`, `maximum: 100`, default `20`): `Quantidade máxima de operações retornadas por página.`
  - `page` (`integer`, optional, `minimum: 1`, default `1`): `Número da página para resultados paginados (inicia em 1). Interrompa a paginação quando next for null; avance incrementando o argumento page e nunca acesse diretamente a URL do campo next.`
  - `required`: `[]`
- **Execution Flow:**
  1. Resolve `limite = args.limite ?? 20`.
  2. Build query: `{ page_size: limite, ...(trimmedTicker ? { ticker: trimmedTicker } : {}), ...(page !== undefined ? { page } : {}) }`.
  3. `const data = await client.get('/api/wallet/stock_operations/', query, signal);`
  4. Return pass-through `ToolResult`.

### 3.12 `consultar_alocacao_carteiras`

- **Title (`pt-BR`):** `Consultar Alocação e Metas das Carteiras`
- **Description (`pt-BR`):** `Consulta a alocação atual das carteiras internas, carteiras externas e metas de alocação configuradas na conta.`
- **`inputSchema`:**
  - `properties`: `{}`
  - `required`: `[]`
- **Execution Flow:**
  1. Execute in parallel via `Promise.all`:
     - `client.get('/api/wallet/wallet_allocations/', undefined, signal)`
     - `client.get('/api/allocation/external-wallets/', undefined, signal)`
     - `client.get('/api/user/accounts/', undefined, signal)`
  2. Extract the first account `id` from `accounts` (supporting either an array `[{ id, ... }]` or paginated DRF `{ results: [{ id, ... }] }` with `typeof id === 'string' && id.length > 0`).
  3. If no account with a valid non-empty string `id` is returned, throw `UpstreamClientError({ message: 'No FIA Invest account found for wallet targets', status: 404, pluginSlug: FIAINVEST_PLUGIN_SLUG, upstreamEndpoint: '/api/user/accounts/', retryable: false })` (caught by the tool boundary into `isError: true`).
  4. Fetch `wallet_targets = await client.get(\`/api/user/accounts/\${encodeURIComponent(accountId)}/wallet_targets/\`, undefined, signal)`.
  5. Return `{ wallet_allocations, external_wallets, account_id: accountId, wallet_targets }`.

### 3.13 `simular_estrutura_opcoes`

- **Title (`pt-BR`):** `Simular Estrutura de Opções`
- **Description (`pt-BR`):** `Simula uma estrutura ou trava de opções (payoff, gregas e risco/retorno) sem executar ordens reais.`
- **`inputSchema`:**
  - `base_ticker` (`string`, required, `minLength: 1`): `Código do ativo-objeto na B3 (ex.: PETR4).`
  - `options_list` (`array`, required): `Lista de pernas da estrutura de opções a simular.`
    - `items`: `{ type: 'object', properties: { ticker: { type: 'string', minLength: 1 }, ratio: { type: 'number' } }, required: ['ticker', 'ratio'], additionalProperties: false }`
  - `expiration_date` (`string`, optional, `pattern: '^\\d{4}-\\d{2}-\\d{2}$'`): `Data de vencimento no formato YYYY-MM-DD. Se omitida, resolve automaticamente o próximo vencimento oficial na B3.`
  - `amount` (`number`, optional, `minimum: 0`, `default: 100`): `Quantidade base de ações/opções da estrutura (padrão: 100).`
  - `asset_ratio` (`number`, optional, `default: 0`): `Proporção do ativo-objeto na estrutura (ex.: 0 sem ação, 1 comprado, -1 vendido; padrão: 0).`
  - `consider_base_ticker_cost` (`boolean`, optional, `default: false`): `Se verdadeiro, inclui o custo do ativo-objeto no cálculo da estrutura (padrão: false).`
  - `required`: `['base_ticker', 'options_list']`
- **Execution Flow:**
  1. Validate `options_list` is a non-empty array (`length >= 1`) of plain objects and recursively validate each `options_list[i]` against `items` (`ticker` non-empty string, `ratio` finite number, `additionalProperties: false`).
  2. Resolve `expirationDate = args.expiration_date ?? await discovery.resolveNearestExpirationDate(undefined, { signal })`.
  3. Build JSON body `{ base_ticker: trimmedBaseTicker, expiration_date: expirationDate, amount: args.amount ?? 100, asset_ratio: args.asset_ratio ?? 0, consider_base_ticker_cost: args.consider_base_ticker_cost ?? false, options_list: optionsList }` (with trimmed leg `ticker`).
  4. `const data = await client.post('/api/options_income/option_strategy_builder/', body, signal);`
  5. Return pass-through `ToolResult`.

### 3.14 `consultar_posicoes_carteira` (`TSK-04.13` / #81)

- **Title (`pt-BR`):** `Consultar Posições e Custódia da Carteira`
- **Description (`pt-BR`):** `Consulta posições em custódia (ações, opções e caixa) de uma carteira específica ou o consolidado da conta FIA Invest.`
- **Full Contract:** Defined in [`docs/architecture/fiainvest-posicoes-carteira.md`](./fiainvest-posicoes-carteira.md) (dual-mode execution: wallet-scoped via `GET /api/wallet/wallets/:id/` + `GET /api/wallet/hierarchical_positions/:id/` when `nome_carteira` is provided, or account-wide consolidated via `GET /api/wallet/wallets/simplified_list/` + `GET /api/wallet/current_positions/` + `GET /api/wallet/account_open_options_positions/` when omitted).

---

## 4. Invariants, Validation & Failure Modes

### 4.1 Runtime Argument Validation

Every `execute(args)` call MUST validate `args` before invoking `client` or `discovery`:

1. `args` MUST be a plain object (`typeof args === 'object' && args !== null && !Array.isArray(args)`).
2. Unknown keys not declared in the tool's `inputSchema.properties` MUST be rejected (`additionalProperties: false`).
3. Required fields (`base_ticker`, `options_list`) MUST be present and non-empty.
4. Type & constraint checks:
   - `string` fields with `minLength: 1`: `typeof v === 'string' && v.trim().length > 0`.
   - `expiration_date`: `typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v)`.
   - `boolean` fields: `typeof v === 'boolean'`.
   - `integer` fields (`limite`, `meses`): `typeof v === 'number' && Number.isInteger(v) && v >= min && v <= max`.
   - `number` fields (`lower_delta`, `upper_delta`, `amount`, `asset_ratio`, `options_list[].ratio`): `typeof v === 'number' && Number.isFinite(v)` (enforcing `schema.minimum` / `schema.maximum`, i.e. `0..100` for deltas and `>= 0` for `amount`, plus `lower_delta <= upper_delta`).
   - `enum` fields (`tipo`, `granularidade`): `typeof v === 'string'` and member of the allowed enum tuple.
   - `options_list`: `Array.isArray(v) && v.length > 0 && v.every(isPlainRecord)`, plus recursive `validateArgs` per leg `options_list[i]` when `schema.items.properties` is defined (reporting `options_list[i]: ...`).
5. Validation failures MUST return `ToolResult { content: [{ type: 'text', text: 'Argumentos inválidos: <detail>' }], isError: true }` without making any upstream HTTP call.

### 4.2 Sanitized Error Boundary & Zero Secret Leakage

- All `UpstreamClientError` instances thrown by `client` or `discovery` (including `400` ambiguous wallet, `404` wallet/expiration/account not found, `401` token refresh failure, `502`/`504` upstream failure) MUST be caught in `execute(args)` and converted into:
  ```ts
  {
    content: [{ type: 'text', text }],
    isError: true,
  }
  ```
  - For `4xx` (`400 <= status < 500`) errors with a non-empty, non-HTML (`!/^\s*<(?:!doctype|html)\b/i.test(body)`) `sanitizedBody`, `text` MUST be `${sanitizeUpstreamText(error.message)} — ${detail}`, where `detail` is `sanitizeUpstreamText(error.sanitizedBody.trim())` truncated to `1000` characters (`+ '...'` when exceeded).
  - For `5xx` errors, HTML error pages, or empty bodies, `text` MUST remain `sanitizeUpstreamText(error.message)` without surfacing upstream body content.
- Any unexpected non-`UpstreamClientError` thrown during execution MUST be caught and returned as:
  ```ts
  {
    content: [{ type: 'text', text: 'Erro interno ao executar ferramenta FIA Invest.' }],
    isError: true,
  }
  ```
- **Zero Secret Leakage:** Tool outputs and `isError: true` messages MUST NEVER include Bearer tokens, refresh tokens, passwords, `Authorization` headers, or raw stack traces (`docs/rules/core-invariants.md §4`).
- **Internal `pricing_account_source` Identifier Stripping (`TSK-04.18` / #116):** Every FIA Invest tool response recursively strips any key equal to `pricing_account_source` or ending in `_pricing_account_source` when its value is purely numeric (`/^\d+$/` string or non-negative integer number). Meaningful textual markers (`"Black-Scholes"`, `"yfinance"`, `"B3 close price"`, etc.), `null`, key ordering, numeric precision, and all other fields remain byte-for-byte identical to upstream.

### 4.3 Upstream Contract Inviolability & Web Standards

- **Zero Fabrication:** Never round, reformat, or alter upstream numerical values or invent ghost fields (`docs/rules/core-invariants.md §5`).
- **Tool Description Fidelity Notice (`TSK-04.22` / #126):** `createFiaInvestTools` appends `UPSTREAM_FIDELITY_NOTICE` (after one space) to every tool's `description` so LLM clients know that stringified numbers/booleans, date formats, decimal places, and floating-point noise originate from upstream and are not normalized by the connector (`docs/rules/core-invariants.md §5`).
- **Zero Node-Only APIs:** `plugins/fiainvest/src/tools.ts` MUST contain zero `node:*`, zero `process.env`, zero `Buffer`, and zero `/* v8 ignore */`.

---

## 5. Verification Criteria

1. **Test Suite (`plugins/fiainvest/test/tools.test.ts`):**
   - Uses offline DRF JSON fixtures under `plugins/fiainvest/test/fixtures/` with mocked `fetchFn` on `createFiaInvestClient` and `createFiaInvestDiscovery`.
   - Covers all 14 tools:
     - Metadata & `ToolAnnotations` (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: true`, `pt-BR` names/descriptions).
     - Happy paths with default parameters and explicit parameters (including all `tipo` x `granularidade` combinations in `consultar_pnl_e_renda`, array vs object `structuredContent` wrapping, dynamic wallet resolution, dynamic nearest expiration resolution, and `consultar_alocacao_carteiras` account ID lookup).
     - Validation error paths (`isError: true`, zero upstream `fetch` calls) for unknown keys, non-object args, missing required fields, invalid `YYYY-MM-DD`, out-of-range integers, invalid enums, and invalid `options_list`.
     - Upstream failure paths (`UpstreamClientError`, empty accounts list in `consultar_alocacao_carteiras`, and unexpected non-`UpstreamClientError` errors) returning sanitized `ToolResult { isError: true }`.
     - `AbortSignal` forwarding.
2. **Quality Gate (`npm run gate`):**
   - `npm run build`, `npm run gate` (`lint`, `format:check`, `typecheck`, `test:coverage`), and `npm audit --audit-level=high` MUST exit `0`.
   - **100% V8 statement coverage** on `plugins/fiainvest/src/**` with zero `/* v8 ignore */`.
