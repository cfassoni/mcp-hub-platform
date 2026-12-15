# Architecture & Contract Specification: `consultar_posicoes_carteira` Custody Tool (`TSK-04.13` / #81)

- **Task:** `TSK-04.13` (GitHub Issue `#81`)
- **Tier:** Complex (`AGENTS.md §0`)
- **Status:** Accepted (Approved by PO on 2026-12-06)
- **Target Workspace:** `plugins/fiainvest` (`@mcphub/plugin-fiainvest`)
- **Canonical Standards & References:**
  - `AGENTS.md` (Protocol Fidelity, Upstream Contract Inviolability, User-Facing Surface Exception `pt-BR`, Isomorphic Runtime Portability)
  - `docs/rules/core-invariants.md` §§4, 5, 6
  - `docs/architecture/fiainvest-tools.md` (Shared `ToolDefinition`, `ToolAnnotations`, pass-through `ToolResult`, runtime validation, and sanitized error boundary invariants)
  - `packages/mcp-core/src/contracts/plugin.ts` (`ToolDefinition`, `ToolInputSchema`, `ToolResult`, `ToolAnnotations`, `JsonSchema`)
  - `packages/mcp-core/src/errors/upstream-client-error.ts` (`UpstreamClientError`, `sanitizeUpstreamText`)
  - `plugins/fiainvest/src/client.ts` (`FiaInvestClient`, `FiaInvestQueryParams`)
  - `plugins/fiainvest/src/discovery.ts` (`FiaInvestDiscovery`, `resolveWallet`, `SimplifiedWallet`)
  - `plugins/fiainvest/src/resources.ts` (`fiainvest://carteiras/posicoes`)
  - [MCP Core Protocol & Streamable HTTP (`2026-07-28`)](https://modelcontextprotocol.io/specification/2025-03-26/server/tools)

---

## 1. Scope & Explicit Non-Scope

### 1.1 Scope

Adds the 14th operational/analytical MCP tool, `consultar_posicoes_carteira`, to `@mcphub/plugin-fiainvest` in `plugins/fiainvest/src/tools.ts`:

1. **Tool Registry (`plugins/fiainvest/src/tools.ts`):**
   - Appends `'consultar_posicoes_carteira'` to `FIAINVEST_TOOL_NAMES` (expanding the canonical tuple from 13 to 14 tools; `FiaInvestToolName` and `createFiaInvestTools` automatically include it).
2. **Dual-Mode Custody Inspection:**
   - **Wallet-scoped mode** (when `nome_carteira` is provided): resolves the active wallet via `discovery.resolveWallet` (supporting both stock and cash wallets) and fetches wallet details + hierarchical positions in parallel.
   - **Account-wide consolidated mode** (when `nome_carteira` is omitted): fetches simplified wallet list, paginated current stock positions, and open options positions in parallel.
3. **Contract Alignment:**
   - Reuses the exact `ToolAnnotations`, pass-through `ToolResult` formatting, `validateArgs` + `spec.validate` runtime validation, `AbortSignal` propagation, and `UpstreamClientError` sanitized error boundary defined in `docs/architecture/fiainvest-tools.md` §§2.3 and 4.

### 1.2 Explicit Non-Scope

- Zero modifications to `@mcphub/core` (`packages/mcp-core`).
- Zero modifications to `FiaInvestClient` (`plugins/fiainvest/src/client.ts`), `FiaInvestDiscovery` (`plugins/fiainvest/src/discovery.ts`), or `plugins/fiainvest/src/resources.ts` (`fiainvest://carteiras/posicoes` remains intact).
- Zero modifications to `apps/mcp-gateway`, `apps/hub-web`, or third-party dependencies (`plugins/fiainvest/package.json`).
- No synthetic portfolio totals, currency formatting, numerical rounding, or cross-endpoint merging/mutation of upstream fields.

---

## 2. Public Contract & JSON Schema

- **Tool Name:** `consultar_posicoes_carteira`
- **Title (`pt-BR`):** `Consultar Posições e Custódia da Carteira`
- **Description (`pt-BR`):** `Consulta posições em custódia (ações, opções e caixa) de uma carteira específica ou o consolidado da conta FIA Invest.`
- **`annotations`:**
  ```ts
  {
    title: 'Consultar Posições e Custódia da Carteira',
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: true,
  }
  ```
- **`inputSchema`:**
  ```ts
  {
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
  }
  ```

---

## 3. Dual-Mode Execution Flow

`consultar_posicoes_carteira` branches deterministically on whether `args.nome_carteira !== undefined`:

### 3.1 Wallet-Scoped Mode (`nome_carteira` provided)

1. Trim `nome_carteira`: `const trimmedName = (args.nome_carteira as string).trim();`.
2. Resolve the active wallet without restricting `walletType` (supporting both `stocks` and `cash` wallets):
   ```ts
   const wallet = await discovery.resolveWallet(trimmedName, { signal });
   ```
3. Fetch wallet details and hierarchical positions in parallel via `Promise.all`:
   ```ts
   const encodedId = encodeURIComponent(wallet.id);
   const [walletDetail, hierarchical_positions] = await Promise.all([
     client.get(`/api/wallet/wallets/${encodedId}/`, undefined, signal),
     client.get(`/api/wallet/hierarchical_positions/${encodedId}/`, undefined, signal),
   ]);
   ```
4. Return verbatim pass-through payload:
   ```ts
   return {
     mode: 'wallet',
     wallet_id: wallet.id,
     wallet_name: wallet.name,
     wallet: walletDetail,
     hierarchical_positions,
   };
   ```

### 3.2 Account-Wide Consolidated Mode (`nome_carteira` omitted)

1. Build optional query parameters for `/api/wallet/current_positions/`:
   ```ts
   const currentPositionsQuery: FiaInvestQueryParams = {
     ...(args.page !== undefined ? { page: args.page as number } : {}),
     ...(args.limite !== undefined ? { page_size: args.limite as number } : {}),
   };
   const hasQuery = Object.keys(currentPositionsQuery).length > 0;
   ```
2. Fetch simplified wallet list, current positions, and account open options positions in parallel via `Promise.all`:
   ```ts
   const [simplified_list, current_positions, account_open_options_positions] = await Promise.all([
     client.get('/api/wallet/wallets/simplified_list/', undefined, signal),
     client.get(
       '/api/wallet/current_positions/',
       hasQuery ? currentPositionsQuery : undefined,
       signal,
     ),
     client.get('/api/wallet/account_open_options_positions/', undefined, signal),
   ]);
   ```
3. Return verbatim pass-through payload:
   ```ts
   return {
     mode: 'account',
     simplified_list,
     current_positions,
     account_open_options_positions,
   };
   ```

### 3.3 `ToolResult` Serialization

Both return objects are plain JSON records, so `toPassThroughResult(payload)` produces:
- `content`: `[{ type: 'text', text: JSON.stringify(payload) }]`
- `structuredContent`: `payload` directly, preserving every upstream field, key, and numerical value verbatim.

---

## 4. Invariants, Validation & Failure Modes

### 4.1 Runtime Argument Validation

Before issuing any `discovery` or `client` call:

1. **Schema validation (`validateArgs`):**
   - `args` MUST be a plain JSON object; unknown keys MUST be rejected (`additionalProperties: false`).
   - `nome_carteira`: when defined, MUST be a non-whitespace string (`typeof v === 'string' && v.trim().length > 0`).
   - `page`: when defined, MUST be an integer `>= 1` (intentionally omits `default: 1` so MCP clients materializing schema defaults do not send `page: 1` on wallet-scoped calls).
   - `limite`: when defined, MUST be an integer in `1..100`.
2. **Cross-field exclusivity (`spec.validate`):**
   - If `args.nome_carteira !== undefined && (args.page !== undefined || args.limite !== undefined)`, reject deterministically with:
     `'page e limite só se aplicam ao modo consolidado (sem nome_carteira)'`
     producing `ToolResult { content: [{ type: 'text', text: 'Argumentos inválidos: page e limite só se aplicam ao modo consolidado (sem nome_carteira)' }], isError: true }`.
   - *Rationale:* `/api/wallet/wallets/:id/` and `/api/wallet/hierarchical_positions/:id/` do not accept pagination parameters; rejecting `page`/`limite` alongside `nome_carteira` prevents silent parameter ignoring.
3. All validation failures MUST return `isError: true` with zero upstream `fetch` calls.

### 4.2 Sanitized Error Boundary & Portability

- **Sanitized `UpstreamClientError` Boundary:**
  - `4xx` (`400 <= status < 500`) with non-empty, non-HTML `sanitizedBody` returns `${sanitizeUpstreamText(error.message)} — ${detail}` (capped at 1000 chars + `'...'`).
  - `5xx`, HTML bodies, or empty bodies return `sanitizeUpstreamText(error.message)` without upstream body content.
  - Unexpected non-`UpstreamClientError` errors return `'Erro interno ao executar ferramenta FIA Invest.'` with `isError: true`.
- **`AbortSignal` Forwarding:** Every `discovery.resolveWallet` and `client.get` call MUST forward `signal`.
- **Isomorphic Portability & Hygiene:** Zero `node:*`, zero `process.env`, zero `Buffer`, zero `/* v8 ignore */`, and zero secret/PII leakage (`docs/rules/core-invariants.md` §§4, 6).

---

## 5. Verification Criteria

1. **Offline Fixtures (`plugins/fiainvest/test/fixtures/`):**
   - `wallet-detail.json` (authentic DRF response shape for `GET /api/wallet/wallets/:id/`, synthetic values) and `hierarchical-positions.json` (authentic DRF response shape for `GET /api/wallet/hierarchical_positions/:id/`, synthetic values).
   - **Upstream payload shape (observed 2026-12-14):** `GET /api/wallet/wallets/:id/` returns `positions[]` and `strategies[].primary_position`, and `GET /api/wallet/hierarchical_positions/:id/` returns `results[]` (`Position & { children: Position[] }`), so each position appears across `positions[]`, `strategies[].primary_position`, and `hierarchical_positions.results[]`.
   - Reuse existing `simplified-list.json`, `current-positions.json`, and `account-open-options.json`.
2. **Test Suite (`plugins/fiainvest/test/tools.test.ts` & `plugins/fiainvest/test/prompts-plugin.test.ts`):**
   - Update tool-count and `FIAINVEST_TOOL_NAMES` assertions from 13 to 14 in `tools.test.ts` and `prompts-plugin.test.ts`.
   - Add red tests (before implementation) covering `consultar_posicoes_carteira`:
     - Metadata & `ToolAnnotations` (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: true`, `pt-BR` title/description).
     - **Account-wide consolidated mode** (no args): parallel calls to `simplified_list`, `current_positions` (no query params), and `account_open_options_positions`, returning `{ mode: 'account', ... }` verbatim.
     - **Account-wide consolidated mode with pagination** (`page`, `limite`): forwards `page` and `page_size` to `current_positions` only.
     - **Wallet-scoped mode** (`nome_carteira` matching stock wallet and cash wallet): resolves via `discovery.resolveWallet` and calls `/api/wallet/wallets/:id/` and `/api/wallet/hierarchical_positions/:id/` in parallel, returning `{ mode: 'wallet', wallet_id, wallet_name, wallet, hierarchical_positions }` verbatim.
     - **Validation failures** (`isError: true`, zero `fetch` calls): unknown keys, whitespace `nome_carteira`, `page < 1`, `limite < 1` or `> 100`, and `page`/`limite` combined with `nome_carteira`.
     - **Upstream failures & `AbortSignal`**: `404` wallet not found, `4xx`/`5xx` from any parallel endpoint returning sanitized `ToolResult { isError: true }`, and `AbortSignal` forwarding.
3. **Quality Gate:**
   - `npm run build`, `npm run gate` (`lint`, `format:check`, `typecheck`, `test:coverage` with **100% V8 statement coverage** on `plugins/fiainvest/src/**` and zero `/* v8 ignore */`), and `npm audit --audit-level=high` MUST exit `0`.
