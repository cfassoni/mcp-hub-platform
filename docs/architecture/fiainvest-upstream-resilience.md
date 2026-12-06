# Architecture & Resilience Specification: FIA Invest Upstream Protection, Concurrency & Transport Hardening (Epic 08)

- **Epic:** Epic 08 (`TSK-08.1` / #95, `TSK-08.2` / #96, `TSK-08.3` / #97, `TSK-08.4` / #98, `TSK-08.5` / #99)
- **Tier:** Complex (`AGENTS.md §0`)
- **Status:** Accepted (Approved by PO on 2026-12-06)
- **Target Workspaces:** `apps/mcp-gateway` (`@mcphub/gateway`), `plugins/fiainvest` (`@mcphub/plugin-fiainvest`)
- **Canonical Standards & References:**
  - `AGENTS.md` (Protocol Fidelity, Upstream Contract Inviolability, Isomorphic Runtime Portability)
  - `docs/rules/core-invariants.md` §§1, 3, 4, 5, 6
  - `docs/architecture/streamable-http-transport.md`
  - `docs/architecture/fiainvest-tools.md`
  - `docs/architecture/fiainvest-posicoes-carteira.md`
  - [RFC 9110 — HTTP Semantics (`Retry-After`)](https://datatracker.ietf.org/doc/html/rfc9110#section-10.2.3)

---

## 1. Scope & Explicit Non-Scope

### 1.1 Scope

Defines the end-to-end architecture decoupling concurrent MCP tool calling on Streamable HTTP sessions from outbound HTTP traffic to `https://fiainvest.com`:

1. **Gateway Transport & Node Adapter Hardening (`TSK-08.1` / #95):**
   - Prevent `ERR_HTTP_HEADERS_SENT` unhandled rejections in `apps/mcp-gateway/src/node-server.ts`.
   - Propagate client disconnects via `AbortController`, flush SSE headers immediately (`res.flushHeaders()`), disable Node request timeouts on SSE streams (`res.setTimeout(0)`), and enable default `sseKeepaliveMs: 25_000`.
   - Wrap all `IMcpPlugin` dispatch methods (`resources/list`, `resources/read`, `tools/list`, `tools/call`, `prompts/list`, `prompts/get`) in sanitized JSON-RPC error boundaries preserving `200 OK` and `MCP-Session-Id`, and dispatch non-`initialize` JSON-RPC batch items concurrently.
2. **Upstream Origin Guard, Circuit Breaker & Header Hygiene (`TSK-08.2` / #96):**
   - Pure Web-Standards `UpstreamOriginGuard` (`plugins/fiainvest/src/upstream-guard.ts`) enforcing `MAX_CONCURRENCY` (default `1`), randomized post-request jitter (`150..400 ms`), queue abort on `callerSignal`, and `>= 30_000 ms` `AbortSignal.timeout` inside the acquired slot.
   - Origin-wide `429` (`Retry-After` / `60s` fallback) and `3x 5xx` (`30s`) circuit breakers, plus per-tenant `TenantAuthCircuitBreaker` (`120s` on `403` or persistent `401`).
   - Consistent web request headers (`Accept`, `Accept-Language`, `User-Agent`, `Referer`, `Origin` on `POST`) and zero-secret structured telemetry events.
3. **Per-Tenant Shared Runtime Pool & Hardened Single-Flight JWT Refresh (`TSK-08.3` / #97):**
   - Bounded LRU `TenantRuntime` pool (`maxTenants = 200`, keyed strictly by `ctx.userId`) in `plugins/fiainvest/src/plugin.ts` sharing `FiaInvestClient` and `FiaInvestDiscovery` across concurrent requests for the same tenant while sharing `UpstreamOriginGuard` across tenants.
   - Proactive JWT `exp` check (`30s` skew, `#68` empty-refresh safe), caller-signal-isolated single-flight `refreshAccessToken`, token-generation guard on `401`, max-1 retry, and safe `syncVaultTokens`.
4. **Per-Tenant In-Flight Coalescing & Endpoint-Tiered LRU TTL Cache (`TSK-08.4` / #98):**
   - Pure Web-Standards `plugins/fiainvest/src/cache.ts` providing canonical request keys, caller-signal-isolated in-flight coalescing, and an LRU cache (`maxEntries = 200`, HTTP `200 OK` only, `structuredClone` on hit) with tiered TTLs (`300s` / `45s` / `15s` default).

### 1.2 Explicit Non-Scope

- Altering, filtering, rounding, or transforming upstream JSON schemas or values across any of the 14 tools or 8 resources (preserving existing `account_user_email` PII stripping in `consultar_pnl_e_renda` per `core-invariants.md §4`).
- Exposing new cache-bypass parameters on MCP tools.
- Multi-process distributed Redis/KV coordination (single-process Node.js 26 / Worker isolate scope).
- Automatic blind retries on `400`, `403`, `404`, or `422` upstream responses.

---

## 2. Two-Layer Resilience Topology & Tenant Isolation

```text
MCP Client (parallel tools/call on same mcp-session-id)
  └─> Streamable HTTP + Node Adapter (flushHeaders, AbortSignal, JSON-RPC boundary)
        └─> createFiaInvestPlugin()
              ├─> TenantRuntime Pool (LRU max 200, keyed strictly by ctx.userId)
              │     ├─> FiaInvestClient (LruTtlCache + InFlightCoalescer + SingleFlightRefresh + TenantAuthCB)
              │     └─> FiaInvestDiscovery (5-min wallet & expiration discovery cache)
              └─> Shared UpstreamOriginGuard (https://fiainvest.com)
                    ├─> Origin Circuit Breaker (429 Retry-After/60s, 3x 5xx -> 30s)
                    └─> Concurrency Semaphore (MAX_CONCURRENCY=1) + Jitter (150..400ms)
```

### 2.1 Strict Isolation Boundaries

- **Per-Tenant State (NEVER shared across `userId`):** `FiaInvestTokens`, `activeRefreshPromise`, `TenantAuthCircuitBreaker`, `LruTtlCache`, `InFlightCoalescer`, `FiaInvestDiscovery` caches.
- **Origin-Shared State (shared across tenants targeting `https://fiainvest.com`):** `UpstreamOriginGuard` concurrency semaphore, post-request jitter pacing, `429` rate-limit circuit breaker, and `3x 5xx` outage circuit breaker.

---

## 3. Configuration Contract (`parseFiaInvestResilienceEnv`)

All resilience tunables are parsed by pure Web-Standards `parseFiaInvestResilienceEnv(env)` without reading `process.env` directly inside `plugins/fiainvest/src/`:

| Variable | Type & Bounds | Default | Purpose |
| :--- | :--- | :---: | :--- |
| `FIA_UPSTREAM_MAX_CONCURRENCY` | Integer `1..10` | `1` | Maximum concurrent HTTP requests dispatched to `fiainvest.com`. |
| `FIA_UPSTREAM_MIN_DELAY_MS` | Integer `0..10_000` | `150` | Minimum randomized post-request delay before releasing semaphore slot. |
| `FIA_UPSTREAM_MAX_DELAY_MS` | Integer `minDelayMs..30_000` | `400` | Maximum randomized post-request delay before releasing semaphore slot. |
| `FIA_UPSTREAM_MARKET_TTL_MS` | Integer `0..300_000` | `15_000` | Cache TTL for market-price sensitive endpoints (`0` disables caching). |

**Timeout Invariant (`core-invariants.md §5`):** Per-attempt upstream HTTP timeout remains `>= 30_000 ms` (`DEFAULT_FIAINVEST_TIMEOUT_MS = 30_000`) enforced *inside* the semaphore slot after acquisition. Callers waiting in the semaphore queue abort immediately if their `callerSignal` fires, freeing queue capacity without consuming an upstream slot.

---

## 4. Single-Flight JWT Refresh & Circuit Breaker State Machine

### 4.1 Proactive + Reactive Single-Flight Refresh (`TSK-08.3`)

1. **JWT `exp` Inspection:** Decode the JWT payload segment using pure Web-Standards Base64url (`atob` + `TextDecoder`, zero `Buffer`). If `exp` is numeric and `(exp * 1000) - now() <= 30_000` **and** `currentTokens.refresh.length > 0`, call `refreshAccessToken()` proactively before acquiring an upstream request slot. If `refresh === ''` (valid `#68` login without refresh token), skip proactive refresh.
2. **Caller-Signal Isolation:** `refreshAccessToken` awaits the shared `activeRefreshPromise` without passing an individual caller's `AbortSignal` into the shared upstream `POST /api/auth/token/refresh/` fetch. If one caller's `callerSignal` aborts while waiting, only that caller rejects with `UpstreamClientError(499, retryable: false)`.
3. **Token-Generation Guard:** Before dispatching a request, record `usedAccess = currentTokens.access`. On HTTP `401`:
   - If `currentTokens.access !== usedAccess`, another concurrent call already rotated the token; retry **once** immediately with `currentTokens.access` without triggering a second refresh.
   - Otherwise, execute `refreshAccessToken()`, persist via `onTokensRefreshed`, and retry **once**.
   - If the retry returns `401`, or refresh fails with `401`/`403`, or `refresh` is empty, trip `TenantAuthCircuitBreaker` (`120s`) and throw sanitized `UpstreamClientError(401)`.
4. **Vault Sync (`syncVaultTokens`):** On incoming request, compare `extractedTokens` against `lastVaultTokens`: if unchanged, retain newer in-memory refreshed tokens; if changed (user re-logged in via OAuth portal), update `currentTokens` and reset `TenantAuthCircuitBreaker`.

### 4.2 Circuit Breakers (`TSK-08.2`)

| Trigger | Scope | Cooldown | Error Code / Behavior |
| :--- | :--- | :---: | :--- |
| HTTP `429 Too Many Requests` | Origin (`UpstreamOriginGuard`) | `Retry-After` (delta seconds or HTTP-date, clamped `1..600s`; fallback `60s`) | Fail-fast `UpstreamClientError(429, retryable: true)` with remaining cooldown seconds; skips semaphore queue. |
| `3` consecutive `5xx` / timeout (`502`/`504`/`5xx`) | Origin (`UpstreamOriginGuard`) | `30s` | Fail-fast `UpstreamClientError(503, retryable: true)` with remaining cooldown seconds. Any non-`5xx` response resets counter. |
| HTTP `403` or persistent `401` | Tenant (`TenantAuthCircuitBreaker`) | `120s` | Fail-fast `UpstreamClientError(status, retryable: false)` with remaining cooldown seconds. Reset on `syncVaultTokens`. |
| HTTP `400`, `404`, `422` | Request | `0s` (no retry, no circuit trip) | Immediate sanitized `UpstreamClientError` propagation. |

---

## 5. Cache Tiers, Coalescing & HTTP Header Hygiene

### 5.1 Canonical Key & In-Flight Coalescing (`TSK-08.4`)

- **GET requests:** `${method}:${normalizedPathname}?${sortedQueryParams}` (sorted lexicographically by key, then value).
- **Read-only simulation (`POST /api/options_income/option_strategy_builder/`):** `POST:/api/options_income/option_strategy_builder/:${canonicalJson(body)}` with object keys sorted recursively.
- **Auth & non-simulation POSTs (`/api/auth/*`):** Return `null` key (always bypass cache and coalescing).
- **Coalescing:** Identical concurrent requests for the same tenant share one `Promise` in `inFlight: Map<string, Promise<unknown>>`, using caller-signal isolation so one aborted caller does not cancel siblings.

### 5.2 Endpoint TTL Matrix

| Tier | Default TTL | Endpoints |
| :--- | :---: | :--- |
| **Low volatility / historical** | `300_000 ms` (`5 min`) | `/api/plurii_ia/ranking_ia_sharpe/`, `/api/plurii_ia/clusters/`, `/api/plurii_ia/ai_ranking_purchase_list/`, `/api/pnl/account_monthly/`, `/api/pnl/account_yearly/`, `/api/pnl/account_monthly_income/`, `/api/wallet/position_events/`, `/api/wallet/stock_operations/`, `/api/wallet/wallets/simplified_list/`, `/api/options_income/option_expiration_dates/`, `/api/resources/calendar/`, `/api/user/personalization_parameters/` |
| **Account / wallet state** | `45_000 ms` (`45 s`) | `/api/wallet/wallet_allocations/`, `/api/allocation/external-wallets/`, `/api/user/accounts/`, `/api/user/accounts/:id/wallet_targets/`, `/api/wallet/wallets/:id/`, `/api/wallet/hierarchical_positions/:id/`, `/api/wallet/current_positions/`, `/api/wallet/account_open_options_positions/`, `/api/wallet/wallets/:id/actions/`, `/api/wallet/wallets/:id/financial_delta/`, `/api/wallet/wallets/:id/get_wallet_non_option_tickers/`, `/api/wallet/wallets/:id/put_honoring_capital_distribution/`, `/api/wallet/account_options_exercise/`, `/api/user/communications/`, `/api/pnl/pnl_chart_data/`, `/api/pnl/monthly_income_chart_data/`, `/api/pnl/account_daily/`, `/api/pnl/account_proportional_income/`, `/api/wallet/wallets/day_partial_result/`, `/api/pnl/account_cashflow/`, `/api/pnl/account_delta_history/` |
| **Market-price sensitive** | `FIA_UPSTREAM_MARKET_TTL_MS` (`15_000 ms`, `0` = live) | `/api/options_income/options_monitor_builder/`, `POST /api/options_income/option_strategy_builder/` |
| **Bypass** | `0 ms` | `/api/auth/login/`, `/api/auth/token/refresh/`, and any unrecognized mutation path |

### 5.3 HTTP Header Hygiene (`TSK-08.2`)

Every request to `https://fiainvest.com` sends:
- `Accept: application/json`
- `Accept-Language: pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7`
- `User-Agent`: realistic browser default (overridable via `FiaInvestClientOptions`)
- `Referer: ${baseOrigin}/`
- `Origin: ${baseOrigin}` (on `POST` requests)

---

## 6. Verification & Quality Gates

- Every PR enforces `npm run build`, `npm run gate` (`lint`, `format:check`, `typecheck`, `test:coverage` with **100% V8 statement coverage** and **zero `/* v8 ignore */`**), and `npm audit --audit-level=high`.
- `TSK-08.5` (#99) validates all 6 QA Spec §7 acceptance criteria plus multi-tenant isolation end-to-end across `createApp` -> `createStreamableHttpHandler` -> `createFiaInvestPlugin`.
