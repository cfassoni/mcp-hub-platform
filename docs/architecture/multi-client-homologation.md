# Multi-Client Triad Homologation Specification (`TSK-06.3`)

- **Task:** `TSK-06.3` — End-to-End Multi-Client Homologation
- **Tier:** `Complex`
- **Status:** Proposed (Architect Sign-Off)
- **Invariants:** [core-invariants.md](../rules/core-invariants.md)

## 1. Scope & Explicit Non-Scope

### In-Scope Client Families (Universal Client Triad)

1. **Claude (Web & Desktop) — `cimd`:**
   - Authenticates via HTTPS Client ID Metadata Document (`client_id` URL) validated with strict Anti-SSRF, 64 KB response cap, 5-second timeout, and 1-hour LRU cache.
   - Pre-verified with live FIA Invest OAuth 2.1 + PKCE `S256` flow in earlier phases.
2. **ChatGPT (Web & Desktop) — `static` / `cimd`:**
   - Authenticates via pre-configured static `client_id="chatgpt"` (`https://chat.openai.com/aip/...`, `https://chatgpt.com/aip/...`) or CIMD (`token_endpoint_auth_methods_supported` including `"none"` and RFC 8252 §7.3 loopback ephemeral ports).
   - Pre-verified with live FIA Invest OAuth 2.1 + PKCE `S256` flow in earlier phases.
3. **Gemini (Web & Desktop) — `dcr`:**
   - Authenticates via RFC 7591 Dynamic Client Registration (`POST /oauth/register`, `token_endpoint_auth_methods_supported: ["none"]`), PKCE `S256`, and extended OAuth `state` payloads.
   - Pre-verified with live FIA Invest OAuth 2.1 + PKCE `S256` flow after QA remediation.

### Explicit Non-Scope

- **Cursor** and all other MCP harnesses (e.g., VS Code, Windsurf, custom CLI clients) are **excluded** from `TSK-06.3` homologation and live smoke verification.
- No speculative protocol extensions, legacy SSE transport (`/sse`), or production code changes outside `apps/mcp-gateway/test/multi-client-homologation-e2e.test.ts` (unless an E2E test uncovers a concrete defect, which must be tracked separately).

---

## 2. Pre-Verified Baseline

The following fixes and hardening epics are already merged on `main` and verified by `npm run gate` (see [log.md](../log.md) entries 35–47):

1. **Live OAuth / CIMD / DCR / CSP / RFC 8252 Remediations (Entries 35–42):**
   - `#68` (`plugins/fiainvest/src/plugin.ts`): `extractStoredTokens` accepts `refresh: ""` when a valid `access` JWT is present.
   - `#66` (`apps/mcp-gateway/src/oauth/consent-ui.ts`): Removed `form-action 'self'` from `PORTAL_SECURITY_HEADERS` so Chromium allows OAuth 2.1 `303` redirects to validated external `redirect_uri`s.
   - `#64` (`apps/mcp-gateway/src/oauth/cimd.ts`): `validateCimdMetadata` accepts CIMD documents whose `token_endpoint_auth_methods_supported` includes `"none"` even when `token_endpoint_auth_method` is non-`"none"`.
   - `#62` (`apps/mcp-gateway/src/oauth/client-resolver.ts`): Added RFC 8252 §7.3 ephemeral port matching for registered `http:` loopback `redirect_uri`s omitting an explicit port.
   - `fix/discovery-auth-methods` (`apps/mcp-gateway/src/oauth/discovery.ts`): Restricted RFC 8414 `token_endpoint_auth_methods_supported` to `["none"]` to match `POST /oauth/register` (`apps/mcp-gateway/src/oauth/dcr.ts`), resolving Gemini DCR rejection.
   - `fix/oauth-state-max-length` (`apps/mcp-gateway/src/oauth/handshake.ts`): Raised `AUTHORIZE_MAX_STATE_LENGTH` from `512` to `4096` to support long signed/encrypted OAuth `state` parameters.
   - `feat/compose-and-http-logs` (`docker-compose.yaml`, `apps/mcp-gateway/src/node-server.ts`, `apps/mcp-gateway/src/oauth/dcr.ts`): Added local container orchestration and structured zero-secret HTTP/DCR logging.
2. **Epic 07 & Epic 08 Suites Passing on `main` (Entries 43–47):**
   - `TSK-04.13` (`#81`): 14th `fiainvest` tool `consultar_posicoes_carteira` (`plugins/fiainvest/test/tools.test.ts`).
   - `TSK-08.1` (`#95`): Streamable HTTP concurrency, SSE flushing (`DEFAULT_SSE_KEEPALIVE_MS = 25_000`), and parallel non-`initialize` batch dispatch (`apps/mcp-gateway/test/streamable-http.test.ts`, `apps/mcp-gateway/test/node-server.test.ts`).
   - `TSK-08.2` (`#96`) & `TSK-08.3` (`#97`): `UpstreamOriginGuard`, `TenantAuthCircuitBreaker`, per-tenant `TenantRuntime` pool, and hardened single-flight JWT refresh (`plugins/fiainvest/test/upstream-guard.test.ts`, `plugins/fiainvest/test/tenant-runtime-refresh.test.ts`).
   - `TSK-08.4` (`#98`) & `TSK-08.5` (`#99`): LRU TTL cache, in-flight coalescing, and full gateway-to-plugin E2E resilience acceptance (`apps/mcp-gateway/test/fiainvest-resilience-e2e.test.ts`) with 100% V8 statement coverage.

---

## 3. Unified Multi-Client Triad E2E Acceptance Contract

**Deliverable:** `apps/mcp-gateway/test/multi-client-homologation-e2e.test.ts`

### System Under Test (Single Shared Instance)

- One `createApp` gateway instance configured with:
  - `appBaseUrl`: HTTPS origin (e.g., `https://hub.example.com`).
  - `storage`: `createSqliteStorageDriver({ filename: ':memory:' })` with `await storage.migrate()`.
  - `encryptionMasterKey`: 256-bit hex key (`createAesGcmCipher` for AES-256-GCM at-rest credential sealing).
  - `plugins`: `[createFiaInvestPlugin({ fetchFn, ... })]` backed by real offline DRF JSON fixtures from `plugins/fiainvest/test/fixtures/`.
  - `cimdValidator` / `fetch`: deterministic in-process CIMD metadata responder for Claude's HTTPS `client_id`.
  - `streamableHttp: true` (and automatic `resolvePluginAuth` derivation).

### Required Verification Scenarios

1. **Ratified Discovery & Canonical Auth Challenge:**
   - `GET /.well-known/oauth-protected-resource` and `GET /.well-known/oauth-authorization-server` return `appBaseUrl`-anchored JSON with `token_endpoint_auth_methods_supported: ["none"]` and `code_challenge_methods_supported: ["S256"]`.
   - Unauthenticated `POST /fiainvest/mcp` returns `HTTP 401` with `WWW-Authenticate: Bearer resource_metadata="https://hub.example.com/.well-known/oauth-protected-resource"`.

2. **Full OAuth 2.1 + PKCE `S256` + `mcphub_session` 1-Click SSO Across All 3 Client Families:**
   - **Claude (`cimd`):**
     - `GET /oauth/authorize` with HTTPS CIMD `client_id`, `resource=https://hub.example.com/fiainvest/mcp`, and PKCE `S256` renders the `pt-BR` FIA Invest login form.
     - `POST /oauth/authorize/login` validates upstream credentials, seals `{ access, refresh }` in `storage` via AES-256-GCM (`aad: "${userId}:fiainvest"`), sets host-only `mcphub_session` (`HttpOnly`, `Secure`, `SameSite=Lax`, omitting `Domain`), and returns `303` with authorization `code`.
     - `POST /oauth/token` verifies `code_verifier` (PKCE `S256`) and issues Bearer token `T_claude`.
   - **ChatGPT (`static`):**
     - `GET /oauth/authorize` with `client_id="chatgpt"`, `redirect_uri="https://chatgpt.com/aip/g-test/oauth/callback"`, and the existing `mcphub_session` cookie renders the 1-click consent view without re-prompting for FIA Invest credentials.
     - `POST /oauth/authorize/consent` (with double-submit CSRF token) issues `303` with `code`.
     - `POST /oauth/token` issues Bearer token `T_chatgpt`.
   - **Gemini (`dcr`):**
     - `POST /oauth/register` registers a dynamic public client (`token_endpoint_auth_method: "none"`, `redirect_uris`).
     - `GET /oauth/authorize` with the registered `client_id`, a long `state` (`> 512` chars, e.g., `2048` chars), and the existing `mcphub_session` cookie renders 1-click consent.
     - `POST /oauth/authorize/consent` issues `303` with `code` preserving the full `state`.
     - `POST /oauth/token` issues Bearer token `T_gemini`.

3. **Streamable HTTP (`2026-07-28`) Execution Across the Triad:**
   - Using `T_claude`, `T_chatgpt`, and `T_gemini` independently on `POST /fiainvest/mcp`:
     - `initialize` returns `200 OK` with `Mcp-Session-Id`, `MCP-Protocol-Version: 2026-07-28`, and `serverInfo` metadata.
     - `tools/list` returns all 14 `fiainvest` tools.
     - `resources/read` (`fiainvest://carteiras`) and `tools/call` (e.g., `listar_carteiras` / `consultar_posicoes_carteira`) return `200 OK` JSON-RPC 2.0 responses with authentic pass-through `structuredContent`.

4. **Cross-Client Token Isolation, Rotation Hygiene & Persistence Invariants:**
   - Re-authorizing `(user_id, claude_client_id)` revokes `T_claude` (`POST /fiainvest/mcp` with old `T_claude` returns `401`) **without** revoking `T_chatgpt` or `T_gemini` (both continue returning `200 OK`).
   - An `Mcp-Session-Id` created by `user_a` cannot be used with a Bearer token belonging to `user_b` (fail-closed `401`/`403`).
   - Direct SQLite inspection confirms zero plaintext Bearer tokens, auth codes, or session cookies in persistence (only SHA-256 hashes) and AES-256-GCM ciphertext for upstream credentials.

### Acceptance Gate

- `apps/mcp-gateway/test/multi-client-homologation-e2e.test.ts` fails if any triad client family, SSO cookie reuse, Streamable HTTP session, or token-isolation invariant is broken.
- `npm run build`, `npm run gate` (`lint`, `format:check`, `typecheck`, `test:coverage` at 100% V8 statement coverage), and `npm audit --audit-level=high` pass with zero errors.

---

## 4. Post-Epic-08 Live Smoke Verification Checklist

### Assessment

- Live OAuth authentication for Claude, ChatGPT, and Gemini was verified before Epic 07/08 (`TSK-04.13`, `TSK-08.1`–`TSK-08.5`).
- OAuth/CIMD/DCR/CSP contracts were not altered in Epic 08, **however** `TSK-08.1` modified `apps/mcp-gateway/src/mcp/streamable-http.ts` and `apps/mcp-gateway/src/node-server.ts` (SSE `res.flushHeaders()`, `res.setTimeout(0)`, `DEFAULT_SSE_KEEPALIVE_MS = 25_000`, parallel non-`initialize` batch dispatch) and `TSK-08.2`–`TSK-08.4` modified `plugins/fiainvest` upstream transport/caching/refresh.
- **Conclusion:** Passing the automated Triad E2E suite (`multi-client-homologation-e2e.test.ts`) alongside prior live OAuth verification **suffices to merge `TSK-06.3`**. After deploying to the `cloudflared` staging/production container, run the lightweight non-blocking smoke check below to confirm zero transport regression in live harnesses:

| Client Family | Transport / Auth Kind | Live Smoke Action | Expected Result |
| :--- | :--- | :--- | :--- |
| **Claude (Web & Desktop)** | `cimd` + Streamable HTTP | Connect/refresh `fiainvest` and invoke `listar_carteiras` | `200 OK`, wallet list rendered, no SSE hang |
| **ChatGPT (Web & Desktop)** | `static` / `cimd` + Streamable HTTP | Invoke `consultar_resumo_carteira` on active connector | `200 OK`, `structuredContent` rendered, no auth prompt |
| **Gemini (Web & Desktop)** | `dcr` + Streamable HTTP | Invoke `consultar_posicoes_carteira` on active connector | `200 OK`, custody positions rendered, no timeout/401 |
