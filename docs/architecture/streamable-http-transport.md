# Architecture & Security Specification: Official Streamable HTTP Transport (`MCP 2026-07-28` + `SEP-973`) (`TSK-03.2` / #40)

- **Task:** `TSK-03.2` (GitHub Issue `#40`)
- **Tier:** Complex (`AGENTS.md §0`)
- **Status:** Accepted (Approved by PO on 2026-12-02)
- **Target Workspace:** `apps/mcp-gateway` (`@mcphub/gateway`)
- **Canonical Standards & References:**
  - `AGENTS.md` (Protocol Fidelity, Isomorphic Runtime Portability, Security & Error Handling)
  - `docs/rules/core-invariants.md` §§1, 3, 4, 5, 6
  - `docs/architecture/mcp-core-contracts.md` (`IMcpPlugin`, `PluginMetadata`, `PluginExecutionContext`, `ResourceDefinition`, `ToolDefinition`, `ToolResult`, `PromptDefinition`, `PromptResult`, `UpstreamClientError`, `sanitizeUpstreamText`)
  - `tsconfig.base.json` (`strict`, `noUncheckedIndexedAccess`, `noImplicitOverride`, `isolatedModules`, `verbatimModuleSyntax`, `NodeNext` ESM)
  - `eslint.config.js` (`typescript-eslint` recommended — zero `any`, zero `{}` empty object types)
  - [Model Context Protocol — Streamable HTTP Transport (`2026-07-28`)](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports#streamable-http)
  - [SEP-973: Server Metadata (`title`, `description`, `websiteUrl`, `icons`)](https://modelcontextprotocol.io/specification/2026-07-28/basic/lifecycle#initialization)
  - [JSON-RPC 2.0 Specification](https://www.jsonrpc.org/specification)
  - [RFC 9110 — HTTP Semantics (`Accept`, `406`, `413`, `415`)](https://datatracker.ietf.org/doc/html/rfc9110)

---

## 1. Scope & Explicit Non-Scope

### 1.1 Scope

Defines the bidirectional **Streamable HTTP (`2026-07-28`)** MCP transport with **SEP-973** in-protocol metadata for `@mcphub/gateway` using strictly Web Standards (`Request`, `Response`, `ReadableStream`, `TextEncoder`, `TextDecoder`, `crypto.randomUUID()`) with zero `node:*`, zero `process.env`, zero `Buffer`, and zero `/* v8 ignore */`:

1. **Streamable HTTP Transport & JSON-RPC 2.0 Dispatcher (`apps/mcp-gateway/src/mcp/streamable-http.ts`):**
   - `McpSessionStore` and `createMcpSessionStore` tracking `(sessionId, pluginSlug, userId)` with configurable TTL and bounded capacity eviction.
   - `createStreamableHttpHandler(options?)` returning an `McpPluginDispatchHandler` compatible with `registerMcpSlugRouter` (`TSK-03.1`).
   - `POST /:slug/mcp` (single JSON-RPC 2.0 requests, notifications, and batches; `application/json` and `text/event-stream` response modes; `1 MiB` bounded streaming body reader).
   - `GET /:slug/mcp` (server-initiated `text/event-stream` SSE channel with clean `request.signal` abort teardown).
   - `DELETE /:slug/mcp` (explicit session termination returning `204 No Content`).
   - Full `IMcpPlugin` dispatch (`initialize` with SEP-973 `serverInfo`, `notifications/initialized`, `ping`, `resources/list`, `resources/read`, `tools/list`, `tools/call`, `prompts/list`, `prompts/get`) with sanitized `UpstreamClientError` / tool error boundaries.
   - Clean `ResolveExecutionContextFn` seam (`resolveExecutionContext`) for `TSK-03.3`.
2. **Gateway Wiring & Barrel Exports (`apps/mcp-gateway/src/index.ts`):**
   - Extends `GatewayAppOptions` with optional `streamableHttp` and `resolveExecutionContext` while preserving `TSK-03.1`'s `501 not_implemented` default when neither `mcpDispatch` nor `streamableHttp` is configured.
   - Re-exports all public Streamable HTTP transport types, constants, and factories from `apps/mcp-gateway/src/index.ts`.

### 1.2 Explicit Non-Scope

- Legacy `/sse` or `/messages` endpoints (strictly prohibited per `docs/rules/core-invariants.md §1`).
- Bearer token database verification, `last_activity_at` updates, and AES-256-GCM upstream credential decryption (`TSK-03.3`).
- OAuth 2.1 handshake, RFC 8414/9728 discovery, or `401 WWW-Authenticate` challenge middleware (`Epic 02`).
- FIA Invest connector implementation (`Epic 04`).
- Third-party MCP SDK dependencies (`apps/mcp-gateway/package.json` adds zero runtime dependencies).
- Modifications to `packages/mcp-core` contracts (`IMcpPlugin`, `PluginExecutionContext`, `IStorageDriver`).

---

## 2. Constants & Protocol Versions (`apps/mcp-gateway/src/mcp/streamable-http.ts`)

`apps/mcp-gateway/src/mcp/streamable-http.ts` MUST be 100% pure Web Standards (zero `node:*`, zero `process.env`, zero `Buffer`).

### 2.1 Constants

| Constant | Value | Purpose |
| :--- | :--- | :--- |
| `DEFAULT_MCP_PROTOCOL_VERSION` | `'2026-07-28'` | Default and preferred MCP Streamable HTTP protocol version. |
| `SUPPORTED_MCP_PROTOCOL_VERSIONS` | `['2026-07-28', '2025-11-25', '2025-06-18', '2025-03-26'] as const` | Ordered list of accepted `MCP-Protocol-Version` values. |
| `MCP_PROTOCOL_VERSION_HEADER` | `'mcp-protocol-version'` | Canonical lowercase HTTP header name for protocol version negotiation. |
| `MCP_SESSION_ID_HEADER` | `'mcp-session-id'` | Canonical lowercase HTTP header name for MCP session binding. |
| `MCP_MAX_BODY_BYTES` | `1_048_576` (`1 MiB`) | Maximum JSON-RPC request payload size on `POST /:slug/mcp`. |
| `DEFAULT_MCP_SESSION_TTL_MS` | `3_600_000` (1 hour) | Default inactivity TTL for `McpSessionStore` entries. |
| `DEFAULT_MCP_MAX_SESSIONS` | `10_000` | Maximum concurrent sessions retained by `createMcpSessionStore`. |

### 2.2 Public Types & Interfaces

```typescript
export type McpProtocolVersion = (typeof SUPPORTED_MCP_PROTOCOL_VERSIONS)[number];

/** Optional SEP-973 icon descriptor surfaced in `initialize.serverInfo.icons`. */
export interface McpServerIcon {
  readonly src: string;
  readonly mimeType?: string;
  readonly sizes?: readonly string[];
}

/** Optional SEP-973 metadata overrides keyed by plugin slug or global defaults. */
export interface McpServerMetadataOverride {
  readonly title?: string;
  readonly description?: string;
  readonly websiteUrl?: string;
  readonly icons?: readonly McpServerIcon[];
}

/** Active MCP Streamable HTTP session bound to `(sessionId, pluginSlug, userId)`. */
export interface McpSessionRecord {
  readonly sessionId: string;
  readonly pluginSlug: string;
  readonly userId: string;
  readonly protocolVersion: McpProtocolVersion;
  readonly createdAtMs: number;
  readonly lastAccessedAtMs: number;
}

/** Session store contract isolating Streamable HTTP sessions by tenant and slug. */
export interface McpSessionStore {
  create(input: {
    readonly pluginSlug: string;
    readonly userId: string;
    readonly protocolVersion: McpProtocolVersion;
  }): McpSessionRecord;
  get(sessionId: string): McpSessionRecord | undefined;
  touch(sessionId: string): McpSessionRecord | undefined;
  delete(sessionId: string): boolean;
  size(): number;
  pruneExpired(): number;
}

/** Options for creating the default in-memory `McpSessionStore`. */
export interface McpSessionStoreOptions {
  readonly ttlMs?: number;
  readonly maxSessions?: number;
  readonly now?: () => number;
  readonly generateSessionId?: () => string;
}

/** Seam injected by `TSK-03.3` to resolve authenticated, decrypted `PluginExecutionContext`. */
export type ResolveExecutionContextFn = (
  ctx: McpPluginDispatchContext,
) => Promise<PluginExecutionContext> | PluginExecutionContext;

/** Configuration options for `createStreamableHttpHandler`. */
export interface StreamableHttpOptions {
  readonly sessionStore?: McpSessionStore;
  readonly resolveExecutionContext?: ResolveExecutionContextFn;
  readonly allowedOrigins?: readonly string[];
  readonly maxBodyBytes?: number;
  readonly serverMetadata?: Readonly<Record<string, McpServerMetadataOverride>>;
  readonly sseKeepaliveMs?: number;
}
```

---

## 3. HTTP Transport, Headers & Session Lifecycle

### 3.1 Request Validation Order (All Methods: `POST`, `GET`, `DELETE`)

Every request entering `createStreamableHttpHandler` MUST execute validations in strict fail-closed order before touching `IMcpPlugin` methods:

1. **Origin Check (`allowedOrigins`):**
   - If `options.allowedOrigins` is configured (non-empty `readonly string[]`) and the request includes an `Origin` header:
     - Compare `request.headers.get('origin')` against `options.allowedOrigins` using exact string equality.
     - If not present in `allowedOrigins`, return `403 Forbidden` (`Cache-Control: no-store`, JSON `{ error: 'forbidden_origin', error_description: 'Origin not allowed' }`).
2. **`MCP-Protocol-Version` Header Validation:**
   - If `MCP-Protocol-Version` header is present:
     - Must be one of `SUPPORTED_MCP_PROTOCOL_VERSIONS`.
     - If unsupported, return `400 Bad Request` (`Cache-Control: no-store`, JSON `{ error: 'unsupported_protocol_version', error_description: 'Unsupported MCP-Protocol-Version' }`).
3. **`Accept` Header Negotiation:**
   - Media-type matching MUST parse comma-separated `Accept` media ranges (stripping `;q=...` / parameters, case-insensitive).
   - **`POST /:slug/mcp`:** Requires `Accept` to allow `application/json`, `text/event-stream`, `application/*`, `text/*`, or `*/*`. If `Accept` is present and matches none of these, return `406 Not Acceptable` (`Cache-Control: no-store`, JSON `{ error: 'not_acceptable', error_description: 'Accept header must allow application/json or text/event-stream' }`). (If `Accept` is omitted on `POST`, default to `application/json` per HTTP semantics.)
   - **`GET /:slug/mcp`:** Requires `Accept` to be present and allow `text/event-stream`, `text/*`, or `*/*`. Otherwise return `406 Not Acceptable` (`Cache-Control: no-store`, JSON `{ error: 'not_acceptable', error_description: 'Accept header must allow text/event-stream' }`).
4. **Execution Context Resolution (`resolveExecutionContext`):**
   - Resolve `execCtx = await resolveExecutionContext(dispatchCtx)` to obtain the authenticated `userId` and `pluginSlug` (`ctx.slug`) before session ownership checks.
   - Default fallback when `options.resolveExecutionContext` is omitted: `{ userId: 'anonymous', pluginSlug: ctx.slug, credentials: null, updateCredentials: async () => {}, signal: ctx.request.signal }`.

### 3.2 `MCP-Session-Id` Lifecycle & Tenant Isolation

- **Session Creation (`initialize` on `POST`):**
  - `initialize` requests MUST NOT require an incoming `MCP-Session-Id` header.
  - On successful `initialize`, `sessionStore.create({ pluginSlug: slug, userId: execCtx.userId, protocolVersion })` issues a new `sessionId` (`crypto.randomUUID()` by default).
  - The response MUST include `MCP-Session-Id: <sessionId>` and `MCP-Protocol-Version: <protocolVersion>`.
- **Session Enforcement (Non-`initialize` `POST`, `GET`, and `DELETE`):**
  - If `MCP-Session-Id` header is missing or empty: return `400 Bad Request` (`Cache-Control: no-store`, JSON `{ error: 'missing_session_id', error_description: 'MCP-Session-Id header is required' }`).
  - Lookup `session = sessionStore.get(sessionId)`:
    - If `undefined` (unknown or expired): return `404 Not Found` (`Cache-Control: no-store`, JSON `{ error: 'session_not_found', error_description: 'MCP session not found or expired' }`).
    - **Cross-Tenant / Cross-Slug Isolation:** If `session.pluginSlug !== slug || session.userId !== execCtx.userId`, return `404 Not Found` (`session_not_found`) — never `403`, preventing cross-tenant session enumeration.
  - Call `sessionStore.touch(sessionId)` to slide `lastAccessedAtMs`.
- **Session Termination (`DELETE /:slug/mcp`):**
  - Validates `Origin`, `MCP-Protocol-Version`, `resolveExecutionContext`, and `MCP-Session-Id` ownership (`400` on missing, `404` on unknown/expired/mismatched).
  - Deletes the session via `sessionStore.delete(sessionId)`.
  - Returns `204 No Content` with `Cache-Control: no-store`.
- **Bounded `McpSessionStore` Eviction:**
  - `get(sessionId)` lazily evicts and returns `undefined` when `now() - record.lastAccessedAtMs > ttlMs`.
  - `create(...)` calls `pruneExpired()` first; if `size() >= maxSessions`, evicts the oldest entry (FIFO/LRU insertion order via `Map` key iteration) before inserting.

### 3.3 `POST /:slug/mcp` Bounded Body & Response Modes

1. **`Content-Type` Check:**
   - Extract media type from `Content-Type` (ignoring `; charset=...` parameters). Must equal `application/json`; otherwise return `415 Unsupported Media Type` (`Cache-Control: no-store`, JSON `{ error: 'unsupported_media_type', error_description: 'Content-Type must be application/json' }`).
2. **Streaming Body Cap (`1 MiB` default):**
   - Fast-reject if `Content-Length` header parses as an integer `> maxBodyBytes` -> `413 Payload Too Large` (`Cache-Control: no-store`, JSON `{ error: 'payload_too_large', error_description: 'Request body exceeds maximum size' }`).
   - Stream-read `request.body` with a `ReadableStreamDefaultReader<Uint8Array>`, accumulating byte length and aborting/canceling immediately if total bytes exceed `maxBodyBytes` -> `413 Payload Too Large`.
   - Decode UTF-8 (`new TextDecoder('utf-8', { fatal: true })`); decode or `JSON.parse` failure returns `400 Bad Request` with JSON-RPC error `{ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }`.
3. **JSON-RPC 2.0 Validation & Batching:**
   - Payload MUST be either a JSON-RPC object or a non-empty array of JSON-RPC objects. Empty arrays (`[]`) or primitive/null roots return `400 Bad Request` with `{ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } }`.
   - Each item MUST have `jsonrpc: '2.0'` and a non-empty string `method` (or be a client JSON-RPC response object with `id` and `result`/`error`, which is acknowledged without dispatch). Invalid items yield `{ jsonrpc: '2.0', id: validIdOrNull, error: { code: -32600, message: 'Invalid Request' } }`.
   - Requests have `id` (`string | number`, not `null` for new requests, though JSON-RPC `null` id is tolerated as error target); notifications omit `id`.
   - If a batch contains `initialize` alongside other messages, or if `initialize` is sent with an existing `MCP-Session-Id`, reject with JSON-RPC `-32600` (`Invalid Request`).
4. **Notification-Only vs Request Responses:**
   - If zero JSON-RPC response objects are produced (all incoming items were notifications or client responses): return `202 Accepted` with empty body and `Cache-Control: no-store` (plus `MCP-Session-Id` header).
   - If one or more JSON-RPC responses are produced (single object for single request, array for batch):
     - **SSE Response Mode** (when `Accept` includes `text/event-stream` and does NOT include `application/json` or `*/*`):
       - Return `200 OK` with `Content-Type: text/event-stream; charset=utf-8`, `Cache-Control: no-cache, no-transform`, `MCP-Session-Id`, `MCP-Protocol-Version`.
       - Emit `event: message\ndata: ${JSON.stringify(payload)}\n\n` via `ReadableStream<Uint8Array>` and close the stream cleanly.
     - **JSON Response Mode** (default when `application/json` or `*/*` is accepted, or `Accept` is omitted):
       - Return `200 OK` with `Content-Type: application/json; charset=utf-8`, `Cache-Control: no-store`, `MCP-Session-Id`, `MCP-Protocol-Version`, and `JSON.stringify(payload)`.

### 3.4 `GET /:slug/mcp` Server-Initiated SSE Stream

- Validates `Origin`, `MCP-Protocol-Version`, `Accept` (`text/event-stream` / `*/*`), `resolveExecutionContext`, and `MCP-Session-Id` (`400` missing, `404` unknown/expired/mismatched).
- Returns `200 OK` with:
  - `Content-Type: text/event-stream; charset=utf-8`
  - `Cache-Control: no-cache, no-transform`
  - `MCP-Session-Id: <sessionId>`
  - `MCP-Protocol-Version: <session.protocolVersion>`
- Stream lifecycle:
  - Attaches an `abort` listener to `request.signal` (and handles `ReadableStream` `cancel()`) to clear any optional keepalive interval and close the controller idempotently.
  - If `request.signal.aborted` is already `true`, closes the stream immediately without throwing.
  - When `sseKeepaliveMs` is configured (`> 0`), emits `: keepalive\n\n` comments on interval until closed/aborted.

---

## 4. `IMcpPlugin` Dispatch & `SEP-973` Metadata

### 4.1 Method Dispatch Table

| JSON-RPC Method | Behavior | Error / Edge Handling |
| :--- | :--- | :--- |
| `initialize` | Negotiates `protocolVersion` (uses `params.protocolVersion` if in `SUPPORTED_MCP_PROTOCOL_VERSIONS`, else `DEFAULT_MCP_PROTOCOL_VERSION` `'2026-07-28'`), creates session in `McpSessionStore`, returns `{ protocolVersion, capabilities: { resources: { listChanged: false }, tools: { listChanged: false }, prompts: { listChanged: false } }, serverInfo }`. | `serverInfo` includes **SEP-973** fields: `name: plugin.metadata.slug`, `version: plugin.metadata.version`, `title: override?.title ?? plugin.metadata.name`, `description: override?.description ?? plugin.metadata.description`, plus optional `websiteUrl` and `icons` from `serverMetadata[slug]`. |
| `notifications/initialized` | Acknowledges client initialization notification. | Returns `202 Accepted` when sent as notification. |
| `ping` | Liveness check. | Returns `{}`. |
| `resources/list` | Calls `await plugin.registerResources(execCtx)`. | Returns `{ resources: items.map(({ uri, name, description, mimeType }) => ...) }`. |
| `resources/read` | Validates `params.uri` (non-empty `string`), locates matching `ResourceDefinition`, calls `await resource.read(uri)`. | Missing/invalid `uri` -> JSON-RPC `-32602` (`Invalid params`). Unknown `uri` -> JSON-RPC `-32002` (`Resource not found`). |
| `tools/list` | Calls `await plugin.registerTools(execCtx)`. | Returns `{ tools: items.map(({ name, title, description, inputSchema, annotations }) => ...) }`. |
| `tools/call` | Validates `params.name` (non-empty `string`) and optional `params.arguments` (plain object; defaults to `{}`), locates `ToolDefinition`, calls `await tool.execute(args)`. | Missing/invalid `params` or unknown tool -> JSON-RPC `-32602`. Execution errors (`UpstreamClientError` or `Error`) -> sanitized `ToolResult` with `isError: true` (see §4.2). |
| `prompts/list` | Calls `await plugin.registerPrompts(execCtx)`. | Returns `{ prompts: items.map(({ name, title, description, arguments }) => ...) }`. |
| `prompts/get` | Validates `params.name` (non-empty `string`) and optional `params.arguments` (record of `string` values; defaults to `{}`), locates `PromptDefinition`, calls `await prompt.get(args)`. | Missing/invalid `params` or unknown prompt -> JSON-RPC `-32602`. |
| Any other method | Unsupported method. | JSON-RPC `-32601` (`Method not found`). |

### 4.2 Sanitized Error Boundary for `tools/call`

Per `docs/rules/core-invariants.md §4` and MCP tool execution semantics:
- If `tool.execute(args)` throws an `UpstreamClientError`, catch it and return a JSON-RPC `result` containing `{ content: [{ type: 'text', text: sanitizeUpstreamText(err.message) }], isError: true }` (never exposing `err.stack`, raw tokens, passwords, or headers).
- If `tool.execute(args)` throws any other `Error` or non-Error value, catch it and return `{ content: [{ type: 'text', text: err instanceof Error ? sanitizeUpstreamText(err.message) : 'Tool execution failed' }], isError: true }`.
- JSON-RPC protocol-level errors (unknown tool `-32602`, invalid params `-32602`) remain JSON-RPC `error` objects.

---

## 5. Gateway Wiring (`apps/mcp-gateway/src/index.ts`)

1. Extend `GatewayAppOptions`:
   - `readonly streamableHttp?: boolean | StreamableHttpOptions;`
   - `readonly resolveExecutionContext?: ResolveExecutionContextFn;`
2. In `createApp(options)`:
   - Resolve `dispatch` for `registerMcpSlugRouter`:
     - If `options?.mcpDispatch !== undefined`, use `options.mcpDispatch`.
     - Else if `(options?.streamableHttp !== undefined && options.streamableHttp !== false) || options?.resolveExecutionContext !== undefined`, build `createStreamableHttpHandler({ ...(typeof options.streamableHttp === 'object' ? options.streamableHttp : {}), ...(options.resolveExecutionContext !== undefined ? { resolveExecutionContext: options.resolveExecutionContext } : {}) })`.
     - Else leave `dispatch` as `undefined` (preserving `TSK-03.1`'s `501 not_implemented` behavior when no transport is configured).
3. Re-export all public constants, types, and functions from `./mcp/streamable-http.js` in `apps/mcp-gateway/src/index.ts`.

---

## 6. Invariants, Security & Failure Modes

- **Zero Legacy SSE:** Never mount `/sse` or `/messages` routes; all MCP traffic flows strictly through `/:slug/mcp`.
- **Pure Web Standards:** `apps/mcp-gateway/src/mcp/streamable-http.ts` MUST contain zero `node:*` imports, zero `process.env`, and zero `Buffer` references.
- **Tenant & Slug Isolation:** Sessions are strictly bound to `(sessionId, pluginSlug, userId)`; cross-tenant or cross-slug access fails closed with `404 session_not_found`.
- **Bounded Memory & DoS Protection:** `1 MiB` streaming body cap (`413`), `McpSessionStore` TTL + `maxSessions` eviction, and `request.signal` abort cleanup on `GET /:slug/mcp` SSE streams.
- **Zero Secret Leakage:** `tools/call` failures scrub all sensitive patterns via `sanitizeUpstreamText` into `isError: true` `ToolResult` payloads; malformed JSON / internal exceptions never leak stack traces.

---

## 7. Verification Criteria

- **Dedicated Test Suite:** `apps/mcp-gateway/test/streamable-http.test.ts` covering:
  1. `initialize` handshake (version negotiation, SEP-973 `serverInfo` fields, `MCP-Session-Id` issuance, `MCP-Protocol-Version` header).
  2. Header & Origin enforcement (`403` disallowed `Origin`, `400` unsupported `MCP-Protocol-Version`, `406` invalid `Accept` on `POST`/`GET`, `415` non-JSON `Content-Type`).
  3. Session lifecycle (`400` missing `MCP-Session-Id`, `404` unknown/expired session, `404` cross-slug and cross-user isolation, `DELETE /:slug/mcp` -> `204` + subsequent `404`, `maxSessions` eviction).
  4. `POST /:slug/mcp` body & response modes (`413` oversized body via `Content-Length` and streaming chunk overflow, `-32700` parse error, `-32600` invalid request / empty batch, `202` notification-only, `application/json` vs `text/event-stream` response modes, batch request+notification).
  5. `GET /:slug/mcp` SSE stream (`text/event-stream` headers, `request.signal` abort teardown, keepalive cleanup).
  6. `IMcpPlugin` dispatch (`ping`, `resources/list`, `resources/read`, `tools/list`, `tools/call` success + sanitized `UpstreamClientError`/`Error` -> `isError: true`, `prompts/list`, `prompts/get`, `-32601` unknown method, `-32602` invalid params, `-32002` resource not found).
  7. `createApp` wiring with `streamableHttp: true` / `resolveExecutionContext` and preservation of `501` when unconfigured.
  8. Static source scan asserting zero `node:*`, zero `process.env`, and zero `Buffer` in `apps/mcp-gateway/src/mcp/streamable-http.ts`.
- **Quality Gate:** `npm run build`, `npm run gate` (`lint`, `format:check`, `typecheck`, `test:coverage` with **100% V8 statement coverage** and **zero `/* v8 ignore */`**), and `npm audit --audit-level=high` exit `0`.
