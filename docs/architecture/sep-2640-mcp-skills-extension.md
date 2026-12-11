# Architecture & Security Specification: SEP-2640 MCP Skills Extension (`TSK-06.4` / #9)

- **Task:** `TSK-06.4` (GitHub Issue `#9`)
- **Tier:** Complex (`AGENTS.md §0`)
- **Status:** Accepted (Approved by PO on 2026-12-11)
- **Target Workspaces:** `packages/mcp-core` (`@mcphub/core`), `apps/mcp-gateway` (`@mcphub/gateway`), `plugins/fiainvest` (`@mcphub/plugin-fiainvest`)
- **Canonical Standards & References:**
  - `AGENTS.md` (Protocol Fidelity, Upstream Contract Inviolability, Isomorphic Runtime Portability, User-Facing Surface Exception `pt-BR`)
  - `docs/rules/core-invariants.md` §§1, 3, 4, 5, 6
  - `docs/architecture/mcp-core-contracts.md` (`IMcpPlugin`, `PluginExecutionContext`, `ResourceContent`, `TextResourceContent`)
  - `docs/architecture/streamable-http-transport.md` (`createStreamableHttpHandler`, `StreamableHttpOptions`, `McpSessionStore`, JSON-RPC 2.0 dispatch)
  - `docs/architecture/fiainvest-tools.md` (`FIAINVEST_TOOL_NAMES`, `FiaInvestToolName`, upstream contract rules)
  - `tsconfig.base.json` (`strict`, `noUncheckedIndexedAccess`, `noImplicitOverride`, `isolatedModules`, `verbatimModuleSyntax`, `NodeNext` ESM)
  - `eslint.config.js` (`typescript-eslint` recommended — zero `any`, zero `{}` empty object types)
  - SEP-2640 (`io.modelcontextprotocol/skills`, Final) — MCP Skills Extension (`skills/list`, `skills/get`, `skill://` resource resolution, `capabilities.extensions`)
  - Agent Skills `SKILL.md` Specification (`agentskills.io`)
  - MCP `2026-07-28` `CacheableResult` (`ttlMs`, `cacheScope`)
  - [JSON-RPC 2.0 Specification](https://www.jsonrpc.org/specification)

---

## 1. Scope & Explicit Non-Scope

### 1.1 Scope

Defines the end-to-end **SEP-2640 (`io.modelcontextprotocol/skills`)** MCP Skills Extension across `@mcphub/core`, `@mcphub/gateway`, and `@mcphub/plugin-fiainvest` using strictly Web Standards (`TextEncoder`, `TextDecoder`, `crypto.subtle`, `btoa`, `atob`, `URL`, `RegExp`) with zero `node:*` imports, zero `process.env`, zero `Buffer`, and zero `/* v8 ignore */`:

1. **`@mcphub/core` (`packages/mcp-core`):**
   - New contract types in `packages/mcp-core/src/contracts/skills.ts`: `SkillCacheScope` (`'public' | 'private'`), `SkillFrontmatter`, `SkillResourceManifest`, `SkillEntry`, `SkillFileDefinition`, `SkillDefinition`, and `CreateStaticSkillInput`.
   - Optional `registerSkills?(ctx: PluginExecutionContext): Promise<readonly SkillDefinition[]>` on `IMcpPlugin` in `packages/mcp-core/src/contracts/plugin.ts` (strictly backwards-compatible with existing plugins).
   - Pure Web-Standards validation, deterministic YAML frontmatter rendering, and SHA-256 manifest helpers in `packages/mcp-core/src/skills/skill-helpers.ts`:
     - Constants: `MCP_SKILLS_EXTENSION_ID = 'io.modelcontextprotocol/skills'`, `SKILL_URI_SCHEME = 'skill://'`, `SKILL_ENTRY_FILENAME = 'SKILL.md'`, `SKILL_NAME_MAX_LENGTH = 64`, `SKILL_NAME_REGEX`, `SKILL_DESCRIPTION_MAX_LENGTH = 1024`, `SKILL_COMPATIBILITY_MAX_LENGTH = 500`, `SKILL_DIGEST_REGEX`, `DEFAULT_SKILLS_CACHE_TTL_MS = 300_000`.
     - Functions: `isValidSkillName`, `assertValidSkillName`, `isValidSkillRelativePath`, `assertValidSkillRelativePath`, `buildSkillUri`, `renderSkillMarkdown`, `computeSha256Digest`, `buildSkillEntry`, `createStaticSkillDefinition`.
   - Re-export all new constants, functions, and types from `packages/mcp-core/src/index.ts`.
2. **`@mcphub/gateway` (`apps/mcp-gateway`):**
   - Extend `apps/mcp-gateway/src/mcp/streamable-http.ts` to support SEP-2640:
     - Advertise `capabilities.extensions: { 'io.modelcontextprotocol/skills': { directoryRead: false } }` in `initialize` ONLY when `typeof plugin.registerSkills === 'function'`.
     - Implement `skills/list` (paginated `ListSkillsResult`: `{ skills: SkillEntry[], nextCursor?, ttlMs, cacheScope }`) with deterministic opaque cursor pagination (`skillsPageSize` option, default `50`) and cache freshness metadata (`skillsCacheTtlMs` option, default `300_000`).
     - Implement `skills/get` (`GetSkillResult`: `{ skill: SkillEntry, ttlMs, cacheScope }`) keyed by `params.uri` (`skill://<name>/SKILL.md`), returning JSON-RPC `-32602` (`Invalid params` / `Skill not found`) for missing, invalid, or unknown URIs.
     - Extend `resources/read` so `skill://` URIs resolve directly against `plugin.registerSkills(execCtx)` without invoking `plugin.registerResources(execCtx)` (avoiding unnecessary upstream auth/network calls), returning exact UTF-8 text matching the manifest's `size` and `digest`, and returning `-32002` (`Resource not found`) when a `skill://` URI is unknown or the plugin has no skills.
     - Keep `resources/list` restricted to `plugin.registerResources(execCtx)` (do NOT duplicate `skill://` entries into `resources/list`; per SEP-2640, `skills/list` is authoritative).
     - Return `-32601` (`Method not found`) when `skills/list` or `skills/get` is called on a plugin that does not implement `registerSkills`.
   - Extend `StreamableHttpOptions` with optional `skillsPageSize?: number` and `skillsCacheTtlMs?: number`, and re-export `DEFAULT_SKILLS_PAGE_SIZE`, `DEFAULT_SKILLS_CACHE_TTL_MS`, `ListSkillsResult`, and `GetSkillResult` from `apps/mcp-gateway/src/index.ts`.
3. **`@mcphub/plugin-fiainvest` (`plugins/fiainvest`):**
   - Add `plugins/fiainvest/src/skills.ts` exposing `FIAINVEST_SKILL_NAMES`, `FiaInvestSkillName`, and `createFiaInvestSkills()` with 3 curated `pt-BR` Agent Skills built via `createStaticSkillDefinition`:
     1. `fiainvest-rotina-diaria` (`SKILL.md` + `references/mapa-ferramentas.md`)
     2. `fiainvest-analise-vencimento` (`SKILL.md` + `references/regras-opcoes-b3.md`)
     3. `fiainvest-alocacao-e-ranking` (`SKILL.md` — single-file skill)
   - Wire `registerSkills: () => Promise.resolve(createFiaInvestSkills())` in `plugins/fiainvest/src/plugin.ts` (requiring zero upstream credentials, just like `registerPrompts`) and export from `plugins/fiainvest/src/index.ts`.

### 1.2 Explicit Non-Scope

- Optional `resources/directory/read` method (`directoryRead` is explicitly `false`; complete static file manifests are returned upfront).
- `resources: "dynamic"` mode (all hub plugin skills are static and digest-pinned).
- `notifications/skills/list_changed` push notifications (static catalog).
- Host/client-side skill execution or downloading untrusted external skills.
- Ad-hoc REST manifest endpoints (e.g., `/.well-known/skills.json` — strictly prohibited per `docs/rules/core-invariants.md §1`).
- Modifications to `IStorageDriver`, SQLite schema, OAuth 2.1 endpoints, or `apps/hub-web`.
- New runtime npm dependencies (zero added dependencies across all target workspaces).

---

## 2. `@mcphub/core` Contracts & Pure Web-Standards Helpers (`packages/mcp-core`)

All files under `packages/mcp-core/src` MUST use strictly Web Standards (`TextEncoder`, `crypto.subtle`, `RegExp`) with zero `node:*` imports, zero `process.env`, zero `Buffer`, and zero `/* v8 ignore */`.

### 2.1 Contracts (`packages/mcp-core/src/contracts/skills.ts`)

```typescript
/** Cache visibility scope aligned with MCP `2026-07-28` `CacheableResult`. */
export type SkillCacheScope = 'public' | 'private';

/** Parsed/structured YAML frontmatter conforming to the Agent Skills `SKILL.md` specification. */
export interface SkillFrontmatter {
  readonly name: string;
  readonly description: string;
  readonly license?: string;
  readonly compatibility?: string;
  readonly 'allowed-tools'?: string;
  readonly metadata?: Readonly<Record<string, string>>;
  readonly [key: string]: unknown;
}

/** Static file manifest entry surfaced inside `SkillEntry.resources` per SEP-2640. */
export interface SkillResourceManifest {
  readonly uri: string;
  readonly digest: string;
  readonly size: number;
}

/** Canonical SEP-2640 skill descriptor returned by `skills/list` and `skills/get`. */
export interface SkillEntry {
  readonly uri: string;
  readonly frontmatter: SkillFrontmatter;
  readonly resources: readonly SkillResourceManifest[];
  readonly _meta?: Readonly<Record<string, unknown>>;
}

/** Complete UTF-8 file definition retained inside a plugin's static skill catalog. */
export interface SkillFileDefinition {
  readonly path: string;
  readonly mimeType: string;
  readonly text: string;
  readonly size: number;
  readonly digest: string;
}

/** Plugin-internal skill definition returned by `IMcpPlugin.registerSkills`. */
export interface SkillDefinition {
  readonly uri: string;
  readonly name: string;
  readonly frontmatter: SkillFrontmatter;
  readonly files: readonly SkillFileDefinition[];
  readonly cacheScope?: SkillCacheScope;
  readonly _meta?: Readonly<Record<string, unknown>>;
}

/** Input descriptor accepted by `createStaticSkillDefinition` to build a digest-pinned skill. */
export interface CreateStaticSkillInput {
  readonly name: string;
  readonly description: string;
  readonly body: string;
  readonly license?: string;
  readonly compatibility?: string;
  readonly allowedTools?: readonly string[];
  readonly metadata?: Readonly<Record<string, string>>;
  readonly extraFrontmatter?: Readonly<Record<string, string | boolean | number>>;
  readonly supportingFiles?: ReadonlyArray<{
    readonly path: string;
    readonly mimeType: string;
    readonly text: string;
  }>;
  readonly cacheScope?: SkillCacheScope;
  readonly _meta?: Readonly<Record<string, unknown>>;
}
```

### 2.2 `IMcpPlugin` Extension (`packages/mcp-core/src/contracts/plugin.ts`)

Extend `IMcpPlugin` in `packages/mcp-core/src/contracts/plugin.ts` with a single optional method:

```typescript
export interface IMcpPlugin {
  readonly metadata: PluginMetadata;
  getAuthRequirements(): PluginAuthRequirements;
  registerResources(ctx: PluginExecutionContext): Promise<readonly ResourceDefinition[]>;
  registerTools(ctx: PluginExecutionContext): Promise<readonly ToolDefinition[]>;
  registerPrompts(ctx: PluginExecutionContext): Promise<readonly PromptDefinition[]>;
  registerSkills?(ctx: PluginExecutionContext): Promise<readonly SkillDefinition[]>;
}
```

- **Backwards Compatibility:** Existing plugins that do not implement `registerSkills` remain 100% valid `IMcpPlugin` implementations. The gateway inspects `typeof plugin.registerSkills === 'function'` at runtime.

### 2.3 Constants & Helper Signatures (`packages/mcp-core/src/skills/skill-helpers.ts`)

| Constant | Value | Purpose |
| :--- | :--- | :--- |
| `MCP_SKILLS_EXTENSION_ID` | `'io.modelcontextprotocol/skills'` | Canonical SEP-2640 extension identifier advertised in `capabilities.extensions`. |
| `SKILL_URI_SCHEME` | `'skill://'` | Canonical URI scheme for SEP-2640 skill manifests and files. |
| `SKILL_ENTRY_FILENAME` | `'SKILL.md'` | Mandatory entry filename for every Agent Skill. |
| `SKILL_NAME_MAX_LENGTH` | `64` | Maximum character length of a skill name per `agentskills.io`. |
| `SKILL_NAME_REGEX` | `/^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,62}$/` | 1–64 lowercase ASCII alphanumeric characters with single internal hyphens only (no leading, trailing, or consecutive `--` hyphens). |
| `SKILL_DESCRIPTION_MAX_LENGTH` | `1024` | Maximum trimmed character length of `frontmatter.description`. |
| `SKILL_COMPATIBILITY_MAX_LENGTH` | `500` | Maximum trimmed character length of optional `frontmatter.compatibility`. |
| `SKILL_DIGEST_REGEX` | `/^sha256:[0-9a-f]{64}$/` | Canonical digest format (`sha256:` followed by 64 lowercase hex digits). |
| `DEFAULT_SKILLS_CACHE_TTL_MS` | `300_000` | Default `CacheableResult.ttlMs` (5 minutes) for `skills/list` and `skills/get`. |

```typescript
export function isValidSkillName(value: string): boolean;
export function assertValidSkillName(value: string): string;
export function isValidSkillRelativePath(path: string): boolean;
export function assertValidSkillRelativePath(path: string): string;
export function buildSkillUri(skillName: string, relativePath?: string): string;
export function renderSkillMarkdown(frontmatter: SkillFrontmatter, body: string): string;
export function computeSha256Digest(text: string): Promise<string>;
export function buildSkillEntry(skill: SkillDefinition): SkillEntry;
export function createStaticSkillDefinition(input: CreateStaticSkillInput): Promise<SkillDefinition>;
```

### 2.4 Exact Validation, Rendering & Digest Rules

1. **Skill Name Validation (`isValidSkillName` / `assertValidSkillName`):**
   - Must match `SKILL_NAME_REGEX` (`/^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,62}$/`).
   - Length MUST be `1..64` (`SKILL_NAME_MAX_LENGTH`), lowercase ASCII alphanumeric `[a-z0-9]` and single internal `-` only; leading `-`, trailing `-`, and `--` are rejected.
   - `assertValidSkillName(value)` throws `TypeError` on invalid input and returns `value` on success.
2. **Description & Compatibility Validation:**
   - `frontmatter.description.trim()` MUST have length `1..1024` (`SKILL_DESCRIPTION_MAX_LENGTH`).
   - If `frontmatter.compatibility !== undefined`, `frontmatter.compatibility.trim()` MUST have length `1..500` (`SKILL_COMPATIBILITY_MAX_LENGTH`).
3. **Relative Path Validation (`isValidSkillRelativePath` / `assertValidSkillRelativePath`):**
   - Must be a non-empty POSIX relative path without leading `/`, trailing `/`, `//`, `\`, `?`, `#`, or ASCII control characters (`\u0000`–`\u001F`, `\u007F`).
   - Every `/`-separated segment MUST match `/^[a-zA-Z0-9._-]+$/` and MUST NOT equal `.` or `..`.
   - `assertValidSkillRelativePath(path)` throws `TypeError` on invalid input and returns `path` on success.
4. **URI Construction (`buildSkillUri`):**
   - Defaults `relativePath` to `SKILL_ENTRY_FILENAME` (`'SKILL.md'`).
   - Validates both `skillName` (`assertValidSkillName`) and `relativePath` (`assertValidSkillRelativePath`).
   - Returns `` `skill://${skillName}/${relativePath}` ``.
5. **Deterministic YAML 1.2 Frontmatter Rendering (`renderSkillMarkdown`):**
   - Renders `---` delimiters with JSON-escaped scalar strings (`JSON.stringify`) for all string values (safe against colons, quotes, newlines, and `pt-BR` accents).
   - Emits keys in strict deterministic order:
     1. `name`: `JSON.stringify(frontmatter.name)`
     2. `description`: `JSON.stringify(frontmatter.description.trim())`
     3. Optional standard keys if defined:
        - `license`: `JSON.stringify(frontmatter.license)`
        - `compatibility`: `JSON.stringify(frontmatter.compatibility.trim())`
        - `allowed-tools`: when `frontmatter['allowed-tools']` is non-empty, rendered as `allowed-tools: ${JSON.stringify(frontmatter['allowed-tools'])}` (space-delimited tool names per `agentskills.io`)
        - `metadata`: block mapping with keys sorted lexicographically by code-unit order (`a < b ? -1 : a > b ? 1 : 0`), each rendered as `  ${JSON.stringify(k)}: ${JSON.stringify(v)}`
     4. Any remaining extra keys on `frontmatter` sorted deterministically by code-unit order, rendered as `${key}: ${JSON.stringify(val)}` (where `key` is validated to match `/^[a-zA-Z0-9_-]+$/`).
   - Followed by `\n---\n\n` and the normalized body (`body.replace(/\r\n/g, '\n').trimEnd() + '\n'`).
6. **UTF-8 Byte Size & SHA-256 Digest Invariant:**
   - **Byte Size:** ALWAYS compute `size` via `new TextEncoder().encode(file.text).byteLength` (NEVER `file.text.length`, which diverges for multi-byte UTF-8 characters such as `pt-BR` diacritics).
   - **SHA-256 Digest:** ALWAYS compute `digest` via `crypto.subtle.digest('SHA-256', bytes)` formatted as `` `sha256:${hex}` `` with 64 lowercase hexadecimal characters matching `SKILL_DIGEST_REGEX`.
7. **Manifest Construction (`buildSkillEntry` & `createStaticSkillDefinition`):**
   - `createStaticSkillDefinition(input)` validates `input.name`, `input.description`, optional `compatibility`, and optional `extraFrontmatter` keys, builds `frontmatter` (setting `'allowed-tools': input.allowedTools.join(' ')` when non-empty and merging validated `extraFrontmatter` keys), renders `SKILL.md` (`mimeType: 'text/markdown'`) from that exact `frontmatter` object so `SkillEntry.frontmatter` matches `SKILL.md` YAML frontmatter verbatim, validates any `supportingFiles` (rejecting duplicate paths or any supporting file claiming `SKILL.md`), computes exact UTF-8 byte `size` and SHA-256 `digest` for every file, and returns a frozen-shape `SkillDefinition`.
   - `buildSkillEntry(skill)` validates:
     - `assertValidSkillName(skill.name)`
     - `skill.uri === buildSkillUri(skill.name, SKILL_ENTRY_FILENAME)`
     - `skill.frontmatter.name === skill.name`
     - Valid non-empty `skill.frontmatter.description` (`1..1024`) and optional `skill.frontmatter.compatibility` (`1..500`)
     - Unique normalized file paths across `skill.files`
     - Presence of `SKILL.md` in `skill.files`
     - Valid `size >= 0` (non-negative safe integer) and `SKILL_DIGEST_REGEX.test(file.digest)` for every file
   - Returns `SkillEntry` (`{ uri: skill.uri, frontmatter: skill.frontmatter, resources, ...(skill._meta !== undefined ? { _meta: skill._meta } : {}) }`) with `resources` (`{ uri, digest, size }`) sorted deterministically: `SKILL.md` first, followed by remaining resources in ascending lexicographical `uri` order.

### 2.5 Barrel Exports (`packages/mcp-core/src/index.ts`)

Re-export all types from `./contracts/skills.js` and all constants and functions from `./skills/skill-helpers.js` from `packages/mcp-core/src/index.ts`.

---

## 3. Gateway Streamable HTTP SEP-2640 Dispatch (`apps/mcp-gateway`)

All additions to `apps/mcp-gateway/src/mcp/streamable-http.ts` MUST preserve pure Web Standards (zero `node:*`, zero `process.env`, zero `Buffer`, zero `/* v8 ignore */`).

### 3.1 Options, Constants & Result Types

| Constant | Value | Purpose |
| :--- | :--- | :--- |
| `DEFAULT_SKILLS_PAGE_SIZE` | `50` | Default maximum number of `SkillEntry` items returned per `skills/list` page. |
| `DEFAULT_SKILLS_CACHE_TTL_MS` | `300_000` | Re-exported/aligned default `ttlMs` for `skills/list` and `skills/get` `CacheableResult`. |

Extend `StreamableHttpOptions` in `apps/mcp-gateway/src/mcp/streamable-http.ts`:

```typescript
export interface ListSkillsResult {
  readonly skills: readonly SkillEntry[];
  readonly nextCursor?: string;
  readonly ttlMs: number;
  readonly cacheScope: SkillCacheScope;
}

export interface GetSkillResult {
  readonly skill: SkillEntry;
  readonly ttlMs: number;
  readonly cacheScope: SkillCacheScope;
}

export interface StreamableHttpOptions {
  readonly sessionStore?: McpSessionStore;
  readonly resolveExecutionContext?: ResolveExecutionContextFn;
  readonly allowedOrigins?: readonly string[];
  readonly maxBodyBytes?: number;
  readonly serverMetadata?: Readonly<Record<string, McpServerMetadataOverride>>;
  readonly sseKeepaliveMs?: number;
  readonly skillsPageSize?: number;
  readonly skillsCacheTtlMs?: number;
}
```

Re-export `DEFAULT_SKILLS_PAGE_SIZE`, `DEFAULT_SKILLS_CACHE_TTL_MS`, `type ListSkillsResult`, and `type GetSkillResult` from `apps/mcp-gateway/src/index.ts`.

### 3.2 Method Dispatch Rules

1. **`initialize`:**
   - Inside `result.capabilities`, retain:
     - `resources: { listChanged: false }`
     - `tools: { listChanged: false }`
     - `prompts: { listChanged: false }`
   - Include `extensions: { [MCP_SKILLS_EXTENSION_ID]: { directoryRead: false } }` inside `result.capabilities` **iff** `typeof plugin.registerSkills === 'function'`.
   - When `plugin.registerSkills` is `undefined`, omit `extensions` completely so non-skill plugins emit the exact existing `capabilities` shape.
2. **`skills/list`:**
   - If `typeof plugin.registerSkills !== 'function'`, return JSON-RPC `-32601` (`Method not found`).
   - Validate `params`:
     - If `params !== undefined` and `!isPlainObject(params)`, return `-32602` (`Invalid params`).
     - If `params?.cursor !== undefined`: MUST be a non-empty `string` decoding via URL-safe Base64 (`atob` after converting `-`/`_` to `+`/`/`) to `o:<nonNegativeInteger>` within `[0, totalSkills]` (and strictly `< totalSkills` when `totalSkills > 0` or `=== 0` only if cursor is absent; any malformed, negative, NaN, or out-of-range cursor MUST return `-32602` `Invalid params`).
   - Call `const definitions = await plugin.registerSkills(execCtx)`.
   - Validate unique `name` and unique `uri` across `definitions` (fail closed with `-32603` if a plugin returns duplicate skill names or URIs).
   - Build `SkillEntry` for each definition via `buildSkillEntry(def)` preserving deterministic `registerSkills` order.
   - Slice `[offset, offset + pageSize]` where `pageSize` defaults to `DEFAULT_SKILLS_PAGE_SIZE` (`50`, clamped to positive integer `>= 1`).
   - If `offset + pageSize < entries.length`, encode `nextCursor` using URL-safe Base64 (`btoa`) of `o:${offset + pageSize}` (stripping `=` padding and replacing `+`/`/` with `-`/`_`).
   - Compute `cacheScope`: `'private'` if any skill in the full catalog specifies `cacheScope === 'private'`, otherwise `'public'`.
   - Return `ListSkillsResult`: `{ skills: pageEntries, ...(nextCursor !== undefined ? { nextCursor } : {}), ttlMs, cacheScope }`.
3. **`skills/get`:**
   - If `typeof plugin.registerSkills !== 'function'`, return JSON-RPC `-32601` (`Method not found`).
   - Validate `params`: MUST be a plain object with non-empty `string` `params.uri`.
   - Validate `params.uri` starts with `skill://` (`SKILL_URI_SCHEME`) and ends with `/SKILL.md` (`/${SKILL_ENTRY_FILENAME}`), extracting the skill name segment and verifying `isValidSkillName(skillName)`. Otherwise return `-32602` (`Invalid params`).
   - Call `const definitions = await plugin.registerSkills(execCtx)` and validate unique names/URIs.
   - Locate `matched` by exact `def.uri === params.uri`. If not found, return JSON-RPC `-32602` (`Skill not found`).
   - Build `entry = buildSkillEntry(matched)` and return `GetSkillResult`: `{ skill: entry, ttlMs, cacheScope: matched.cacheScope ?? 'public' }`.
4. **`resources/read` (`skill://` Resolution):**
   - Validate `params.uri` is a non-empty `string` (else `-32602` `Invalid params`).
   - If `uri.startsWith(SKILL_URI_SCHEME)`:
     - Do **NOT** call `plugin.registerResources(execCtx)` (avoids unnecessary upstream auth/network calls for static skill files).
     - If `typeof plugin.registerSkills !== 'function'`, return JSON-RPC `-32002` (`Resource not found`).
     - Call `const definitions = await plugin.registerSkills(execCtx)` and validate unique names/URIs.
     - Search all `definitions` and their `files` for exact `buildSkillUri(skill.name, file.path) === uri`.
     - If not found, return JSON-RPC `-32002` (`Resource not found`).
     - Return `{ contents: [{ uri, mimeType: file.mimeType, text: file.text }] }` where `text` is the exact UTF-8 string whose byte length and SHA-256 digest match the manifest.
   - Otherwise (non-`skill://` URI), retain existing `plugin.registerResources(execCtx)` dispatch untouched.
5. **`resources/list` Isolation:**
   - `resources/list` MUST remain restricted exclusively to `plugin.registerResources(execCtx)`.
   - Gateway MUST NOT inject or duplicate `skill://` entries into `resources/list`; per SEP-2640, `skills/list` is the authoritative catalog endpoint.
6. **Sanitized Error Boundary:**
   - Any error thrown by `plugin.registerSkills(execCtx)` or `buildSkillEntry` during `skills/list`, `skills/get`, or `skill://` `resources/read` MUST be caught and returned as a JSON-RPC `-32603` error with `sanitizeErrorMessage(err)` (scrubbing tokens, passwords, and secrets via `sanitizeUpstreamText`).

---

## 4. FIA Invest Skills Catalog (`plugins/fiainvest/src/skills.ts`)

### 4.1 Module Exports & Plugin Wiring

- `plugins/fiainvest/src/skills.ts` exports:
  - `FIAINVEST_SKILL_NAMES` (ordered `readonly` tuple of the 3 skill names)
  - `FiaInvestSkillName = (typeof FIAINVEST_SKILL_NAMES)[number]`
  - `createFiaInvestSkills(): Promise<readonly SkillDefinition[]>` (pure Web Standards, asynchronous due to `crypto.subtle.digest`, zero upstream credentials or network calls)
- `plugins/fiainvest/src/plugin.ts` wires `registerSkills: () => createFiaInvestSkills()` on the returned `IMcpPlugin` object.
- `plugins/fiainvest/src/index.ts` re-exports `FIAINVEST_SKILL_NAMES`, `createFiaInvestSkills`, and `type FiaInvestSkillName`.

### 4.2 Curated `pt-BR` Agent Skills Specification

All 3 skills use `cacheScope: 'public'`, `pt-BR` descriptions and instructions (`AGENTS.md` User-Facing Surface Exception), and `allowedTools` strictly referencing exact tool names from `FIAINVEST_TOOL_NAMES` (`plugins/fiainvest/src/tools.ts`).

| Skill Name (`FIAINVEST_SKILL_NAMES`) | Canonical URI | `allowedTools` (from `FIAINVEST_TOOL_NAMES`) | Files |
| :--- | :--- | :--- | :--- |
| `fiainvest-rotina-diaria` | `skill://fiainvest-rotina-diaria/SKILL.md` | `obter_acoes_a_realizar`, `consultar_notificacoes`, `consultar_honrar_puts`, `consultar_exercicio_opcoes`, `consultar_eventos_posicao`, `consultar_posicoes_carteira` | `SKILL.md`, `references/mapa-ferramentas.md` (`text/markdown`) |
| `fiainvest-analise-vencimento` | `skill://fiainvest-analise-vencimento/SKILL.md` | `consultar_monitor_opcoes`, `consultar_exercicio_opcoes`, `consultar_honrar_puts`, `simular_estrutura_opcoes`, `calcular_hedge_beta`, `consultar_posicoes_carteira` | `SKILL.md`, `references/regras-opcoes-b3.md` (`text/markdown`) |
| `fiainvest-alocacao-e-ranking` | `skill://fiainvest-alocacao-e-ranking/SKILL.md` | `consultar_alocacao_carteiras`, `consultar_ranking_ia`, `consultar_sugestoes_aporte`, `consultar_pnl_e_renda`, `consultar_historico_operacoes` | `SKILL.md` (single-file skill) |

### 4.3 Upstream Contract Fidelity Rules Encoded in Skill Instructions

Per `AGENTS.md` and `docs/rules/core-invariants.md §5`, the `SKILL.md` bodies and supporting reference files (`references/mapa-ferramentas.md`, `references/regras-opcoes-b3.md`) MUST explicitly instruct AI clients to:

1. **Never invent parameters or synthesize ghost fields:** Pass only documented tool arguments; rely on dynamic wallet (`nome_carteira` optional) and B3 expiration (`expiration_date` optional) discovery when omitted.
2. **Respect `0–100` delta scale on `consultar_monitor_opcoes`:** Treat `lower_delta` / `upper_delta` strictly on the `0` to `100` percentage-point scale (e.g., `20` = 0.20 delta, `60` = 0.60 delta) as required by the upstream FIA Invest contract (`docs/architecture/fiainvest-tools.md §3.6`).
3. **Inspect `is_applied` on `consultar_eventos_posicao`:** Distinguish applied vs. pending corporate/position events using the authentic `is_applied` flag without assuming execution state.
4. **Never round or alter upstream numerical values:** Report strikes, premiums, P&L, percentages, and quantities verbatim from tool responses.
5. **Zero PII or Credentials:** `createFiaInvestSkills()` MUST contain zero upstream credentials, tokens, user IDs, or PII.

---

## 5. Security, Portability & Failure Mode Matrix

### 5.1 Security & Isolation Invariants

- **Auth & Tenant Isolation (`TSK-03.3`):** `skills/list`, `skills/get`, and `skill://` `resources/read` execute inside `createStreamableHttpHandler` **after** `validateRequestHeaders`, `resolveExecutionContext` (Bearer token verification + decrypted tenant credentials), and `requireValidSession` (`(sessionId, pluginSlug, userId)` binding). Unauthenticated or cross-tenant requests fail closed identically to `tools/list` and `resources/read`.
- **Path Traversal & URI Injection Prevention:** `assertValidSkillName` and `assertValidSkillRelativePath` reject `.` / `..` segments, backslashes `\`, `//`, `?`, `#`, control characters, and non-matching characters. `skills/get` rejects any `params.uri` not strictly matching `skill://<valid-name>/SKILL.md` with `-32602`.
- **Duplicate Skill / URI Fail-Closed Handling:** The gateway validates uniqueness of `skill.name` and `skill.uri` across the array returned by `plugin.registerSkills(execCtx)`; any duplicate fails closed with `-32603` (`sanitizeErrorMessage`).
- **Digest Integrity:** `size` is always UTF-8 byte length (`TextEncoder`) and `digest` is always `sha256:<64 hex>` (`crypto.subtle.digest`), guaranteeing exact byte/hash match when clients fetch files via `resources/read`.
- **Pure Web Standards Portability:** Zero `node:*`, `process.env`, `Buffer`, or `/* v8 ignore */` in `packages/mcp-core/src/**`, `apps/mcp-gateway/src/mcp/**`, and `plugins/fiainvest/src/**`.

### 5.2 JSON-RPC 2.0 Error Code Matrix

| JSON-RPC Code | Condition | Message |
| :--- | :--- | :--- |
| `-32601` | `skills/list` or `skills/get` invoked on a plugin without `registerSkills`. | `Method not found` |
| `-32602` | `skills/list` with non-object `params` or invalid/malformed/out-of-range `cursor`. | `Invalid params` |
| `-32602` | `skills/get` with missing/non-object `params`, missing/non-string `uri`, or malformed `skill://.../SKILL.md` URI. | `Invalid params` |
| `-32602` | `skills/get` with syntactically valid `skill://<name>/SKILL.md` URI not present in plugin's catalog. | `Skill not found` |
| `-32002` | `resources/read` with `skill://` URI when plugin has no `registerSkills` or URI does not match any skill file. | `Resource not found` |
| `-32603` | Unexpected exception in `plugin.registerSkills(execCtx)`, duplicate skill name/URI, or invalid `SkillDefinition`. | Sanitized via `sanitizeErrorMessage(err)` |

---

## 6. Verification & QA Acceptance Criteria

### 6.1 Red-Test-First Test Suites

1. **`packages/mcp-core/test/skills.test.ts`:**
   - `isValidSkillName` / `assertValidSkillName` (valid slugs, max length 64, rejection of uppercase, leading/trailing/double hyphens, empty, >64 chars).
   - `isValidSkillRelativePath` / `assertValidSkillRelativePath` (valid nested paths, rejection of `.` / `..`, leading/trailing `/`, `//`, `\`, `?`, `#`, control chars).
   - `buildSkillUri` (`SKILL.md` default and supporting paths).
   - `renderSkillMarkdown` (deterministic key ordering, JSON-escaped `pt-BR` accents, colons, quotes, newlines, `allowed-tools` space-delimited rendering, sorted `metadata` and `extra`).
   - `computeSha256Digest` & `createStaticSkillDefinition` (UTF-8 multi-byte `size` vs `.length`, `sha256:<64 hex>` digest verification, duplicate supporting file rejection, `SKILL.md` collision rejection).
   - `buildSkillEntry` (validation of name/URI/frontmatter match, deterministic `SKILL.md`-first + ascending `uri` sorting).
   - Static source scan asserting zero `node:*`, zero `process.env`, zero `Buffer` in `packages/mcp-core/src/skills/skill-helpers.ts` and `packages/mcp-core/src/contracts/skills.ts`.
2. **`apps/mcp-gateway/test/skills-extension.test.ts`:**
   - `initialize` capability advertisement (`extensions['io.modelcontextprotocol/skills'].directoryRead === false` present iff `registerSkills` is defined; omitted otherwise).
   - `skills/list` (full catalog, `ttlMs`, `cacheScope` `'public'` vs `'private'`, cursor pagination with `skillsPageSize`, invalid/out-of-range cursor -> `-32602`, absent `registerSkills` -> `-32601`, duplicate skill fail-closed -> `-32603`).
   - `skills/get` (exact match, `ttlMs`, `cacheScope`, invalid URI -> `-32602`, unknown skill -> `-32602`, absent `registerSkills` -> `-32601`).
   - `resources/read` with `skill://` URIs (`SKILL.md` and supporting files, exact UTF-8 byte length & SHA-256 digest verification, `registerResources` NOT invoked, unknown `skill://` URI -> `-32002`).
   - `resources/list` isolation (zero `skill://` URIs leaked into `resources/list`).
   - Sanitized error boundary (`-32603` scrubs secrets when `registerSkills` throws).
3. **`plugins/fiainvest/test/skills.test.ts`:**
   - Verifies all 3 `FIAINVEST_SKILL_NAMES` (`fiainvest-rotina-diaria`, `fiainvest-analise-vencimento`, `fiainvest-alocacao-e-ranking`), `SKILL.md` + supporting reference files, valid frontmatter, `allowedTools` subset of `FIAINVEST_TOOL_NAMES`, `cacheScope === 'public'`, and zero upstream network/credential requirements on `plugin.registerSkills(ctx)`.
   - Verifies upstream fidelity rules (`0–100` delta scale, `is_applied`, dynamic discovery, no rounding) appear in skill content.
4. **`apps/mcp-gateway/test/multi-client-homologation-e2e.test.ts`:**
   - End-to-end homologation flow exercising `initialize` -> `skills/list` -> `skills/get` -> `resources/read` (`skill://`) on the wired FIA Invest plugin through `createApp` with Bearer auth and session binding.

### 6.2 Quality & Security Gate

- `npm run build` exits `0`.
- `npm run gate` (`lint`, `format:check`, `typecheck`, `test:coverage` enforcing **100% V8 statement coverage** on changed modules in `packages/*`, `apps/mcp-gateway`, `plugins/*` and **zero `/* v8 ignore */`**) exits `0`.
- `npm audit --audit-level=high` exits `0`.
