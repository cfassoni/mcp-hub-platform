import type { ConnectorCatalogEntry } from './catalog.js';

/** Mandatory security headers applied to all Hub Web HTML responses. */
export const HUB_WEB_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  'cache-control': 'no-store',
  pragma: 'no-cache',
  'x-frame-options': 'DENY',
  'content-security-policy':
    "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
});

/** Input parameters for rendering the responsive `pt-BR` Hub landing page. */
export interface HubLandingPageInput {
  readonly connectors: readonly ConnectorCatalogEntry[];
  readonly appBaseUrl?: string | undefined;
  readonly platformName?: string | undefined;
}

const LANDING_STYLES = `
  :root {
    --bg: #0b1120;
    --surface: #111827;
    --surface-elevated: #1e293b;
    --border: #334155;
    --text: #f8fafc;
    --muted: #94a3b8;
    --accent: #3b82f6;
    --accent-soft: rgba(59, 130, 246, 0.16);
    --success: #10b981;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    background: radial-gradient(circle at top, #172554 0%, var(--bg) 55%);
    color: var(--text);
    min-height: 100vh;
    line-height: 1.5;
  }
  .container {
    width: 100%;
    max-width: 1080px;
    margin: 0 auto;
    padding: 32px 20px 56px;
  }
  header.hero {
    background: rgba(17, 24, 39, 0.85);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 28px;
    margin-bottom: 28px;
  }
  .eyebrow {
    display: inline-block;
    font-size: 0.75rem;
    font-weight: 700;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: #93c5fd;
    background: var(--accent-soft);
    padding: 4px 10px;
    border-radius: 999px;
    margin-bottom: 12px;
  }
  h1 {
    margin: 0 0 10px;
    font-size: clamp(1.5rem, 3vw, 2.15rem);
    line-height: 1.2;
  }
  .hero p {
    margin: 0 0 16px;
    color: #cbd5e1;
    max-width: 68ch;
  }
  .pillars {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }
  .pill {
    font-size: 0.8rem;
    color: #e2e8f0;
    background: var(--surface-elevated);
    border: 1px solid var(--border);
    border-radius: 999px;
    padding: 4px 12px;
  }
  .section-head {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: baseline;
    gap: 8px;
    margin-bottom: 16px;
  }
  .section-head h2 {
    margin: 0;
    font-size: 1.25rem;
  }
  .count {
    font-size: 0.875rem;
    color: var(--muted);
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
    gap: 16px;
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 20px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .card-top {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
  }
  .card h3 {
    margin: 0;
    font-size: 1.1rem;
  }
  .badge {
    font-size: 0.72rem;
    font-weight: 600;
    color: #a7f3d0;
    background: rgba(16, 185, 129, 0.14);
    border: 1px solid rgba(16, 185, 129, 0.35);
    padding: 2px 8px;
    border-radius: 999px;
    white-space: nowrap;
  }
  .card p {
    margin: 0;
    color: #cbd5e1;
    font-size: 0.92rem;
    flex: 1;
  }
  .meta-row {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    font-size: 0.78rem;
    color: var(--muted);
  }
  .endpoint {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 10px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 0.78rem;
    color: #93c5fd;
    overflow-wrap: anywhere;
    user-select: all;
    cursor: copy;
  }
  details.onboarding {
    border-top: 1px solid var(--border);
    padding-top: 10px;
    font-size: 0.85rem;
  }
  details.onboarding summary { cursor: pointer; font-weight: 600; color: #93c5fd; }
  details.onboarding h4 { margin: 12px 0 4px; font-size: 0.85rem; }
  details.onboarding p { font-size: 0.82rem; }
  pre.snippet {
    margin: 4px 0 0;
    padding: 8px 10px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    font-size: 0.78rem;
    color: #93c5fd;
    overflow-x: auto;
    user-select: all;
    cursor: copy;
  }
  .empty {
    background: var(--surface);
    border: 1px dashed var(--border);
    border-radius: 14px;
    padding: 28px;
    text-align: center;
    color: var(--muted);
  }
  @media (max-width: 600px) {
    .container { padding: 20px 14px 40px; }
    header.hero { padding: 20px; }
  }
`;

/** Escapes HTML special characters (`&`, `<`, `>`, `"`, `'`) to prevent XSS. */
export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Renders per-client setup instructions (`pt-BR`); the MCP URL and snippets select in one click. */
function renderOnboarding(connector: ConnectorCatalogEntry): string {
  const url = escapeHtml(connector.mcpUrl);
  const cursorConfig = escapeHtml(
    JSON.stringify({ mcpServers: { [connector.slug]: { url: connector.mcpUrl } } }, null, 2),
  );
  return `<details class="onboarding">
    <summary>Como conectar</summary>
    <p>Clique na URL ou no trecho de configuração para selecioná-lo e copie com Ctrl+C.</p>
    <h4>Claude Desktop e Claude Web</h4>
    <p>Configurações → Conectores → Adicionar conector personalizado e informe a URL:</p>
    <pre class="snippet">${url}</pre>
    <h4>ChatGPT</h4>
    <p>Configurações → Conectores → Criar (modo desenvolvedor), servidor MCP com a URL:</p>
    <pre class="snippet">${url}</pre>
    <h4>Cursor</h4>
    <p>Adicione ao arquivo <code>~/.cursor/mcp.json</code>:</p>
    <pre class="snippet">${cursorConfig}</pre>
  </details>`;
}

function renderConnectorCard(connector: ConnectorCatalogEntry): string {
  const localeMeta =
    connector.locale !== undefined
      ? `<span>Idioma: <strong>${escapeHtml(connector.locale)}</strong></span>`
      : '';
  return `<article class="card" data-slug="${escapeHtml(connector.slug)}">
  <div class="card-top">
    <h3>${escapeHtml(connector.name)}</h3>
    <span class="badge">${escapeHtml(connector.category)}</span>
  </div>
  <p>${escapeHtml(connector.description)}</p>
  <div class="meta-row">
    <span>Slug: <strong>${escapeHtml(connector.slug)}</strong></span>
    <span>Versão: <strong>${escapeHtml(connector.version)}</strong></span>
    ${localeMeta}
  </div>
  <div class="endpoint" aria-label="Endpoint MCP">${escapeHtml(connector.mcpUrl)}</div>
  ${renderOnboarding(connector)}
</article>`;
}

/** Renders the responsive `pt-BR` Hub landing page and active connector catalog. */
export function renderHubLandingPage(input: HubLandingPageInput): string {
  const title = input.platformName ?? 'MCP Hub Platform';
  const count = input.connectors.length;
  const countLabel = count === 1 ? '1 conector ativo' : `${String(count)} conectores ativos`;
  const catalogContent =
    count === 0
      ? `<div class="empty">Nenhum conector ativo no momento.</div>`
      : `<div class="grid">${input.connectors.map(renderConnectorCard).join('\n')}</div>`;

  const originNote =
    input.appBaseUrl !== undefined
      ? `<span class="pill">Origem: ${escapeHtml(input.appBaseUrl)}</span>`
      : '';

  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)} — Catálogo de Conectores MCP</title>
  <style>${LANDING_STYLES}</style>
</head>
<body>
  <div class="container">
    <header class="hero">
      <span class="eyebrow">Gateway MCP Multi-Tenant</span>
      <h1>${escapeHtml(title)}</h1>
      <p>Conecte seus clientes de IA (Claude, ChatGPT, Gemini e Cursor) às suas APIs favoritas com autenticação OAuth 2.1 PKCE, transporte Streamable HTTP e cofre de credenciais criptografado com AES-256-GCM.</p>
      <div class="pillars">
        <span class="pill">OAuth 2.1 + PKCE S256</span>
        <span class="pill">Streamable HTTP (2026-07-28)</span>
        <span class="pill">Cofre AES-256-GCM</span>
        ${originNote}
      </div>
    </header>
    <main>
      <div class="section-head">
        <h2>Conectores Ativos</h2>
        <span class="count">${escapeHtml(countLabel)}</span>
      </div>
      ${catalogContent}
    </main>
  </div>
</body>
</html>`;
}
