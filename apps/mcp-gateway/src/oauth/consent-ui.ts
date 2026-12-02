import type { PluginLoginField, PluginLoginPrompt } from '@mcphub/core';
import type { ValidatedAuthorizeRequest } from './handshake.js';

/** Mandatory security headers applied to all interactive portal HTML and POST responses. */
export const PORTAL_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  'cache-control': 'no-store',
  pragma: 'no-cache',
  'x-frame-options': 'DENY',
  'content-security-policy':
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
});

/** Default `pt-BR` upstream login prompt rendered when a plugin provides no custom prompt. */
export const DEFAULT_LOGIN_PROMPT: PluginLoginPrompt = Object.freeze<PluginLoginPrompt>({
  title: 'Conectar Conta',
  description: 'Informe suas credenciais para vincular sua conta ao conector.',
  fields: [
    {
      name: 'email',
      label: 'E-mail',
      type: 'email',
      required: true,
      placeholder: 'voce@exemplo.com',
    },
    {
      name: 'password',
      label: 'Senha',
      type: 'password',
      required: true,
      placeholder: 'Sua senha',
    },
  ],
  submitLabel: 'Entrar e Autorizar',
});

/** Input parameters for rendering the `pt-BR` 1-click consent view. */
export interface ConsentPageInput {
  readonly userEmail: string;
  readonly authorizeRequest: ValidatedAuthorizeRequest;
  readonly csrfToken: string;
}

/** Input parameters for rendering the `pt-BR` upstream credential login view. */
export interface LoginPageInput {
  readonly authorizeRequest: ValidatedAuthorizeRequest;
  readonly csrfToken: string;
  readonly loginPrompt?: PluginLoginPrompt | undefined;
  readonly errorMessage?: string | undefined;
  readonly userEmail?: string | undefined;
}

const PORTAL_STYLES = `
  body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 24px; display: flex; justify-content: center; align-items: center; min-height: 100vh; }
  main { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 28px; width: 100%; max-width: 440px; box-sizing: border-box; }
  h1 { margin: 0 0 8px; font-size: 1.25rem; }
  p { margin: 0 0 16px; color: #cbd5e1; font-size: 0.95rem; line-height: 1.45; }
  .meta { background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 12px; margin-bottom: 16px; font-size: 0.875rem; }
  .meta div { margin-bottom: 6px; }
  .meta div:last-child { margin-bottom: 0; }
  .badge { display: inline-block; background: #1d4ed8; color: #eff6ff; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; margin: 2px 4px 2px 0; }
  .error { background: #7f1d1d; border: 1px solid #ef4444; color: #fee2e2; padding: 10px 12px; border-radius: 8px; margin-bottom: 16px; font-size: 0.875rem; }
  .field { margin-bottom: 14px; }
  label { display: block; font-size: 0.875rem; font-weight: 600; margin-bottom: 6px; }
  input[type="text"], input[type="email"], input[type="password"], input[type="url"] { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 0.95rem; }
  small { display: block; color: #94a3b8; margin-top: 4px; font-size: 0.78rem; }
  .actions { display: flex; gap: 10px; margin-top: 18px; }
  button { flex: 1; padding: 10px 14px; border-radius: 8px; border: 0; font-size: 0.95rem; font-weight: 600; cursor: pointer; }
  button.primary { background: #2563eb; color: #ffffff; }
  button.secondary { background: #334155; color: #f8fafc; }
  .switch-form { margin-top: 12px; }
  .switch-form button { width: 100%; background: transparent; border: 1px solid #475569; color: #cbd5e1; }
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

/** Applies mandatory anti-caching, CSP, and framing headers to a portal `Headers` object. */
export function applyPortalSecurityHeaders(headers: Headers): void {
  for (const [key, value] of Object.entries(PORTAL_SECURITY_HEADERS)) {
    headers.set(key, value);
  }
}

/** Builds an HTML `Response` with mandatory portal security headers and optional cookies. */
export function createPortalHtmlResponse(
  html: string,
  status: number,
  setCookies: readonly string[] = [],
): Response {
  const headers = new Headers({
    'content-type': 'text/html; charset=utf-8',
  });
  applyPortalSecurityHeaders(headers);
  for (const cookie of setCookies) {
    headers.append('set-cookie', cookie);
  }

  return new Response(html, { status, headers });
}

function renderHiddenOAuthFields(
  authorizeRequest: ValidatedAuthorizeRequest,
  csrfToken: string,
): string {
  const fields: ReadonlyArray<readonly [string, string]> = [
    ['csrf_token', csrfToken],
    ['client_id', authorizeRequest.client.clientId],
    ['redirect_uri', authorizeRequest.redirectUri],
    ['response_type', 'code'],
    ['code_challenge', authorizeRequest.codeChallenge],
    ['code_challenge_method', authorizeRequest.codeChallengeMethod],
    ['resource', authorizeRequest.resourceUri],
    ...(authorizeRequest.scope.length > 0 ? [['scope', authorizeRequest.scope] as const] : []),
    ...(authorizeRequest.state !== undefined ? [['state', authorizeRequest.state] as const] : []),
  ];

  return fields
    .map(
      ([name, value]) =>
        `<input type="hidden" name="${escapeHtml(name)}" value="${escapeHtml(value)}">`,
    )
    .join('\n');
}

function renderDocument(title: string, bodyContent: string): string {
  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>${PORTAL_STYLES}</style>
</head>
<body>
<main>
${bodyContent}
</main>
</body>
</html>`;
}

function renderScopeBadges(scope: string): string {
  if (scope.length === 0) {
    return '<span class="badge">Acesso padrão ao conector</span>';
  }

  return scope
    .split(' ')
    .map((token) => `<span class="badge">${escapeHtml(token)}</span>`)
    .join('');
}

function renderLoginField(field: PluginLoginField): string {
  const inputId = `field_${escapeHtml(field.name)}`;
  const autocomplete = field.type === 'password' ? 'current-password' : 'off';
  const requiredAttr = field.required ? ' required' : '';
  const placeholderAttr =
    field.placeholder !== undefined ? ` placeholder="${escapeHtml(field.placeholder)}"` : '';
  const helpHtml =
    field.helpText !== undefined ? `<small>${escapeHtml(field.helpText)}</small>` : '';

  return `<div class="field">
  <label for="${inputId}">${escapeHtml(field.label)}</label>
  <input id="${inputId}" name="${escapeHtml(field.name)}" type="${escapeHtml(field.type)}" autocomplete="${autocomplete}"${requiredAttr}${placeholderAttr}>
  ${helpHtml}
</div>`;
}

/** Renders the `pt-BR` 1-click OAuth 2.1 consent view for an authenticated SSO session. */
export function renderConsentPage(input: ConsentPageInput): string {
  const { authorizeRequest, csrfToken, userEmail } = input;
  const clientDisplay = authorizeRequest.client.clientName ?? authorizeRequest.client.clientId;
  const hiddenFields = renderHiddenOAuthFields(authorizeRequest, csrfToken);

  const body = `<h1>Autorizar Acesso</h1>
<p>O aplicativo <strong>${escapeHtml(clientDisplay)}</strong> solicita acesso ao conector <strong>${escapeHtml(authorizeRequest.pluginSlug)}</strong>.</p>
<div class="meta">
  <div><strong>Conta conectada:</strong> ${escapeHtml(userEmail)}</div>
  <div><strong>Cliente:</strong> ${escapeHtml(clientDisplay)}</div>
  <div><strong>Conector:</strong> ${escapeHtml(authorizeRequest.pluginSlug)}</div>
  <div><strong>Permissões:</strong> ${renderScopeBadges(authorizeRequest.scope)}</div>
</div>
<form method="post" action="/oauth/authorize/consent">
  ${hiddenFields}
  <div class="actions">
    <button class="primary" type="submit" name="decision" value="allow">Autorizar Acesso</button>
    <button class="secondary" type="submit" name="decision" value="deny">Negar</button>
  </div>
</form>
<form class="switch-form" method="post" action="/oauth/authorize/switch">
  ${hiddenFields}
  <button type="submit">Trocar de Conta</button>
</form>`;

  return renderDocument('Autorizar Acesso — MCP Hub', body);
}

/** Renders the `pt-BR` upstream credential onboarding/login view. */
export function renderLoginPage(input: LoginPageInput): string {
  const { authorizeRequest, csrfToken, errorMessage, userEmail } = input;
  const prompt = input.loginPrompt ?? DEFAULT_LOGIN_PROMPT;
  const clientDisplay = authorizeRequest.client.clientName ?? authorizeRequest.client.clientId;
  const hiddenFields = renderHiddenOAuthFields(authorizeRequest, csrfToken);
  const submitLabel = prompt.submitLabel ?? 'Entrar e Autorizar';

  const errorBanner =
    errorMessage !== undefined
      ? `<div class="error" role="alert">${escapeHtml(errorMessage)}</div>`
      : '';
  const descriptionHtml =
    prompt.description !== undefined ? `<p>${escapeHtml(prompt.description)}</p>` : '';
  const sessionBanner =
    userEmail !== undefined
      ? `<div><strong>Sessão ativa:</strong> ${escapeHtml(userEmail)}</div>`
      : '';

  const fieldsHtml = prompt.fields.map(renderLoginField).join('\n');

  const body = `<h1>${escapeHtml(prompt.title)}</h1>
${descriptionHtml}
<div class="meta">
  ${sessionBanner}
  <div><strong>Cliente:</strong> ${escapeHtml(clientDisplay)}</div>
  <div><strong>Conector:</strong> ${escapeHtml(authorizeRequest.pluginSlug)}</div>
  <div><strong>Permissões:</strong> ${renderScopeBadges(authorizeRequest.scope)}</div>
</div>
${errorBanner}
<form method="post" action="/oauth/authorize/login">
  ${hiddenFields}
  ${fieldsHtml}
  <div class="actions">
    <button class="primary" type="submit">${escapeHtml(submitLabel)}</button>
  </div>
</form>`;

  return renderDocument(`${prompt.title} — MCP Hub`, body);
}
