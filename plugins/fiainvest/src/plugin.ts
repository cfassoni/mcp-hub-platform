import {
  UpstreamClientError,
  sanitizeUpstreamText,
  type IMcpPlugin,
  type PluginAuthRequirements,
  type PluginExecutionContext,
  type PluginMetadata,
  type UpstreamValidationResult,
} from '@mcphub/core';
import {
  DEFAULT_FIAINVEST_BASE_URL,
  DEFAULT_FIAINVEST_TIMEOUT_MS,
  FIAINVEST_PLUGIN_SLUG,
  createFiaInvestClient,
  type FiaInvestClient,
  type FiaInvestFetchFn,
  type FiaInvestTokens,
} from './client.js';
import { createFiaInvestDiscovery } from './discovery.js';
import { createFiaInvestPrompts } from './prompts.js';
import { createFiaInvestResources } from './resources.js';
import { createFiaInvestTools } from './tools.js';

/** Static plugin metadata for the FIA Invest connector. */
export const FIAINVEST_PLUGIN_METADATA: PluginMetadata = {
  id: FIAINVEST_PLUGIN_SLUG,
  slug: FIAINVEST_PLUGIN_SLUG,
  name: 'FIA Invest',
  description:
    'Conector oficial da plataforma FIA Invest (ações, opções B3, P&L, ranking Plurii IA e simulação de estruturas).',
  category: 'investments',
  version: '0.1.0',
  locale: 'pt-BR',
};

/** Configuration options for {@link createFiaInvestPlugin}. */
export interface FiaInvestPluginOptions {
  readonly baseUrl?: string;
  readonly fetchFn?: FiaInvestFetchFn;
  readonly timeoutMs?: number;
  readonly discoveryCacheTtlMs?: number;
  readonly now?: () => number;
}

function extractStoredTokens(
  credentials: Readonly<Record<string, unknown>> | null,
): FiaInvestTokens {
  if (
    credentials === null ||
    typeof credentials.access !== 'string' ||
    credentials.access.length === 0 ||
    typeof credentials.refresh !== 'string' ||
    credentials.refresh.length === 0
  ) {
    throw new UpstreamClientError({
      message: 'Credenciais upstream da FIA Invest ausentes ou inválidas no cofre.',
      status: 401,
      pluginSlug: FIAINVEST_PLUGIN_SLUG,
      upstreamEndpoint: '/api/auth/login/',
      retryable: false,
    });
  }

  return {
    access: credentials.access,
    refresh: credentials.refresh,
  };
}

function toValidationFailure(error: unknown, fallbackMessage: string): UpstreamValidationResult {
  const message = error instanceof Error ? sanitizeUpstreamText(error.message) : fallbackMessage;
  return {
    valid: false,
    error: message,
  };
}

/**
 * Assembles the complete pure Web-Standards {@link IMcpPlugin} implementation for
 * `fiainvest` (auth validation/refresh, 8 passive resources, 13 `pt-BR` tools, and 2 guided prompts).
 */
export function createFiaInvestPlugin(options: FiaInvestPluginOptions = {}): IMcpPlugin {
  const baseUrl = options.baseUrl ?? DEFAULT_FIAINVEST_BASE_URL;
  const timeoutMs = options.timeoutMs ?? DEFAULT_FIAINVEST_TIMEOUT_MS;

  function buildClient(
    tokens?: FiaInvestTokens,
    onTokensRefreshed?: (next: FiaInvestTokens) => Promise<void>,
  ): FiaInvestClient {
    return createFiaInvestClient({
      baseUrl,
      timeoutMs,
      ...(options.fetchFn !== undefined ? { fetchFn: options.fetchFn } : {}),
      ...(tokens !== undefined ? { tokens } : {}),
      ...(onTokensRefreshed !== undefined ? { onTokensRefreshed } : {}),
    });
  }

  function buildAuthenticatedClient(ctx: PluginExecutionContext): FiaInvestClient {
    const tokens = extractStoredTokens(ctx.credentials);
    return buildClient(tokens, (next) => ctx.updateCredentials({ ...next }));
  }

  const authRequirements: PluginAuthRequirements = {
    authType: 'credentials',
    loginPrompt: {
      title: 'Conectar sua conta FIA Invest',
      description:
        'Informe seu e-mail e senha da plataforma fiainvest.com. Suas credenciais são cifradas com AES-256-GCM.',
      fields: [
        {
          name: 'email',
          label: 'E-mail',
          type: 'email',
          required: true,
          placeholder: 'investidor@exemplo.com',
        },
        {
          name: 'password',
          label: 'Senha',
          type: 'password',
          required: true,
        },
      ],
      submitLabel: 'Entrar na FIA Invest',
    },
    validateUpstream: async (input, signal) => {
      const email = typeof input.email === 'string' ? input.email.trim() : '';
      const password = typeof input.password === 'string' ? input.password : '';
      if (email.length === 0 || password.length === 0) {
        return {
          valid: false,
          error: 'Informe e-mail e senha válidos da FIA Invest.',
        };
      }

      try {
        const client = buildClient();
        const loginRes = await client.login(email, password, signal);
        const rawUserId = loginRes.user.id;
        const upstreamAccountId =
          typeof rawUserId === 'string' && rawUserId.length > 0 ? rawUserId : email;

        return {
          valid: true,
          upstreamAccountId,
          email,
          credentials: {
            access: loginRes.access,
            refresh: loginRes.refresh,
          },
        };
      } catch (error) {
        return toValidationFailure(error, 'Falha ao autenticar na FIA Invest.');
      }
    },
    refreshUpstream: async (credentials, signal) => {
      const refresh = typeof credentials.refresh === 'string' ? credentials.refresh : '';
      if (refresh.length === 0) {
        return {
          valid: false,
          error: 'Refresh token da FIA Invest ausente.',
        };
      }

      try {
        const client = buildClient();
        const nextTokens = await client.refreshAccessToken(refresh, signal);
        const rawAccountId = credentials.upstreamAccountId;
        const upstreamAccountId =
          typeof rawAccountId === 'string' && rawAccountId.length > 0 ? rawAccountId : 'fiainvest';

        return {
          valid: true,
          upstreamAccountId,
          credentials: {
            access: nextTokens.access,
            refresh: nextTokens.refresh,
          },
        };
      } catch (error) {
        return toValidationFailure(error, 'Falha ao renovar sessão na FIA Invest.');
      }
    },
  };

  return {
    metadata: FIAINVEST_PLUGIN_METADATA,
    getAuthRequirements: () => authRequirements,
    registerResources: async (ctx) => {
      const client = buildAuthenticatedClient(ctx);
      return Promise.resolve(createFiaInvestResources(client, ctx.signal));
    },
    registerTools: async (ctx) => {
      const client = buildAuthenticatedClient(ctx);
      const discovery = createFiaInvestDiscovery(client, {
        ...(options.discoveryCacheTtlMs !== undefined
          ? { cacheTtlMs: options.discoveryCacheTtlMs }
          : {}),
        ...(options.now !== undefined ? { now: options.now } : {}),
      });
      return Promise.resolve(createFiaInvestTools(client, discovery, ctx.signal));
    },
    registerPrompts: () => Promise.resolve(createFiaInvestPrompts()),
  };
}
