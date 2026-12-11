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
import { createFiaInvestDiscovery, type FiaInvestDiscovery } from './discovery.js';
import { createFiaInvestPrompts } from './prompts.js';
import { createFiaInvestResources } from './resources.js';
import { createFiaInvestSkills } from './skills.js';
import { createFiaInvestTools } from './tools.js';
import {
  createTenantAuthCircuitBreaker,
  createUpstreamOriginGuard,
  type FiaInvestResilienceConfig,
  type UpstreamOriginGuard,
  type UpstreamTelemetryEvent,
} from './upstream-guard.js';

/** Default maximum number of tenant runtimes retained in the LRU pool. */
export const DEFAULT_MAX_TENANTS = 200;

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
  readonly maxTenants?: number;
  readonly originGuard?: UpstreamOriginGuard;
  readonly resilience?: Partial<FiaInvestResilienceConfig>;
  readonly onTelemetry?: (event: UpstreamTelemetryEvent) => void;
  readonly userAgent?: string;
  readonly authCircuitCooldownMs?: number;
}

function extractStoredTokens(
  credentials: Readonly<Record<string, unknown>> | null,
): FiaInvestTokens {
  if (
    credentials === null ||
    typeof credentials.access !== 'string' ||
    credentials.access.length === 0 ||
    typeof credentials.refresh !== 'string'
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

interface TenantRuntime {
  readonly client: FiaInvestClient;
  readonly discovery: FiaInvestDiscovery;
  lastVaultTokens: FiaInvestTokens;
  readonly tokenRefreshTarget: {
    fn: (next: FiaInvestTokens) => Promise<void>;
  };
}

/**
 * Assembles the complete pure Web-Standards {@link IMcpPlugin} implementation for
 * `fiainvest` (auth validation/refresh, 8 passive resources, 14 `pt-BR` tools, and 2 guided prompts).
 */
export function createFiaInvestPlugin(options: FiaInvestPluginOptions = {}): IMcpPlugin {
  const baseUrl = options.baseUrl ?? DEFAULT_FIAINVEST_BASE_URL;
  const timeoutMs = options.timeoutMs ?? DEFAULT_FIAINVEST_TIMEOUT_MS;
  const maxTenants = options.maxTenants ?? DEFAULT_MAX_TENANTS;

  const originGuard =
    options.originGuard ??
    createUpstreamOriginGuard({
      timeoutMs,
      ...(options.resilience?.maxConcurrency !== undefined
        ? { maxConcurrency: options.resilience.maxConcurrency }
        : {}),
      ...(options.resilience?.minDelayMs !== undefined
        ? { minDelayMs: options.resilience.minDelayMs }
        : {}),
      ...(options.resilience?.maxDelayMs !== undefined
        ? { maxDelayMs: options.resilience.maxDelayMs }
        : {}),
      ...(options.onTelemetry !== undefined ? { onTelemetry: options.onTelemetry } : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
    });

  const tenantPool = new Map<string, TenantRuntime>();

  function buildAuthClient(): FiaInvestClient {
    return createFiaInvestClient({
      baseUrl,
      timeoutMs,
      originGuard,
      ...(options.fetchFn !== undefined ? { fetchFn: options.fetchFn } : {}),
      ...(options.userAgent !== undefined ? { userAgent: options.userAgent } : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
      ...(options.onTelemetry !== undefined ? { onTelemetry: options.onTelemetry } : {}),
      ...(options.resilience?.marketTtlMs !== undefined
        ? { marketTtlMs: options.resilience.marketTtlMs }
        : {}),
    });
  }

  function getOrCreateTenantRuntime(ctx: PluginExecutionContext): TenantRuntime {
    const extractedTokens = extractStoredTokens(ctx.credentials);
    const existing = tenantPool.get(ctx.userId);
    if (existing !== undefined) {
      tenantPool.delete(ctx.userId);
      tenantPool.set(ctx.userId, existing);
      existing.tokenRefreshTarget.fn = (next) => ctx.updateCredentials({ ...next });
      if (
        extractedTokens.access !== existing.lastVaultTokens.access ||
        extractedTokens.refresh !== existing.lastVaultTokens.refresh
      ) {
        existing.lastVaultTokens = { ...extractedTokens };
        existing.client.syncVaultTokens(extractedTokens);
      }
      return existing;
    }

    if (tenantPool.size >= maxTenants) {
      const oldestKey = tenantPool.keys().next().value;
      if (oldestKey !== undefined) {
        tenantPool.delete(oldestKey);
      }
    }

    const authCircuitBreaker = createTenantAuthCircuitBreaker({
      ...(options.authCircuitCooldownMs !== undefined
        ? { cooldownMs: options.authCircuitCooldownMs }
        : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
      ...(options.onTelemetry !== undefined ? { onTelemetry: options.onTelemetry } : {}),
    });

    const tokenRefreshTarget = {
      fn: (next: FiaInvestTokens) => ctx.updateCredentials({ ...next }),
    };
    const client = createFiaInvestClient({
      baseUrl,
      timeoutMs,
      originGuard,
      authCircuitBreaker,
      tokens: extractedTokens,
      onTokensRefreshed: (next) => tokenRefreshTarget.fn(next),
      ...(options.fetchFn !== undefined ? { fetchFn: options.fetchFn } : {}),
      ...(options.userAgent !== undefined ? { userAgent: options.userAgent } : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
      ...(options.onTelemetry !== undefined ? { onTelemetry: options.onTelemetry } : {}),
      ...(options.resilience?.marketTtlMs !== undefined
        ? { marketTtlMs: options.resilience.marketTtlMs }
        : {}),
    });
    const discovery = createFiaInvestDiscovery(client, {
      ...(options.discoveryCacheTtlMs !== undefined
        ? { cacheTtlMs: options.discoveryCacheTtlMs }
        : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
    });

    const runtime: TenantRuntime = {
      client,
      discovery,
      lastVaultTokens: { ...extractedTokens },
      tokenRefreshTarget,
    };
    tenantPool.set(ctx.userId, runtime);
    return runtime;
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
        const client = buildAuthClient();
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
        const client = buildAuthClient();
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
      const runtime = getOrCreateTenantRuntime(ctx);
      return Promise.resolve(createFiaInvestResources(runtime.client, ctx.signal));
    },
    registerTools: async (ctx) => {
      const runtime = getOrCreateTenantRuntime(ctx);
      return Promise.resolve(createFiaInvestTools(runtime.client, runtime.discovery, ctx.signal));
    },
    registerPrompts: () => Promise.resolve(createFiaInvestPrompts()),
    registerSkills: () => createFiaInvestSkills(),
  };
}
