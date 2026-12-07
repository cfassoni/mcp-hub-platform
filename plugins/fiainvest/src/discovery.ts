import { UpstreamClientError } from '@mcphub/core';
import { FIAINVEST_PLUGIN_SLUG, type FiaInvestClient } from './client.js';

/** Default in-memory discovery cache TTL in milliseconds (5 minutes). */
export const DEFAULT_DISCOVERY_CACHE_TTL_MS = 300_000;

const SIMPLIFIED_LIST_PATH = '/api/wallet/wallets/simplified_list/';
const EXPIRATION_DATES_PATH = '/api/options_income/option_expiration_dates/';
const ISO_DATE_REGEX = /^\d{4}-\d{2}-\d{2}$/;

/** Authentic simplified wallet record returned by `GET /api/wallet/wallets/simplified_list/`. */
export interface SimplifiedWallet {
  readonly id: string;
  readonly name: string;
  readonly code: string;
  readonly percentage_targeted: string;
  readonly is_active: boolean;
  readonly wallet_automation_algorithm: string;
  readonly wallet_details: Readonly<Record<string, unknown>>;
  readonly wallet_parameters: unknown;
  readonly wallet_actions: unknown;
  readonly account: string;
}

/** Options for {@link createFiaInvestDiscovery}. */
export interface FiaInvestDiscoveryOptions {
  readonly cacheTtlMs?: number;
  readonly now?: () => number;
}

/** Options for listing or resolving wallets via `simplified_list`. */
export interface WalletDiscoveryOptions {
  readonly walletType?: string;
  readonly forceRefresh?: boolean;
  readonly signal?: AbortSignal;
}

/** Options for listing or resolving B3 option expiration dates. */
export interface ExpirationDiscoveryOptions {
  readonly forceRefresh?: boolean;
  readonly signal?: AbortSignal;
}

/** Dynamic wallet and option-expiration discovery service for FIA Invest. */
export interface FiaInvestDiscovery {
  listWallets(options?: WalletDiscoveryOptions): Promise<readonly SimplifiedWallet[]>;
  resolveWallet(nameOrId?: string, options?: WalletDiscoveryOptions): Promise<SimplifiedWallet>;
  listOptionExpirationDates(options?: ExpirationDiscoveryOptions): Promise<readonly string[]>;
  resolveNearestExpirationDate(
    referenceDate?: string,
    options?: ExpirationDiscoveryOptions,
  ): Promise<string>;
}

interface CacheEntry<T> {
  readonly value: T;
  readonly expiresAtMs: number;
}

function normalizeLabel(value: string): string {
  return value
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .trim()
    .toLowerCase()
    .replace(/\s+/g, ' ');
}

function isPlainRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseSimplifiedWalletList(payload: unknown): readonly SimplifiedWallet[] {
  const rawItems = Array.isArray(payload)
    ? payload
    : isPlainRecord(payload) && Array.isArray(payload.results)
      ? payload.results
      : null;

  if (rawItems === null) {
    throw new UpstreamClientError({
      message: 'FIA Invest simplified_list returned an unexpected payload shape',
      status: 502,
      pluginSlug: FIAINVEST_PLUGIN_SLUG,
      upstreamEndpoint: SIMPLIFIED_LIST_PATH,
      retryable: false,
    });
  }

  return rawItems.filter(
    (item): item is SimplifiedWallet =>
      isPlainRecord(item) && typeof item.id === 'string' && typeof item.name === 'string',
  );
}

function extractIsoDate(item: unknown): string | null {
  if (typeof item === 'string' && ISO_DATE_REGEX.test(item)) {
    return item;
  }
  if (isPlainRecord(item)) {
    const candidate = item.expiration_date ?? item.date;
    if (typeof candidate === 'string' && ISO_DATE_REGEX.test(candidate)) {
      return candidate;
    }
  }
  return null;
}

function parseExpirationDates(payload: unknown): readonly string[] {
  const rawItems = Array.isArray(payload)
    ? payload
    : isPlainRecord(payload) && Array.isArray(payload.expiration_dates)
      ? payload.expiration_dates
      : isPlainRecord(payload) && Array.isArray(payload.results)
        ? payload.results
        : null;

  if (rawItems === null) {
    throw new UpstreamClientError({
      message: 'FIA Invest option_expiration_dates returned an unexpected payload shape',
      status: 502,
      pluginSlug: FIAINVEST_PLUGIN_SLUG,
      upstreamEndpoint: EXPIRATION_DATES_PATH,
      retryable: false,
    });
  }

  const uniqueDates = new Set<string>();
  for (const item of rawItems) {
    const isoDate = extractIsoDate(item);
    if (isoDate !== null) {
      uniqueDates.add(isoDate);
    }
  }

  return [...uniqueDates].sort();
}

/**
 * Creates a pure Web-Standards dynamic discovery helper for resolving FIA Invest
 * wallet names (`simplified_list`) and nearest B3 option expirations (`option_expiration_dates`)
 * without static assumptions or guessing.
 */
export function createFiaInvestDiscovery(
  client: FiaInvestClient,
  options: FiaInvestDiscoveryOptions = {},
): FiaInvestDiscovery {
  const cacheTtlMs = Math.max(0, options.cacheTtlMs ?? DEFAULT_DISCOVERY_CACHE_TTL_MS);
  const now = options.now ?? Date.now;

  const walletCache = new Map<string, CacheEntry<readonly SimplifiedWallet[]>>();
  let expirationCache: CacheEntry<readonly string[]> | null = null;

  async function listWallets(
    walletOptions: WalletDiscoveryOptions = {},
  ): Promise<readonly SimplifiedWallet[]> {
    const cacheKey = walletOptions.walletType ?? '';
    const currentMs = now();
    const cached = walletCache.get(cacheKey);
    if (!walletOptions.forceRefresh && cached !== undefined && currentMs < cached.expiresAtMs) {
      return cached.value;
    }

    const payload = await client.get<unknown>(
      SIMPLIFIED_LIST_PATH,
      walletOptions.walletType !== undefined
        ? { wallet_type: walletOptions.walletType }
        : undefined,
      walletOptions.signal,
      walletOptions.forceRefresh === true || cacheTtlMs === 0 ? { bypassCache: true } : undefined,
    );
    const wallets = parseSimplifiedWalletList(payload);
    if (cacheTtlMs > 0) {
      walletCache.set(cacheKey, { value: wallets, expiresAtMs: currentMs + cacheTtlMs });
    }
    return wallets;
  }

  async function resolveWallet(
    nameOrId?: string,
    walletOptions: WalletDiscoveryOptions = {},
  ): Promise<SimplifiedWallet> {
    const wallets = await listWallets(walletOptions);
    const activeWallets = wallets.filter((w) => w.is_active);

    if (activeWallets.length === 0) {
      throw new UpstreamClientError({
        message: 'No active wallets found in FIA Invest account',
        status: 404,
        pluginSlug: FIAINVEST_PLUGIN_SLUG,
        upstreamEndpoint: SIMPLIFIED_LIST_PATH,
        retryable: false,
      });
    }

    if (nameOrId === undefined || nameOrId.trim().length === 0) {
      return activeWallets[0]!;
    }

    const trimmed = nameOrId.trim();
    const byId = activeWallets.find((w) => w.id === trimmed);
    if (byId !== undefined) {
      return byId;
    }

    const normalizedQuery = normalizeLabel(trimmed);
    const exactMatch = activeWallets.find(
      (w) =>
        normalizeLabel(w.name) === normalizedQuery || normalizeLabel(w.code) === normalizedQuery,
    );
    if (exactMatch !== undefined) {
      return exactMatch;
    }

    const substringMatches = activeWallets.filter((w) =>
      normalizeLabel(w.name).includes(normalizedQuery),
    );
    if (substringMatches.length === 1) {
      return substringMatches[0]!;
    }

    if (substringMatches.length > 1) {
      throw new UpstreamClientError({
        message: `Ambiguous wallet name "${trimmed}". Matches: ${substringMatches.map((w) => w.name).join(', ')}`,
        status: 400,
        pluginSlug: FIAINVEST_PLUGIN_SLUG,
        upstreamEndpoint: SIMPLIFIED_LIST_PATH,
        retryable: false,
      });
    }

    throw new UpstreamClientError({
      message: `Wallet "${trimmed}" not found. Active wallets: ${activeWallets.map((w) => w.name).join(', ')}`,
      status: 404,
      pluginSlug: FIAINVEST_PLUGIN_SLUG,
      upstreamEndpoint: SIMPLIFIED_LIST_PATH,
      retryable: false,
    });
  }

  async function listOptionExpirationDates(
    expOptions: ExpirationDiscoveryOptions = {},
  ): Promise<readonly string[]> {
    const currentMs = now();
    if (
      !expOptions.forceRefresh &&
      expirationCache !== null &&
      currentMs < expirationCache.expiresAtMs
    ) {
      return expirationCache.value;
    }

    const payload = await client.get<unknown>(
      EXPIRATION_DATES_PATH,
      undefined,
      expOptions.signal,
      expOptions.forceRefresh === true || cacheTtlMs === 0 ? { bypassCache: true } : undefined,
    );
    const dates = parseExpirationDates(payload);
    if (cacheTtlMs > 0) {
      expirationCache = { value: dates, expiresAtMs: currentMs + cacheTtlMs };
    }
    return dates;
  }

  async function resolveNearestExpirationDate(
    referenceDate?: string,
    expOptions: ExpirationDiscoveryOptions = {},
  ): Promise<string> {
    const targetDate = referenceDate ?? new Date(now()).toISOString().slice(0, 10);
    if (!ISO_DATE_REGEX.test(targetDate)) {
      throw new UpstreamClientError({
        message: 'referenceDate must use YYYY-MM-DD format',
        status: 400,
        pluginSlug: FIAINVEST_PLUGIN_SLUG,
        upstreamEndpoint: EXPIRATION_DATES_PATH,
        retryable: false,
      });
    }

    const dates = await listOptionExpirationDates(expOptions);
    const nearest = dates.find((d) => d >= targetDate);
    if (nearest === undefined) {
      throw new UpstreamClientError({
        message: `No upcoming option expiration dates found on or after ${targetDate}`,
        status: 404,
        pluginSlug: FIAINVEST_PLUGIN_SLUG,
        upstreamEndpoint: EXPIRATION_DATES_PATH,
        retryable: false,
      });
    }

    return nearest;
  }

  return {
    listWallets,
    resolveWallet,
    listOptionExpirationDates,
    resolveNearestExpirationDate,
  };
}
