import type { IStorageDriver, IsoUtcTimestamp } from '@mcphub/core';
import { DEFAULT_USER_INACTIVITY_TTL_DAYS } from './config.js';

const MS_PER_DAY = 86_400_000;

/** Input parameters for {@link executeInactivityPurge}. */
export interface InactivityPurgeInput {
  readonly storage: IStorageDriver;
  readonly ttlDays?: number;
  readonly now?: Date;
}

/** Structured summary returned by {@link executeInactivityPurge}. */
export interface InactivityPurgeResult {
  readonly deletedCount: number;
  readonly cutoffIso: IsoUtcTimestamp;
  readonly ttlDays: number;
  readonly executedAtIso: IsoUtcTimestamp;
}

/**
 * Computes the UTC ISO-8601 inactivity cutoff timestamp (`now - ttlDays * 24h`)
 * used to purge users whose `last_activity_at` is strictly older than the threshold.
 */
export function computeInactivityCutoffIso(
  now: Date = new Date(),
  ttlDays: number = DEFAULT_USER_INACTIVITY_TTL_DAYS,
): IsoUtcTimestamp {
  const nowMs = now.getTime();
  if (Number.isNaN(nowMs)) {
    throw new RangeError('now must be a valid Date');
  }

  if (!Number.isSafeInteger(ttlDays) || ttlDays < 1) {
    throw new RangeError('ttlDays must be a positive safe integer');
  }

  return new Date(nowMs - ttlDays * MS_PER_DAY).toISOString();
}

/**
 * Permanently deletes users inactive beyond `ttlDays` via `IStorageDriver.purgeInactiveUsers`,
 * relying on `ON DELETE CASCADE` to remove credentials, auth codes, tokens, and web sessions.
 */
export async function executeInactivityPurge(
  input: InactivityPurgeInput,
): Promise<InactivityPurgeResult> {
  const now = input.now ?? new Date();
  const ttlDays = input.ttlDays ?? DEFAULT_USER_INACTIVITY_TTL_DAYS;
  const cutoffIso = computeInactivityCutoffIso(now, ttlDays);
  const deletedCount = await input.storage.purgeInactiveUsers(cutoffIso);

  return {
    deletedCount,
    cutoffIso,
    ttlDays,
    executedAtIso: now.toISOString(),
  };
}
