import process from 'node:process';
import { createSqliteStorageDriver, type SqliteStorageDriver } from '@mcphub/storage-sqlite';
import { parseSqlitePath, parseUserInactivityTtlDays, type GatewayEnvInput } from './config.js';
import { executeInactivityPurge, type InactivityPurgeResult } from './purge.js';

/** Validated environment configuration for {@link runInactivityPurgeWorker}. */
export interface PurgeWorkerConfig {
  readonly sqlitePath: string;
  readonly userInactivityTtlDays: number;
}

/** Optional overrides for testing {@link runInactivityPurgeWorker}. */
export interface PurgeWorkerOptions {
  readonly now?: Date;
  readonly createStorage?: (sqlitePath: string) => SqliteStorageDriver;
}

/** Validates only the environment variables required by the scheduled inactivity purge worker. */
export function parsePurgeWorkerConfig(env: GatewayEnvInput): PurgeWorkerConfig {
  return {
    sqlitePath: parseSqlitePath(env.SQLITE_PATH),
    userInactivityTtlDays: parseUserInactivityTtlDays(env.USER_INACTIVITY_TTL_DAYS),
  };
}

/**
 * Executes a one-shot 60-day inactivity purge against `SqliteStorageDriver` with WAL/FK
 * initialization, sanitized JSON logging, and guaranteed driver teardown.
 */
export async function runInactivityPurgeWorker(
  env: GatewayEnvInput = process.env,
  options?: PurgeWorkerOptions,
): Promise<InactivityPurgeResult> {
  const config = parsePurgeWorkerConfig(env);
  const storage =
    options?.createStorage?.(config.sqlitePath) ??
    createSqliteStorageDriver({ filename: config.sqlitePath });

  try {
    await storage.migrate();
    const result = await executeInactivityPurge({
      storage,
      ttlDays: config.userInactivityTtlDays,
      now: options?.now,
    });

    console.info(
      JSON.stringify({
        ts: result.executedAtIso,
        level: 'info',
        event: 'inactivity_purge_completed',
        deleted_users: result.deletedCount,
        cutoff_iso: result.cutoffIso,
        ttl_days: result.ttlDays,
      }),
    );

    return result;
  } finally {
    await storage.close();
  }
}
